use wasm_bindgen::prelude::*;
use p256::{
    ecdh::EphemeralSecret,
    EncodedPoint,
    PublicKey,
};
use rand::rngs::OsRng;
use std::collections::HashMap;

#[wasm_bindgen]
pub struct P2PClient {
    secret_key: Option<EphemeralSecret>,
    public_key: Option<EncodedPoint>,
    // Map peer_id to their public key
    peer_public_keys: HashMap<String, PublicKey>,
    // Map peer_id to derived AES-GCM key (32 bytes)
    peer_keys: HashMap<String, [u8; 32]>,
}

#[wasm_bindgen]
impl P2PClient {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        console_error_panic_hook::set_once();
        Self {
            secret_key: None,
            public_key: None,
            peer_public_keys: HashMap::new(),
            peer_keys: HashMap::new(),
        }
    }

    pub fn generate_keys(&mut self) -> Result<String, JsValue> {
        let secret = EphemeralSecret::random(&mut OsRng);
        let public_key = PublicKey::from(&secret);
        let encoded_point = EncodedPoint::from(&public_key);
        
        self.secret_key = Some(secret);
        self.public_key = Some(encoded_point);

        // Return public key as hex string or base64 to send over wire
        // Using hex for simplicity in JSON
        Ok(hex::encode(encoded_point.as_bytes()))
    }

    pub fn get_public_key(&self) -> Result<String, JsValue> {
        match &self.public_key {
            Some(pk) => Ok(hex::encode(pk.as_bytes())),
            None => Err(JsValue::from_str("Keys not generated")),
        }
    }

    pub fn handle_peer_key(&mut self, peer_id: String, peer_pub_key_hex: String) -> Result<(), JsValue> {
        let peer_pub_key_bytes = hex::decode(peer_pub_key_hex)
            .map_err(|e| JsValue::from_str(&format!("Invalid hex: {}", e)))?;
        
        let peer_public_key = PublicKey::from_sec1_bytes(&peer_pub_key_bytes)
            .map_err(|e| JsValue::from_str(&format!("Invalid public key: {}", e)))?;

        self.peer_public_keys.insert(peer_id.clone(), peer_public_key);

        // If we have our secret key, we can compute the shared secret now
        if let Some(secret_key) = &self.secret_key {
            let shared_secret = secret_key.diffie_hellman(&peer_public_key);
            
            // Derive AES-GCM key using HKDF
            // info can be context specific, e.g. "p2p-messaging-aes-gcm"
            let hkdf = shared_secret.extract::<sha2::Sha256>(None);
            let mut okm = [0u8; 32]; // AES-256
            hkdf.expand(b"p2p-messaging-aes-gcm", &mut okm)
                .map_err(|_| JsValue::from_str("HKDF expansion failed"))?;

            // Store the derived key. For now, we need a place to store it.
            // We'll add a map for peer_keys.
            self.peer_keys.insert(peer_id, okm);
        }

        Ok(())
    }

    pub fn encrypt_message(&self, peer_id: String, message: String) -> Result<String, JsValue> {
        let key_bytes = self.peer_keys.get(&peer_id)
            .ok_or_else(|| JsValue::from_str("No key for peer"))?;
        
        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes256Gcm, Nonce
        };
        use rand::RngCore;

        let key = aes_gcm::Key::<Aes256Gcm>::from_slice(key_bytes);
        let cipher = Aes256Gcm::new(key);

        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher.encrypt(nonce, message.as_bytes())
            .map_err(|e| JsValue::from_str(&format!("Encryption failed: {}", e)))?;

        // Return JSON with iv and ciphertext
        let result = serde_json::json!({
            "iv": hex::encode(nonce_bytes),
            "ciphertext": hex::encode(ciphertext)
        });

        Ok(result.to_string())
    }

    pub fn decrypt_message(&self, peer_id: String, encrypted_json: String) -> Result<String, JsValue> {
        let key_bytes = self.peer_keys.get(&peer_id)
            .ok_or_else(|| JsValue::from_str("No key for peer"))?;

        let data: serde_json::Value = serde_json::from_str(&encrypted_json)
            .map_err(|e| JsValue::from_str(&format!("Invalid JSON: {}", e)))?;

        let iv_hex = data["iv"].as_str().ok_or_else(|| JsValue::from_str("Missing iv"))?;
        let ciphertext_hex = data["ciphertext"].as_str().ok_or_else(|| JsValue::from_str("Missing ciphertext"))?;

        let iv_bytes = hex::decode(iv_hex)
            .map_err(|e| JsValue::from_str(&format!("Invalid IV hex: {}", e)))?;
        let ciphertext_bytes = hex::decode(ciphertext_hex)
            .map_err(|e| JsValue::from_str(&format!("Invalid ciphertext hex: {}", e)))?;

        use aes_gcm::{
            aead::{Aead, KeyInit},
            Aes256Gcm, Nonce
        };

        let key = aes_gcm::Key::<Aes256Gcm>::from_slice(key_bytes);
        let cipher = Aes256Gcm::new(key);
        let nonce = Nonce::from_slice(&iv_bytes);

        let plaintext = cipher.decrypt(nonce, ciphertext_bytes.as_ref())
            .map_err(|e| JsValue::from_str(&format!("Decryption failed: {}", e)))?;

        String::from_utf8(plaintext)
            .map_err(|e| JsValue::from_str(&format!("Invalid UTF-8: {}", e)))
    }
}
