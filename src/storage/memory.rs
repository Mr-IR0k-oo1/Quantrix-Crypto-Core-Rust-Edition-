/// In-memory key store implementation.
///
/// A non-persistent, in-memory key store for testing and development.
/// NOT suitable for production - keys are not encrypted at rest.

use crate::error::CryptoResult;
use crate::ratchet::RatchetState;
use crate::storage::key_store::KeyStore;
use std::collections::HashMap;

/// In-memory key store
pub struct MemoryKeyStore {
    secrets: HashMap<String, Vec<u8>>,
    ratchet_states: HashMap<String, RatchetState>,
}

impl MemoryKeyStore {
    /// Create a new memory store
    pub fn new() -> Self {
        MemoryKeyStore {
            secrets: HashMap::new(),
            ratchet_states: HashMap::new(),
        }
    }
}

impl Default for MemoryKeyStore {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyStore for MemoryKeyStore {
    fn store_ratchet_state(&mut self, session_id: &str, state: &RatchetState) -> CryptoResult<()> {
        self.ratchet_states.insert(session_id.to_string(), state.clone());
        Ok(())
    }

    fn get_ratchet_state(&self, session_id: &str) -> CryptoResult<RatchetState> {
        self.ratchet_states
            .get(session_id)
            .cloned()
            .ok_or(crate::error::CryptoError::KeyNotFoundInStorage)
    }

    fn store_secret(&mut self, key: &str, value: Vec<u8>) -> CryptoResult<()> {
        self.secrets.insert(key.to_string(), value);
        Ok(())
    }

    fn get_secret(&self, key: &str) -> CryptoResult<Vec<u8>> {
        self.secrets
            .get(key)
            .cloned()
            .ok_or(crate::error::CryptoError::KeyNotFoundInStorage)
    }

    fn delete_secret(&mut self, key: &str) -> CryptoResult<()> {
        self.secrets.remove(key);
        Ok(())
    }

    fn contains(&self, key: &str) -> bool {
        self.secrets.contains_key(key)
    }

    fn clear(&mut self) -> CryptoResult<()> {
        self.secrets.clear();
        self.ratchet_states.clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_memory_store() {
        let mut store = MemoryKeyStore::new();

        // Test secret storage
        store
            .store_secret("key1", vec![1, 2, 3])
            .expect("Store failed");
        assert!(store.contains("key1"));

        let retrieved = store.get_secret("key1").expect("Get failed");
        assert_eq!(retrieved, vec![1, 2, 3]);

        // Test ratchet state storage
        let rk = crate::ratchet::RootKey::from_bytes(vec![0x42; 32]).unwrap();
        let ck = crate::ratchet::ChainKey::from_bytes(vec![0x44; 32]).unwrap();
        let mut ratchet = crate::ratchet::Ratchet::new_initiator(
            rk,
            ck,
            crate::pqc::kem_generate_keypair().unwrap(),
        );
        ratchet.encrypt(b"x", b"ad").unwrap();
        let state: &RatchetState = ratchet.state();

        store
            .store_ratchet_state("session1", state)
            .expect("Store failed");
        let retrieved_state = store.get_ratchet_state("session1").expect("Get failed");
        assert_eq!(retrieved_state.send_message_num(), 1);
        assert!(store.get_ratchet_state("missing").is_err());
    }
}
