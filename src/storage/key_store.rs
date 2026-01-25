/// Key storage abstraction for persistence.
///
/// Defines the interface for storing and retrieving cryptographic material.
/// Implementations should provide secure storage with encryption at rest.

use crate::error::CryptoResult;
use crate::ratchet::RatchetState;
use std::collections::HashMap;

/// Abstract storage interface for keys and state
pub trait KeyStore: Send + Sync {
    /// Store a ratchet state
    fn store_ratchet_state(&mut self, session_id: &str, state: &RatchetState) -> CryptoResult<()>;

    /// Retrieve a ratchet state
    fn get_ratchet_state(&self, session_id: &str) -> CryptoResult<RatchetState>;

    /// Store a secret value
    fn store_secret(&mut self, key: &str, value: Vec<u8>) -> CryptoResult<()>;

    /// Retrieve a secret value
    fn get_secret(&self, key: &str) -> CryptoResult<Vec<u8>>;

    /// Delete a secret value
    fn delete_secret(&mut self, key: &str) -> CryptoResult<()>;

    /// Check if a key exists
    fn contains(&self, key: &str) -> bool;

    /// Clear all stored data (careful!)
    fn clear(&mut self) -> CryptoResult<()>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::MemoryKeyStore;

    #[test]
    fn test_memory_keystore() {
        let mut store = MemoryKeyStore::new();

        let secret = vec![0x42u8; 32];
        store
            .store_secret("test_key", secret.clone())
            .expect("Store failed");

        let retrieved = store.get_secret("test_key").expect("Get failed");
        assert_eq!(secret, retrieved);

        assert!(store.contains("test_key"));
        store.delete_secret("test_key").expect("Delete failed");
        assert!(!store.contains("test_key"));
    }
}
