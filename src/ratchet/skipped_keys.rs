/// Skipped message key cache for out-of-order message handling.
///
/// When messages arrive out-of-order, the ratchet must cache keys for messages
/// that haven't been received yet. This module manages that cache with bounded size.
///
/// Keys are stored as: (generation, message_number) -> message_key
/// Where:
/// - generation: KEM ratchet generation number
/// - message_number: Position within the chain

use crate::constants::MAX_SKIPPED_KEYS;
use crate::error::{CryptoError, CryptoResult};
use crate::ratchet::chain::MessageKey;
use std::collections::HashMap;

/// Cache of skipped message keys
pub struct SkippedKeysCache {
    // Map of (generation, message_num) -> message_key
    keys: HashMap<(u32, u32), MessageKey>,
}

impl SkippedKeysCache {
    /// Create a new empty cache
    pub fn new() -> Self {
        SkippedKeysCache {
            keys: HashMap::new(),
        }
    }

    /// Add a skipped key to the cache
    pub fn add(&mut self, generation: u32, message_num: u32, key: MessageKey) -> CryptoResult<()> {
        if self.keys.len() >= MAX_SKIPPED_KEYS {
            return Err(CryptoError::SkippedKeysCacheOverflow);
        }
        self.keys.insert((generation, message_num), key);
        Ok(())
    }

    /// Get a skipped key from the cache (and remove it)
    pub fn take(&mut self, generation: u32, message_num: u32) -> Option<MessageKey> {
        self.keys.remove(&(generation, message_num))
    }

    /// Check if a key exists in the cache
    pub fn contains(&self, generation: u32, message_num: u32) -> bool {
        self.keys.contains_key(&(generation, message_num))
    }

    /// Get number of cached keys
    pub fn size(&self) -> usize {
        self.keys.len()
    }

    /// Clear all cached keys
    pub fn clear(&mut self) {
        self.keys.clear();
    }

    /// Get a copy of all cached entries (for serialization)
    pub fn entries(&self) -> Vec<((u32, u32), MessageKey)> {
        self.keys
            .iter()
            .map(|(k, v)| (*k, v.clone()))
            .collect()
    }
}

impl Default for SkippedKeysCache {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_add_and_get_skipped_key() {
        let mut cache = SkippedKeysCache::new();
        let key_bytes = [0x42u8; 32].to_vec();
        let key = MessageKey::from_bytes(key_bytes).expect("Key creation failed");

        cache.add(1, 5, key.clone()).expect("Add failed");
        assert!(cache.contains(1, 5));

        let retrieved = cache.take(1, 5);
        assert!(retrieved.is_some());
        assert!(!cache.contains(1, 5));
    }

    #[test]
    fn test_cache_overflow_protection() {
        let mut cache = SkippedKeysCache::new();

        // Fill cache to max
        for i in 0..MAX_SKIPPED_KEYS {
            let key_bytes = vec![i as u8; 32];
            let key = MessageKey::from_bytes(key_bytes).expect("Key creation failed");
            cache.add(0, i as u32, key).expect("Add failed");
        }

        assert_eq!(cache.size(), MAX_SKIPPED_KEYS);

        // Next add should fail
        let key_bytes = vec![0xFF; 32];
        let key = MessageKey::from_bytes(key_bytes).expect("Key creation failed");
        let result = cache.add(0, 999, key);

        assert!(result.is_err());
    }

    #[test]
    fn test_different_generations() {
        let mut cache = SkippedKeysCache::new();

        // Add keys from different generations
        for gen in 0..5 {
            let key_bytes = vec![gen as u8; 32];
            let key = MessageKey::from_bytes(key_bytes).expect("Key creation failed");
            cache.add(gen, 0, key).expect("Add failed");
        }

        // All should be accessible
        for gen in 0..5 {
            assert!(cache.contains(gen, 0));
        }

        // Remove one
        cache.take(2, 0);
        assert!(!cache.contains(2, 0));
        assert_eq!(cache.size(), 4);
    }

    #[test]
    fn test_clear() {
        let mut cache = SkippedKeysCache::new();

        let key_bytes = [0x42u8; 32].to_vec();
        let key = MessageKey::from_bytes(key_bytes).expect("Key creation failed");
        cache.add(0, 0, key).expect("Add failed");

        assert_eq!(cache.size(), 1);
        cache.clear();
        assert_eq!(cache.size(), 0);
    }
}
