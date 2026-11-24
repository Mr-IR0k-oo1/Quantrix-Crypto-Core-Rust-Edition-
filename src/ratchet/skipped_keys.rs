/// Skipped message key cache for out-of-order message handling.
///
/// When messages arrive out of order, the receiver derives and caches the keys
/// of the messages it has not seen yet. Entries are keyed by
/// `(epoch id, message number)`, where the epoch id is the SHA-256 of the
/// sender's ratchet public key for that sending chain.
///
/// The cache is bounded: when full, the oldest entry is evicted (the message it
/// belonged to can then no longer be decrypted), so an attacker cannot grow it
/// without limit. Keys are zeroized when evicted, taken, or dropped.
use crate::constants::MAX_SKIPPED_KEYS;
use crate::error::CryptoResult;
use crate::ratchet::chain::MessageKey;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use zeroize::Zeroizing;

/// Identifier of a sending chain (SHA-256 of the sender's ratchet public key)
pub type EpochId = [u8; 32];

#[derive(Clone, Serialize, Deserialize)]
struct SkippedEntry {
    epoch: EpochId,
    message_num: u32,
    key: Zeroizing<Vec<u8>>,
}

/// Bounded cache of skipped message keys (oldest-first eviction)
#[derive(Clone, Serialize, Deserialize)]
pub struct SkippedKeysCache {
    entries: VecDeque<SkippedEntry>,
    capacity: usize,
}

impl SkippedKeysCache {
    /// Create an empty cache with the default capacity
    pub fn new() -> Self {
        Self::with_capacity(MAX_SKIPPED_KEYS)
    }

    /// Create an empty cache holding at most `capacity` keys
    pub fn with_capacity(capacity: usize) -> Self {
        SkippedKeysCache {
            entries: VecDeque::new(),
            capacity,
        }
    }

    /// Add a skipped key, evicting the oldest entry if the cache is full
    pub fn add(&mut self, epoch: EpochId, message_num: u32, key: MessageKey) -> CryptoResult<()> {
        if self.capacity == 0 {
            return Ok(());
        }
        while self.entries.len() >= self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(SkippedEntry {
            epoch,
            message_num,
            key: Zeroizing::new(key.as_bytes().to_vec()),
        });
        Ok(())
    }

    /// Remove and return a skipped key
    pub fn take(&mut self, epoch: &EpochId, message_num: u32) -> Option<MessageKey> {
        let pos = self
            .entries
            .iter()
            .position(|e| &e.epoch == epoch && e.message_num == message_num)?;
        let entry = self.entries.remove(pos)?;
        MessageKey::from_bytes(entry.key.to_vec()).ok()
    }

    /// Check if a key exists in the cache
    pub fn contains(&self, epoch: &EpochId, message_num: u32) -> bool {
        self.entries
            .iter()
            .any(|e| &e.epoch == epoch && e.message_num == message_num)
    }

    /// Number of cached keys
    pub fn size(&self) -> usize {
        self.entries.len()
    }

    /// Maximum number of cached keys
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Clear all cached keys
    pub fn clear(&mut self) {
        self.entries.clear();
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

    fn key(b: u8) -> MessageKey {
        MessageKey::from_bytes(vec![b; 32]).unwrap()
    }

    #[test]
    fn test_add_and_take() {
        let mut cache = SkippedKeysCache::new();
        let epoch = [1u8; 32];
        cache.add(epoch, 5, key(0x42)).unwrap();
        assert!(cache.contains(&epoch, 5));
        let k = cache.take(&epoch, 5).unwrap();
        assert_eq!(k.as_bytes(), &[0x42; 32]);
        assert!(!cache.contains(&epoch, 5));
        assert!(cache.take(&epoch, 5).is_none());
    }

    #[test]
    fn test_epochs_are_separate() {
        let mut cache = SkippedKeysCache::new();
        cache.add([1u8; 32], 0, key(1)).unwrap();
        assert!(!cache.contains(&[2u8; 32], 0));
        assert!(cache.take(&[2u8; 32], 0).is_none());
        assert_eq!(cache.size(), 1);
    }

    #[test]
    fn test_full_cache_evicts_oldest() {
        let mut cache = SkippedKeysCache::with_capacity(3);
        let epoch = [0u8; 32];
        for i in 0..4u32 {
            cache.add(epoch, i, key(i as u8)).unwrap();
        }
        assert_eq!(cache.size(), 3);
        assert!(!cache.contains(&epoch, 0));
        assert!(cache.contains(&epoch, 3));
    }

    #[test]
    fn test_zero_capacity_stores_nothing() {
        let mut cache = SkippedKeysCache::with_capacity(0);
        cache.add([0u8; 32], 0, key(1)).unwrap();
        assert_eq!(cache.size(), 0);
    }

    #[test]
    fn test_serde_roundtrip() {
        let mut cache = SkippedKeysCache::with_capacity(10);
        cache.add([7u8; 32], 9, key(9)).unwrap();
        let json = serde_json::to_vec(&cache).unwrap();
        let mut back: SkippedKeysCache = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.capacity(), 10);
        assert!(back.take(&[7u8; 32], 9).is_some());
    }
}
