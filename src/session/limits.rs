/// Session safety limits and constraints.
///
/// Enforces hard limits on:
/// - Message size
/// - Replay detection window
/// - Ratchet frequency
/// - Session lifetime

use crate::constants::{
    CHAIN_KEY_MAX_AGE, MAX_MESSAGE_SIZE, MAX_SKIPPED_KEYS, MESSAGES_PER_KEM_RATCHET,
    REPLAY_WINDOW_SIZE,
};

/// Session limits configuration
#[derive(Clone, Debug)]
pub struct SessionLimits {
    /// Maximum plaintext message size (bytes)
    pub max_message_size: usize,
    /// Maximum number of skipped keys to cache
    pub max_skipped_keys: usize,
    /// Maximum number of messages per KEM ratchet
    pub messages_per_kem_ratchet: u32,
    /// Replay detection window size (number of messages)
    pub replay_window_size: u32,
    /// Maximum chain key age before forced ratchet
    pub max_chain_key_age: u32,
}

impl SessionLimits {
    /// Create default limits
    pub fn default() -> Self {
        SessionLimits {
            max_message_size: MAX_MESSAGE_SIZE,
            max_skipped_keys: MAX_SKIPPED_KEYS,
            messages_per_kem_ratchet: MESSAGES_PER_KEM_RATCHET,
            replay_window_size: REPLAY_WINDOW_SIZE,
            max_chain_key_age: CHAIN_KEY_MAX_AGE,
        }
    }

    /// Create strict limits (smaller windows)
    pub fn strict() -> Self {
        SessionLimits {
            max_message_size: 65536,
            max_skipped_keys: 100,
            messages_per_kem_ratchet: 100,
            replay_window_size: 64,
            max_chain_key_age: 50,
        }
    }

    /// Create relaxed limits (larger windows for high-latency networks)
    pub fn relaxed() -> Self {
        SessionLimits {
            max_message_size: 10 * 1024 * 1024,
            max_skipped_keys: 2000,
            messages_per_kem_ratchet: 5000,
            replay_window_size: 256,
            max_chain_key_age: 200,
        }
    }

    /// Validate a message size against limits
    pub fn validate_message_size(&self, size: usize) -> bool {
        size > 0 && size <= self.max_message_size
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_limits() {
        let limits = SessionLimits::default();
        assert!(limits.max_message_size > 0);
        assert!(limits.max_skipped_keys > 0);
    }

    #[test]
    fn test_strict_limits() {
        let limits = SessionLimits::strict();
        let relaxed = SessionLimits::relaxed();

        assert!(limits.max_skipped_keys < relaxed.max_skipped_keys);
        assert!(limits.messages_per_kem_ratchet < relaxed.messages_per_kem_ratchet);
    }

    #[test]
    fn test_message_size_validation() {
        let limits = SessionLimits::default();

        assert!(!limits.validate_message_size(0));
        assert!(limits.validate_message_size(100));
        assert!(!limits.validate_message_size(limits.max_message_size + 1));
    }
}
