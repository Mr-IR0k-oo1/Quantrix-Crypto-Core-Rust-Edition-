/// Session safety limits.
///
/// Every limit here is enforced by `Session`/`Ratchet`:
/// - `max_message_size`: largest plaintext accepted for encryption (and the
///   matching ciphertext bound on decryption)
/// - `max_skip_per_chain`: how far ahead of the expected message number a
///   message may be (bounds work an attacker-chosen header can cause)
/// - `max_skipped_keys`: capacity of the skipped-key cache (oldest evicted first)
use crate::constants::{MAX_FORWARD_RATCHET_ITERATIONS, MAX_MESSAGE_SIZE, MAX_SKIPPED_KEYS};

/// Session limits configuration
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionLimits {
    /// Maximum plaintext message size (bytes)
    pub max_message_size: usize,
    /// Maximum number of skipped message keys kept in the cache
    pub max_skipped_keys: usize,
    /// Maximum number of message keys skipped within one receiving chain
    pub max_skip_per_chain: u32,
}

impl Default for SessionLimits {
    fn default() -> Self {
        SessionLimits {
            max_message_size: MAX_MESSAGE_SIZE,
            max_skipped_keys: MAX_SKIPPED_KEYS,
            max_skip_per_chain: MAX_FORWARD_RATCHET_ITERATIONS,
        }
    }
}

impl SessionLimits {
    /// Strict limits (small messages, little reordering tolerated)
    pub fn strict() -> Self {
        SessionLimits {
            max_message_size: 64 * 1024,
            max_skipped_keys: 100,
            max_skip_per_chain: 100,
        }
    }

    /// Relaxed limits (large messages, high-latency / lossy networks)
    pub fn relaxed() -> Self {
        SessionLimits {
            max_message_size: 10 * 1024 * 1024,
            max_skipped_keys: 2000,
            max_skip_per_chain: 2000,
        }
    }

    /// Validate a plaintext size against limits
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
        assert!(limits.max_skip_per_chain > 0);
    }

    #[test]
    fn test_strict_vs_relaxed() {
        let strict = SessionLimits::strict();
        let relaxed = SessionLimits::relaxed();
        assert!(strict.max_skipped_keys < relaxed.max_skipped_keys);
        assert!(strict.max_skip_per_chain < relaxed.max_skip_per_chain);
        assert!(strict.max_message_size < relaxed.max_message_size);
    }

    #[test]
    fn test_message_size_validation() {
        let limits = SessionLimits::default();
        assert!(!limits.validate_message_size(0));
        assert!(limits.validate_message_size(100));
        assert!(!limits.validate_message_size(limits.max_message_size + 1));
    }
}
