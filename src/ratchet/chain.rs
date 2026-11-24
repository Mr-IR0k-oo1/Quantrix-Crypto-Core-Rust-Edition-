/// Chain key evolution using HMAC-SHA256.
///
/// The chain ratchet evolves a chain key via HMAC-based KDF. Each step produces:
/// - A message key (for encrypting one message)
/// - The next chain key
///
/// Uses domain-separated HMAC operations to prevent key reuse.

use crate::constants::{CHAIN_KEY_SIZE, MESSAGE_KEY_SIZE};
use crate::error::CryptoResult;
use crate::primitives::kdf::hmac_sha256;
use zeroize::Zeroizing;

impl std::fmt::Debug for ChainKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ChainKey(<redacted>)")
    }
}

impl std::fmt::Debug for MessageKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MessageKey(<redacted>)")
    }
}

/// Chain key for iterative key derivation
#[derive(Clone)]
pub struct ChainKey(Zeroizing<Vec<u8>>);

impl ChainKey {
    /// Create a chain key from bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != CHAIN_KEY_SIZE {
            return Err(crate::error::CryptoError::ChainRatchetStepFailed);
        }
        Ok(ChainKey(Zeroizing::new(bytes)))
    }

    /// Get chain key bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Advance chain key and derive message key
    ///
    /// Returns (new_chain_key, message_key)
    pub fn advance(&self) -> CryptoResult<(ChainKey, MessageKey)> {
        // CK[n+1] = HMAC(CK[n], 0x01)
        let next_chain_key_bytes = hmac_sha256(self.as_bytes(), b"\x01");
        let next_chain_key = ChainKey::from_bytes(next_chain_key_bytes)?;

        // MK[n] = HMAC(CK[n], 0x02)
        let message_key_bytes = hmac_sha256(self.as_bytes(), b"\x02");
        let message_key = MessageKey::from_bytes(message_key_bytes)?;

        Ok((next_chain_key, message_key))
    }
}

/// Message key for encrypting a single message
#[derive(Clone)]
pub struct MessageKey(Zeroizing<Vec<u8>>);

impl MessageKey {
    /// Create a message key from bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != MESSAGE_KEY_SIZE {
            return Err(crate::error::CryptoError::ChainRatchetStepFailed);
        }
        Ok(MessageKey(Zeroizing::new(bytes)))
    }

    /// Get message key bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_key_evolution() {
        let initial_key = [0x42u8; CHAIN_KEY_SIZE].to_vec();
        let chain_key = ChainKey::from_bytes(initial_key).expect("Chain key creation failed");

        let (ck1, mk1) = chain_key.advance().expect("Advance failed");
        let (ck2, mk2) = ck1.advance().expect("Advance failed");

        // All keys should be different
        assert_ne!(chain_key.as_bytes(), ck1.as_bytes());
        assert_ne!(ck1.as_bytes(), ck2.as_bytes());
        assert_ne!(mk1.as_bytes(), mk2.as_bytes());

        // Deterministic
        let (ck1_again, mk1_again) = chain_key.advance().expect("Advance failed");
        assert_eq!(ck1.as_bytes(), ck1_again.as_bytes());
        assert_eq!(mk1.as_bytes(), mk1_again.as_bytes());
    }

    #[test]
    fn test_invalid_chain_key_size() {
        let invalid = vec![0u8; 16];
        let result = ChainKey::from_bytes(invalid);
        assert!(result.is_err());
    }
}
