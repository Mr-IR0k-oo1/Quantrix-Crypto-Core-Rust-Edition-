/// Handshake state machine and transcript handling.
///
/// Tracks the state of a handshake for validation and provides
/// transcript hashing for signing/verification.

use crate::error::CryptoResult;
use crate::primitives::kdf::hmac_sha256;
use sha2::{Digest, Sha256};

/// Handshake state
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakePhase {
    /// Waiting for handshake init message
    Waiting,
    /// Handshake init received
    InitReceived,
    /// Handshake complete
    Completed,
}

/// Handshake transcript for binding parties to the handshake
pub struct HandshakeTranscript {
    hash: sha2::Sha256,
}

impl HandshakeTranscript {
    /// Create a new transcript
    pub fn new() -> Self {
        HandshakeTranscript {
            hash: Sha256::new(),
        }
    }

    /// Update transcript with data
    pub fn update(&mut self, data: &[u8]) {
        self.hash.update(data);
    }

    /// Get final transcript hash
    pub fn finalize(self) -> Vec<u8> {
        self.hash.finalize().to_vec()
    }

    /// Clone and get current hash (non-final)
    pub fn get_hash(&self) -> Vec<u8> {
        self.hash.clone().finalize().to_vec()
    }
}

impl Default for HandshakeTranscript {
    fn default() -> Self {
        Self::new()
    }
}

/// Validation of handshake consistency
pub fn verify_handshake_consistency(
    my_identity: &[u8],
    their_identity: &[u8],
    handshake_hash: &[u8],
) -> CryptoResult<()> {
    // In a full implementation, this would check:
    // - Message ordering
    // - Identity consistency
    // - Signature validity
    // - No replay of handshake messages

    if my_identity.is_empty() || their_identity.is_empty() || handshake_hash.is_empty() {
        return Err(crate::error::CryptoError::HandshakeVerificationFailed(
            "Invalid handshake data".to_string(),
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handshake_transcript() {
        let mut transcript = HandshakeTranscript::new();

        transcript.update(b"init message");
        let hash1 = transcript.get_hash();

        transcript.update(b"more data");
        let hash2 = transcript.get_hash();

        // Hashes should be different
        assert_ne!(hash1, hash2);

        // Final hash should be deterministic
        let final_hash = transcript.finalize();
        let mut transcript2 = HandshakeTranscript::new();
        transcript2.update(b"init message");
        transcript2.update(b"more data");
        assert_eq!(final_hash, transcript2.finalize());
    }

    #[test]
    fn test_verify_handshake_consistency() {
        let result = verify_handshake_consistency(
            b"alice_identity",
            b"bob_identity",
            b"handshake_hash",
        );
        assert!(result.is_ok());
    }

    #[test]
    fn test_verify_handshake_consistency_empty_inputs() {
        let result = verify_handshake_consistency(b"", b"identity", b"hash");
        assert!(result.is_err());
    }
}
