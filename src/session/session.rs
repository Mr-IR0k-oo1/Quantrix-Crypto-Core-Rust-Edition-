/// Active encrypted session combining handshake and ratchet.
///
/// A session represents an active encrypted conversation between two parties.
/// It combines:
/// - Handshake state (identity verification, initial keys)
/// - Ratchet state (ongoing encryption/decryption)
/// - Replay detection window
/// - Message limits and safety checks

use crate::error::{CryptoError, CryptoResult};
use crate::primitives::aead;
use crate::ratchet::{MessageKey, Ratchet, RatchetState};
use crate::session::limits::SessionLimits;
use serde::{Deserialize, Serialize};

/// Encrypted message format
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EncryptedMessage {
    /// KEM ratchet generation
    pub generation: u32,
    /// Message number within generation
    pub message_number: u32,
    /// Optional KEM ciphertext (if ratcheting)
    pub kem_ciphertext: Option<Vec<u8>>,
    /// Ephemeral public key for ratchet (if ratcheting)
    pub ephemeral_public_key: Option<Vec<u8>>,
    /// Ciphertext with tag
    pub ciphertext: Vec<u8>,
    /// Nonce used for encryption
    pub nonce: Vec<u8>,
}

/// Active session for encryption/decryption
pub struct Session {
    ratchet: Ratchet,
    replay_window: u64,
    limits: SessionLimits,
}

impl Session {
    /// Create a new session from ratchet state
    pub fn new(ratchet_state: RatchetState, limits: SessionLimits) -> Self {
        let ratchet = Ratchet::new(ratchet_state);
        Session {
            ratchet,
            replay_window: 0u64,
            limits,
        }
    }

    /// Create session with default limits
    pub fn with_defaults(ratchet_state: RatchetState) -> Self {
        Self::new(ratchet_state, SessionLimits::default())
    }

    /// Encrypt a message
    pub fn encrypt(&mut self, plaintext: &[u8]) -> CryptoResult<EncryptedMessage> {
        // Validate message size
        if !self.limits.validate_message_size(plaintext.len()) {
            return Err(CryptoError::MessageSizeExceeded {
                size: plaintext.len(),
            });
        }

        // Derive message key
        let (message_key, generation, message_num) = self.ratchet.send_message_key()?;

        // Generate random nonce
        let nonce = crate::primitives::random::random_nonce_12()?;

        // Encrypt with message key
        let ciphertext = aead::encrypt(plaintext, self.message_key_to_aes(&message_key)?, &nonce, None)?;

        Ok(EncryptedMessage {
            generation,
            message_number: message_num,
            kem_ciphertext: None,
            ephemeral_public_key: None,
            ciphertext,
            nonce: nonce.to_vec(),
        })
    }

    /// Decrypt a message
    pub fn decrypt(&mut self, message: &EncryptedMessage) -> CryptoResult<Vec<u8>> {
        // Check replay detection for this generation
        self.check_replay_window(message.generation, message.message_number)?;

        // Derive message key (handles out-of-order)
        let message_key = self.ratchet.recv_message_key(message.message_number)?;

        // Decrypt with message key
        let mut nonce_array = [0u8; 12];
        if message.nonce.len() != 12 {
            return Err(CryptoError::InvalidAESNonceSize {
                expected: 12,
                got: message.nonce.len(),
            });
        }
        nonce_array.copy_from_slice(&message.nonce);

        let plaintext = aead::decrypt(
            &message.ciphertext,
            self.message_key_to_aes(&message_key)?,
            &nonce_array,
            None,
        )?;

        Ok(plaintext)
    }

    /// Check for replay attacks
    fn check_replay_window(&mut self, generation: u32, message_num: u32) -> CryptoResult<()> {
        // For now, use simple sliding window on message number
        // In production, would track per-generation windows
        
        if message_num == 0 && generation > 0 {
            // New generation, reset window
            self.replay_window = 0;
        }

        let bit_pos = message_num % 64;
        let mask = 1u64 << bit_pos;

        if (self.replay_window & mask) != 0 {
            return Err(CryptoError::ReplayAttack {
                message_num: message_num as u64,
            });
        }

        self.replay_window |= mask;
        Ok(())
    }

    /// Convert message key to AES key format
    fn message_key_to_aes(&self, mk: &MessageKey) -> CryptoResult<[u8; 32]> {
        let bytes = mk.as_bytes();
        if bytes.len() != 32 {
            return Err(CryptoError::ChainRatchetStepFailed);
        }

        let mut key = [0u8; 32];
        key.copy_from_slice(bytes);
        Ok(key)
    }

    /// Get current ratchet state
    pub fn ratchet_state(&self) -> &RatchetState {
        self.ratchet.state()
    }

    /// Get mutable ratchet state (for advanced use)
    pub fn ratchet_state_mut(&mut self) -> &mut RatchetState {
        self.ratchet.state_mut()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_session_creation() {
        let state = RatchetState {
            root_key: vec![0x42u8; 32],
            our_public_key: vec![0x43u8; 1184],
            their_public_key: None,
            send_chain_key: Some(vec![0x44u8; 32]),
            recv_chain_key: Some(vec![0x45u8; 32]),
            generation: 0,
            send_message_num: 0,
            recv_message_num: 0,
        };

        let session = Session::with_defaults(state);
        assert_eq!(session.ratchet_state().generation, 0);
    }

    #[test]
    fn test_message_size_validation() {
        let state = RatchetState {
            root_key: vec![0x42u8; 32],
            our_public_key: vec![0x43u8; 1184],
            their_public_key: None,
            send_chain_key: Some(vec![0x44u8; 32]),
            recv_chain_key: Some(vec![0x45u8; 32]),
            generation: 0,
            send_message_num: 0,
            recv_message_num: 0,
        };

        let mut session = Session::with_defaults(state);

        // Empty message should fail
        let result = session.encrypt(b"");
        assert!(result.is_err());

        // Valid message should succeed
        let result = session.encrypt(b"Hello");
        assert!(result.is_ok());
    }
}
