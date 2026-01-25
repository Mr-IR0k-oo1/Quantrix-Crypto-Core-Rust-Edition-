/// Message headers for ratchet metadata.
///
/// Headers contain the generation and message number needed to
/// derive the correct key for decryption.

use serde::{Deserialize, Serialize};

/// Message header with ratchet metadata
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MessageHeader {
    /// KEM ratchet generation
    pub generation: u32,
    /// Message number within generation
    pub message_number: u32,
    /// Optional KEM ciphertext for ratchet update
    pub kem_ciphertext: Option<Vec<u8>>,
    /// Optional new public key for ratchet
    pub ephemeral_public_key: Option<Vec<u8>>,
}

impl MessageHeader {
    /// Create a header for a message
    pub fn new(generation: u32, message_number: u32) -> Self {
        MessageHeader {
            generation,
            message_number,
            kem_ciphertext: None,
            ephemeral_public_key: None,
        }
    }

    /// Create header with ratchet update
    pub fn with_ratchet(
        generation: u32,
        message_number: u32,
        kem_ciphertext: Vec<u8>,
        public_key: Vec<u8>,
    ) -> Self {
        MessageHeader {
            generation,
            message_number,
            kem_ciphertext: Some(kem_ciphertext),
            ephemeral_public_key: Some(public_key),
        }
    }

    /// Check if this header indicates a ratchet step
    pub fn has_ratchet(&self) -> bool {
        self.kem_ciphertext.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_header_creation() {
        let header = MessageHeader::new(5, 42);
        assert_eq!(header.generation, 5);
        assert_eq!(header.message_number, 42);
        assert!(!header.has_ratchet());
    }

    #[test]
    fn test_header_with_ratchet() {
        let header = MessageHeader::with_ratchet(
            6,
            0,
            vec![0x42; 1088],
            vec![0x43; 1184],
        );
        assert!(header.has_ratchet());
    }
}
