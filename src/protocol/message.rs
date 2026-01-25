/// Protocol message serialization and format.
///
/// Defines wire format for encrypted messages including metadata,
/// ciphertext, and ratchet information.

use crate::error::CryptoResult;
use serde::{Deserialize, Serialize};

/// Wire format for an encrypted message
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ProtocolMessage {
    /// Protocol version
    pub version: u32,
    /// Message type (0 = data, 1 = handshake init, etc)
    pub message_type: u8,
    /// Generation number (KEM ratchet step)
    pub generation: u32,
    /// Message number within generation
    pub message_number: u32,
    /// Optional KEM ciphertext for ratcheting
    pub kem_ciphertext: Option<Vec<u8>>,
    /// Optional ephemeral public key
    pub ephemeral_public_key: Option<Vec<u8>>,
    /// Encrypted payload
    pub ciphertext: Vec<u8>,
    /// Nonce for AES-GCM
    pub nonce: Vec<u8>,
}

impl ProtocolMessage {
    /// Serialize message to bytes
    pub fn serialize(&self) -> CryptoResult<Vec<u8>> {
        serde_json::to_vec(self)
            .map_err(|e| crate::error::CryptoError::SerializationFailed(e.to_string()))
    }

    /// Deserialize message from bytes
    pub fn deserialize(bytes: &[u8]) -> CryptoResult<Self> {
        serde_json::from_slice(bytes)
            .map_err(|e| crate::error::CryptoError::DeserializationFailed(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_message_serialization() {
        let msg = ProtocolMessage {
            version: 0x00010000,
            message_type: 0,
            generation: 5,
            message_number: 42,
            kem_ciphertext: None,
            ephemeral_public_key: None,
            ciphertext: vec![0xFF; 100],
            nonce: vec![0x42; 12],
        };

        let serialized = msg.serialize().expect("Serialization failed");
        let deserialized = ProtocolMessage::deserialize(&serialized).expect("Deserialization failed");

        assert_eq!(msg.message_type, deserialized.message_type);
        assert_eq!(msg.generation, deserialized.generation);
        assert_eq!(msg.ciphertext, deserialized.ciphertext);
    }
}
