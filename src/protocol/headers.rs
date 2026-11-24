/// Message headers for ratchet metadata.
///
/// Every message carries the sender's current ratchet public key, the KEM
/// ciphertext that started the sender's current chain (absent only for the
/// initiator's first chain, which is keyed by the handshake), the length of the
/// sender's previous chain, and the message number within the current chain.
///
/// The header is not encrypted, but its canonical encoding ([`MessageHeader::encode`])
/// is bound into the AEAD associated data, so any modification is detected.
use crate::constants::{
    KEM_CIPHERTEXT_SIZE, KEM_PUBLIC_KEY_SIZE, LABEL_MESSAGE_HEADER, PROTOCOL_VERSION,
};
use crate::error::{CryptoError, CryptoResult};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Message header with ratchet metadata
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MessageHeader {
    /// Sender's current ratchet public key (ML-KEM-768)
    pub ratchet_public_key: Vec<u8>,
    /// KEM ciphertext (to the receiver's ratchet key) that keyed this sending chain
    pub kem_ciphertext: Option<Vec<u8>>,
    /// Number of messages in the sender's previous sending chain
    pub previous_chain_length: u32,
    /// Message number within the current sending chain
    pub message_number: u32,
}

impl MessageHeader {
    /// Create a header for a message in a chain with no KEM ciphertext
    pub fn new(ratchet_public_key: Vec<u8>, previous_chain_length: u32, message_number: u32) -> Self {
        MessageHeader {
            ratchet_public_key,
            kem_ciphertext: None,
            previous_chain_length,
            message_number,
        }
    }

    /// Create a header that carries a KEM ratchet ciphertext
    pub fn with_ratchet(
        ratchet_public_key: Vec<u8>,
        kem_ciphertext: Vec<u8>,
        previous_chain_length: u32,
        message_number: u32,
    ) -> Self {
        MessageHeader {
            ratchet_public_key,
            kem_ciphertext: Some(kem_ciphertext),
            previous_chain_length,
            message_number,
        }
    }

    /// Check if this header carries a KEM ratchet ciphertext
    pub fn has_ratchet(&self) -> bool {
        self.kem_ciphertext.is_some()
    }

    /// Check field sizes (does not authenticate anything)
    pub fn validate(&self) -> CryptoResult<()> {
        if self.ratchet_public_key.len() != KEM_PUBLIC_KEY_SIZE {
            return Err(CryptoError::InvalidMessageHeader);
        }
        if let Some(ct) = &self.kem_ciphertext {
            if ct.len() != KEM_CIPHERTEXT_SIZE {
                return Err(CryptoError::InvalidMessageHeader);
            }
        }
        Ok(())
    }

    /// Identifier of the sender's chain this header belongs to
    pub fn epoch_id(&self) -> [u8; 32] {
        epoch_id(&self.ratchet_public_key)
    }

    /// Canonical, unambiguous byte encoding used as AEAD associated data
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            LABEL_MESSAGE_HEADER.len() + 4 + 4 + self.ratchet_public_key.len() + 1 + 4 + KEM_CIPHERTEXT_SIZE + 8,
        );
        out.extend_from_slice(LABEL_MESSAGE_HEADER);
        out.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        out.extend_from_slice(&(self.ratchet_public_key.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.ratchet_public_key);
        match &self.kem_ciphertext {
            Some(ct) => {
                out.push(1);
                out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
                out.extend_from_slice(ct);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&self.previous_chain_length.to_be_bytes());
        out.extend_from_slice(&self.message_number.to_be_bytes());
        out
    }
}

/// Chain identifier: SHA-256 of a ratchet public key
pub fn epoch_id(ratchet_public_key: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&Sha256::digest(ratchet_public_key));
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk() -> Vec<u8> {
        vec![0x43; KEM_PUBLIC_KEY_SIZE]
    }

    #[test]
    fn test_header_creation() {
        let header = MessageHeader::new(pk(), 3, 42);
        assert_eq!(header.message_number, 42);
        assert_eq!(header.previous_chain_length, 3);
        assert!(!header.has_ratchet());
        header.validate().unwrap();
    }

    #[test]
    fn test_header_with_ratchet() {
        let header = MessageHeader::with_ratchet(pk(), vec![0x42; KEM_CIPHERTEXT_SIZE], 0, 0);
        assert!(header.has_ratchet());
        header.validate().unwrap();
    }

    #[test]
    fn test_validate_rejects_bad_sizes() {
        assert!(MessageHeader::new(vec![1; 10], 0, 0).validate().is_err());
        assert!(MessageHeader::with_ratchet(pk(), vec![1; 10], 0, 0).validate().is_err());
    }

    #[test]
    fn test_encoding_distinguishes_every_field() {
        let base = MessageHeader::new(pk(), 1, 2);
        let mut other_pk = pk();
        other_pk[0] ^= 1;
        let variants = [
            MessageHeader::new(other_pk, 1, 2),
            MessageHeader::new(pk(), 2, 2),
            MessageHeader::new(pk(), 1, 3),
            MessageHeader::with_ratchet(pk(), vec![0; KEM_CIPHERTEXT_SIZE], 1, 2),
        ];
        for v in &variants {
            assert_ne!(base.encode(), v.encode());
        }
        assert_eq!(base.encode(), MessageHeader::new(pk(), 1, 2).encode());
    }

    #[test]
    fn test_epoch_id_depends_on_key() {
        let a = MessageHeader::new(pk(), 0, 0);
        let mut other = pk();
        other[5] ^= 1;
        let b = MessageHeader::new(other, 0, 0);
        assert_ne!(a.epoch_id(), b.epoch_id());
        assert_eq!(a.epoch_id(), epoch_id(&pk()));
    }
}
