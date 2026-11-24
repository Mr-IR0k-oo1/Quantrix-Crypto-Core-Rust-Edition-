/// Ratchet state serialization and persistence helpers.
///
/// This module provides utilities for storing and restoring ratchet state
/// in encrypted form. State includes sensitive keying material and must be
/// protected carefully.

use crate::ratchet::ratchet::RatchetState;
use crate::error::CryptoResult;

/// Serialize ratchet state to bytes (unencrypted - caller must protect)
pub fn serialize_ratchet_state(state: &RatchetState) -> CryptoResult<Vec<u8>> {
    serde_json::to_vec(state)
        .map_err(|e| crate::error::CryptoError::SerializationFailed(e.to_string()))
}

/// Deserialize ratchet state from bytes
pub fn deserialize_ratchet_state(bytes: &[u8]) -> CryptoResult<RatchetState> {
    serde_json::from_slice(bytes)
        .map_err(|e| crate::error::CryptoError::DeserializationFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::ratchet::{ChainKey, Ratchet, RootKey};

    #[test]
    fn test_ratchet_state_roundtrip_keeps_working() {
        let rk = RootKey::from_bytes(vec![0x42; 32]).unwrap();
        let ck = ChainKey::from_bytes(vec![0x43; 32]).unwrap();
        let (pk, sk) = crate::pqc::kem_generate_keypair().unwrap();
        let mut alice = Ratchet::new_initiator(rk.clone(), ck.clone(), (pk.clone(), sk));
        let bob = Ratchet::new_responder(rk, ck, pk);

        let (h1, c1) = alice.encrypt(b"one", b"ad").unwrap();
        let (h2, c2) = alice.encrypt(b"two", b"ad").unwrap();

        let saved = serialize_ratchet_state(bob.state()).unwrap();
        let mut restored = Ratchet::from_state(deserialize_ratchet_state(&saved).unwrap());
        assert_eq!(restored.decrypt(&h2, &c2, b"ad").unwrap(), b"two");
        assert_eq!(restored.state().skipped_keys_size(), 1);

        let saved = serialize_ratchet_state(restored.state()).unwrap();
        let mut restored = Ratchet::from_state(deserialize_ratchet_state(&saved).unwrap());
        assert_eq!(restored.decrypt(&h1, &c1, b"ad").unwrap(), b"one");
    }

    #[test]
    fn test_deserialize_garbage_fails() {
        assert!(deserialize_ratchet_state(b"not json").is_err());
    }
}
