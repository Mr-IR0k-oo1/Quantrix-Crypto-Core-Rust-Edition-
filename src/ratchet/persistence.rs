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

    #[test]
    fn test_ratchet_state_roundtrip() {
        let state = RatchetState {
            root_key: vec![0x42u8; 32],
            our_public_key: vec![0x43u8; 100],
            their_public_key: Some(vec![0x44u8; 100]),
            send_chain_key: Some(vec![0x45u8; 32]),
            recv_chain_key: Some(vec![0x46u8; 32]),
            generation: 5,
            send_message_num: 10,
            recv_message_num: 8,
        };

        let serialized = serialize_ratchet_state(&state).expect("Serialization failed");
        let deserialized = deserialize_ratchet_state(&serialized).expect("Deserialization failed");

        assert_eq!(state.root_key, deserialized.root_key);
        assert_eq!(state.generation, deserialized.generation);
        assert_eq!(state.send_message_num, deserialized.send_message_num);
    }
}
