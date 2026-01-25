/// Encoding/decoding utilities (Base64, Hex).
///
/// This module provides helpers for encoding/decoding cryptographic material
/// for serialization and debugging. These are NOT cryptographic operations,
/// just data transformation helpers.

use crate::error::CryptoResult;

/// Encode bytes to Base64
pub fn base64_encode(data: &[u8]) -> CryptoResult<String> {
    use base64::Engine;
    Ok(base64::engine::general_purpose::STANDARD.encode(data))
}

/// Decode Base64 to bytes
pub fn base64_decode(encoded: &str) -> CryptoResult<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .map_err(|e| crate::error::CryptoError::Base64DecodingFailed(e.to_string()))
}

/// Encode bytes to hex
pub fn hex_encode(data: &[u8]) -> String {
    hex::encode(data)
}

/// Decode hex to bytes
pub fn hex_decode(encoded: &str) -> CryptoResult<Vec<u8>> {
    hex::decode(encoded)
        .map_err(|e| crate::error::CryptoError::HexDecodingFailed(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_roundtrip() {
        let data = b"Hello, World!";
        let encoded = base64_encode(data).expect("Encoding failed");
        let decoded = base64_decode(&encoded).expect("Decoding failed");
        assert_eq!(data, &decoded[..]);
    }

    #[test]
    fn test_hex_roundtrip() {
        let data = b"Secret message";
        let encoded = hex_encode(data);
        let decoded = hex_decode(&encoded).expect("Decoding failed");
        assert_eq!(data, &decoded[..]);
    }

    #[test]
    fn test_invalid_base64() {
        let result = base64_decode("!!!invalid!!!!");
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_hex() {
        let result = hex_decode("zzzzzzz");
        assert!(result.is_err());
    }
}
