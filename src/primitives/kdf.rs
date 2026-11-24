/// Key Derivation Functions (HKDF-SHA256, HMAC-SHA256).
///
/// This module implements HKDF (HMAC-based Key Derivation Function) with SHA-256,
/// following RFC 5869. HKDF is used throughout the protocol for:
/// - Deriving session keys from shared secrets
/// - Key separation with domain-specific labels
/// - Chain key evolution in the Double Ratchet
///
/// All KDF operations use explicit domain separation labels to prevent key reuse.

use crate::constants::HASH_SIZE;
use crate::error::{CryptoError, CryptoResult};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

/// HKDF-SHA256 Extract-and-Expand (RFC 5869), backed by the RustCrypto `hkdf` crate.
///
/// - `salt`: optional salt (`None` = HashLen zero bytes, per RFC 5869)
/// - `ikm`: input keying material (typically a shared secret)
/// - `info`: domain separation label
/// - `output_len`: desired output length in bytes (max 255 * 32)
///
/// # Errors
///
/// Returns `CryptoError::KDFOutputTooLarge` if `output_len > 255 * 32`.
pub fn hkdf_sha256(
    salt: Option<&[u8]>,
    ikm: &[u8],
    info: &[u8],
    output_len: usize,
) -> CryptoResult<Vec<u8>> {
    if output_len > 255 * HASH_SIZE {
        return Err(CryptoError::KDFOutputTooLarge);
    }
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    let mut okm = vec![0u8; output_len];
    hk.expand(info, &mut okm)
        .map_err(|_| CryptoError::KDFOutputTooLarge)?;
    Ok(okm)
}

/// Constant-time HMAC-SHA256 tag verification.
pub fn hmac_sha256_verify(key: &[u8], message: &[u8], tag: &[u8]) -> CryptoResult<()> {
    let mut mac = HmacSha256::new_from_slice(key).map_err(|_| CryptoError::HMACOperationFailed)?;
    mac.update(message);
    mac.verify_slice(tag).map_err(|_| CryptoError::HMACOperationFailed)
}

/// HMAC-SHA256 operation.
///
/// Computes HMAC using SHA-256 hash function. The output is always 32 bytes.
///
/// # Arguments
///
/// - `key`: HMAC key (can be any length)
/// - `message`: Message to authenticate
///
/// # Returns
///
/// 32-byte HMAC output
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key)
        .expect("HMAC-SHA256 key size is valid for any input");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// Single-step HKDF for domain-separated key derivation.
///
/// This is a convenience function that performs HKDF with:
/// - No explicit salt (uses hash-sized zero salt per RFC 5869)
/// - A domain-separation label for preventing key reuse
/// - Fixed output size of 32 bytes
///
/// # Arguments
///
/// - `ikm`: Input keying material
/// - `label`: Domain separation label (e.g., "PQC_ROOT_KEY")
///
/// # Returns
///
/// 32-byte derived key
pub fn derive_key_with_label(ikm: &[u8], label: &[u8]) -> CryptoResult<Vec<u8>> {
    hkdf_sha256(None, ikm, label, HASH_SIZE)
}

/// Derive two keys from a single input in one HKDF operation.
///
/// More efficient than calling `derive_key_with_label` twice, as it
/// performs a single Extract and single Expand with 64-byte output.
pub fn derive_two_keys(ikm: &[u8], label: &[u8]) -> CryptoResult<([u8; 32], [u8; 32])> {
    let derived = hkdf_sha256(None, ikm, label, 64)?;
    let mut key1 = [0u8; 32];
    let mut key2 = [0u8; 32];
    key1.copy_from_slice(&derived[0..32]);
    key2.copy_from_slice(&derived[32..64]);
    Ok((key1, key2))
}

/// Derive three keys from a single input in one HKDF operation.
///
/// Performs a single Extract and single Expand with 96-byte output.
pub fn derive_three_keys(
    ikm: &[u8],
    label: &[u8],
) -> CryptoResult<([u8; 32], [u8; 32], [u8; 32])> {
    let derived = hkdf_sha256(None, ikm, label, 96)?;
    let mut key1 = [0u8; 32];
    let mut key2 = [0u8; 32];
    let mut key3 = [0u8; 32];
    key1.copy_from_slice(&derived[0..32]);
    key2.copy_from_slice(&derived[32..64]);
    key3.copy_from_slice(&derived[64..96]);
    Ok((key1, key2, key3))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hmac_sha256() {
        // Test vector from RFC 4868
        // RFC 4231 test case 2
        let hmac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex::encode(hmac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn test_hkdf_sha256() {
        // Test vector from RFC 5869 (A.1)
        let salt = Some(hex::decode("000102030405060708090a0b0c").unwrap());
        let ikm = hex::decode("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b").unwrap();
        let info = hex::decode("f0f1f2f3f4f5f6f7f8f9").unwrap();
        let derived = hkdf_sha256(salt.as_deref(), &ikm, &info, 42).unwrap();
        assert_eq!(
            hex::encode(derived),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }

    #[test]
    fn test_hkdf_output_limit() {
        assert!(hkdf_sha256(None, b"ikm", b"info", 255 * 32 + 1).is_err());
    }

    #[test]
    fn test_hmac_verify() {
        let tag = hmac_sha256(b"key", b"msg");
        hmac_sha256_verify(b"key", b"msg", &tag).unwrap();
        let mut bad = tag.clone();
        bad[0] ^= 1;
        assert!(hmac_sha256_verify(b"key", b"msg", &bad).is_err());
        assert!(hmac_sha256_verify(b"key", b"other", &tag).is_err());
    }

    #[test]
    fn test_derive_key_with_label() {
        let ikm = b"test input material";
        let label = b"TEST_LABEL";

        let key1 = derive_key_with_label(ikm, label).expect("Derivation failed");
        let key2 = derive_key_with_label(ikm, label).expect("Derivation failed");

        // Deterministic: same input produces same output
        assert_eq!(key1, key2);
        assert_eq!(key1.len(), 32);
    }

    #[test]
    fn test_derive_two_keys() {
        let ikm = b"test input";
        let label = b"LABEL";

        let (k1, k2) = derive_two_keys(ikm, label).expect("Derivation failed");

        // Different keys
        assert_ne!(k1, k2);

        // Deterministic
        let (k1_again, k2_again) = derive_two_keys(ikm, label).expect("Derivation failed");
        assert_eq!(k1, k1_again);
        assert_eq!(k2, k2_again);
    }

    #[test]
    fn test_domain_separation() {
        let ikm = b"shared secret";

        let key1 = derive_key_with_label(ikm, b"LABEL1").expect("Derivation failed");
        let key2 = derive_key_with_label(ikm, b"LABEL2").expect("Derivation failed");

        // Different labels produce different keys
        assert_ne!(key1, key2);
    }
}
