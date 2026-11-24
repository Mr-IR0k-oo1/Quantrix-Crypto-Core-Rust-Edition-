/// AES-256-GCM symmetric encryption and authentication.
///
/// This module provides a wrapper around the `aes-gcm` crate for authenticated
/// encryption with associated data (AEAD). AES-256-GCM is used for all message
/// encryption in the Double Ratchet protocol.
///
/// All encryption includes:
/// - 256-bit (32-byte) AES key
/// - 96-bit (12-byte) random nonce
/// - 128-bit (16-byte) authentication tag
/// - Support for additional authenticated data (AAD)

use crate::constants::{SYMMETRIC_KEY_SIZE, SYMMETRIC_NONCE_SIZE};
use crate::error::{CryptoError, CryptoResult};
use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

/// Encrypt a message using AES-256-GCM.
///
/// # Arguments
///
/// - `plaintext`: Message to encrypt
/// - `key`: 32-byte AES-256 key
/// - `nonce`: 12-byte nonce (must be unique for each message with same key)
/// - `aad`: Optional additional authenticated data (not encrypted, but authenticated)
///
/// # Returns
///
/// Ciphertext with appended authentication tag. Total size = plaintext.len() + 16 bytes.
///
/// # Errors
///
/// Returns error if key/nonce sizes are invalid or encryption fails.
///
/// # Security Notes
///
/// - Nonce MUST be unique for each encryption with the same key
/// - Use `primitives::random::random_nonce_12()` to generate nonces
/// - Reusing a nonce with the same key breaks security completely
pub fn encrypt(plaintext: &[u8], key: &[u8; 32], nonce: &[u8; 12], aad: Option<&[u8]>) -> CryptoResult<Vec<u8>> {
    if key.len() != SYMMETRIC_KEY_SIZE {
        return Err(CryptoError::InvalidAESKeySize {
            expected: SYMMETRIC_KEY_SIZE,
            got: key.len(),
        });
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::AESEncryptionFailed("Invalid key".to_string()))?;

    let nonce_ref = Nonce::from_slice(nonce);

    let payload = if let Some(aad_data) = aad {
        Payload {
            msg: plaintext,
            aad: aad_data,
        }
    } else {
        Payload {
            msg: plaintext,
            aad: b"",
        }
    };

    cipher
        .encrypt(nonce_ref, payload)
        .map_err(|_| CryptoError::AESEncryptionFailed("Encryption failed".to_string()))
}

/// Decrypt a message using AES-256-GCM.
///
/// # Arguments
///
/// - `ciphertext`: Message to decrypt (with appended tag)
/// - `key`: 32-byte AES-256 key
/// - `nonce`: 12-byte nonce (must match encryption nonce)
/// - `aad`: Optional additional authenticated data (must match encryption AAD)
///
/// # Returns
///
/// Plaintext if authentication tag is valid.
///
/// # Errors
///
/// Returns `CryptoError::AESDecryptionFailed` if:
/// - Authentication tag is invalid (tampering detected)
/// - Key/nonce sizes are wrong
/// - Decryption operation fails
pub fn decrypt(
    ciphertext: &[u8],
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: Option<&[u8]>,
) -> CryptoResult<Vec<u8>> {
    if key.len() != SYMMETRIC_KEY_SIZE {
        return Err(CryptoError::InvalidAESKeySize {
            expected: SYMMETRIC_KEY_SIZE,
            got: key.len(),
        });
    }

    if nonce.len() != SYMMETRIC_NONCE_SIZE {
        return Err(CryptoError::InvalidAESNonceSize {
            expected: SYMMETRIC_NONCE_SIZE,
            got: nonce.len(),
        });
    }

    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|_| CryptoError::AESDecryptionFailed("Invalid key".to_string()))?;

    let nonce_ref = Nonce::from_slice(nonce);

    let payload = if let Some(aad_data) = aad {
        Payload {
            msg: ciphertext,
            aad: aad_data,
        }
    } else {
        Payload {
            msg: ciphertext,
            aad: b"",
        }
    };

    cipher
        .decrypt(nonce_ref, payload)
        .map_err(|_| CryptoError::AESDecryptionFailed("Decryption failed: invalid authentication tag".to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let key: [u8; 32] = [1u8; 32];
        let nonce: [u8; 12] = [2u8; 12];
        let plaintext = b"Hello, World!";

        let ciphertext = encrypt(plaintext, &key, &nonce, None).expect("Encryption failed");
        let decrypted = decrypt(&ciphertext, &key, &nonce, None).expect("Decryption failed");

        assert_eq!(plaintext, &decrypted[..]);
    }

    #[test]
    fn test_with_aad() {
        let key: [u8; 32] = [1u8; 32];
        let nonce: [u8; 12] = [2u8; 12];
        let plaintext = b"Secret message";
        let aad = b"recipient: alice@example.com";

        let ciphertext = encrypt(plaintext, &key, &nonce, Some(aad)).expect("Encryption failed");
        let decrypted = decrypt(&ciphertext, &key, &nonce, Some(aad)).expect("Decryption failed");

        assert_eq!(plaintext, &decrypted[..]);
    }

    #[test]
    fn test_aad_verification() {
        let key: [u8; 32] = [1u8; 32];
        let nonce: [u8; 12] = [2u8; 12];
        let plaintext = b"Secret";
        let aad1 = b"correct aad";
        let aad2 = b"wrong aad";

        let ciphertext = encrypt(plaintext, &key, &nonce, Some(aad1)).expect("Encryption failed");

        // Decryption with wrong AAD should fail
        let result = decrypt(&ciphertext, &key, &nonce, Some(aad2));
        assert!(result.is_err());
    }

    #[test]
    fn test_nonce_reuse_produces_different_ciphertexts() {
        // Actually, different nonces should produce different ciphertexts
        let key: [u8; 32] = [1u8; 32];
        let nonce1: [u8; 12] = [1u8; 12];
        let nonce2: [u8; 12] = [2u8; 12];
        let plaintext = b"Same plaintext";

        let ct1 = encrypt(plaintext, &key, &nonce1, None).expect("Encryption failed");
        let ct2 = encrypt(plaintext, &key, &nonce2, None).expect("Encryption failed");

        assert_ne!(ct1, ct2);
    }

    #[test]
    fn test_tampering_detection() {
        let key: [u8; 32] = [1u8; 32];
        let nonce: [u8; 12] = [2u8; 12];
        let plaintext = b"Authentic message";

        let mut ciphertext = encrypt(plaintext, &key, &nonce, None).expect("Encryption failed");

        // Flip a bit in the ciphertext
        if !ciphertext.is_empty() {
            ciphertext[0] ^= 0x01;
        }

        let result = decrypt(&ciphertext, &key, &nonce, None);
        assert!(result.is_err());
    }

    // Key and nonce sizes are enforced by the `&[u8; 32]` / `&[u8; 12]` parameter types.
    #[test]
    fn test_wrong_key_fails() {
        let nonce: [u8; 12] = [2u8; 12];
        let ciphertext = encrypt(b"Test", &[1u8; 32], &nonce, None).unwrap();
        assert!(decrypt(&ciphertext, &[9u8; 32], &nonce, None).is_err());
    }
}
