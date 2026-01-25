/// Cryptographically secure random number generation.
///
/// This module abstracts randomness using Rust's `getrandom` for OS-level entropy
/// and provides convenience functions for generating random buffers and keys.

use crate::error::CryptoResult;
use getrandom::getrandom as os_getrandom;

/// Generate cryptographically secure random bytes.
///
/// This function uses the operating system's CSPRNG (e.g., `/dev/urandom` on Unix,
/// `CryptGenRandom` on Windows) to generate random bytes.
///
/// # Errors
///
/// Returns `CryptoError::RandomGenerationFailed` if the OS entropy source fails.
///
/// # Example
///
/// ```ignore
/// use crypto_core::primitives::random;
/// let bytes = random::generate_random_bytes(32)?;
/// ```
pub fn generate_random_bytes(len: usize) -> CryptoResult<Vec<u8>> {
    let mut buf = vec![0u8; len];
    os_getrandom(&mut buf)
        .map_err(|e| crate::error::CryptoError::RandomGenerationFailed(e.to_string()))?;
    Ok(buf)
}

/// Generate random bytes directly into a buffer.
///
/// This is more efficient than `generate_random_bytes` as it avoids an extra allocation.
pub fn fill_random(buf: &mut [u8]) -> CryptoResult<()> {
    os_getrandom(buf)
        .map_err(|e| crate::error::CryptoError::RandomGenerationFailed(e.to_string()))
}

/// Generate a random 256-bit (32-byte) key
pub fn random_key_32() -> CryptoResult<[u8; 32]> {
    let bytes = generate_random_bytes(32)?;
    let mut key = [0u8; 32];
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// Generate a random 96-bit (12-byte) nonce for AES-GCM
pub fn random_nonce_12() -> CryptoResult<[u8; 12]> {
    let bytes = generate_random_bytes(12)?;
    let mut nonce = [0u8; 12];
    nonce.copy_from_slice(&bytes);
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_random_bytes() {
        let bytes1 = generate_random_bytes(32).expect("Failed to generate random bytes");
        let bytes2 = generate_random_bytes(32).expect("Failed to generate random bytes");

        // Different calls should produce different random bytes
        assert_ne!(bytes1, bytes2);
        assert_eq!(bytes1.len(), 32);
        assert_eq!(bytes2.len(), 32);
    }

    #[test]
    fn test_fill_random() {
        let mut buf1 = [0u8; 32];
        let mut buf2 = [0u8; 32];

        fill_random(&mut buf1).expect("Failed to fill random");
        fill_random(&mut buf2).expect("Failed to fill random");

        assert_ne!(buf1[..], buf2[..]);
    }

    #[test]
    fn test_random_key_32() {
        let key1 = random_key_32().expect("Failed to generate key");
        let key2 = random_key_32().expect("Failed to generate key");

        assert_ne!(key1, key2);
    }

    #[test]
    fn test_random_nonce_12() {
        let nonce1 = random_nonce_12().expect("Failed to generate nonce");
        let nonce2 = random_nonce_12().expect("Failed to generate nonce");

        assert_ne!(nonce1, nonce2);
    }
}
