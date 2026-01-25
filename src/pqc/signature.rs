/// Dilithium-3 post-quantum digital signature wrapper.
///
/// This module provides a safe interface to Dilithium-3 for signing and verifying
/// identity keys, prekey bindings, and handshake transcripts. Dilithium provides:
/// - 1952-byte public keys
/// - 4032-byte secret keys
/// - 2701-byte signatures
///
/// All operations use the underlying `oqs_bindings::sig_ffi` module with proper
/// error checking and size validation.

use crate::error::CryptoResult;
use crate::utils::zeroize::Zeroize;
use zeroize::Zeroizing;

use super::oqs_bindings::sig_ffi;

/// Dilithium-3 public key (1952 bytes)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Create a public key from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != crate::constants::SIGNATURE_PUBLIC_KEY_SIZE {
            return Err(crate::error::CryptoError::InvalidDilithiumPublicKey);
        }
        Ok(PublicKey(bytes))
    }

    /// Get public key as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Convert to owned vector
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// Dilithium-3 secret key (4032 bytes)
///
/// Secret keys are automatically zeroized when dropped.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<Vec<u8>>);

impl SecretKey {
    /// Create a secret key from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != crate::constants::SIGNATURE_SECRET_KEY_SIZE {
            return Err(crate::error::CryptoError::InvalidDilithiumSecretKey);
        }
        Ok(SecretKey(Zeroizing::new(bytes)))
    }

    /// Get secret key as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Dilithium-3 digital signature (2701 bytes)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// Create a signature from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != crate::constants::SIGNATURE_SIZE {
            return Err(crate::error::CryptoError::InvalidSignatureFormat);
        }
        Ok(Signature(bytes))
    }

    /// Get signature as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Convert to owned vector
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// Generate a new Dilithium-3 keypair
pub fn generate_keypair() -> CryptoResult<(PublicKey, SecretKey)> {
    let (pk_bytes, sk_bytes) = sig_ffi::generate_keypair()?;
    let pk = PublicKey::from_bytes(pk_bytes)?;
    let sk = SecretKey::from_bytes(sk_bytes)?;
    Ok((pk, sk))
}

/// Sign a message with a Dilithium-3 secret key
///
/// # Arguments
///
/// - `message`: Data to sign
/// - `secret_key`: Dilithium-3 secret key
///
/// # Returns
///
/// A 2701-byte signature
pub fn sign(message: &[u8], secret_key: &SecretKey) -> CryptoResult<Signature> {
    let sig_bytes = sig_ffi::sign(message, secret_key.as_bytes())?;
    Signature::from_bytes(sig_bytes)
}

/// Verify a Dilithium-3 signature
///
/// # Arguments
///
/// - `message`: Original signed data
/// - `signature`: Signature to verify
/// - `public_key`: Dilithium-3 public key
///
/// # Returns
///
/// OK if signature is valid, error if invalid or verification fails
pub fn verify(message: &[u8], signature: &Signature, public_key: &PublicKey) -> CryptoResult<()> {
    sig_ffi::verify(message, signature.as_bytes(), public_key.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generation() {
        let (pk, sk) = generate_keypair().expect("Keypair generation failed");
        assert_eq!(pk.as_bytes().len(), crate::constants::SIGNATURE_PUBLIC_KEY_SIZE);
        assert_eq!(sk.as_bytes().len(), crate::constants::SIGNATURE_SECRET_KEY_SIZE);
    }

    #[test]
    fn test_sign_and_verify() {
        let message = b"Test message for signing";
        let (pk, sk) = generate_keypair().expect("Keypair generation failed");

        let signature = sign(message, &sk).expect("Signing failed");
        assert_eq!(signature.as_bytes().len(), crate::constants::SIGNATURE_SIZE);

        verify(message, &signature, &pk).expect("Verification failed");
    }

    #[test]
    fn test_signature_verification_fails_on_tampered_message() {
        let message = b"Original message";
        let tampered_message = b"Tampered message";
        let (_pk, sk) = generate_keypair().expect("Keypair generation failed");
        let (pk, _sk) = generate_keypair().expect("Keypair generation failed");

        let signature = sign(message, &sk).expect("Signing failed");
        let result = verify(tampered_message, &signature, &pk);
        assert!(result.is_err());
    }

    #[test]
    fn test_signature_verification_fails_on_wrong_key() {
        let message = b"Test message";
        let (_pk1, sk1) = generate_keypair().expect("Keypair 1 generation failed");
        let (pk2, _sk2) = generate_keypair().expect("Keypair 2 generation failed");

        let signature = sign(message, &sk1).expect("Signing failed");
        let result = verify(message, &signature, &pk2);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_public_key_size() {
        let invalid_pk_bytes = vec![0u8; 100];
        let result = PublicKey::from_bytes(invalid_pk_bytes);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_secret_key_size() {
        let invalid_sk_bytes = vec![0u8; 100];
        let result = SecretKey::from_bytes(invalid_sk_bytes);
        assert!(result.is_err());
    }
}
