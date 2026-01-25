/// ML-KEM-768 (CRYSTALS-Kyber) Key Encapsulation Mechanism wrapper.
///
/// This module provides a safe interface to ML-KEM operations for the Double Ratchet
/// protocol. ML-KEM provides quantum-resistant key agreement with:
/// - 1184-byte public keys
/// - 1088-byte ciphertexts (encapsulated shared secrets)
/// - 32-byte shared secrets
///
/// All operations use the underlying `oqs_bindings::kem_ffi` module with proper
/// error checking and size validation.

use crate::error::CryptoResult;
use crate::utils::zeroize::Zeroize;
use zeroize::Zeroizing;

use super::oqs_bindings::kem_ffi;

/// ML-KEM-768 public key (1184 bytes)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Create a public key from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != crate::constants::KEM_PUBLIC_KEY_SIZE {
            return Err(crate::error::CryptoError::InvalidKEMPublicKey(
                format!("Expected {} bytes, got {}", crate::constants::KEM_PUBLIC_KEY_SIZE, bytes.len()),
            ));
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

/// ML-KEM-768 secret key (2400 bytes)
///
/// Secret keys are automatically zeroized when dropped.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<Vec<u8>>);

impl SecretKey {
    /// Create a secret key from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != crate::constants::KEM_SECRET_KEY_SIZE {
            return Err(crate::error::CryptoError::InvalidKEMSecretKey(
                format!("Expected {} bytes, got {}", crate::constants::KEM_SECRET_KEY_SIZE, bytes.len()),
            ));
        }
        Ok(SecretKey(Zeroizing::new(bytes)))
    }

    /// Get secret key as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// ML-KEM-768 ciphertext (1088 bytes)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ciphertext(Vec<u8>);

impl Ciphertext {
    /// Create a ciphertext from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != crate::constants::KEM_CIPHERTEXT_SIZE {
            return Err(crate::error::CryptoError::InvalidKEMCiphertext(
                format!("Expected {} bytes, got {}", crate::constants::KEM_CIPHERTEXT_SIZE, bytes.len()),
            ));
        }
        Ok(Ciphertext(bytes))
    }

    /// Get ciphertext as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Convert to owned vector
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.clone()
    }
}

/// ML-KEM-768 shared secret (32 bytes)
///
/// Shared secrets are automatically zeroized when dropped.
#[derive(Clone)]
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    /// Create a shared secret from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != crate::constants::KEM_SHARED_SECRET_SIZE {
            return Err(crate::error::CryptoError::KEMSharedSecretFailed);
        }
        Ok(SharedSecret(Zeroizing::new(bytes)))
    }

    /// Get shared secret as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Generate a new ML-KEM-768 keypair
pub fn generate_keypair() -> CryptoResult<(PublicKey, SecretKey)> {
    let (pk_bytes, sk_bytes) = kem_ffi::generate_keypair()?;
    let pk = PublicKey::from_bytes(pk_bytes)?;
    let sk = SecretKey::from_bytes(sk_bytes)?;
    Ok((pk, sk))
}

/// Encapsulate: create a shared secret and ciphertext from a public key
///
/// This operation generates a new random shared secret and encrypts it
/// (encapsulates it) using the provided public key. The ciphertext can only
/// be decapsulated with the corresponding secret key.
pub fn encapsulate(public_key: &PublicKey) -> CryptoResult<(Ciphertext, SharedSecret)> {
    let (ct_bytes, ss_bytes) = kem_ffi::encapsulate(public_key.as_bytes())?;
    let ct = Ciphertext::from_bytes(ct_bytes)?;
    let ss = SharedSecret::from_bytes(ss_bytes)?;
    Ok((ct, ss))
}

/// Decapsulate: recover the shared secret from a ciphertext and secret key
///
/// This operation recovers the shared secret that was encapsulated by the
/// corresponding public key. Returns the same value as the encapsulate operation.
pub fn decapsulate(secret_key: &SecretKey, ciphertext: &Ciphertext) -> CryptoResult<SharedSecret> {
    let ss_bytes = kem_ffi::decapsulate(secret_key.as_bytes(), ciphertext.as_bytes())?;
    SharedSecret::from_bytes(ss_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generation() {
        let (pk, sk) = generate_keypair().expect("Keypair generation failed");
        assert_eq!(pk.as_bytes().len(), crate::constants::KEM_PUBLIC_KEY_SIZE);
        assert_eq!(sk.as_bytes().len(), crate::constants::KEM_SECRET_KEY_SIZE);
    }

    #[test]
    fn test_encapsulate_decapsulate() {
        let (pk, sk) = generate_keypair().expect("Keypair generation failed");
        let (ct, ss1) = encapsulate(&pk).expect("Encapsulation failed");

        assert_eq!(ct.as_bytes().len(), crate::constants::KEM_CIPHERTEXT_SIZE);
        assert_eq!(ss1.as_bytes().len(), crate::constants::KEM_SHARED_SECRET_SIZE);

        let ss2 = decapsulate(&sk, &ct).expect("Decapsulation failed");
        assert_eq!(ss1.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn test_different_keypairs_produce_different_secrets() {
        let (pk1, sk1) = generate_keypair().expect("Keypair 1 generation failed");
        let (pk2, _sk2) = generate_keypair().expect("Keypair 2 generation failed");

        let (ct1, ss1) = encapsulate(&pk1).expect("Encapsulation 1 failed");
        let (_ct2, ss2) = encapsulate(&pk2).expect("Encapsulation 2 failed");

        assert_ne!(ss1.as_bytes(), ss2.as_bytes());
        let _ss1_recovered = decapsulate(&sk1, &ct1).expect("Decapsulation 1 failed");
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
