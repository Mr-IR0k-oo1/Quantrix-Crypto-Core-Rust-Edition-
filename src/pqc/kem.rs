/// ML-KEM-768 (FIPS 203) Key Encapsulation Mechanism wrapper.
///
/// Backed by the pure-Rust RustCrypto `ml-kem` crate. Sizes:
/// - 1184-byte public (encapsulation) keys
/// - 64-byte secret keys (the FIPS 203 seed `d || z`, the preferred private key encoding)
/// - 1088-byte ciphertexts
/// - 32-byte shared secrets
use crate::constants::{
    KEM_CIPHERTEXT_SIZE, KEM_PUBLIC_KEY_SIZE, KEM_SECRET_KEY_SIZE, KEM_SHARED_SECRET_SIZE,
};
use crate::error::{CryptoError, CryptoResult};
use ml_kem::kem::{Decapsulate, Encapsulate};
use ml_kem::{KeyExport, MlKem768};
use zeroize::Zeroizing;

type EncapsulationKey = ml_kem::EncapsulationKey<MlKem768>;
type DecapsulationKey = ml_kem::DecapsulationKey<MlKem768>;

/// ML-KEM-768 public key (1184 bytes)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Create a public key from raw bytes. The encoding is fully validated.
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        parse_encapsulation_key(&bytes)?;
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

/// ML-KEM-768 secret key (64-byte seed). Zeroized on drop.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<Vec<u8>>);

impl SecretKey {
    /// Create a secret key from its 64-byte seed
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() != KEM_SECRET_KEY_SIZE {
            return Err(CryptoError::InvalidKEMSecretKey(format!(
                "Expected {} bytes, got {}",
                KEM_SECRET_KEY_SIZE,
                bytes.len()
            )));
        }
        Ok(SecretKey(bytes))
    }

    /// Get secret key seed as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Derive the public key that belongs to this secret key
    pub fn public_key(&self) -> CryptoResult<PublicKey> {
        let dk = self.expand()?;
        Ok(PublicKey(dk.encapsulation_key().to_bytes().to_vec()))
    }

    fn expand(&self) -> CryptoResult<DecapsulationKey> {
        let seed = ml_kem::Seed::try_from(self.0.as_slice())
            .map_err(|_| CryptoError::InvalidKEMSecretKey("bad seed length".to_string()))?;
        Ok(DecapsulationKey::from_seed(seed))
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemSecretKey(<redacted>)")
    }
}

/// ML-KEM-768 ciphertext (1088 bytes)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ciphertext(Vec<u8>);

impl Ciphertext {
    /// Create a ciphertext from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != KEM_CIPHERTEXT_SIZE {
            return Err(CryptoError::InvalidKEMCiphertext(format!(
                "Expected {} bytes, got {}",
                KEM_CIPHERTEXT_SIZE,
                bytes.len()
            )));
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

/// ML-KEM-768 shared secret (32 bytes). Zeroized on drop.
#[derive(Clone)]
pub struct SharedSecret(Zeroizing<Vec<u8>>);

impl SharedSecret {
    /// Create a shared secret from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() != KEM_SHARED_SECRET_SIZE {
            return Err(CryptoError::KEMSharedSecretFailed);
        }
        Ok(SharedSecret(bytes))
    }

    /// Get shared secret as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SharedSecret(<redacted>)")
    }
}

fn parse_encapsulation_key(bytes: &[u8]) -> CryptoResult<EncapsulationKey> {
    if bytes.len() != KEM_PUBLIC_KEY_SIZE {
        return Err(CryptoError::InvalidKEMPublicKey(format!(
            "Expected {} bytes, got {}",
            KEM_PUBLIC_KEY_SIZE,
            bytes.len()
        )));
    }
    let encoded = ml_kem::Key::<EncapsulationKey>::try_from(bytes)
        .map_err(|_| CryptoError::InvalidKEMPublicKey("bad length".to_string()))?;
    EncapsulationKey::new(&encoded)
        .map_err(|_| CryptoError::InvalidKEMPublicKey("invalid encoding".to_string()))
}

/// Generate a new ML-KEM-768 keypair from fresh OS randomness
pub fn generate_keypair() -> CryptoResult<(PublicKey, SecretKey)> {
    let mut seed = Zeroizing::new(vec![0u8; KEM_SECRET_KEY_SIZE]);
    crate::primitives::random::fill_random(&mut seed)?;
    let sk = SecretKey(seed);
    let pk = sk.public_key()?;
    Ok((pk, sk))
}

/// Encapsulate: create a fresh shared secret and its ciphertext for `public_key`
pub fn encapsulate(public_key: &PublicKey) -> CryptoResult<(Ciphertext, SharedSecret)> {
    let ek = parse_encapsulation_key(public_key.as_bytes())?;
    let (ct, ss) = ek.encapsulate();
    Ok((
        Ciphertext(ct.to_vec()),
        SharedSecret(Zeroizing::new(ss.to_vec())),
    ))
}

/// Decapsulate: recover the shared secret from a ciphertext.
///
/// ML-KEM uses implicit rejection: a tampered ciphertext yields an unrelated
/// pseudorandom secret instead of an error, so callers must authenticate the
/// derived keys (this crate does so via AEAD and handshake key confirmation).
pub fn decapsulate(secret_key: &SecretKey, ciphertext: &Ciphertext) -> CryptoResult<SharedSecret> {
    let dk = secret_key.expand()?;
    let ct = ml_kem::Ciphertext::<MlKem768>::try_from(ciphertext.as_bytes())
        .map_err(|_| CryptoError::InvalidKEMCiphertext("bad length".to_string()))?;
    let ss = dk.decapsulate(&ct);
    Ok(SharedSecret(Zeroizing::new(ss.to_vec())))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generation() {
        let (pk, sk) = generate_keypair().expect("Keypair generation failed");
        assert_eq!(pk.as_bytes().len(), KEM_PUBLIC_KEY_SIZE);
        assert_eq!(sk.as_bytes().len(), KEM_SECRET_KEY_SIZE);
        assert_eq!(sk.public_key().unwrap(), pk);
    }

    #[test]
    fn test_encapsulate_decapsulate() {
        let (pk, sk) = generate_keypair().unwrap();
        let (ct, ss1) = encapsulate(&pk).unwrap();
        assert_eq!(ct.as_bytes().len(), KEM_CIPHERTEXT_SIZE);
        assert_eq!(ss1.as_bytes().len(), KEM_SHARED_SECRET_SIZE);
        let ss2 = decapsulate(&sk, &ct).unwrap();
        assert_eq!(ss1.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn test_wrong_key_gives_different_secret() {
        let (pk, _sk) = generate_keypair().unwrap();
        let (_pk2, sk2) = generate_keypair().unwrap();
        let (ct, ss) = encapsulate(&pk).unwrap();
        let wrong = decapsulate(&sk2, &ct).unwrap();
        assert_ne!(ss.as_bytes(), wrong.as_bytes());
    }

    #[test]
    fn test_tampered_ciphertext_gives_different_secret() {
        let (pk, sk) = generate_keypair().unwrap();
        let (ct, ss) = encapsulate(&pk).unwrap();
        let mut bytes = ct.to_bytes();
        bytes[0] ^= 1;
        let ss2 = decapsulate(&sk, &Ciphertext::from_bytes(bytes).unwrap()).unwrap();
        assert_ne!(ss.as_bytes(), ss2.as_bytes());
    }

    #[test]
    fn test_invalid_sizes_rejected() {
        assert!(PublicKey::from_bytes(vec![0u8; 100]).is_err());
        assert!(SecretKey::from_bytes(vec![0u8; 100]).is_err());
        assert!(Ciphertext::from_bytes(vec![0u8; 100]).is_err());
    }

    #[test]
    fn test_secret_key_debug_is_redacted() {
        let (_pk, sk) = generate_keypair().unwrap();
        assert_eq!(format!("{:?}", sk), "KemSecretKey(<redacted>)");
    }
}
