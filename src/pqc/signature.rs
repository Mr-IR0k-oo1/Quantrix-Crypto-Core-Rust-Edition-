/// ML-DSA-65 (FIPS 204) digital signature wrapper.
///
/// Backed by the pure-Rust RustCrypto `ml-dsa` crate. Sizes:
/// - 1952-byte public keys
/// - 32-byte secret keys (the FIPS 204 seed `xi`, the preferred private key encoding)
/// - 3309-byte signatures
///
/// Every signature is bound to a *context string* (FIPS 204 `ctx`), which this
/// crate uses for domain separation: a signature made for one purpose (e.g. a
/// prekey binding) can never verify for another (e.g. a handshake transcript).
use crate::constants::{SIGNATURE_PUBLIC_KEY_SIZE, SIGNATURE_SECRET_KEY_SIZE, SIGNATURE_SIZE};
use crate::error::{CryptoError, CryptoResult};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65};
use zeroize::Zeroizing;

// The expanded key form exposes FIPS 204 context-string signing.
type SigningKey = ml_dsa::ExpandedSigningKey<MlDsa65>;
type VerifyingKey = ml_dsa::VerifyingKey<MlDsa65>;

/// ML-DSA-65 public key (1952 bytes)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    /// Create a public key from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != SIGNATURE_PUBLIC_KEY_SIZE {
            return Err(CryptoError::InvalidSignaturePublicKey);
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

    fn to_verifying_key(&self) -> CryptoResult<VerifyingKey> {
        let enc = EncodedVerifyingKey::<MlDsa65>::try_from(self.0.as_slice())
            .map_err(|_| CryptoError::InvalidSignaturePublicKey)?;
        Ok(VerifyingKey::decode(&enc))
    }
}

impl serde::Serialize for PublicKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for PublicKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(d)?;
        PublicKey::from_bytes(bytes).map_err(serde::de::Error::custom)
    }
}

/// ML-DSA-65 secret key (32-byte seed). Zeroized on drop.
#[derive(Clone)]
pub struct SecretKey(Zeroizing<Vec<u8>>);

impl SecretKey {
    /// Create a secret key from its 32-byte seed
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() != SIGNATURE_SECRET_KEY_SIZE {
            return Err(CryptoError::InvalidSignatureSecretKey);
        }
        Ok(SecretKey(bytes))
    }

    /// Get secret key seed as slice
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Derive the public key that belongs to this secret key
    pub fn public_key(&self) -> CryptoResult<PublicKey> {
        let sk = self.expand()?;
        Ok(PublicKey(sk.verifying_key().encode().to_vec()))
    }

    fn expand(&self) -> CryptoResult<SigningKey> {
        let seed = ml_dsa::B32::try_from(self.0.as_slice())
            .map_err(|_| CryptoError::InvalidSignatureSecretKey)?;
        Ok(SigningKey::from_seed(&seed))
    }
}

impl std::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigSecretKey(<redacted>)")
    }
}

impl serde::Serialize for SecretKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de> serde::Deserialize<'de> for SecretKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let bytes = Vec::<u8>::deserialize(d)?;
        SecretKey::from_bytes(bytes).map_err(serde::de::Error::custom)
    }
}

/// ML-DSA-65 signature (3309 bytes)
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Signature(Vec<u8>);

impl Signature {
    /// Create a signature from raw bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != SIGNATURE_SIZE {
            return Err(CryptoError::InvalidSignatureFormat);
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

/// Generate a new ML-DSA-65 keypair from fresh OS randomness
pub fn generate_keypair() -> CryptoResult<(PublicKey, SecretKey)> {
    let mut seed = Zeroizing::new(vec![0u8; SIGNATURE_SECRET_KEY_SIZE]);
    crate::primitives::random::fill_random(&mut seed)?;
    let sk = SecretKey(seed);
    let pk = sk.public_key()?;
    Ok((pk, sk))
}

/// Sign `message` under the domain-separation context `context` (max 255 bytes).
///
/// Uses the FIPS 204 deterministic signing variant, so no RNG is needed at signing time.
pub fn sign_with_context(
    message: &[u8],
    context: &[u8],
    secret_key: &SecretKey,
) -> CryptoResult<Signature> {
    let sk = secret_key.expand()?;
    let sig = sk
        .sign_deterministic(message, context)
        .map_err(|_| CryptoError::SignatureFailed("signing failed".to_string()))?;
    Signature::from_bytes(sig.encode().to_vec())
}

/// Verify a signature made with [`sign_with_context`] under the same `context`.
pub fn verify_with_context(
    message: &[u8],
    context: &[u8],
    signature: &Signature,
    public_key: &PublicKey,
) -> CryptoResult<()> {
    let vk = public_key.to_verifying_key()?;
    let enc = EncodedSignature::<MlDsa65>::try_from(signature.as_bytes())
        .map_err(|_| CryptoError::InvalidSignatureFormat)?;
    let sig = ml_dsa::Signature::<MlDsa65>::decode(&enc)
        .ok_or(CryptoError::SignatureVerificationFailed)?;
    if vk.verify_with_context(message, context, &sig) {
        Ok(())
    } else {
        Err(CryptoError::SignatureVerificationFailed)
    }
}

/// Sign a message with the empty context string
pub fn sign(message: &[u8], secret_key: &SecretKey) -> CryptoResult<Signature> {
    sign_with_context(message, &[], secret_key)
}

/// Verify a signature made with [`sign`] (empty context string)
pub fn verify(message: &[u8], signature: &Signature, public_key: &PublicKey) -> CryptoResult<()> {
    verify_with_context(message, &[], signature, public_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_generation() {
        let (pk, sk) = generate_keypair().unwrap();
        assert_eq!(pk.as_bytes().len(), SIGNATURE_PUBLIC_KEY_SIZE);
        assert_eq!(sk.as_bytes().len(), SIGNATURE_SECRET_KEY_SIZE);
        assert_eq!(sk.public_key().unwrap(), pk);
    }

    #[test]
    fn test_sign_and_verify() {
        let (pk, sk) = generate_keypair().unwrap();
        let sig = sign(b"Test message", &sk).unwrap();
        assert_eq!(sig.as_bytes().len(), SIGNATURE_SIZE);
        verify(b"Test message", &sig, &pk).unwrap();
    }

    #[test]
    fn test_tampered_message_fails() {
        let (pk, sk) = generate_keypair().unwrap();
        let sig = sign(b"Original", &sk).unwrap();
        assert!(verify(b"Tampered", &sig, &pk).is_err());
    }

    #[test]
    fn test_wrong_key_fails() {
        let (_pk1, sk1) = generate_keypair().unwrap();
        let (pk2, _sk2) = generate_keypair().unwrap();
        let sig = sign(b"msg", &sk1).unwrap();
        assert!(verify(b"msg", &sig, &pk2).is_err());
    }

    #[test]
    fn test_context_separation() {
        let (pk, sk) = generate_keypair().unwrap();
        let sig = sign_with_context(b"msg", b"CTX_A", &sk).unwrap();
        verify_with_context(b"msg", b"CTX_A", &sig, &pk).unwrap();
        assert!(verify_with_context(b"msg", b"CTX_B", &sig, &pk).is_err());
        assert!(verify(b"msg", &sig, &pk).is_err());
    }

    #[test]
    fn test_tampered_signature_fails() {
        let (pk, sk) = generate_keypair().unwrap();
        let mut bytes = sign(b"msg", &sk).unwrap().to_bytes();
        bytes[10] ^= 0x01;
        let sig = Signature::from_bytes(bytes).unwrap();
        assert!(verify(b"msg", &sig, &pk).is_err());
    }

    #[test]
    fn test_invalid_sizes_rejected() {
        assert!(PublicKey::from_bytes(vec![0u8; 100]).is_err());
        assert!(SecretKey::from_bytes(vec![0u8; 100]).is_err());
        assert!(Signature::from_bytes(vec![0u8; 100]).is_err());
    }
}
