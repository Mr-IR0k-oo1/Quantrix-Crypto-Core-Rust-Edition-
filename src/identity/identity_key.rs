/// Long-term identity keys for participants.
///
/// An identity consists of two long-term keypairs:
/// - an **ML-DSA-65 signing key** — the root of trust. It signs prekeys, the
///   identity KEM key, and (for initiators) handshake transcripts.
/// - an **ML-KEM-768 identity KEM key** — used in the handshake so that only
///   the holder of the long-term identity can derive the session key. Its
///   public key is bound to the signing key by a signature.
///
/// Peers authenticate each other by the signing public key ([`IdentityKey`]);
/// compare [`IdentityKey::fingerprint`] out of band (or TOFU) to detect MITM.
use crate::constants::LABEL_IDENTITY_SIG;
use crate::error::CryptoResult;
use crate::pqc::kem::{
    generate_keypair as kem_generate_keypair, PublicKey as KemPublicKey,
    SecretKey as KemSecretKey,
};
use crate::pqc::signature::{
    generate_keypair as sig_generate_keypair, sign, sign_with_context, verify,
    verify_with_context, PublicKey, SecretKey, Signature,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Identity keypair (long-term). Secret parts are zeroized on drop.
#[derive(Clone)]
pub struct IdentityKeyPair {
    /// Public identity (signing) key, for distribution and verification
    pub public_key: PublicKey,
    secret_key: SecretKey,
    kem_public_key: KemPublicKey,
    kem_secret_key: KemSecretKey,
}

impl IdentityKeyPair {
    /// Generate a new identity (signing + KEM keypairs)
    pub fn generate() -> CryptoResult<Self> {
        let (pk, sk) = sig_generate_keypair()?;
        let (kem_pk, kem_sk) = kem_generate_keypair()?;
        Ok(IdentityKeyPair {
            public_key: pk,
            secret_key: sk,
            kem_public_key: kem_pk,
            kem_secret_key: kem_sk,
        })
    }

    /// Restore an identity from its secret seeds (see [`Self::export_secret_key`]
    /// and [`Self::export_kem_secret_key`]). Public keys are re-derived.
    pub fn from_secret_bytes(signing_seed: Vec<u8>, kem_seed: Vec<u8>) -> CryptoResult<Self> {
        let secret_key = SecretKey::from_bytes(signing_seed)?;
        let kem_secret_key = KemSecretKey::from_bytes(kem_seed)?;
        Ok(IdentityKeyPair {
            public_key: secret_key.public_key()?,
            kem_public_key: kem_secret_key.public_key()?,
            secret_key,
            kem_secret_key,
        })
    }

    /// Get the public signing key
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Get the public identity as an [`IdentityKey`]
    pub fn identity_key(&self) -> IdentityKey {
        IdentityKey(self.public_key.clone())
    }

    /// Get the public identity KEM key
    pub fn kem_public_key(&self) -> &KemPublicKey {
        &self.kem_public_key
    }

    /// Get the secret identity KEM key (used by the handshake responder)
    pub(crate) fn kem_secret_key(&self) -> &KemSecretKey {
        &self.kem_secret_key
    }

    /// Signature binding the identity KEM public key to the signing key
    pub fn kem_key_signature(&self) -> CryptoResult<Signature> {
        sign_with_context(self.kem_public_key.as_bytes(), LABEL_IDENTITY_SIG, &self.secret_key)
    }

    /// Sign a message (empty FIPS 204 context)
    pub fn sign(&self, message: &[u8]) -> CryptoResult<Signature> {
        sign(message, &self.secret_key)
    }

    /// Sign with an explicit label, used as the FIPS 204 context string (max 255 bytes)
    pub fn sign_with_label(&self, label: &[u8], data: &[u8]) -> CryptoResult<Signature> {
        sign_with_context(data, label, &self.secret_key)
    }

    /// Export public signing key bytes
    pub fn export_public_key(&self) -> Vec<u8> {
        self.public_key.to_bytes()
    }

    /// Export the secret signing seed (32 bytes — must be carefully protected)
    pub fn export_secret_key(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.secret_key.as_bytes().to_vec())
    }

    /// Export the secret identity KEM seed (64 bytes — must be carefully protected)
    pub fn export_kem_secret_key(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.kem_secret_key.as_bytes().to_vec())
    }
}

impl std::fmt::Debug for IdentityKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityKeyPair")
            .field("fingerprint", &self.identity_key().fingerprint())
            .finish_non_exhaustive()
    }
}

#[derive(Serialize, Deserialize)]
struct IdentitySecrets {
    signing_seed: Zeroizing<Vec<u8>>,
    kem_seed: Zeroizing<Vec<u8>>,
}

impl Serialize for IdentityKeyPair {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        IdentitySecrets {
            signing_seed: self.export_secret_key(),
            kem_seed: self.export_kem_secret_key(),
        }
        .serialize(s)
    }
}

impl<'de> Deserialize<'de> for IdentityKeyPair {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let secrets = IdentitySecrets::deserialize(d)?;
        IdentityKeyPair::from_secret_bytes(secrets.signing_seed.to_vec(), secrets.kem_seed.to_vec())
            .map_err(serde::de::Error::custom)
    }
}

/// Public identity key (ML-DSA-65 verifying key)
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IdentityKey(PublicKey);

impl IdentityKey {
    /// Create from bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        Ok(IdentityKey(PublicKey::from_bytes(bytes)?))
    }

    /// Get bytes
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Underlying public key
    pub fn public_key(&self) -> &PublicKey {
        &self.0
    }

    /// Verify a signature made with [`IdentityKeyPair::sign`]
    pub fn verify(&self, message: &[u8], signature: &Signature) -> CryptoResult<()> {
        verify(message, signature, &self.0)
    }

    /// Verify a signature made with [`IdentityKeyPair::sign_with_label`]
    pub fn verify_with_label(&self, label: &[u8], data: &[u8], signature: &Signature) -> CryptoResult<()> {
        verify_with_context(data, label, signature, &self.0)
    }

    /// Hex SHA-256 fingerprint for out-of-band comparison (safety number)
    pub fn fingerprint(&self) -> String {
        hex::encode(Sha256::digest(self.as_bytes()))
    }

    /// Export to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_identity_keypair_generation() {
        let keypair = IdentityKeyPair::generate().unwrap();
        assert!(!keypair.public_key().as_bytes().is_empty());
        assert_eq!(keypair.kem_public_key().as_bytes().len(), 1184);
    }

    #[test]
    fn test_sign_and_verify() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let signature = keypair.sign(b"Important message").unwrap();
        let identity = IdentityKey::from_bytes(keypair.export_public_key()).unwrap();
        identity.verify(b"Important message", &signature).unwrap();
        assert!(identity.verify(b"Different message", &signature).is_err());
    }

    #[test]
    fn test_sign_with_label_is_domain_separated() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let sig = keypair.sign_with_label(b"PREKEY_BINDING", b"data").unwrap();
        let identity = keypair.identity_key();
        identity.verify_with_label(b"PREKEY_BINDING", b"data", &sig).unwrap();
        assert!(identity.verify_with_label(b"OTHER", b"data", &sig).is_err());
        assert!(identity.verify(b"data", &sig).is_err());
    }

    #[test]
    fn test_kem_key_signature_verifies() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let sig = keypair.kem_key_signature().unwrap();
        keypair
            .identity_key()
            .verify_with_label(LABEL_IDENTITY_SIG, keypair.kem_public_key().as_bytes(), &sig)
            .unwrap();
    }

    #[test]
    fn test_export_restore_roundtrip() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let restored = IdentityKeyPair::from_secret_bytes(
            keypair.export_secret_key().to_vec(),
            keypair.export_kem_secret_key().to_vec(),
        )
        .unwrap();
        assert_eq!(restored.public_key(), keypair.public_key());
        assert_eq!(restored.kem_public_key(), keypair.kem_public_key());
    }

    #[test]
    fn test_serde_roundtrip() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let json = serde_json::to_vec(&keypair).unwrap();
        let back: IdentityKeyPair = serde_json::from_slice(&json).unwrap();
        assert_eq!(back.public_key(), keypair.public_key());
    }

    #[test]
    fn test_fingerprint_and_debug() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let fp = keypair.identity_key().fingerprint();
        assert_eq!(fp.len(), 64);
        let dbg = format!("{:?}", keypair);
        assert!(dbg.contains(&fp));
    }
}
