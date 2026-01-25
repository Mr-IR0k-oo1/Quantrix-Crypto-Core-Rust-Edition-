/// Long-term identity keys for participants.
///
/// Identity keys are the root of trust in the protocol. Each participant
/// has a single identity key (Dilithium-3 keypair) that:
/// - Signs prekeys to authenticate them
/// - Signs handshake transcripts
/// - Cannot be rotated without changing identity
///
/// Identity keys are public and long-term. They should be distributed via
/// a public key infrastructure (PKI) or trust-on-first-use (TOFU) mechanism.

use crate::pqc::signature::{PublicKey, SecretKey, Signature};
use crate::error::CryptoResult;
use serde::{Deserialize, Serialize};

/// Identity keypair (long-term)
#[derive(Clone, Serialize, Deserialize)]
pub struct IdentityKeyPair {
    /// Public identity key (for distribution and verification)
    pub public_key: PublicKey,
    /// Secret identity key (never shared)
    secret_key: SecretKey,
}

impl IdentityKeyPair {
    /// Generate a new identity keypair
    pub fn generate() -> CryptoResult<Self> {
        let (pk, sk) = crate::pqc::sig_generate_keypair()?;
        Ok(IdentityKeyPair {
            public_key: pk,
            secret_key: sk,
        })
    }

    /// Load an identity keypair from bytes
    pub fn from_bytes(pk_bytes: Vec<u8>, sk_bytes: Vec<u8>) -> CryptoResult<Self> {
        let pk = PublicKey::from_bytes(pk_bytes)?;
        let sk = SecretKey::from_bytes(sk_bytes)?;
        Ok(IdentityKeyPair {
            public_key: pk,
            secret_key: sk,
        })
    }

    /// Get public key for distribution
    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }

    /// Sign a message (for prekey binding, handshake transcript, etc.)
    pub fn sign(&self, message: &[u8]) -> CryptoResult<Signature> {
        crate::pqc::sign(message, &self.secret_key)
    }

    /// Sign with explicit label for domain separation
    pub fn sign_with_label(&self, label: &[u8], data: &[u8]) -> CryptoResult<Signature> {
        let mut msg = label.to_vec();
        msg.extend_from_slice(data);
        self.sign(&msg)
    }

    /// Export public key bytes
    pub fn export_public_key(&self) -> Vec<u8> {
        self.public_key.to_bytes()
    }

    /// Export secret key bytes (must be carefully protected)
    pub fn export_secret_key(&self) -> Vec<u8> {
        self.secret_key.as_bytes().to_vec()
    }
}

/// Identity key for verification (public key only)
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IdentityKey(PublicKey);

impl IdentityKey {
    /// Create from bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        let pk = PublicKey::from_bytes(bytes)?;
        Ok(IdentityKey(pk))
    }

    /// Get bytes
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }

    /// Verify a signature made with this identity
    pub fn verify(&self, message: &[u8], signature: &Signature) -> CryptoResult<()> {
        crate::pqc::verify(message, signature, &self.0)
    }

    /// Verify signature with explicit label
    pub fn verify_with_label(&self, label: &[u8], data: &[u8], signature: &Signature) -> CryptoResult<()> {
        let mut msg = label.to_vec();
        msg.extend_from_slice(data);
        self.verify(&msg, signature)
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
        let keypair = IdentityKeyPair::generate().expect("Keypair generation failed");
        assert!(!keypair.public_key().as_bytes().is_empty());
    }

    #[test]
    fn test_sign_and_verify() {
        let keypair = IdentityKeyPair::generate().expect("Keypair generation failed");
        let message = b"Important message";

        let signature = keypair.sign(message).expect("Signing failed");
        let identity = IdentityKey::from_bytes(keypair.export_public_key()).expect("Key creation failed");
        
        identity.verify(message, &signature).expect("Verification failed");
    }

    #[test]
    fn test_verify_fails_on_wrong_message() {
        let keypair = IdentityKeyPair::generate().expect("Keypair generation failed");
        let message = b"Original message";
        let wrong_message = b"Different message";

        let signature = keypair.sign(message).expect("Signing failed");
        let identity = IdentityKey::from_bytes(keypair.export_public_key()).expect("Key creation failed");
        
        let result = identity.verify(wrong_message, &signature);
        assert!(result.is_err());
    }

    #[test]
    fn test_sign_with_label() {
        let keypair = IdentityKeyPair::generate().expect("Keypair generation failed");
        let label = b"PREKEY_BINDING";
        let data = b"prekey_data";

        let signature = keypair.sign_with_label(label, data).expect("Signing failed");
        let identity = IdentityKey::from_bytes(keypair.export_public_key()).expect("Key creation failed");
        
        identity.verify_with_label(label, data, &signature).expect("Verification failed");
    }
}
