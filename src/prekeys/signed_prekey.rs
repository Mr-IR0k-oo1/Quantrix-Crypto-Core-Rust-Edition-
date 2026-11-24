/// Signed prekeys for medium-term key agreement.
///
/// Signed prekeys:
/// - Are rotated periodically (default: every 7 days)
/// - Are bound to an identity key with a signature
/// - Enable asynchronous key agreement in handshakes
/// - Use ML-KEM for post-quantum security
///
/// Each device maintains one "current" signed prekey at a time.

use crate::error::CryptoResult;
use crate::identity::IdentityKeyPair;
use crate::pqc::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
use crate::pqc::signature::Signature;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// Signed prekey metadata and public material
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignedPrekey {
    /// Unique ID for this prekey
    pub id: u32,
    /// KEM public key
    pub public_key: Vec<u8>,
    /// Signature binding this key to the identity
    pub identity_signature: Vec<u8>,
    /// Timestamp of generation
    pub timestamp: u64,
}

impl SignedPrekey {
    /// Create a new signed prekey
    pub fn new(
        id: u32,
        kem_keypair: &(KemPublicKey, KemSecretKey),
        identity: &IdentityKeyPair,
    ) -> CryptoResult<Self> {
        let public_key_bytes = kem_keypair.0.to_bytes();
        let prekey_msg = crate::identity::prekey_binding_message(id, &public_key_bytes);
        let identity_signature = identity
            .sign_with_label(crate::constants::LABEL_PREKEY_BINDING, &prekey_msg)?
            .to_bytes();

        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Ok(SignedPrekey {
            id,
            public_key: public_key_bytes,
            identity_signature,
            timestamp,
        })
    }

    /// Verify this prekey's signature against the owner's identity key
    pub fn verify(&self, identity: &crate::identity::IdentityKey) -> CryptoResult<()> {
        let sig = Signature::from_bytes(self.identity_signature.clone())
            .map_err(|_| crate::error::CryptoError::PrekeySignatureVerificationFailed)?;
        crate::identity::verify_prekey_binding(identity, self.id, &self.public_key, &sig)
    }

    /// Check if this prekey is expired
    pub fn is_expired(&self, max_age_secs: u64) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now.saturating_sub(self.timestamp) > max_age_secs
    }

    /// Get the age of this prekey in seconds
    pub fn age_secs(&self) -> u64 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now.saturating_sub(self.timestamp)
    }
}

/// Signed prekey bundle (secret key stored separately and securely)
#[derive(Clone)]
pub struct SignedPrekeyBundle {
    pub metadata: SignedPrekey,
    pub secret_key: KemSecretKey,
}

impl SignedPrekeyBundle {
    /// Create a new prekey bundle
    pub fn new(
        id: u32,
        kem_keypair: (KemPublicKey, KemSecretKey),
        identity: &IdentityKeyPair,
    ) -> CryptoResult<Self> {
        let metadata = SignedPrekey::new(id, &kem_keypair, identity)?;
        Ok(SignedPrekeyBundle {
            metadata,
            secret_key: kem_keypair.1,
        })
    }

    /// Get the metadata for distribution
    pub fn metadata(&self) -> &SignedPrekey {
        &self.metadata
    }

    /// Get the secret key (must be protected)
    pub fn secret_key(&self) -> &KemSecretKey {
        &self.secret_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signed_prekey_creation() {
        let identity = IdentityKeyPair::generate().expect("Identity generation failed");
        let kem_keypair = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let prekey = SignedPrekey::new(1, &kem_keypair, &identity).expect("Prekey creation failed");

        assert_eq!(prekey.id, 1);
        assert!(!prekey.public_key.is_empty());
        assert!(!prekey.identity_signature.is_empty());
    }

    #[test]
    fn test_prekey_expiration() {
        let identity = IdentityKeyPair::generate().expect("Identity generation failed");
        let kem_keypair = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let mut prekey = SignedPrekey::new(1, &kem_keypair, &identity).expect("Prekey creation failed");

        // Fresh prekey should not be expired
        assert!(!prekey.is_expired(60));

        // A prekey created 10 seconds ago is older than a 5-second max age
        prekey.timestamp -= 10;
        assert!(prekey.is_expired(5));
        assert!(prekey.age_secs() >= 10);
    }

    #[test]
    fn test_prekey_bundle() {
        let identity = IdentityKeyPair::generate().expect("Identity generation failed");
        let kem_keypair = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let bundle =
            SignedPrekeyBundle::new(1, kem_keypair, &identity).expect("Bundle creation failed");

        assert_eq!(bundle.metadata().id, 1);
        assert!(!bundle.secret_key().as_bytes().is_empty());
    }

    #[test]
    fn test_signed_prekey_verifies_against_owner_only() {
        let identity = IdentityKeyPair::generate().unwrap();
        let other = IdentityKeyPair::generate().unwrap();
        let kem_keypair = crate::pqc::kem_generate_keypair().unwrap();
        let prekey = SignedPrekey::new(7, &kem_keypair, &identity).unwrap();
        prekey.verify(&identity.identity_key()).unwrap();
        assert!(prekey.verify(&other.identity_key()).is_err());

        let mut forged = prekey.clone();
        forged.id = 8;
        assert!(forged.verify(&identity.identity_key()).is_err());
    }
}
