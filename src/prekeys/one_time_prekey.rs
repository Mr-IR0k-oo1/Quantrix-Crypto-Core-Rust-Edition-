/// One-time prekeys for single-use in handshakes.
///
/// One-time prekeys (OTPKs):
/// - Are generated in bulk (target: 1000 keys)
/// - Are marked "used" after being consumed in a handshake
/// - Provide perfect forward secrecy for past sessions
/// - Cannot be reused (cryptographically prevents it)
///
/// When a client runs low on OTPKs, they generate and upload more.

use crate::error::CryptoResult;
use crate::pqc::kem::{PublicKey as KemPublicKey, SecretKey as KemSecretKey};
use serde::{Deserialize, Serialize};

/// One-time prekey (public, distributable)
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OneTimePrekey {
    /// Unique ID for this key
    pub id: u32,
    /// KEM public key
    pub public_key: Vec<u8>,
}

impl OneTimePrekey {
    /// Create a new OTPK
    pub fn new(id: u32, kem_public_key: &KemPublicKey) -> Self {
        OneTimePrekey {
            id,
            public_key: kem_public_key.to_bytes(),
        }
    }
}

/// One-time prekey bundle (secret key)
#[derive(Clone)]
pub struct OneTimePrekeyBundle {
    pub metadata: OneTimePrekey,
    pub secret_key: KemSecretKey,
}

impl OneTimePrekeyBundle {
    /// Create a new OTPK bundle
    pub fn new(id: u32, kem_keypair: (KemPublicKey, KemSecretKey)) -> Self {
        let metadata = OneTimePrekey::new(id, &kem_keypair.0);
        OneTimePrekeyBundle {
            metadata,
            secret_key: kem_keypair.1,
        }
    }

    /// Get public metadata
    pub fn metadata(&self) -> &OneTimePrekey {
        &self.metadata
    }

    /// Get secret key (must be protected)
    pub fn secret_key(&self) -> &KemSecretKey {
        &self.secret_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_one_time_prekey_creation() {
        let kem_keypair = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let otpk = OneTimePrekey::new(1, &kem_keypair.0);

        assert_eq!(otpk.id, 1);
        assert!(!otpk.public_key.is_empty());
    }

    #[test]
    fn test_one_time_prekey_bundle() {
        let kem_keypair = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let bundle = OneTimePrekeyBundle::new(1, kem_keypair);

        assert_eq!(bundle.metadata().id, 1);
        assert!(!bundle.secret_key().as_bytes().is_empty());
    }
}
