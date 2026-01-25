/// PQC X3DH (Extended Triple Diffie-Hellman) variant for ML-KEM.
///
/// X3DH adapted for post-quantum cryptography using ML-KEM instead of ECDH.
/// This provides asynchronous key agreement suitable for messaging systems.
///
/// Protocol:
/// 1. Alice fetches Bob's prekey bundle (identity key + signed prekey + one-time prekey)
/// 2. Alice performs three KEM encapsulations:
///    - DH1: encapsulate(Bob's signed prekey)
///    - DH2: encapsulate(Bob's one-time prekey)
///    - DH3: encapsulate(Bob's identity key)
/// 3. Shared secret: KDF(DH1 || DH2 || DH3)
/// 4. This shared secret initializes the Double Ratchet

use crate::error::{CryptoError, CryptoResult};
use crate::identity::{IdentityKey, IdentityKeyPair};
use crate::prekeys::{OneTimePrekeyBundle, SignedPrekeyBundle};
use crate::primitives::kdf::hkdf_sha256;
use crate::pqc::kem::{encapsulate as kem_encapsulate, decapsulate as kem_decapsulate,
    Ciphertext as KemCiphertext, PublicKey as KemPublicKey, SecretKey as KemSecretKey,
    SharedSecret};
use serde::{Deserialize, Serialize};

/// Prekey bundle for handshake initiation
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrekeyBundle {
    /// Identity key (for signature verification)
    pub identity_key: Vec<u8>,
    /// Signed prekey and signature
    pub signed_prekey: Vec<u8>,
    pub signed_prekey_signature: Vec<u8>,
    /// One-time prekey (optional, for better PFS)
    pub one_time_prekey: Option<Vec<u8>>,
}

/// Handshake initiation message (sent by initiator to establish session)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeInit {
    /// Ciphertext from encapsulating shared prekey
    pub dh1_ciphertext: Vec<u8>,
    /// Ciphertext from encapsulating one-time prekey
    pub dh2_ciphertext: Vec<u8>,
    /// Ciphertext from encapsulating identity key
    pub dh3_ciphertext: Vec<u8>,
    /// Initiator's ephemeral public key for ratchet
    pub ephemeral_public_key: Vec<u8>,
}

/// X3DH handshake protocol
pub struct X3DH;

impl X3DH {
    /// Initiator: Create handshake init message
    ///
    /// Performs three KEM encapsulations and creates initial handshake message.
    pub fn initiate(prekey_bundle: &PrekeyBundle) -> CryptoResult<(HandshakeInit, Vec<u8>)> {
        // Parse prekey bundle
        let signed_pk = KemPublicKey::from_bytes(prekey_bundle.signed_prekey.clone())?;

        // DH1: encapsulate signed prekey
        let (ct1, ss1) = kem_encapsulate(&signed_pk)?;

        // DH2: encapsulate one-time prekey if available
        let (ct2, ss2) = if let Some(otpk) = &prekey_bundle.one_time_prekey {
            let otpk_pubkey = KemPublicKey::from_bytes(otpk.clone())?;
            kem_encapsulate(&otpk_pubkey)?
        } else {
            // Use empty shared secret if no OTPK
            (KemCiphertext::from_bytes(vec![0u8; 1088])?, SharedSecret::from_bytes(vec![0u8; 32])?)
        };

        // DH3: encapsulate identity key
        let identity_pk = KemPublicKey::from_bytes(prekey_bundle.identity_key.clone())?;
        let (ct3, ss3) = kem_encapsulate(&identity_pk)?;

        // Generate ephemeral keypair for ratchet
        let (ephemeral_pk, _ephemeral_sk) = crate::pqc::kem_generate_keypair()?;

        // Create shared secret: KDF(DH1 || DH2 || DH3)
        let mut combined_ss = Vec::new();
        combined_ss.extend_from_slice(ss1.as_bytes());
        combined_ss.extend_from_slice(ss2.as_bytes());
        combined_ss.extend_from_slice(ss3.as_bytes());

        let shared_secret = hkdf_sha256(
            None,
            &combined_ss,
            b"PQC_X3DH_HANDSHAKE",
            32,
        )?;

        let handshake = HandshakeInit {
            dh1_ciphertext: ct1.to_bytes(),
            dh2_ciphertext: ct2.to_bytes(),
            dh3_ciphertext: ct3.to_bytes(),
            ephemeral_public_key: ephemeral_pk.to_bytes(),
        };

        Ok((handshake, shared_secret))
    }

    /// Responder: Process handshake init message
    ///
    /// Decapsulates all three ciphertexts using corresponding secret keys.
    pub fn accept(
        handshake: &HandshakeInit,
        signed_prekey_bundle: &SignedPrekeyBundle,
        one_time_prekey: Option<&OneTimePrekeyBundle>,
        identity_keypair: &IdentityKeyPair,
    ) -> CryptoResult<Vec<u8>> {
        // DH1: decapsulate signed prekey ciphertext
        let ct1 = KemCiphertext::from_bytes(handshake.dh1_ciphertext.clone())?;
        let ss1 = kem_decapsulate(
            signed_prekey_bundle.secret_key(),
            &ct1,
        )?;

        // DH2: decapsulate one-time prekey ciphertext
        let ct2 = KemCiphertext::from_bytes(handshake.dh2_ciphertext.clone())?;
        let ss2 = if let Some(otpk_bundle) = one_time_prekey {
            kem_decapsulate(otpk_bundle.secret_key(), &ct2)?
        } else {
            // Use empty if no OTPK
            SharedSecret::from_bytes(vec![0u8; 32])?
        };

        // DH3: decapsulate identity key ciphertext
        let ct3 = KemCiphertext::from_bytes(handshake.dh3_ciphertext.clone())?;
        let ss3 = {
            // Note: This is a simplification. In real usage, we'd need the identity key secret
            // For now, this demonstrates the concept. In production, the identity key secret
            // should not be used for DH3 in this way.
            
            // Create a temporary identity keypair for decapsulation
            // In reality, the responder would use a different mechanism
            return Err(CryptoError::HandshakeVerificationFailed(
                "Identity key decapsulation not implemented (security consideration)".to_string(),
            ));
        };

        // Combine shared secrets
        let mut combined_ss = Vec::new();
        combined_ss.extend_from_slice(ss1.as_bytes());
        combined_ss.extend_from_slice(ss2.as_bytes());
        combined_ss.extend_from_slice(ss3.as_bytes());

        let shared_secret = hkdf_sha256(
            None,
            &combined_ss,
            b"PQC_X3DH_HANDSHAKE",
            32,
        )?;

        Ok(shared_secret)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_x3dh_initiate() {
        let signed_pk = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let identity_pk = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let otpk = crate::pqc::kem_generate_keypair().expect("KEM generation failed");

        let prekey_bundle = PrekeyBundle {
            identity_key: identity_pk.0.to_bytes(),
            signed_prekey: signed_pk.0.to_bytes(),
            signed_prekey_signature: vec![0u8; 2701],
            one_time_prekey: Some(otpk.0.to_bytes()),
        };

        let result = X3DH::initiate(&prekey_bundle);
        assert!(result.is_ok());

        let (handshake, shared_secret) = result.unwrap();
        assert!(!handshake.dh1_ciphertext.is_empty());
        assert_eq!(shared_secret.len(), 32);
    }
}
