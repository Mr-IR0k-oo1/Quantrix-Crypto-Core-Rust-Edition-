/// Identity verification logic for handshakes and prekeys.
///
/// The signed message formats live here, in one place, so signing and
/// verification can never drift apart. Each kind of signature uses its own
/// FIPS 204 context string for domain separation.
use super::identity_key::IdentityKey;
use crate::constants::{LABEL_IDENTITY_SIG, LABEL_PREKEY_BINDING, LABEL_TRANSCRIPT};
use crate::error::{CryptoError, CryptoResult};
use crate::pqc::signature::Signature;

/// Message signed to bind a signed prekey to an identity: `id (u32 BE) || public key`
pub fn prekey_binding_message(prekey_id: u32, public_key_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(4 + public_key_bytes.len());
    msg.extend_from_slice(&prekey_id.to_be_bytes());
    msg.extend_from_slice(public_key_bytes);
    msg
}

/// Verify that a signed prekey was bound to an identity
pub fn verify_prekey_binding(
    identity: &IdentityKey,
    prekey_id: u32,
    public_key_bytes: &[u8],
    signature: &Signature,
) -> CryptoResult<()> {
    identity
        .verify_with_label(
            LABEL_PREKEY_BINDING,
            &prekey_binding_message(prekey_id, public_key_bytes),
            signature,
        )
        .map_err(|_| CryptoError::PrekeySignatureVerificationFailed)
}

/// Verify that an identity KEM public key belongs to an identity
pub fn verify_identity_kem_binding(
    identity: &IdentityKey,
    kem_public_key_bytes: &[u8],
    signature: &Signature,
) -> CryptoResult<()> {
    identity
        .verify_with_label(LABEL_IDENTITY_SIG, kem_public_key_bytes, signature)
        .map_err(|_| CryptoError::IdentityVerificationFailed)
}

/// Verify a handshake transcript hash was signed by an identity
pub fn verify_handshake_transcript(
    identity: &IdentityKey,
    transcript_hash: &[u8],
    signature: &Signature,
) -> CryptoResult<()> {
    identity
        .verify_with_label(LABEL_TRANSCRIPT, transcript_hash, signature)
        .map_err(|_| CryptoError::HandshakeIdentityVerificationFailed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityKeyPair;

    #[test]
    fn test_prekey_binding_verification() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let identity = keypair.identity_key();
        let prekey_bytes = [1u8; 100];
        let sig = keypair
            .sign_with_label(LABEL_PREKEY_BINDING, &prekey_binding_message(42, &prekey_bytes))
            .unwrap();
        verify_prekey_binding(&identity, 42, &prekey_bytes, &sig).unwrap();
        assert!(verify_prekey_binding(&identity, 43, &prekey_bytes, &sig).is_err());
        assert!(verify_prekey_binding(&identity, 42, &[2u8; 100], &sig).is_err());
    }

    #[test]
    fn test_identity_kem_binding_verification() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let sig = keypair.kem_key_signature().unwrap();
        let identity = keypair.identity_key();
        verify_identity_kem_binding(&identity, keypair.kem_public_key().as_bytes(), &sig).unwrap();
        let other = IdentityKeyPair::generate().unwrap();
        assert!(verify_identity_kem_binding(&identity, other.kem_public_key().as_bytes(), &sig).is_err());
    }

    #[test]
    fn test_handshake_transcript_verification() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let identity = keypair.identity_key();
        let hash = [0x42u8; 32];
        let sig = keypair.sign_with_label(LABEL_TRANSCRIPT, &hash).unwrap();
        verify_handshake_transcript(&identity, &hash, &sig).unwrap();
        assert!(verify_handshake_transcript(&identity, &[0x43u8; 32], &sig).is_err());
    }

    #[test]
    fn test_signatures_do_not_cross_contexts() {
        let keypair = IdentityKeyPair::generate().unwrap();
        let identity = keypair.identity_key();
        let data = [0x42u8; 32];
        let transcript_sig = keypair.sign_with_label(LABEL_TRANSCRIPT, &data).unwrap();
        assert!(verify_identity_kem_binding(&identity, &data, &transcript_sig).is_err());
    }
}
