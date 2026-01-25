/// Identity verification logic for handshakes and prekeys.

use super::identity_key::IdentityKey;
use crate::error::CryptoResult;
use crate::pqc::signature::Signature;

/// Verify that a prekey was bound to an identity
pub fn verify_prekey_binding(
    identity: &IdentityKey,
    prekey_id: u32,
    public_key_bytes: &[u8],
    signature: &Signature,
) -> CryptoResult<()> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"PREKEY_BINDING");
    msg.extend_from_slice(&prekey_id.to_le_bytes());
    msg.extend_from_slice(public_key_bytes);

    identity.verify(&msg, signature)
}

/// Verify a handshake transcript was signed by an identity
pub fn verify_handshake_transcript(
    identity: &IdentityKey,
    transcript_hash: &[u8],
    signature: &Signature,
) -> CryptoResult<()> {
    let mut msg = Vec::new();
    msg.extend_from_slice(b"HANDSHAKE_TRANSCRIPT");
    msg.extend_from_slice(transcript_hash);

    identity.verify(&msg, signature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::IdentityKeyPair;

    #[test]
    fn test_prekey_binding_verification() {
        let keypair = IdentityKeyPair::generate().expect("Keypair generation failed");
        let identity = IdentityKey::from_bytes(keypair.export_public_key()).expect("Key creation failed");

        let prekey_id = 42u32;
        let prekey_bytes = [1u8; 100];

        let mut msg = Vec::new();
        msg.extend_from_slice(b"PREKEY_BINDING");
        msg.extend_from_slice(&prekey_id.to_le_bytes());
        msg.extend_from_slice(&prekey_bytes);

        let signature = keypair.sign(&msg).expect("Signing failed");
        verify_prekey_binding(&identity, prekey_id, &prekey_bytes, &signature).expect("Verification failed");
    }

    #[test]
    fn test_handshake_transcript_verification() {
        let keypair = IdentityKeyPair::generate().expect("Keypair generation failed");
        let identity = IdentityKey::from_bytes(keypair.export_public_key()).expect("Key creation failed");

        let transcript_hash = [0x42u8; 32];

        let mut msg = Vec::new();
        msg.extend_from_slice(b"HANDSHAKE_TRANSCRIPT");
        msg.extend_from_slice(&transcript_hash);

        let signature = keypair.sign(&msg).expect("Signing failed");
        verify_handshake_transcript(&identity, &transcript_hash, &signature).expect("Verification failed");
    }
}
