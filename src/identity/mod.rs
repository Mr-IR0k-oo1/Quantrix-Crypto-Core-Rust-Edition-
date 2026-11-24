/// Long-term identity key management.
///
/// Identity keys are the root of trust. Each identity has an ML-DSA-65 signing
/// keypair and an ML-KEM-768 identity KEM keypair bound to it by a signature.
/// Identity keys:
/// - Are unique per participant
/// - Sign prekeys and the identity KEM key
/// - Sign handshake transcripts (initiator authentication)
/// - Are not rotated (rotating them changes the identity)

pub mod identity_key;
pub mod verification;

pub use identity_key::{IdentityKey, IdentityKeyPair};
pub use verification::{
    prekey_binding_message, verify_handshake_transcript, verify_identity_kem_binding,
    verify_prekey_binding,
};
