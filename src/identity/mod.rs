/// Long-term identity key management.
///
/// This module handles identity keys (Dilithium-3 keypairs) that are the root
/// of trust for all cryptographic operations. Identity keys:
/// - Are unique per participant
/// - Sign prekeys for authentication
/// - Sign handshake transcripts
/// - Are never rotated

pub mod identity_key;
pub mod verification;

pub use identity_key::{IdentityKey, IdentityKeyPair};
pub use verification::{verify_handshake_transcript, verify_prekey_binding};
