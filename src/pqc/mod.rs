/// Post-Quantum Cryptography operations (pure Rust, no FFI).
///
/// - ML-KEM-768 (FIPS 203) for key encapsulation (handshake and KEM ratchet)
/// - ML-DSA-65 (FIPS 204) for digital signatures (identity, prekeys, transcripts)

pub mod kem;
pub mod signature;

pub use kem::{
    decapsulate as kem_decapsulate, encapsulate as kem_encapsulate,
    generate_keypair as kem_generate_keypair, Ciphertext, PublicKey as KemPublicKey,
    SecretKey as KemSecretKey, SharedSecret,
};

pub use signature::{
    generate_keypair as sig_generate_keypair, sign, sign_with_context, verify,
    verify_with_context, PublicKey as SigPublicKey, SecretKey as SigSecretKey, Signature,
};
