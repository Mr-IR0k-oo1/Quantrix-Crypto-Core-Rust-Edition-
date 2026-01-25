/// Post-Quantum Cryptography operations.
///
/// This module provides the cryptographic primitives for quantum-resistant operations:
/// - ML-KEM-768 for key encapsulation (KEM ratchet)
/// - Dilithium-3 for digital signatures (identity and prekey verification)

pub mod kem;
pub mod oqs_bindings;
pub mod signature;

pub use kem::{generate_keypair as kem_generate_keypair, Ciphertext, PublicKey as KemPublicKey,
    SecretKey as KemSecretKey, SharedSecret, encapsulate as kem_encapsulate,
    decapsulate as kem_decapsulate};

pub use signature::{generate_keypair as sig_generate_keypair, PublicKey as SigPublicKey,
    SecretKey as SigSecretKey, Signature, sign, verify};
