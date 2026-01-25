/// Low-level cryptographic primitives.
///
/// This module provides foundational cryptographic operations:
/// - HKDF-SHA256 key derivation
/// - AES-256-GCM authenticated encryption
/// - Cryptographically secure randomness

pub mod aead;
pub mod kdf;
pub mod random;

pub use aead::{decrypt, encrypt};
pub use kdf::{derive_key_with_label, derive_three_keys, derive_two_keys, hmac_sha256, hkdf_sha256};
pub use random::{fill_random, generate_random_bytes, random_key_32, random_nonce_12};
