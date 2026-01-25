// Copyright (c) 2024 Quantrix Cryptography
// Post-Quantum End-to-End Encryption with Double Ratchet Protocol

#![doc = include_str!("../README.md")]
#![warn(missing_docs)]

pub mod constants;
pub mod error;
pub mod handshake;
pub mod identity;
pub mod prekeys;
pub mod primitives;
pub mod protocol;
pub mod pqc;
pub mod ratchet;
pub mod session;
pub mod storage;
pub mod utils;

// ============================================================================
// PUBLIC API EXPORTS
// ============================================================================

// Error types
pub use error::{CryptoError, CryptoResult};

// Cryptographic primitives
pub use primitives::{
    aead::{decrypt, encrypt},
    kdf::{derive_key_with_label, derive_three_keys, derive_two_keys, hmac_sha256, hkdf_sha256},
    random::{fill_random, generate_random_bytes, random_key_32, random_nonce_12},
};

// Post-Quantum Cryptography
pub use pqc::kem::{
    generate_keypair as pqc_generate_kem_keypair, Ciphertext as KemCiphertext,
    PublicKey as KemPublicKey, SecretKey as KemSecretKey, SharedSecret,
    decapsulate as pqc_kem_decapsulate, encapsulate as pqc_kem_encapsulate,
};
pub use pqc::signature::{
    generate_keypair as pqc_generate_sig_keypair, PublicKey as SigPublicKey,
    SecretKey as SigSecretKey, Signature, sign as pqc_sign, verify as pqc_verify,
};

// Identity management
pub use identity::{IdentityKey, IdentityKeyPair};

// Prekeys
pub use prekeys::{OneTimePrekey, SignedPrekey, PrekeyStore};

// Handshake
pub use handshake::{HandshakeInit, HandshakePhase, HandshakeTranscript, PrekeyBundle, X3DH};

// Ratchet
pub use ratchet::{ChainKey, MessageKey, Ratchet, RatchetState, RootKey};

// Session
pub use session::{EncryptedMessage, Session, SessionLimits};

// Protocol
pub use protocol::{ProtocolMessage, MessageHeader, version, is_compatible};

// Storage
pub use storage::{KeyStore, MemoryKeyStore};

// Utilities
pub use utils::{base64_decode, base64_encode, hex_decode, hex_encode, Zeroize};

/// Library version
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Library name
pub const NAME: &str = "crypto-core";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_library_info() {
        assert!(!VERSION.is_empty());
        assert_eq!(NAME, "crypto-core");
    }
}
