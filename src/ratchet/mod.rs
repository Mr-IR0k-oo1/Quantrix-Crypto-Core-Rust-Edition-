/// Post-Quantum Double Ratchet protocol implementation.
///
/// The double ratchet is the core of the encryption protocol. It combines:
/// - KEM ratchet: Post-quantum key agreement using ML-KEM-768
/// - Chain ratchet: HMAC-based key derivation for per-message keys
///
/// This provides forward secrecy, post-compromise security, and asynchronous messaging.

pub mod chain;
pub mod persistence;
pub mod ratchet;
pub mod skipped_keys;

pub use chain::{ChainKey, MessageKey};
pub use ratchet::{init_chain_key, Ratchet, RatchetState, RootKey};
pub use skipped_keys::SkippedKeysCache;
