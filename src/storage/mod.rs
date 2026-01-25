/// Key and state storage abstraction.
///
/// Provides an abstract storage interface for persisting cryptographic keys
/// and session state. Implementations should provide encryption at rest.

pub mod key_store;
pub mod memory;

pub use key_store::KeyStore;
pub use memory::MemoryKeyStore;
