/// Prekey management for asynchronous messaging.
///
/// This module provides:
/// - Signed prekeys (medium-term, rotated periodically)
/// - One-time prekeys (single-use, for forward secrecy)
/// - Prekey store for tracking and rotation

pub mod one_time_prekey;
pub mod signed_prekey;
pub mod store;

pub use one_time_prekey::{OneTimePrekey, OneTimePrekeyBundle};
pub use signed_prekey::{SignedPrekey, SignedPrekeyBundle};
pub use store::PrekeyStore;
