/// Active encrypted session management.
///
/// This module combines the handshake protocol and ratchet into an active session
/// for bidirectional encrypted communication.

pub mod limits;
pub mod session;

pub use limits::SessionLimits;
pub use session::{EncryptedMessage, Session};
