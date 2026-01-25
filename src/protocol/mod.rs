/// Protocol wire format and message definitions.
///
/// This module defines the cryptographic protocol messages and serialization
/// format for encrypted communication.

pub mod headers;
pub mod message;
pub mod version;

pub use headers::MessageHeader;
pub use message::ProtocolMessage;
pub use version::{is_compatible, major, minor, version};
