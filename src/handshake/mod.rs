/// Handshake protocol for session establishment.
///
/// This module provides the Post-Quantum X3DH variant for asynchronous key agreement,
/// combined with handshake state tracking and transcript validation.

pub mod handshake_state;
pub mod pqc_x3dh;

pub use handshake_state::{HandshakePhase, HandshakeTranscript};
pub use pqc_x3dh::{HandshakeInit, HandshakeResult, HandshakeRole, PrekeyBundle, X3DH};
