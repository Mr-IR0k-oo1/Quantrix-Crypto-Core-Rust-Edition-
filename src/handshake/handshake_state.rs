/// Handshake state and transcript hashing.
///
/// The transcript is a SHA-256 hash over every value both parties agree on
/// during the handshake. Fields are length-prefixed, so different field
/// sequences can never produce the same input to the hash.
use sha2::{Digest, Sha256};

/// Handshake state
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandshakePhase {
    /// Waiting for handshake init message
    Waiting,
    /// Handshake init received
    InitReceived,
    /// Handshake complete
    Completed,
}

/// Handshake transcript for binding parties to the handshake
#[derive(Clone)]
pub struct HandshakeTranscript {
    hash: Sha256,
}

impl HandshakeTranscript {
    /// Create a new transcript
    pub fn new() -> Self {
        HandshakeTranscript { hash: Sha256::new() }
    }

    /// Append raw bytes (prefer [`Self::append_field`] for structured data)
    pub fn update(&mut self, data: &[u8]) {
        self.hash.update(data);
    }

    /// Append one length-prefixed field
    pub fn append_field(&mut self, data: &[u8]) {
        self.hash.update((data.len() as u64).to_be_bytes());
        self.hash.update(data);
    }

    /// Append an optional field (distinguishes "absent" from "empty")
    pub fn append_optional(&mut self, data: Option<&[u8]>) {
        match data {
            Some(d) => {
                self.hash.update([1u8]);
                self.append_field(d);
            }
            None => self.hash.update([0u8]),
        }
    }

    /// Get final transcript hash
    pub fn finalize(self) -> Vec<u8> {
        self.hash.finalize().to_vec()
    }

    /// Current hash without consuming the transcript
    pub fn get_hash(&self) -> Vec<u8> {
        self.hash.clone().finalize().to_vec()
    }
}

impl Default for HandshakeTranscript {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_handshake_transcript() {
        let mut transcript = HandshakeTranscript::new();
        transcript.update(b"init message");
        let hash1 = transcript.get_hash();
        transcript.update(b"more data");
        let hash2 = transcript.get_hash();
        assert_ne!(hash1, hash2);

        let final_hash = transcript.finalize();
        let mut transcript2 = HandshakeTranscript::new();
        transcript2.update(b"init message");
        transcript2.update(b"more data");
        assert_eq!(final_hash, transcript2.finalize());
    }

    #[test]
    fn test_fields_are_unambiguous() {
        let mut a = HandshakeTranscript::new();
        a.append_field(b"ab");
        a.append_field(b"c");
        let mut b = HandshakeTranscript::new();
        b.append_field(b"a");
        b.append_field(b"bc");
        assert_ne!(a.finalize(), b.finalize());
    }

    #[test]
    fn test_optional_absent_differs_from_empty() {
        let mut a = HandshakeTranscript::new();
        a.append_optional(None);
        let mut b = HandshakeTranscript::new();
        b.append_optional(Some(b""));
        assert_ne!(a.finalize(), b.finalize());
    }
}
