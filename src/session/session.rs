/// Active encrypted session: handshake output + Double Ratchet + safety limits.
///
/// ```ignore
/// let (init, alice_hs) = X3DH::initiate(&alice_identity, &bob_bundle)?;
/// let mut alice = Session::from_handshake(alice_hs, SessionLimits::default());
/// // send `init` to Bob
/// let bob_hs = X3DH::accept(&init, &bob_identity, &mut bob_prekeys)?;
/// let mut bob = Session::from_handshake(bob_hs, SessionLimits::default());
///
/// let msg = alice.encrypt(b"hello")?;
/// assert_eq!(bob.decrypt(&msg)?, b"hello");
/// ```
use crate::constants::SYMMETRIC_TAG_SIZE;
use crate::error::{CryptoError, CryptoResult};
use crate::handshake::{HandshakeResult, HandshakeRole};
use crate::identity::IdentityKey;
use crate::protocol::MessageHeader;
use crate::ratchet::{Ratchet, RatchetState};
use crate::session::limits::SessionLimits;
use serde::{Deserialize, Serialize};

/// An encrypted message: cleartext (but authenticated) header + AEAD ciphertext
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EncryptedMessage {
    /// Ratchet header (bound into the AEAD associated data)
    pub header: MessageHeader,
    /// AES-256-GCM ciphertext with appended 16-byte tag
    pub ciphertext: Vec<u8>,
}

impl EncryptedMessage {
    /// Serialize to bytes (JSON)
    pub fn to_bytes(&self) -> CryptoResult<Vec<u8>> {
        serde_json::to_vec(self).map_err(|e| CryptoError::SerializationFailed(e.to_string()))
    }

    /// Deserialize from bytes (JSON)
    pub fn from_bytes(bytes: &[u8]) -> CryptoResult<Self> {
        serde_json::from_slice(bytes).map_err(|e| CryptoError::DeserializationFailed(e.to_string()))
    }
}

#[derive(Serialize, Deserialize)]
struct SavedSession {
    ratchet: RatchetState,
    associated_data: Vec<u8>,
    peer_identity: IdentityKey,
}

/// Active session for encryption/decryption with one peer
pub struct Session {
    ratchet: Ratchet,
    associated_data: Vec<u8>,
    peer_identity: IdentityKey,
    limits: SessionLimits,
}

impl Session {
    /// Create a session from a completed handshake (either role)
    pub fn from_handshake(result: HandshakeResult, limits: SessionLimits) -> Self {
        let mut ratchet = match result.role {
            HandshakeRole::Initiator { ratchet_keypair } => {
                Ratchet::new_initiator(result.root_key, result.chain_key, ratchet_keypair)
            }
            HandshakeRole::Responder {
                their_ratchet_public_key,
            } => Ratchet::new_responder(result.root_key, result.chain_key, their_ratchet_public_key),
        };
        ratchet.set_limits(limits.max_skip_per_chain, limits.max_skipped_keys);
        Session {
            ratchet,
            associated_data: result.transcript_hash,
            peer_identity: result.peer_identity,
            limits,
        }
    }

    /// The authenticated identity of the peer
    pub fn peer_identity(&self) -> &IdentityKey {
        &self.peer_identity
    }

    /// Session limits in effect
    pub fn limits(&self) -> &SessionLimits {
        &self.limits
    }

    /// Encrypt a message
    pub fn encrypt(&mut self, plaintext: &[u8]) -> CryptoResult<EncryptedMessage> {
        if plaintext.is_empty() {
            return Err(CryptoError::MessageSizeTooSmall { size: 0 });
        }
        if !self.limits.validate_message_size(plaintext.len()) {
            return Err(CryptoError::MessageSizeExceeded {
                size: plaintext.len(),
            });
        }
        let (header, ciphertext) = self.ratchet.encrypt(plaintext, &self.associated_data)?;
        Ok(EncryptedMessage { header, ciphertext })
    }

    /// Decrypt a message.
    ///
    /// Forged, tampered, replayed, or undecryptable messages return an error and
    /// leave the session unchanged.
    pub fn decrypt(&mut self, message: &EncryptedMessage) -> CryptoResult<Vec<u8>> {
        if message.ciphertext.len() > self.limits.max_message_size + SYMMETRIC_TAG_SIZE {
            return Err(CryptoError::MessageSizeExceeded {
                size: message.ciphertext.len(),
            });
        }
        self.ratchet
            .decrypt(&message.header, &message.ciphertext, &self.associated_data)
    }

    /// Number of cached skipped message keys
    pub fn skipped_keys_size(&self) -> usize {
        self.ratchet.skipped_keys_size()
    }

    /// Current ratchet state (contains secrets — store encrypted)
    pub fn ratchet_state(&self) -> &RatchetState {
        self.ratchet.state()
    }

    /// Serialize the whole session (contains secrets — store encrypted at rest)
    pub fn to_bytes(&self) -> CryptoResult<Vec<u8>> {
        let saved = SavedSession {
            ratchet: self.ratchet.state().clone(),
            associated_data: self.associated_data.clone(),
            peer_identity: self.peer_identity.clone(),
        };
        serde_json::to_vec(&saved).map_err(|e| CryptoError::SerializationFailed(e.to_string()))
    }

    /// Restore a session saved with [`Session::to_bytes`].
    ///
    /// Cached skipped keys are preserved; `limits.max_skipped_keys` takes effect
    /// for sessions created by [`Session::from_handshake`].
    pub fn from_bytes(bytes: &[u8], limits: SessionLimits) -> CryptoResult<Self> {
        let saved: SavedSession = serde_json::from_slice(bytes)
            .map_err(|e| CryptoError::DeserializationFailed(e.to_string()))?;
        let mut ratchet = Ratchet::from_state(saved.ratchet);
        let cache_capacity = ratchet.state().skipped_capacity();
        ratchet.set_limits(limits.max_skip_per_chain, cache_capacity);
        Ok(Session {
            ratchet,
            associated_data: saved.associated_data,
            peer_identity: saved.peer_identity,
            limits,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake::{PrekeyBundle, X3DH};
    use crate::identity::IdentityKeyPair;
    use crate::prekeys::{PrekeyStore, SignedPrekeyBundle};

    fn sessions() -> (IdentityKeyPair, Session, Session) {
        let alice_id = IdentityKeyPair::generate().unwrap();
        let bob_id = IdentityKeyPair::generate().unwrap();
        let spk =
            SignedPrekeyBundle::new(1, crate::pqc::kem_generate_keypair().unwrap(), &bob_id).unwrap();
        let mut store = PrekeyStore::with_signed_prekey(spk);
        let otpk = store.generate_one_time_keys(1).unwrap();
        let bundle =
            PrekeyBundle::new(&bob_id, store.get_signed_prekey().unwrap(), Some(&otpk[0])).unwrap();
        let (init, a) = X3DH::initiate(&alice_id, &bundle).unwrap();
        let b = X3DH::accept(&init, &bob_id, &mut store).unwrap();
        (
            alice_id,
            Session::from_handshake(a, SessionLimits::default()),
            Session::from_handshake(b, SessionLimits::default()),
        )
    }

    #[test]
    fn test_encrypt_decrypt_both_directions() {
        let (_, mut alice, mut bob) = sessions();
        let m = alice.encrypt(b"Hello").unwrap();
        assert_eq!(bob.decrypt(&m).unwrap(), b"Hello");
        let m = bob.encrypt(b"Hi").unwrap();
        assert_eq!(alice.decrypt(&m).unwrap(), b"Hi");
    }

    #[test]
    fn test_message_size_validation() {
        let (_, mut alice, _bob) = sessions();
        assert!(alice.encrypt(b"").is_err());
        let too_big = vec![0u8; alice.limits().max_message_size + 1];
        assert!(alice.encrypt(&too_big).is_err());
        assert!(alice.encrypt(b"ok").is_ok());
    }

    #[test]
    fn test_message_bytes_roundtrip() {
        let (_, mut alice, mut bob) = sessions();
        let m = alice.encrypt(b"wire").unwrap();
        let back = EncryptedMessage::from_bytes(&m.to_bytes().unwrap()).unwrap();
        assert_eq!(back, m);
        assert_eq!(bob.decrypt(&back).unwrap(), b"wire");
    }

    #[test]
    fn test_session_persistence() {
        let (alice_id, mut alice, bob) = sessions();
        let m1 = alice.encrypt(b"one").unwrap();
        let m2 = alice.encrypt(b"two").unwrap();
        let saved = bob.to_bytes().unwrap();
        let mut bob = Session::from_bytes(&saved, SessionLimits::default()).unwrap();
        assert_eq!(bob.decrypt(&m2).unwrap(), b"two");
        let saved = bob.to_bytes().unwrap();
        let mut bob = Session::from_bytes(&saved, SessionLimits::default()).unwrap();
        assert_eq!(bob.decrypt(&m1).unwrap(), b"one");
        assert_eq!(bob.peer_identity(), &alice_id.identity_key());
    }
}
