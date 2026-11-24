/// Post-Quantum Double Ratchet (KEM ratchet + symmetric chain ratchet).
///
/// This follows the structure of the Signal Double Ratchet, with the
/// Diffie-Hellman ratchet replaced by an ML-KEM-768 ratchet:
///
/// - Each party owns a ratchet keypair and announces its public key in every
///   message header.
/// - When a party is about to send after having received a *new* ratchet key
///   from its peer, it encapsulates to that key, mixes the shared secret into
///   the root key to obtain a fresh sending chain, generates a new ratchet
///   keypair, and sends the KEM ciphertext plus its new public key in the
///   headers of that chain. The receiver decapsulates with its current secret
///   key to derive the matching receiving chain.
/// - Within a chain, per-message keys come from an HMAC chain ratchet.
///
/// Properties:
/// - Forward secrecy: chain and message keys are deleted once used.
/// - Post-compromise security: every round trip mixes in a fresh KEM secret.
/// - Out-of-order delivery: skipped keys are cached (bounded).
/// - Replay protection: every message key is used once and then deleted.
///
/// **Atomicity:** `decrypt` works on a copy of the state and commits it only
/// after the AEAD tag verifies, so forged, replayed, or corrupted messages
/// never modify the session.
use crate::constants::{
    CHAIN_KEY_SIZE, LABEL_MESSAGE_KEY, LABEL_ROOT_KEY, MAX_FORWARD_RATCHET_ITERATIONS,
    MAX_SKIPPED_KEYS, ROOT_KEY_SIZE, SYMMETRIC_KEY_SIZE, SYMMETRIC_NONCE_SIZE,
};
use crate::error::{CryptoError, CryptoResult};
use crate::pqc::kem::{
    decapsulate as kem_decapsulate, encapsulate as kem_encapsulate,
    generate_keypair as kem_generate_keypair, Ciphertext as KemCiphertext,
    PublicKey as KemPublicKey, SecretKey as KemSecretKey,
};
use crate::primitives::{aead, kdf::hkdf_sha256};
use crate::protocol::headers::{epoch_id, MessageHeader};
use crate::ratchet::chain::{ChainKey, MessageKey};
use crate::ratchet::skipped_keys::SkippedKeysCache;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Root key (shared between both parties, evolved by the KEM ratchet)
#[derive(Clone)]
pub struct RootKey(Zeroizing<Vec<u8>>);

impl RootKey {
    /// Create a root key from 32 bytes
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        let bytes = Zeroizing::new(bytes);
        if bytes.len() != ROOT_KEY_SIZE {
            return Err(CryptoError::RatchetOperationFailed(
                "Invalid root key size".to_string(),
            ));
        }
        Ok(RootKey(bytes))
    }

    /// Get root key bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// KDF_RK: mix a KEM shared secret into the root key.
    ///
    /// `(RK', CK) = HKDF(salt = RK, ikm = shared_secret, info = LABEL_ROOT_KEY)`
    pub fn ratchet(&self, shared_secret: &[u8]) -> CryptoResult<(RootKey, ChainKey)> {
        let okm = Zeroizing::new(hkdf_sha256(
            Some(self.as_bytes()),
            shared_secret,
            LABEL_ROOT_KEY,
            ROOT_KEY_SIZE + CHAIN_KEY_SIZE,
        )?);
        let rk = RootKey::from_bytes(okm[..ROOT_KEY_SIZE].to_vec())?;
        let ck = ChainKey::from_bytes(okm[ROOT_KEY_SIZE..].to_vec())?;
        Ok((rk, ck))
    }
}

impl std::fmt::Debug for RootKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RootKey(<redacted>)")
    }
}

/// Serializable ratchet state for one party.
///
/// Contains secret key material: persist it only in encrypted storage.
/// All secret fields are zeroized on drop.
#[derive(Clone, Serialize, Deserialize)]
pub struct RatchetState {
    root_key: Zeroizing<Vec<u8>>,
    our_ratchet_public: Option<Vec<u8>>,
    our_ratchet_secret: Option<Zeroizing<Vec<u8>>>,
    their_ratchet_public: Option<Vec<u8>>,
    send_chain_key: Option<Zeroizing<Vec<u8>>>,
    recv_chain_key: Option<Zeroizing<Vec<u8>>>,
    /// KEM ciphertext announced with our current sending chain
    send_kem_ciphertext: Option<Vec<u8>>,
    send_message_num: u32,
    recv_message_num: u32,
    previous_send_chain_len: u32,
    /// True when the peer has announced a ratchet key we have not yet answered
    needs_send_ratchet: bool,
    skipped: SkippedKeysCache,
}

impl RatchetState {
    /// Number of messages sent in the current sending chain
    pub fn send_message_num(&self) -> u32 {
        self.send_message_num
    }

    /// Number of messages received in the current receiving chain
    pub fn recv_message_num(&self) -> u32 {
        self.recv_message_num
    }

    /// Number of cached skipped message keys
    pub fn skipped_keys_size(&self) -> usize {
        self.skipped.size()
    }

    /// Capacity of the skipped-key cache
    pub fn skipped_capacity(&self) -> usize {
        self.skipped.capacity()
    }

    /// Our current ratchet public key, if we have one
    pub fn our_ratchet_public_key(&self) -> Option<&[u8]> {
        self.our_ratchet_public.as_deref()
    }
}

/// The Double Ratchet for one party of a session
#[derive(Clone)]
pub struct Ratchet {
    state: RatchetState,
    max_skip: u32,
}

impl Ratchet {
    /// Initiator side: created from the handshake output.
    ///
    /// `send_chain_key` keys the initiator's first chain; `our_ratchet_keypair`
    /// is the keypair whose public key was sent in the handshake.
    pub fn new_initiator(
        root_key: RootKey,
        send_chain_key: ChainKey,
        our_ratchet_keypair: (KemPublicKey, KemSecretKey),
    ) -> Self {
        let (pk, sk) = our_ratchet_keypair;
        Self::from_state(RatchetState {
            root_key: Zeroizing::new(root_key.as_bytes().to_vec()),
            our_ratchet_public: Some(pk.to_bytes()),
            our_ratchet_secret: Some(Zeroizing::new(sk.as_bytes().to_vec())),
            their_ratchet_public: None,
            send_chain_key: Some(Zeroizing::new(send_chain_key.as_bytes().to_vec())),
            recv_chain_key: None,
            send_kem_ciphertext: None,
            send_message_num: 0,
            recv_message_num: 0,
            previous_send_chain_len: 0,
            needs_send_ratchet: false,
            skipped: SkippedKeysCache::with_capacity(MAX_SKIPPED_KEYS),
        })
    }

    /// Responder side: created from the handshake output.
    ///
    /// `recv_chain_key` matches the initiator's first sending chain;
    /// `their_ratchet_public` is the initiator's handshake ratchet key.
    pub fn new_responder(
        root_key: RootKey,
        recv_chain_key: ChainKey,
        their_ratchet_public: KemPublicKey,
    ) -> Self {
        Self::from_state(RatchetState {
            root_key: Zeroizing::new(root_key.as_bytes().to_vec()),
            our_ratchet_public: None,
            our_ratchet_secret: None,
            their_ratchet_public: Some(their_ratchet_public.to_bytes()),
            send_chain_key: None,
            recv_chain_key: Some(Zeroizing::new(recv_chain_key.as_bytes().to_vec())),
            send_kem_ciphertext: None,
            send_message_num: 0,
            recv_message_num: 0,
            previous_send_chain_len: 0,
            needs_send_ratchet: true,
            skipped: SkippedKeysCache::with_capacity(MAX_SKIPPED_KEYS),
        })
    }

    /// Restore a ratchet from saved state
    pub fn from_state(state: RatchetState) -> Self {
        Ratchet {
            state,
            max_skip: MAX_FORWARD_RATCHET_ITERATIONS,
        }
    }

    /// Configure limits: maximum keys skipped per chain, and skipped-key cache capacity.
    ///
    /// Changing the capacity discards (and zeroizes) any keys already cached,
    /// so call this right after creating or restoring the ratchet.
    pub fn set_limits(&mut self, max_skip: u32, max_cached_keys: usize) {
        self.max_skip = max_skip;
        if self.state.skipped.capacity() != max_cached_keys {
            self.state.skipped = SkippedKeysCache::with_capacity(max_cached_keys);
        }
    }

    /// Current state for persistence
    pub fn state(&self) -> &RatchetState {
        &self.state
    }

    /// Number of cached skipped keys
    pub fn skipped_keys_size(&self) -> usize {
        self.state.skipped.size()
    }

    /// Encrypt `plaintext`, binding `associated_data` and the header.
    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> CryptoResult<(MessageHeader, Vec<u8>)> {
        let mut next = self.clone();
        let result = next.encrypt_inner(plaintext, associated_data)?;
        *self = next;
        Ok(result)
    }

    /// Decrypt a message. State changes only if the message authenticates.
    pub fn decrypt(
        &mut self,
        header: &MessageHeader,
        ciphertext: &[u8],
        associated_data: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        header.validate()?;
        let mut trial = self.clone();
        let plaintext = trial.decrypt_inner(header, ciphertext, associated_data)?;
        *self = trial;
        Ok(plaintext)
    }

    fn encrypt_inner(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> CryptoResult<(MessageHeader, Vec<u8>)> {
        if self.state.needs_send_ratchet {
            self.send_ratchet_step()?;
        }

        let ck_bytes = self
            .state
            .send_chain_key
            .as_ref()
            .ok_or(CryptoError::RatchetNotInitialized)?;
        if self.state.send_message_num == u32::MAX {
            return Err(CryptoError::ChainKeyExhausted);
        }
        let ck = ChainKey::from_bytes(ck_bytes.to_vec())?;
        let (next_ck, mk) = ck.advance()?;

        let our_pk = self
            .state
            .our_ratchet_public
            .clone()
            .ok_or(CryptoError::RatchetNotInitialized)?;
        let header = MessageHeader {
            ratchet_public_key: our_pk,
            kem_ciphertext: self.state.send_kem_ciphertext.clone(),
            previous_chain_length: self.state.previous_send_chain_len,
            message_number: self.state.send_message_num,
        };

        let ciphertext = seal(&mk, &header, plaintext, associated_data)?;

        self.state.send_chain_key = Some(Zeroizing::new(next_ck.as_bytes().to_vec()));
        self.state.send_message_num += 1;
        Ok((header, ciphertext))
    }

    /// Start a new sending chain answering the peer's latest ratchet key.
    fn send_ratchet_step(&mut self) -> CryptoResult<()> {
        let their_pk = self
            .state
            .their_ratchet_public
            .as_ref()
            .ok_or(CryptoError::RatchetNotInitialized)?;
        let their_pk = KemPublicKey::from_bytes(their_pk.clone())?;

        let (ct, ss) = kem_encapsulate(&their_pk)?;
        let rk = RootKey::from_bytes(self.state.root_key.to_vec())?;
        let (new_rk, send_ck) = rk.ratchet(ss.as_bytes())?;
        let (new_pk, new_sk) = kem_generate_keypair()?;

        self.state.root_key = Zeroizing::new(new_rk.as_bytes().to_vec());
        self.state.send_chain_key = Some(Zeroizing::new(send_ck.as_bytes().to_vec()));
        self.state.previous_send_chain_len = self.state.send_message_num;
        self.state.send_message_num = 0;
        self.state.our_ratchet_public = Some(new_pk.to_bytes());
        self.state.our_ratchet_secret = Some(Zeroizing::new(new_sk.as_bytes().to_vec()));
        self.state.send_kem_ciphertext = Some(ct.to_bytes());
        self.state.needs_send_ratchet = false;
        Ok(())
    }

    fn decrypt_inner(
        &mut self,
        header: &MessageHeader,
        ciphertext: &[u8],
        associated_data: &[u8],
    ) -> CryptoResult<Vec<u8>> {
        let header_epoch = header.epoch_id();

        // 1. A message we skipped earlier?
        if let Some(mk) = self.state.skipped.take(&header_epoch, header.message_number) {
            return open(&mk, header, ciphertext, associated_data);
        }

        // 2. A new chain from the peer?
        let is_current_chain = self.state.their_ratchet_public.as_deref()
            == Some(header.ratchet_public_key.as_slice());
        if !is_current_chain {
            self.receive_ratchet_step(header)?;
        }

        // 3. Current receiving chain.
        if header.message_number < self.state.recv_message_num {
            return Err(CryptoError::ReplayAttack {
                message_num: header.message_number as u64,
            });
        }
        self.skip_message_keys(header.message_number)?;
        let mk = self.advance_recv_chain()?;
        open(&mk, header, ciphertext, associated_data)
    }

    /// Handle a header carrying a ratchet key we have not seen before.
    fn receive_ratchet_step(&mut self, header: &MessageHeader) -> CryptoResult<()> {
        let ct = header
            .kem_ciphertext
            .as_ref()
            .ok_or(CryptoError::InvalidMessageHeader)?;

        // Keep the keys of messages still in flight on the old receiving chain.
        if self.state.recv_chain_key.is_some() {
            self.skip_message_keys(header.previous_chain_length)?;
        }

        let our_sk = self
            .state
            .our_ratchet_secret
            .as_ref()
            .ok_or(CryptoError::RatchetNotInitialized)?;
        let our_sk = KemSecretKey::from_bytes(our_sk.to_vec())?;
        let ss = kem_decapsulate(&our_sk, &KemCiphertext::from_bytes(ct.clone())?)?;

        let rk = RootKey::from_bytes(self.state.root_key.to_vec())?;
        let (new_rk, recv_ck) = rk.ratchet(ss.as_bytes())?;

        self.state.root_key = Zeroizing::new(new_rk.as_bytes().to_vec());
        self.state.recv_chain_key = Some(Zeroizing::new(recv_ck.as_bytes().to_vec()));
        self.state.recv_message_num = 0;
        self.state.their_ratchet_public = Some(header.ratchet_public_key.clone());
        self.state.needs_send_ratchet = true;
        Ok(())
    }

    /// Advance the receiving chain up to (not including) `until`, caching keys.
    fn skip_message_keys(&mut self, until: u32) -> CryptoResult<()> {
        if until <= self.state.recv_message_num {
            return Ok(());
        }
        if until - self.state.recv_message_num > self.max_skip {
            return Err(CryptoError::MessageTooFarInFuture {
                generation: until as u64,
            });
        }
        let epoch = epoch_id(
            self.state
                .their_ratchet_public
                .as_ref()
                .ok_or(CryptoError::RatchetNotInitialized)?,
        );
        while self.state.recv_message_num < until {
            let n = self.state.recv_message_num;
            let mk = self.advance_recv_chain()?;
            self.state.skipped.add(epoch, n, mk)?;
        }
        Ok(())
    }

    fn advance_recv_chain(&mut self) -> CryptoResult<MessageKey> {
        let ck_bytes = self
            .state
            .recv_chain_key
            .as_ref()
            .ok_or(CryptoError::RatchetNotInitialized)?;
        let ck = ChainKey::from_bytes(ck_bytes.to_vec())?;
        let (next_ck, mk) = ck.advance()?;
        self.state.recv_chain_key = Some(Zeroizing::new(next_ck.as_bytes().to_vec()));
        self.state.recv_message_num = self
            .state
            .recv_message_num
            .checked_add(1)
            .ok_or(CryptoError::ChainKeyExhausted)?;
        Ok(mk)
    }
}

/// Expand a message key into an AES-256-GCM key and nonce.
///
/// Each message key is used exactly once, so a derived nonce is safe.
fn message_key_material(mk: &MessageKey) -> CryptoResult<(Zeroizing<[u8; 32]>, [u8; 12])> {
    let okm = Zeroizing::new(hkdf_sha256(
        None,
        mk.as_bytes(),
        LABEL_MESSAGE_KEY,
        SYMMETRIC_KEY_SIZE + SYMMETRIC_NONCE_SIZE,
    )?);
    let mut key = Zeroizing::new([0u8; 32]);
    let mut nonce = [0u8; 12];
    key.copy_from_slice(&okm[..SYMMETRIC_KEY_SIZE]);
    nonce.copy_from_slice(&okm[SYMMETRIC_KEY_SIZE..]);
    Ok((key, nonce))
}

fn aad_for(header: &MessageHeader, associated_data: &[u8]) -> Vec<u8> {
    let encoded = header.encode();
    let mut aad = Vec::with_capacity(4 + associated_data.len() + encoded.len());
    aad.extend_from_slice(&(associated_data.len() as u32).to_be_bytes());
    aad.extend_from_slice(associated_data);
    aad.extend_from_slice(&encoded);
    aad
}

fn seal(
    mk: &MessageKey,
    header: &MessageHeader,
    plaintext: &[u8],
    associated_data: &[u8],
) -> CryptoResult<Vec<u8>> {
    let (key, nonce) = message_key_material(mk)?;
    aead::encrypt(plaintext, &key, &nonce, Some(&aad_for(header, associated_data)))
}

fn open(
    mk: &MessageKey,
    header: &MessageHeader,
    ciphertext: &[u8],
    associated_data: &[u8],
) -> CryptoResult<Vec<u8>> {
    let (key, nonce) = message_key_material(mk)?;
    aead::decrypt(ciphertext, &key, &nonce, Some(&aad_for(header, associated_data)))
}

#[cfg(test)]
mod tests {
    use super::*;

    const AD: &[u8] = b"test-associated-data";

    /// Build a matching initiator/responder pair without running the handshake.
    fn pair() -> (Ratchet, Ratchet) {
        let rk = RootKey::from_bytes(vec![0x11; 32]).unwrap();
        let ck = ChainKey::from_bytes(vec![0x22; 32]).unwrap();
        let (pk, sk) = kem_generate_keypair().unwrap();
        let alice = Ratchet::new_initiator(rk.clone(), ck.clone(), (pk.clone(), sk));
        let bob = Ratchet::new_responder(rk, ck, pk);
        (alice, bob)
    }

    #[test]
    fn test_root_key_ratchet_is_deterministic_and_separates_outputs() {
        let rk = RootKey::from_bytes(vec![0x42; 32]).unwrap();
        let (rk1, ck1) = rk.ratchet(&[7u8; 32]).unwrap();
        let (rk2, ck2) = rk.ratchet(&[7u8; 32]).unwrap();
        assert_eq!(rk1.as_bytes(), rk2.as_bytes());
        assert_eq!(ck1.as_bytes(), ck2.as_bytes());
        assert_ne!(rk1.as_bytes(), ck1.as_bytes());
        let (rk3, _) = rk.ratchet(&[8u8; 32]).unwrap();
        assert_ne!(rk1.as_bytes(), rk3.as_bytes());
    }

    #[test]
    fn test_basic_round_trip_and_reply() {
        let (mut alice, mut bob) = pair();
        let (h, c) = alice.encrypt(b"hi bob", AD).unwrap();
        assert!(!h.has_ratchet());
        assert_eq!(bob.decrypt(&h, &c, AD).unwrap(), b"hi bob");

        let (h, c) = bob.encrypt(b"hi alice", AD).unwrap();
        assert!(h.has_ratchet());
        assert_eq!(alice.decrypt(&h, &c, AD).unwrap(), b"hi alice");
    }

    #[test]
    fn test_unknown_ratchet_key_rejected_before_responder_has_one() {
        let (_alice, mut bob) = pair();
        let (pk, _sk) = kem_generate_keypair().unwrap();
        let header = MessageHeader::with_ratchet(pk.to_bytes(), vec![0; 1088], 0, 0);
        assert!(bob.decrypt(&header, &[0u8; 32], AD).is_err());
    }

    #[test]
    fn test_failed_decrypt_does_not_change_state() {
        let (mut alice, mut bob) = pair();
        let (h, c) = alice.encrypt(b"real", AD).unwrap();
        let before = serde_json::to_vec(bob.state()).unwrap();
        let mut bad = c.clone();
        bad[0] ^= 1;
        assert!(bob.decrypt(&h, &bad, AD).is_err());
        assert_eq!(serde_json::to_vec(bob.state()).unwrap(), before);
        assert_eq!(bob.decrypt(&h, &c, AD).unwrap(), b"real");
    }

    #[test]
    fn test_skip_limit_enforced() {
        let (mut alice, mut bob) = pair();
        bob.set_limits(5, 100);
        let mut msgs = Vec::new();
        for i in 0..8u8 {
            msgs.push(alice.encrypt(&[i], AD).unwrap());
        }
        let (h, c) = &msgs[7];
        assert!(matches!(
            bob.decrypt(h, c, AD),
            Err(CryptoError::MessageTooFarInFuture { .. })
        ));
        let (h, c) = &msgs[5];
        assert_eq!(bob.decrypt(h, c, AD).unwrap(), vec![5]);
    }

    #[test]
    fn test_header_ad_binding() {
        let (mut alice, mut bob) = pair();
        let (h, c) = alice.encrypt(b"msg", AD).unwrap();
        assert!(bob.decrypt(&h, &c, b"other-ad").is_err());
        let mut h2 = h.clone();
        h2.previous_chain_length = 9;
        assert!(bob.decrypt(&h2, &c, AD).is_err());
        assert_eq!(bob.decrypt(&h, &c, AD).unwrap(), b"msg");
    }
}
