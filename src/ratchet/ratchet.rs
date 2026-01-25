/// Post-Quantum Double Ratchet implementation.
///
/// The double ratchet protocol provides:
/// - Forward secrecy: past messages cannot be decrypted even if keys are compromised
/// - Post-compromise security: future messages are secure even if current keys are compromised
/// - Asynchronous messaging: parties don't need to exchange messages at the same time
///
/// The ratchet consists of two components:
/// 1. KEM ratchet: Uses ML-KEM-768 for per-generation key agreement
/// 2. Chain ratchet: Uses HMAC-based chain rule for per-message key derivation
///
/// Each message carries a generation number and message number for key lookup.

use crate::constants::{
    CHAIN_KEY_SIZE, LABEL_CHAIN_KEY, LABEL_ROOT_KEY, MESSAGES_PER_KEM_RATCHET, ROOT_KEY_SIZE,
};
use crate::error::{CryptoError, CryptoResult};
use crate::primitives::kdf::{derive_key_with_label, hmac_sha256};
use crate::pqc::kem::{encapsulate as kem_encapsulate, decapsulate as kem_decapsulate, PublicKey as KemPublicKey, SecretKey as KemSecretKey, Ciphertext as KemCiphertext, SharedSecret as KemSharedSecret};
use crate::ratchet::chain::{ChainKey, MessageKey};
use crate::ratchet::skipped_keys::SkippedKeysCache;
use crate::utils::Zeroize;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// Root key (shared between both parties, evolved by KEM ratchet)
#[derive(Clone)]
pub struct RootKey(Zeroizing<Vec<u8>>);

impl RootKey {
    pub fn from_bytes(bytes: Vec<u8>) -> CryptoResult<Self> {
        if bytes.len() != ROOT_KEY_SIZE {
            return Err(CryptoError::RatchetOperationFailed(
                "Invalid root key size".to_string(),
            ));
        }
        Ok(RootKey(Zeroizing::new(bytes)))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Perform KEM ratchet step: evolve root key using ML-KEM encapsulation
    pub fn kem_ratchet(
        &self,
        their_public_key: &KemPublicKey,
    ) -> CryptoResult<(RootKey, KemCiphertext, KemSharedSecret)> {
        // Encapsulate using their public key
        let (ct, ss) = kem_encapsulate(their_public_key)?;

        // Derive new root key: RK' = KDF(RK || SS, label)
        let mut input = self.as_bytes().to_vec();
        input.extend_from_slice(ss.as_bytes());

        let new_rk_bytes = derive_key_with_label(&input, LABEL_ROOT_KEY)?;
        let new_rk = RootKey::from_bytes(new_rk_bytes)?;

        Ok((new_rk, ct, ss))
    }

    /// Receive KEM ratchet step: use their ciphertext and our secret key
    pub fn kem_ratchet_receive(
        &self,
        our_secret_key: &KemSecretKey,
        their_ciphertext: &KemCiphertext,
    ) -> CryptoResult<RootKey> {
        // Decapsulate their ciphertext
        let ss = kem_decapsulate(our_secret_key, their_ciphertext)?;

        // Derive new root key
        let mut input = self.as_bytes().to_vec();
        input.extend_from_slice(ss.as_bytes());

        let new_rk_bytes = derive_key_with_label(&input, LABEL_ROOT_KEY)?;
        RootKey::from_bytes(new_rk_bytes)
    }
}

/// Chain key initialization from root key
pub fn init_chain_key(root_key: &RootKey) -> CryptoResult<ChainKey> {
    let ck_bytes = derive_key_with_label(root_key.as_bytes(), LABEL_CHAIN_KEY)?;
    ChainKey::from_bytes(ck_bytes)
}

/// Ratchet state for one party
#[derive(Clone, Serialize, Deserialize)]
pub struct RatchetState {
    /// Root key (evolved by KEM ratchet)
    pub root_key: Vec<u8>,
    /// Our public key for the current KEM ratchet generation
    pub our_public_key: Vec<u8>,
    /// Their most recent public key
    pub their_public_key: Option<Vec<u8>>,
    /// Current chain key for sending
    pub send_chain_key: Option<Vec<u8>>,
    /// Current chain key for receiving
    pub recv_chain_key: Option<Vec<u8>>,
    /// Current generation number (KEM ratchet step)
    pub generation: u32,
    /// Send message counter within current generation
    pub send_message_num: u32,
    /// Receive message counter within current generation
    pub recv_message_num: u32,
}

/// Ratchet for sending and receiving messages
pub struct Ratchet {
    state: RatchetState,
    skipped_keys: SkippedKeysCache,
}

impl Ratchet {
    /// Create a new ratchet from initial state
    pub fn new(state: RatchetState) -> Self {
        Ratchet {
            state,
            skipped_keys: SkippedKeysCache::new(),
        }
    }

    /// Get current state for serialization
    pub fn state(&self) -> &RatchetState {
        &self.state
    }

    /// Get mutable state for testing/advanced use
    pub fn state_mut(&mut self) -> &mut RatchetState {
        &mut self.state
    }

    /// Derive the next message key for sending
    pub fn send_message_key(&mut self) -> CryptoResult<(MessageKey, u32, u32)> {
        let send_chain_key_bytes = self
            .state
            .send_chain_key
            .as_ref()
            .ok_or(CryptoError::RatchetNotInitialized)?
            .clone();

        let ck = ChainKey::from_bytes(send_chain_key_bytes)?;
        let (next_ck, mk) = ck.advance()?;

        self.state.send_chain_key = Some(next_ck.as_bytes().to_vec());
        let msg_num = self.state.send_message_num;
        self.state.send_message_num += 1;

        Ok((mk, self.state.generation, msg_num))
    }

    /// Derive the next message key for receiving
    pub fn recv_message_key(&mut self, message_num: u32) -> CryptoResult<MessageKey> {
        let current_msg_num = self.state.recv_message_num;

        if message_num < current_msg_num {
            // Message is out-of-order, try to find in skipped keys
            return self
                .skipped_keys
                .take(self.state.generation, message_num)
                .ok_or(CryptoError::ReplayAttack {
                    message_num: message_num as u64,
                });
        }

        if message_num == current_msg_num {
            // Expected message
            let recv_chain_key_bytes = self
                .state
                .recv_chain_key
                .as_ref()
                .ok_or(CryptoError::RatchetNotInitialized)?
                .clone();

            let ck = ChainKey::from_bytes(recv_chain_key_bytes)?;
            let (next_ck, mk) = ck.advance()?;

            self.state.recv_chain_key = Some(next_ck.as_bytes().to_vec());
            self.state.recv_message_num += 1;

            Ok(mk)
        } else {
            // Message is in the future: skip keys and cache
            let recv_chain_key_bytes = self
                .state
                .recv_chain_key
                .as_ref()
                .ok_or(CryptoError::RatchetNotInitialized)?
                .clone();

            let mut ck = ChainKey::from_bytes(recv_chain_key_bytes)?;

            for _ in current_msg_num..message_num {
                let (next_ck, mk) = ck.advance()?;
                self.skipped_keys
                    .add(self.state.generation, self.state.recv_message_num, mk)?;
                self.state.recv_message_num += 1;
                ck = next_ck;
            }

            // Advance one more for the actual message
            let (next_ck, mk) = ck.advance()?;
            self.state.recv_chain_key = Some(next_ck.as_bytes().to_vec());
            self.state.recv_message_num += 1;

            Ok(mk)
        }
    }

    /// Perform KEM ratchet (typically after MESSAGES_PER_KEM_RATCHET messages)
    pub fn kem_ratchet_step(&mut self, their_public_key: &KemPublicKey) -> CryptoResult<(KemCiphertext, KemPublicKey, KemSecretKey)> {
        let root_key = RootKey::from_bytes(self.state.root_key.clone())?;
        let (new_root_key, ct, _ss) = root_key.kem_ratchet(their_public_key)?;

        // Generate new keypair for next generation
        let (new_pk, new_sk) = crate::pqc::kem_generate_keypair()?;

        // Initialize new chain keys
        let new_chain_key = init_chain_key(&new_root_key)?;

        self.state.root_key = new_root_key.as_bytes().to_vec();
        self.state.our_public_key = new_pk.to_bytes();
        self.state.their_public_key = Some(their_public_key.to_bytes());
        self.state.send_chain_key = Some(new_chain_key.as_bytes().to_vec());
        self.state.generation += 1;
        self.state.send_message_num = 0;

        Ok((ct, new_pk, new_sk))
    }

    /// Receive KEM ratchet (process their ciphertext and update keys)
    pub fn kem_ratchet_receive(
        &mut self,
        our_secret_key: &KemSecretKey,
        their_ciphertext: &KemCiphertext,
        their_public_key: &KemPublicKey,
    ) -> CryptoResult<()> {
        let root_key = RootKey::from_bytes(self.state.root_key.clone())?;
        let new_root_key = root_key.kem_ratchet_receive(our_secret_key, their_ciphertext)?;

        let new_chain_key = init_chain_key(&new_root_key)?;

        self.state.root_key = new_root_key.as_bytes().to_vec();
        self.state.their_public_key = Some(their_public_key.to_bytes());
        self.state.recv_chain_key = Some(new_chain_key.as_bytes().to_vec());
        self.state.generation += 1;
        self.state.recv_message_num = 0;

        Ok(())
    }

    /// Get skipped keys cache size
    pub fn skipped_keys_size(&self) -> usize {
        self.skipped_keys.size()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_chain_key_derivation() {
        let root_key = RootKey::from_bytes([0x42u8; ROOT_KEY_SIZE].to_vec())
            .expect("Root key creation failed");

        let ck1 = init_chain_key(&root_key).expect("Chain key initialization failed");
        let (ck2, _mk1) = ck1.advance().expect("Advance failed");
        let (ck3, _mk2) = ck2.advance().expect("Advance failed");

        assert_ne!(ck1.as_bytes(), ck2.as_bytes());
        assert_ne!(ck2.as_bytes(), ck3.as_bytes());
    }
}
