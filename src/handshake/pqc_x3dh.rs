/// Post-quantum X3DH-style asynchronous handshake built on ML-KEM-768 and ML-DSA-65.
///
/// Bob (responder) publishes a [`PrekeyBundle`]: his identity signing key, his
/// identity KEM key, a signed prekey and optionally a one-time prekey — every
/// KEM key signed by his identity. Alice (initiator):
///
/// 1. verifies every signature in the bundle;
/// 2. encapsulates to Bob's signed prekey, identity KEM key, and one-time prekey (if any);
/// 3. generates her first ratchet keypair;
/// 4. hashes everything both sides agree on into a transcript `T`;
/// 5. derives `root key || first chain key || confirmation key = HKDF(salt = T, ss_spk || ss_ik [|| ss_opk])`;
/// 6. signs `T` with her identity key (initiator authentication — a KEM
///    encapsulation alone says nothing about who sent it) and adds
///    `HMAC(confirmation key, T)` so Bob detects key mismatch immediately.
///
/// Bob recomputes `T`, verifies Alice's signature, decapsulates, checks the
/// confirmation tag, and only then consumes the one-time prekey.
///
/// Responder authentication comes from the KEMs: only the holder of Bob's
/// identity KEM secret and signed prekey secret can derive the session keys.
///
/// Note: like X3DH, a handshake that uses no one-time prekey can be replayed to
/// the responder (it yields a duplicate session the attacker cannot read).
/// Applications should prefer bundles with a one-time prekey.
use crate::constants::{
    CHAIN_KEY_SIZE, LABEL_HANDSHAKE_INIT, LABEL_KEY_CONFIRM, LABEL_TRANSCRIPT, PROTOCOL_VERSION,
    ROOT_KEY_SIZE,
};
use crate::error::{CryptoError, CryptoResult};
use crate::handshake::handshake_state::HandshakeTranscript;
use crate::identity::{
    verify_handshake_transcript, verify_identity_kem_binding, IdentityKey, IdentityKeyPair,
};
use crate::pqc::kem::{
    decapsulate as kem_decapsulate, encapsulate as kem_encapsulate,
    generate_keypair as kem_generate_keypair, Ciphertext as KemCiphertext,
    PublicKey as KemPublicKey, SecretKey as KemSecretKey,
};
use crate::pqc::signature::Signature;
use crate::prekeys::{OneTimePrekey, PrekeyStore, SignedPrekey};
use crate::primitives::kdf::{hkdf_sha256, hmac_sha256, hmac_sha256_verify};
use crate::protocol::version::is_compatible;
use crate::ratchet::{ChainKey, RootKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

const CONFIRM_KEY_SIZE: usize = 32;

/// Public prekey bundle published by a responder
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PrekeyBundle {
    /// Identity signing key (ML-DSA-65)
    pub identity_key: Vec<u8>,
    /// Identity KEM key (ML-KEM-768)
    pub identity_kem_key: Vec<u8>,
    /// Signature binding `identity_kem_key` to `identity_key`
    pub identity_kem_signature: Vec<u8>,
    /// Signed prekey ID
    pub signed_prekey_id: u32,
    /// Signed prekey (ML-KEM-768)
    pub signed_prekey: Vec<u8>,
    /// Signature binding the signed prekey to `identity_key`
    pub signed_prekey_signature: Vec<u8>,
    /// One-time prekey (optional, strongly recommended)
    pub one_time_prekey: Option<OneTimePrekey>,
}

impl PrekeyBundle {
    /// Assemble a bundle from a responder's identity, signed prekey and optional one-time prekey
    pub fn new(
        identity: &IdentityKeyPair,
        signed_prekey: &SignedPrekey,
        one_time_prekey: Option<&OneTimePrekey>,
    ) -> CryptoResult<Self> {
        Ok(PrekeyBundle {
            identity_key: identity.export_public_key(),
            identity_kem_key: identity.kem_public_key().to_bytes(),
            identity_kem_signature: identity.kem_key_signature()?.to_bytes(),
            signed_prekey_id: signed_prekey.id,
            signed_prekey: signed_prekey.public_key.clone(),
            signed_prekey_signature: signed_prekey.identity_signature.clone(),
            one_time_prekey: one_time_prekey.cloned(),
        })
    }

    /// Verify every signature in the bundle; returns the bundle owner's identity
    pub fn verify(&self) -> CryptoResult<IdentityKey> {
        let identity = IdentityKey::from_bytes(self.identity_key.clone())?;
        let kem_sig = Signature::from_bytes(self.identity_kem_signature.clone())
            .map_err(|_| CryptoError::IdentityVerificationFailed)?;
        verify_identity_kem_binding(&identity, &self.identity_kem_key, &kem_sig)?;
        SignedPrekey {
            id: self.signed_prekey_id,
            public_key: self.signed_prekey.clone(),
            identity_signature: self.signed_prekey_signature.clone(),
            timestamp: 0,
        }
        .verify(&identity)?;
        Ok(identity)
    }
}

/// Handshake initiation message (initiator -> responder)
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HandshakeInit {
    /// Protocol version
    pub version: u32,
    /// Initiator's identity signing key
    pub initiator_identity_key: Vec<u8>,
    /// Responder's identity signing key (lets the responder check it is the target)
    pub responder_identity_key: Vec<u8>,
    /// Which signed prekey was used
    pub signed_prekey_id: u32,
    /// Which one-time prekey was used, if any
    pub one_time_prekey_id: Option<u32>,
    /// Encapsulation to the signed prekey
    pub signed_prekey_ciphertext: Vec<u8>,
    /// Encapsulation to the responder's identity KEM key
    pub identity_ciphertext: Vec<u8>,
    /// Encapsulation to the one-time prekey, if any
    pub one_time_prekey_ciphertext: Option<Vec<u8>>,
    /// Initiator's first ratchet public key
    pub ratchet_public_key: Vec<u8>,
    /// Initiator's ML-DSA signature over the transcript hash
    pub signature: Vec<u8>,
    /// HMAC(confirmation key, transcript hash)
    pub key_confirmation: Vec<u8>,
}

/// Which side of the handshake produced a [`HandshakeResult`]
pub enum HandshakeRole {
    /// Initiator: holds the ratchet keypair announced in the handshake
    Initiator {
        /// The initiator's first ratchet keypair
        ratchet_keypair: (KemPublicKey, KemSecretKey),
    },
    /// Responder: knows the initiator's first ratchet public key
    Responder {
        /// The initiator's first ratchet public key
        their_ratchet_public_key: KemPublicKey,
    },
}

/// Keys and context produced by a completed handshake (input to `Session::from_handshake`)
pub struct HandshakeResult {
    /// Initial root key
    pub root_key: RootKey,
    /// Initiator's first sending chain (= responder's first receiving chain)
    pub chain_key: ChainKey,
    /// Transcript hash; used as session associated data
    pub transcript_hash: Vec<u8>,
    /// Authenticated identity of the peer
    pub peer_identity: IdentityKey,
    /// Role-specific ratchet material
    pub role: HandshakeRole,
}

/// X3DH handshake protocol
pub struct X3DH;

struct TranscriptInput<'a> {
    initiator_identity: &'a [u8],
    responder_identity: &'a [u8],
    responder_identity_kem: &'a [u8],
    signed_prekey_id: u32,
    signed_prekey: &'a [u8],
    one_time_prekey: Option<(u32, &'a [u8])>,
    signed_prekey_ciphertext: &'a [u8],
    identity_ciphertext: &'a [u8],
    one_time_prekey_ciphertext: Option<&'a [u8]>,
    ratchet_public_key: &'a [u8],
}

fn transcript_hash(t: &TranscriptInput<'_>) -> Vec<u8> {
    let mut tr = HandshakeTranscript::new();
    tr.append_field(LABEL_TRANSCRIPT);
    tr.append_field(&PROTOCOL_VERSION.to_be_bytes());
    tr.append_field(t.initiator_identity);
    tr.append_field(t.responder_identity);
    tr.append_field(t.responder_identity_kem);
    tr.append_field(&t.signed_prekey_id.to_be_bytes());
    tr.append_field(t.signed_prekey);
    match t.one_time_prekey {
        Some((id, pk)) => {
            tr.append_optional(Some(&id.to_be_bytes()));
            tr.append_field(pk);
        }
        None => tr.append_optional(None),
    }
    tr.append_field(t.signed_prekey_ciphertext);
    tr.append_field(t.identity_ciphertext);
    tr.append_optional(t.one_time_prekey_ciphertext);
    tr.append_field(t.ratchet_public_key);
    tr.finalize()
}

/// Derive (root key, chain key, confirmation key) from the KEM secrets and transcript
fn derive_keys(
    shared_secrets: &[&[u8]],
    transcript: &[u8],
) -> CryptoResult<(RootKey, ChainKey, Zeroizing<Vec<u8>>)> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(96));
    for ss in shared_secrets {
        ikm.extend_from_slice(ss);
    }
    let okm = Zeroizing::new(hkdf_sha256(
        Some(transcript),
        &ikm,
        LABEL_HANDSHAKE_INIT,
        ROOT_KEY_SIZE + CHAIN_KEY_SIZE + CONFIRM_KEY_SIZE,
    )?);
    let rk = RootKey::from_bytes(okm[..ROOT_KEY_SIZE].to_vec())?;
    let ck = ChainKey::from_bytes(okm[ROOT_KEY_SIZE..ROOT_KEY_SIZE + CHAIN_KEY_SIZE].to_vec())?;
    let confirm = Zeroizing::new(okm[ROOT_KEY_SIZE + CHAIN_KEY_SIZE..].to_vec());
    Ok((rk, ck, confirm))
}

fn confirmation_message(transcript: &[u8]) -> Vec<u8> {
    let mut msg = LABEL_KEY_CONFIRM.to_vec();
    msg.extend_from_slice(transcript);
    msg
}

impl X3DH {
    /// Initiator: verify the responder's bundle and create the handshake message.
    pub fn initiate(
        our_identity: &IdentityKeyPair,
        bundle: &PrekeyBundle,
    ) -> CryptoResult<(HandshakeInit, HandshakeResult)> {
        let peer_identity = bundle.verify()?;

        let spk = KemPublicKey::from_bytes(bundle.signed_prekey.clone())?;
        let ik_kem = KemPublicKey::from_bytes(bundle.identity_kem_key.clone())?;
        let (ct_spk, ss_spk) = kem_encapsulate(&spk)?;
        let (ct_ik, ss_ik) = kem_encapsulate(&ik_kem)?;
        let otpk = match &bundle.one_time_prekey {
            Some(otpk) => {
                let pk = KemPublicKey::from_bytes(otpk.public_key.clone())?;
                let (ct, ss) = kem_encapsulate(&pk)?;
                Some((otpk, ct, ss))
            }
            None => None,
        };

        let (ratchet_pk, ratchet_sk) = kem_generate_keypair()?;
        let our_identity_bytes = our_identity.export_public_key();

        let transcript = transcript_hash(&TranscriptInput {
            initiator_identity: &our_identity_bytes,
            responder_identity: &bundle.identity_key,
            responder_identity_kem: &bundle.identity_kem_key,
            signed_prekey_id: bundle.signed_prekey_id,
            signed_prekey: &bundle.signed_prekey,
            one_time_prekey: otpk.as_ref().map(|(o, _, _)| (o.id, o.public_key.as_slice())),
            signed_prekey_ciphertext: ct_spk.as_bytes(),
            identity_ciphertext: ct_ik.as_bytes(),
            one_time_prekey_ciphertext: otpk.as_ref().map(|(_, ct, _)| ct.as_bytes()),
            ratchet_public_key: ratchet_pk.as_bytes(),
        });

        let mut secrets: Vec<&[u8]> = vec![ss_spk.as_bytes(), ss_ik.as_bytes()];
        if let Some((_, _, ss)) = &otpk {
            secrets.push(ss.as_bytes());
        }
        let (root_key, chain_key, confirm_key) = derive_keys(&secrets, &transcript)?;

        let signature = our_identity.sign_with_label(LABEL_TRANSCRIPT, &transcript)?;
        let key_confirmation = hmac_sha256(&confirm_key, &confirmation_message(&transcript));

        let init = HandshakeInit {
            version: PROTOCOL_VERSION,
            initiator_identity_key: our_identity_bytes,
            responder_identity_key: bundle.identity_key.clone(),
            signed_prekey_id: bundle.signed_prekey_id,
            one_time_prekey_id: otpk.as_ref().map(|(o, _, _)| o.id),
            signed_prekey_ciphertext: ct_spk.to_bytes(),
            identity_ciphertext: ct_ik.to_bytes(),
            one_time_prekey_ciphertext: otpk.as_ref().map(|(_, ct, _)| ct.to_bytes()),
            ratchet_public_key: ratchet_pk.to_bytes(),
            signature: signature.to_bytes(),
            key_confirmation,
        };

        let result = HandshakeResult {
            root_key,
            chain_key,
            transcript_hash: transcript,
            peer_identity,
            role: HandshakeRole::Initiator {
                ratchet_keypair: (ratchet_pk, ratchet_sk),
            },
        };
        Ok((init, result))
    }

    /// Responder: authenticate and process a handshake message.
    ///
    /// On success the one-time prekey used (if any) is removed from `store`, so
    /// the same handshake message cannot be accepted twice. On failure the store
    /// is left unchanged.
    ///
    /// The returned `peer_identity` is cryptographically authenticated, but the
    /// application must still decide whether it trusts that identity.
    pub fn accept(
        init: &HandshakeInit,
        our_identity: &IdentityKeyPair,
        store: &mut PrekeyStore,
    ) -> CryptoResult<HandshakeResult> {
        if !is_compatible(init.version) {
            return Err(CryptoError::ProtocolVersionMismatch);
        }
        let our_identity_bytes = our_identity.export_public_key();
        if init.responder_identity_key != our_identity_bytes {
            return Err(CryptoError::IdentityKeyMismatch);
        }
        if init.one_time_prekey_id.is_some() != init.one_time_prekey_ciphertext.is_some() {
            return Err(CryptoError::HandshakeParsingFailed(
                "one-time prekey id and ciphertext must both be present or absent".to_string(),
            ));
        }

        let spk_bundle = store.signed_prekey_by_id(init.signed_prekey_id)?;
        let otpk_bundle = match init.one_time_prekey_id {
            Some(id) => Some(store.get_one_time_key(id)?),
            None => None,
        };
        let peer_identity = IdentityKey::from_bytes(init.initiator_identity_key.clone())?;
        let their_ratchet_pk = KemPublicKey::from_bytes(init.ratchet_public_key.clone())?;
        let our_kem_pk = our_identity.kem_public_key().to_bytes();

        let transcript = transcript_hash(&TranscriptInput {
            initiator_identity: &init.initiator_identity_key,
            responder_identity: &our_identity_bytes,
            responder_identity_kem: &our_kem_pk,
            signed_prekey_id: spk_bundle.metadata.id,
            signed_prekey: &spk_bundle.metadata.public_key,
            one_time_prekey: otpk_bundle
                .map(|b| (b.metadata.id, b.metadata.public_key.as_slice())),
            signed_prekey_ciphertext: &init.signed_prekey_ciphertext,
            identity_ciphertext: &init.identity_ciphertext,
            one_time_prekey_ciphertext: init.one_time_prekey_ciphertext.as_deref(),
            ratchet_public_key: &init.ratchet_public_key,
        });

        // Initiator authentication.
        let signature = Signature::from_bytes(init.signature.clone())
            .map_err(|_| CryptoError::HandshakeIdentityVerificationFailed)?;
        verify_handshake_transcript(&peer_identity, &transcript, &signature)?;

        // Key agreement.
        let ss_spk = kem_decapsulate(
            spk_bundle.secret_key(),
            &KemCiphertext::from_bytes(init.signed_prekey_ciphertext.clone())?,
        )?;
        let ss_ik = kem_decapsulate(
            our_identity.kem_secret_key(),
            &KemCiphertext::from_bytes(init.identity_ciphertext.clone())?,
        )?;
        let ss_otpk = match (otpk_bundle, &init.one_time_prekey_ciphertext) {
            (Some(b), Some(ct)) => Some(kem_decapsulate(
                b.secret_key(),
                &KemCiphertext::from_bytes(ct.clone())?,
            )?),
            _ => None,
        };
        let mut secrets: Vec<&[u8]> = vec![ss_spk.as_bytes(), ss_ik.as_bytes()];
        if let Some(ss) = &ss_otpk {
            secrets.push(ss.as_bytes());
        }
        let (root_key, chain_key, confirm_key) = derive_keys(&secrets, &transcript)?;

        hmac_sha256_verify(&confirm_key, &confirmation_message(&transcript), &init.key_confirmation)
            .map_err(|_| CryptoError::HandshakeTranscriptMismatch)?;

        // Everything checked out: burn the one-time prekey.
        if let Some(id) = init.one_time_prekey_id {
            store.mark_one_time_key_used(id)?;
        }

        Ok(HandshakeResult {
            root_key,
            chain_key,
            transcript_hash: transcript,
            peer_identity,
            role: HandshakeRole::Responder {
                their_ratchet_public_key: their_ratchet_pk,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prekeys::SignedPrekeyBundle;

    fn responder() -> (IdentityKeyPair, PrekeyStore, PrekeyBundle) {
        let bob = IdentityKeyPair::generate().unwrap();
        let spk = SignedPrekeyBundle::new(1, kem_generate_keypair().unwrap(), &bob).unwrap();
        let mut store = PrekeyStore::with_signed_prekey(spk);
        let otpks = store.generate_one_time_keys(2).unwrap();
        let bundle =
            PrekeyBundle::new(&bob, store.get_signed_prekey().unwrap(), Some(&otpks[0])).unwrap();
        (bob, store, bundle)
    }

    #[test]
    fn test_both_sides_derive_same_keys() {
        let alice = IdentityKeyPair::generate().unwrap();
        let (bob, mut store, bundle) = responder();
        let (init, a) = X3DH::initiate(&alice, &bundle).unwrap();
        let b = X3DH::accept(&init, &bob, &mut store).unwrap();
        assert_eq!(a.root_key.as_bytes(), b.root_key.as_bytes());
        assert_eq!(a.chain_key.as_bytes(), b.chain_key.as_bytes());
        assert_eq!(a.transcript_hash, b.transcript_hash);
        assert_eq!(a.peer_identity, bob.identity_key());
        assert_eq!(b.peer_identity, alice.identity_key());
        assert_eq!(store.one_time_keys_available(), 1);
    }

    #[test]
    fn test_handshake_without_one_time_prekey() {
        let alice = IdentityKeyPair::generate().unwrap();
        let (bob, mut store, mut bundle) = responder();
        bundle.one_time_prekey = None;
        let (init, a) = X3DH::initiate(&alice, &bundle).unwrap();
        let b = X3DH::accept(&init, &bob, &mut store).unwrap();
        assert_eq!(a.root_key.as_bytes(), b.root_key.as_bytes());
        assert_eq!(store.one_time_keys_available(), 2);
    }

    #[test]
    fn test_replayed_init_rejected_after_otpk_consumed() {
        let alice = IdentityKeyPair::generate().unwrap();
        let (bob, mut store, bundle) = responder();
        let (init, _) = X3DH::initiate(&alice, &bundle).unwrap();
        X3DH::accept(&init, &bob, &mut store).unwrap();
        assert!(X3DH::accept(&init, &bob, &mut store).is_err());
    }

    #[test]
    fn test_failed_accept_keeps_otpk() {
        let alice = IdentityKeyPair::generate().unwrap();
        let (bob, mut store, bundle) = responder();
        let (mut init, _) = X3DH::initiate(&alice, &bundle).unwrap();
        init.key_confirmation[0] ^= 1;
        assert!(X3DH::accept(&init, &bob, &mut store).is_err());
        assert_eq!(store.one_time_keys_available(), 2);
    }
}
