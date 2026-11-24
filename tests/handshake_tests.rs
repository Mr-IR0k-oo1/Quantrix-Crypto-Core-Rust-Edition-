//! Handshake (PQ X3DH) behaviour: agreement, authentication, and rejection of forgeries.
mod common;

use common::responder;
use crypto_core::*;

#[test]
fn handshake_establishes_working_sessions_with_otpk() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(true);
    let (init, a) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    assert!(init.one_time_prekey_id.is_some());
    let b = X3DH::accept(&init, &bob.identity, &mut bob.store).unwrap();

    assert_eq!(a.peer_identity, bob.identity.identity_key());
    assert_eq!(b.peer_identity, alice.identity_key());

    let mut alice_s = Session::from_handshake(a, SessionLimits::default());
    let mut bob_s = Session::from_handshake(b, SessionLimits::default());
    let m = alice_s.encrypt(b"first").unwrap();
    assert_eq!(bob_s.decrypt(&m).unwrap(), b"first");
    let r = bob_s.encrypt(b"reply").unwrap();
    assert_eq!(alice_s.decrypt(&r).unwrap(), b"reply");
}

#[test]
fn handshake_works_without_otpk() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(false);
    let (init, a) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    assert!(init.one_time_prekey_id.is_none());
    let b = X3DH::accept(&init, &bob.identity, &mut bob.store).unwrap();
    let mut alice_s = Session::from_handshake(a, SessionLimits::default());
    let mut bob_s = Session::from_handshake(b, SessionLimits::default());
    let m = alice_s.encrypt(b"no otpk").unwrap();
    assert_eq!(bob_s.decrypt(&m).unwrap(), b"no otpk");
}

#[test]
fn bundle_with_forged_signed_prekey_is_rejected() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(true);
    // Attacker swaps in their own prekey but cannot sign it with Bob's identity.
    let (attacker_pk, _) = pqc_generate_kem_keypair().unwrap();
    bob.bundle.signed_prekey = attacker_pk.to_bytes();
    assert!(X3DH::initiate(&alice, &bob.bundle).is_err());
}

#[test]
fn bundle_with_forged_identity_kem_key_is_rejected() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(true);
    let (attacker_pk, _) = pqc_generate_kem_keypair().unwrap();
    bob.bundle.identity_kem_key = attacker_pk.to_bytes();
    assert!(X3DH::initiate(&alice, &bob.bundle).is_err());
}

#[test]
fn bundle_resigned_by_attacker_identity_names_the_attacker() {
    // An attacker can publish a fully valid bundle under *their own* identity;
    // the initiator then sees the attacker's identity, not Bob's.
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = responder(true);
    let mallory = responder(true);
    let (_, result) = X3DH::initiate(&alice, &mallory.bundle).unwrap();
    assert_ne!(result.peer_identity, bob.identity.identity_key());
    assert_eq!(result.peer_identity, mallory.identity.identity_key());
}

#[test]
fn init_for_another_responder_is_rejected() {
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = responder(true);
    let mut carol = responder(true);
    let (init, _) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    assert!(matches!(
        X3DH::accept(&init, &carol.identity, &mut carol.store),
        Err(CryptoError::IdentityKeyMismatch)
    ));
}

#[test]
fn init_with_swapped_initiator_identity_is_rejected() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mallory = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(true);
    let (mut init, _) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    // Claim the message came from Mallory: Alice's signature no longer verifies.
    init.initiator_identity_key = mallory.export_public_key();
    assert!(X3DH::accept(&init, &bob.identity, &mut bob.store).is_err());
}

#[test]
fn tampered_init_fields_are_rejected_and_otpk_survives() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(true);
    let (init, _) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    let before = bob.store.one_time_keys_available();

    let mut t = init.clone();
    t.signed_prekey_ciphertext[0] ^= 1;
    assert!(X3DH::accept(&t, &bob.identity, &mut bob.store).is_err());

    let mut t = init.clone();
    t.identity_ciphertext[5] ^= 1;
    assert!(X3DH::accept(&t, &bob.identity, &mut bob.store).is_err());

    let mut t = init.clone();
    t.ratchet_public_key[0] ^= 1;
    assert!(X3DH::accept(&t, &bob.identity, &mut bob.store).is_err());

    let mut t = init.clone();
    t.signature[0] ^= 1;
    assert!(X3DH::accept(&t, &bob.identity, &mut bob.store).is_err());

    assert_eq!(bob.store.one_time_keys_available(), before);
    // The untouched message still works afterwards.
    X3DH::accept(&init, &bob.identity, &mut bob.store).unwrap();
    assert_eq!(bob.store.one_time_keys_available(), before - 1);
}

#[test]
fn one_time_prekey_cannot_be_reused() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(true);
    let (init, _) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    X3DH::accept(&init, &bob.identity, &mut bob.store).unwrap();
    assert!(X3DH::accept(&init, &bob.identity, &mut bob.store).is_err());
}

#[test]
fn handshake_survives_signed_prekey_rotation() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(false);
    let (init, _) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    let new_spk =
        SignedPrekeyBundle::new(2, pqc_generate_kem_keypair().unwrap(), &bob.identity).unwrap();
    bob.store.rotate_signed_prekey(new_spk).unwrap();
    X3DH::accept(&init, &bob.identity, &mut bob.store).unwrap();
}

#[test]
fn incompatible_version_is_rejected() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(true);
    let (mut init, _) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    init.version = 7 << 16;
    assert!(matches!(
        X3DH::accept(&init, &bob.identity, &mut bob.store),
        Err(CryptoError::ProtocolVersionMismatch)
    ));
}

#[test]
fn handshake_messages_serialize() {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder(true);
    let bundle_json = serde_json::to_vec(&bob.bundle).unwrap();
    let bundle: PrekeyBundle = serde_json::from_slice(&bundle_json).unwrap();
    let (init, _) = X3DH::initiate(&alice, &bundle).unwrap();
    let init_json = serde_json::to_vec(&init).unwrap();
    let init: HandshakeInit = serde_json::from_slice(&init_json).unwrap();
    X3DH::accept(&init, &bob.identity, &mut bob.store).unwrap();
}
