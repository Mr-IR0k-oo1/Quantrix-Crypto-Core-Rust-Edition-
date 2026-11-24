//! Forward secrecy and post-compromise security, modelled by an attacker who
//! steals a snapshot of one party's serialized session state.
mod common;

use common::established;
use crypto_core::*;

fn steal(s: &Session) -> Session {
    Session::from_bytes(&s.to_bytes().unwrap(), SessionLimits::default()).unwrap()
}

#[test]
fn forward_secrecy_past_messages_unreadable_after_compromise() {
    let (_, _, mut alice, mut bob) = established();
    let past = alice.encrypt(b"past secret").unwrap();
    assert_eq!(bob.decrypt(&past).unwrap(), b"past secret");

    // Attacker steals Bob's state *after* he processed the message.
    let mut stolen_bob = steal(&bob);
    assert!(stolen_bob.decrypt(&past).is_err(), "used message keys must be deleted");
}

#[test]
fn forward_secrecy_across_ratchet_steps() {
    let (_, _, mut alice, mut bob) = established();
    let mut history = Vec::new();
    for i in 0..5u8 {
        let m = alice.encrypt(&[i]).unwrap();
        bob.decrypt(&m).unwrap();
        history.push(m);
        let r = bob.encrypt(&[i]).unwrap();
        alice.decrypt(&r).unwrap();
    }
    let mut stolen_bob = steal(&bob);
    for m in &history {
        assert!(stolen_bob.decrypt(m).is_err());
    }
}

#[test]
fn compromised_state_reads_current_chain_only() {
    // Honest characterization: a stolen state can read the rest of the
    // sender's *current* chain until the next KEM ratchet step.
    let (_, _, mut alice, mut bob) = established();
    let m0 = alice.encrypt(b"m0").unwrap();
    bob.decrypt(&m0).unwrap();
    let mut stolen_bob = steal(&bob);
    let m1 = alice.encrypt(b"m1").unwrap();
    assert_eq!(stolen_bob.decrypt(&m1).unwrap(), b"m1");
}

#[test]
fn post_compromise_security_heals_after_one_round_trip() {
    let (_, _, mut alice, mut bob) = established();
    let m = alice.encrypt(b"hello").unwrap();
    bob.decrypt(&m).unwrap();
    let r = bob.encrypt(b"hi").unwrap();
    alice.decrypt(&r).unwrap();

    // Attacker steals Alice's complete state.
    let mut stolen_alice = steal(&alice);

    // Alice sends on a fresh chain (new ratchet keypair the attacker never saw)...
    let a = alice.encrypt(b"after compromise").unwrap();
    bob.decrypt(&a).unwrap();
    // ...and Bob answers by encapsulating to that new key.
    let b = bob.encrypt(b"healed").unwrap();

    assert_eq!(alice.decrypt(&b).unwrap(), b"healed");
    assert!(
        stolen_alice.decrypt(&b).is_err(),
        "stolen state must not follow the conversation after a KEM ratchet round trip"
    );
}

#[test]
fn attacker_cannot_impersonate_with_stolen_state_after_healing() {
    let (_, _, mut alice, mut bob) = established();
    let m = alice.encrypt(b"x").unwrap();
    bob.decrypt(&m).unwrap();
    let mut stolen_bob = steal(&bob);

    // Real conversation advances two ratchet steps.
    let r = bob.encrypt(b"r1").unwrap();
    alice.decrypt(&r).unwrap();
    let a = alice.encrypt(b"a1").unwrap();
    bob.decrypt(&a).unwrap();

    // The attacker's forked Bob produces a message from an abandoned branch.
    let forged = stolen_bob.encrypt(b"forged from stale state").unwrap();
    assert!(alice.decrypt(&forged).is_err());
}

#[test]
fn identity_compromise_does_not_reveal_existing_sessions() {
    // Leaking Bob's long-term identity secrets after the handshake does not
    // let an attacker decrypt traffic: session keys depend on ephemeral
    // prekey/ratchet secrets that were never part of the identity.
    let (_, bob_identity, mut alice, _bob) = established();
    let m = alice.encrypt(b"private").unwrap();
    let leaked = IdentityKeyPair::from_secret_bytes(
        bob_identity.export_secret_key().to_vec(),
        bob_identity.export_kem_secret_key().to_vec(),
    )
    .unwrap();
    // The attacker can only build *new* sessions with the leaked identity,
    // which do not share keys with the existing one.
    let mut attacker_store = PrekeyStore::with_signed_prekey(
        SignedPrekeyBundle::new(9, pqc_generate_kem_keypair().unwrap(), &leaked).unwrap(),
    );
    let bundle = PrekeyBundle::new(&leaked, attacker_store.get_signed_prekey().unwrap(), None).unwrap();
    let eve = IdentityKeyPair::generate().unwrap();
    let (init, _) = X3DH::initiate(&eve, &bundle).unwrap();
    let hs = X3DH::accept(&init, &leaked, &mut attacker_store).unwrap();
    let mut attacker_session = Session::from_handshake(hs, SessionLimits::default());
    assert!(attacker_session.decrypt(&m).is_err());
}
