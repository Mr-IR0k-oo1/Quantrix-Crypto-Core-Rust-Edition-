//! Replay, tampering and forgery: rejected, and never able to break the session.
mod common;

use common::{established, established_with};
use crypto_core::*;

#[test]
fn replayed_message_is_rejected() {
    let (_, _, mut alice, mut bob) = established();
    let m = alice.encrypt(b"once").unwrap();
    assert_eq!(bob.decrypt(&m).unwrap(), b"once");
    assert!(bob.decrypt(&m).is_err());
}

#[test]
fn replay_of_skipped_message_is_rejected_after_use() {
    let (_, _, mut alice, mut bob) = established();
    let m0 = alice.encrypt(b"0").unwrap();
    let m1 = alice.encrypt(b"1").unwrap();
    bob.decrypt(&m1).unwrap();
    bob.decrypt(&m0).unwrap();
    assert!(bob.decrypt(&m0).is_err());
    assert!(bob.decrypt(&m1).is_err());
}

#[test]
fn replay_from_an_old_chain_is_rejected() {
    let (_, _, mut alice, mut bob) = established();
    let old = alice.encrypt(b"old").unwrap();
    bob.decrypt(&old).unwrap();
    let r = bob.encrypt(b"r").unwrap();
    alice.decrypt(&r).unwrap();
    let new = alice.encrypt(b"new").unwrap();
    bob.decrypt(&new).unwrap();
    assert!(bob.decrypt(&old).is_err());
    // Session still healthy.
    let m = alice.encrypt(b"still ok").unwrap();
    assert_eq!(bob.decrypt(&m).unwrap(), b"still ok");
}

#[test]
fn forged_next_message_does_not_desync_session() {
    // Regression: state used to advance before the AEAD tag was checked,
    // so one forged packet made the real message fail forever.
    let (_, _, mut alice, mut bob) = established();
    let real = alice.encrypt(b"real").unwrap();
    let mut forged = real.clone();
    forged.ciphertext = vec![0u8; real.ciphertext.len()];
    assert!(bob.decrypt(&forged).is_err());
    assert_eq!(bob.decrypt(&real).unwrap(), b"real");
}

#[test]
fn forged_far_future_message_does_not_desync_session() {
    let (_, _, mut alice, mut bob) = established();
    let real = alice.encrypt(b"real").unwrap();
    let mut forged = real.clone();
    forged.header.message_number = 900;
    assert!(bob.decrypt(&forged).is_err());
    assert_eq!(bob.skipped_keys_size(), 0);
    assert_eq!(bob.decrypt(&real).unwrap(), b"real");
}

#[test]
fn forged_new_chain_does_not_desync_session() {
    let (_, _, mut alice, mut bob) = established();
    let first = alice.encrypt(b"first").unwrap();
    bob.decrypt(&first).unwrap();
    let r = bob.encrypt(b"r").unwrap();
    alice.decrypt(&r).unwrap();
    let real = alice.encrypt(b"real").unwrap();

    let (fake_pk, _) = pqc_generate_kem_keypair().unwrap();
    let mut forged = real.clone();
    forged.header.ratchet_public_key = fake_pk.to_bytes();
    assert!(bob.decrypt(&forged).is_err());
    assert_eq!(bob.decrypt(&real).unwrap(), b"real");
}

#[test]
fn every_header_field_is_authenticated() {
    let (_, _, mut alice, mut bob) = established();
    let a0 = alice.encrypt(b"a0").unwrap();
    bob.decrypt(&a0).unwrap();
    let r = bob.encrypt(b"r").unwrap();
    alice.decrypt(&r).unwrap();
    let real = alice.encrypt(b"real").unwrap();
    assert!(real.header.kem_ciphertext.is_some());

    let mut t = real.clone();
    t.header.previous_chain_length += 1;
    assert!(bob.decrypt(&t).is_err());

    let mut t = real.clone();
    t.header.message_number += 1;
    assert!(bob.decrypt(&t).is_err());

    let mut t = real.clone();
    t.header.kem_ciphertext.as_mut().unwrap()[0] ^= 1;
    assert!(bob.decrypt(&t).is_err());

    let mut t = real.clone();
    t.ciphertext[0] ^= 1;
    assert!(bob.decrypt(&t).is_err());

    assert_eq!(bob.decrypt(&real).unwrap(), b"real");
}

#[test]
fn malformed_header_sizes_are_rejected() {
    let (_, _, mut alice, mut bob) = established();
    let real = alice.encrypt(b"real").unwrap();
    let mut t = real.clone();
    t.header.ratchet_public_key.truncate(10);
    assert!(matches!(bob.decrypt(&t), Err(CryptoError::InvalidMessageHeader)));
    let mut t = real.clone();
    t.header.kem_ciphertext = Some(vec![0; 3]);
    assert!(matches!(bob.decrypt(&t), Err(CryptoError::InvalidMessageHeader)));
    assert_eq!(bob.decrypt(&real).unwrap(), b"real");
}

#[test]
fn message_from_another_session_is_rejected() {
    let (_, _, mut alice, _bob) = established();
    let (_, _, _alice2, mut bob2) = established();
    let m = alice.encrypt(b"wrong session").unwrap();
    assert!(bob2.decrypt(&m).is_err());
}

#[test]
fn skip_limit_is_enforced() {
    let limits = SessionLimits {
        max_skip_per_chain: 10,
        ..SessionLimits::default()
    };
    let (_, _, mut alice, mut bob) = established_with(limits);
    let msgs: Vec<_> = (0..12u8).map(|i| alice.encrypt(&[i]).unwrap()).collect();
    assert!(matches!(
        bob.decrypt(&msgs[11]),
        Err(CryptoError::MessageTooFarInFuture { .. })
    ));
    assert_eq!(bob.decrypt(&msgs[10]).unwrap(), vec![10]);
    assert_eq!(bob.decrypt(&msgs[11]).unwrap(), vec![11]);
}

#[test]
fn skipped_key_cache_is_bounded() {
    let limits = SessionLimits {
        max_skipped_keys: 5,
        max_skip_per_chain: 100,
        ..SessionLimits::default()
    };
    let (_, _, mut alice, mut bob) = established_with(limits);
    let msgs: Vec<_> = (0..21u8).map(|i| alice.encrypt(&[i]).unwrap()).collect();
    bob.decrypt(&msgs[20]).unwrap();
    assert_eq!(bob.skipped_keys_size(), 5);
    // Oldest skipped keys were evicted; the newest are still decryptable.
    assert!(bob.decrypt(&msgs[0]).is_err());
    assert_eq!(bob.decrypt(&msgs[19]).unwrap(), vec![19]);
}

#[test]
fn oversized_ciphertext_is_rejected_cheaply() {
    let (_, _, mut alice, mut bob) = established_with(SessionLimits::strict());
    let mut m = alice.encrypt(b"x").unwrap();
    m.ciphertext = vec![0u8; SessionLimits::strict().max_message_size + 17];
    assert!(matches!(bob.decrypt(&m), Err(CryptoError::MessageSizeExceeded { .. })));
}
