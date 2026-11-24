//! Double Ratchet behaviour through the Session API.
mod common;

use common::established;
use crypto_core::*;

#[test]
fn ping_pong_many_rounds() {
    let (_, _, mut alice, mut bob) = established();
    for i in 0..20u32 {
        let m = alice.encrypt(format!("a{i}").as_bytes()).unwrap();
        assert_eq!(bob.decrypt(&m).unwrap(), format!("a{i}").as_bytes());
        let m = bob.encrypt(format!("b{i}").as_bytes()).unwrap();
        assert_eq!(alice.decrypt(&m).unwrap(), format!("b{i}").as_bytes());
    }
}

#[test]
fn long_one_way_run_beyond_64_messages() {
    // Regression: the old 64-bit replay window rejected message 64 as a replay.
    let (_, _, mut alice, mut bob) = established();
    for i in 0..300u32 {
        let m = alice.encrypt(&i.to_be_bytes()).unwrap();
        assert_eq!(bob.decrypt(&m).unwrap(), i.to_be_bytes());
    }
}

#[test]
fn ratchet_key_changes_each_turn() {
    let (_, _, mut alice, mut bob) = established();
    let a1 = alice.encrypt(b"1").unwrap();
    bob.decrypt(&a1).unwrap();
    let b1 = bob.encrypt(b"2").unwrap();
    alice.decrypt(&b1).unwrap();
    let a2 = alice.encrypt(b"3").unwrap();

    assert!(a1.header.kem_ciphertext.is_none(), "initiator's first chain comes from the handshake");
    assert!(b1.header.kem_ciphertext.is_some());
    assert!(a2.header.kem_ciphertext.is_some());
    assert_ne!(a1.header.ratchet_public_key, a2.header.ratchet_public_key);
    assert_ne!(a1.header.ratchet_public_key, b1.header.ratchet_public_key);
    assert_eq!(a2.header.previous_chain_length, 1);
}

#[test]
fn messages_in_same_chain_reuse_ratchet_key_but_not_message_keys() {
    let (_, _, mut alice, _bob) = established();
    let m1 = alice.encrypt(b"same").unwrap();
    let m2 = alice.encrypt(b"same").unwrap();
    assert_eq!(m1.header.ratchet_public_key, m2.header.ratchet_public_key);
    assert_eq!(m2.header.message_number, m1.header.message_number + 1);
    assert_ne!(m1.ciphertext, m2.ciphertext);
}

#[test]
fn out_of_order_within_a_chain() {
    let (_, _, mut alice, mut bob) = established();
    let msgs: Vec<_> = (0..5u8).map(|i| alice.encrypt(&[i]).unwrap()).collect();
    for i in [4usize, 0, 2, 1, 3] {
        assert_eq!(bob.decrypt(&msgs[i]).unwrap(), vec![i as u8]);
    }
    assert_eq!(bob.skipped_keys_size(), 0);
}

#[test]
fn out_of_order_across_chains() {
    let (_, _, mut alice, mut bob) = established();
    // Alice chain 1: three messages, only the first arrives now.
    let a: Vec<_> = (0..3u8).map(|i| alice.encrypt(&[i]).unwrap()).collect();
    assert_eq!(bob.decrypt(&a[0]).unwrap(), vec![0]);

    // Bob replies, Alice answers on a new chain.
    let b = bob.encrypt(b"reply").unwrap();
    alice.decrypt(&b).unwrap();
    let a_new = alice.encrypt(b"new chain").unwrap();

    // New-chain message arrives before the delayed old-chain ones.
    assert_eq!(bob.decrypt(&a_new).unwrap(), b"new chain");
    assert_eq!(bob.skipped_keys_size(), 2);
    assert_eq!(bob.decrypt(&a[2]).unwrap(), vec![2]);
    assert_eq!(bob.decrypt(&a[1]).unwrap(), vec![1]);
    assert_eq!(bob.skipped_keys_size(), 0);
}

#[test]
fn both_sides_sending_concurrently() {
    let (_, _, mut alice, mut bob) = established();
    let a0 = alice.encrypt(b"a0").unwrap();
    bob.decrypt(&a0).unwrap();

    // Both send before seeing the other's message.
    let a1 = alice.encrypt(b"a1").unwrap();
    let b1 = bob.encrypt(b"b1").unwrap();
    assert_eq!(bob.decrypt(&a1).unwrap(), b"a1");
    assert_eq!(alice.decrypt(&b1).unwrap(), b"b1");

    let a2 = alice.encrypt(b"a2").unwrap();
    let b2 = bob.encrypt(b"b2").unwrap();
    assert_eq!(bob.decrypt(&a2).unwrap(), b"a2");
    assert_eq!(alice.decrypt(&b2).unwrap(), b"b2");
}

#[test]
fn sessions_persist_mid_conversation() {
    let (_, _, mut alice, mut bob) = established();
    let m = alice.encrypt(b"before save").unwrap();
    bob.decrypt(&m).unwrap();

    let mut alice = Session::from_bytes(&alice.to_bytes().unwrap(), SessionLimits::default()).unwrap();
    let mut bob = Session::from_bytes(&bob.to_bytes().unwrap(), SessionLimits::default()).unwrap();

    let r = bob.encrypt(b"after restore").unwrap();
    assert_eq!(alice.decrypt(&r).unwrap(), b"after restore");
    let m = alice.encrypt(b"and back").unwrap();
    assert_eq!(bob.decrypt(&m).unwrap(), b"and back");
}

#[test]
fn large_message_round_trip() {
    let (_, _, mut alice, mut bob) = established();
    let big = vec![0x5Au8; 512 * 1024];
    let m = alice.encrypt(&big).unwrap();
    assert_eq!(bob.decrypt(&m).unwrap(), big);
}
