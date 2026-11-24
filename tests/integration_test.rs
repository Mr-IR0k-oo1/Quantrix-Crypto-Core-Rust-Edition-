//! Integration tests for crypto-core: the full protocol flow through the public API.
mod common;

use common::responder;
use crypto_core::*;

#[test]
fn test_full_protocol_flow() {
    // Bob publishes a prekey bundle (identity + signed prekey + one-time prekey).
    let alice_identity = IdentityKeyPair::generate().expect("Alice identity generation failed");
    let mut bob = responder(true);

    // Alice verifies the bundle and starts a session.
    let (handshake_init, alice_hs) =
        X3DH::initiate(&alice_identity, &bob.bundle).expect("Handshake initiation failed");
    let mut alice = Session::from_handshake(alice_hs, SessionLimits::default());
    let first = alice.encrypt(b"Hello from Alice!").expect("Encryption failed");

    // Bob receives the handshake and first message (e.g. in one envelope).
    let bob_hs = X3DH::accept(&handshake_init, &bob.identity, &mut bob.store)
        .expect("Handshake acceptance failed");
    let mut bob_session = Session::from_handshake(bob_hs, SessionLimits::default());
    assert_eq!(bob_session.peer_identity(), &alice_identity.identity_key());
    assert_eq!(bob_session.decrypt(&first).unwrap(), b"Hello from Alice!");

    // And replies.
    let reply = bob_session.encrypt(b"Hello from Bob!").unwrap();
    assert_eq!(alice.decrypt(&reply).unwrap(), b"Hello from Bob!");
}

#[test]
fn test_forward_secrecy_distinct_ciphertexts() {
    let (_, _, mut alice, _bob) = common::established();
    let enc1 = alice.encrypt(b"Same message").unwrap();
    let enc2 = alice.encrypt(b"Same message").unwrap();
    assert_ne!(enc1.ciphertext, enc2.ciphertext);
    assert_ne!(enc1.header.message_number, enc2.header.message_number);
}

#[test]
fn test_replay_detection() {
    let (_, _, mut alice, mut bob) = common::established();
    let encrypted = alice.encrypt(b"Test message").unwrap();
    assert_eq!(bob.decrypt(&encrypted).unwrap(), b"Test message");
    assert!(bob.decrypt(&encrypted).is_err());
}

#[test]
fn test_out_of_order_messages() {
    let (_, _, mut alice, mut bob) = common::established();
    let enc1 = alice.encrypt(b"First").unwrap();
    let enc2 = alice.encrypt(b"Second").unwrap();
    let enc3 = alice.encrypt(b"Third").unwrap();
    assert_eq!(bob.decrypt(&enc3).unwrap(), b"Third");
    assert_eq!(bob.decrypt(&enc1).unwrap(), b"First");
    assert_eq!(bob.decrypt(&enc2).unwrap(), b"Second");
}

#[test]
fn test_prekey_management() {
    let mut store = PrekeyStore::new();
    let otpks = store.generate_one_time_keys(10).expect("OTPK generation failed");
    assert_eq!(otpks.len(), 10);
    assert_eq!(store.one_time_keys_available(), 10);

    store.mark_one_time_key_used(otpks[0].id).expect("Mark used failed");
    assert_eq!(store.one_time_keys_available(), 9);
    assert!(store.mark_one_time_key_used(otpks[0].id).is_err());
    assert!(store.needs_otpk_rotation());
}

#[test]
fn test_session_limits() {
    let limits = SessionLimits::default();
    assert!(limits.validate_message_size(100));
    assert!(!limits.validate_message_size(0));
    assert!(!limits.validate_message_size(limits.max_message_size + 1));
}

#[test]
fn test_identity_key_operations() {
    let keypair = IdentityKeyPair::generate().expect("Keypair generation failed");
    let signature = keypair.sign(b"Important document").expect("Signing failed");
    let identity = IdentityKey::from_bytes(keypair.export_public_key()).unwrap();
    identity.verify(b"Important document", &signature).unwrap();
    assert!(identity.verify(b"Different document", &signature).is_err());
}

#[test]
fn test_protocol_message_serialization() {
    let msg = ProtocolMessage {
        version: version(),
        message_type: 0,
        generation: 5,
        message_number: 42,
        kem_ciphertext: Some(vec![0xFF; 1088]),
        ephemeral_public_key: Some(vec![0xAA; 1184]),
        ciphertext: vec![0xBB; 100],
        nonce: vec![0xCC; 12],
    };
    let deserialized = ProtocolMessage::deserialize(&msg.serialize().unwrap()).unwrap();
    assert_eq!(msg.generation, deserialized.generation);
    assert_eq!(msg.message_number, deserialized.message_number);
    assert!(is_compatible(deserialized.version));
}

#[test]
fn test_encrypted_message_wire_roundtrip() {
    let (_, _, mut alice, mut bob) = common::established();
    let wire = alice.encrypt(b"over the wire").unwrap().to_bytes().unwrap();
    let msg = EncryptedMessage::from_bytes(&wire).unwrap();
    assert_eq!(bob.decrypt(&msg).unwrap(), b"over the wire");
}

#[test]
fn test_storage_operations() {
    let mut store = MemoryKeyStore::new();
    store.store_secret("test_key", vec![0x42; 32]).expect("Store failed");
    assert_eq!(store.get_secret("test_key").unwrap(), vec![0x42; 32]);
    assert!(store.contains("test_key"));
    store.delete_secret("test_key").unwrap();
    assert!(!store.contains("test_key"));

    let (_, _, alice, _bob) = common::established();
    store.store_ratchet_state("alice", alice.ratchet_state()).unwrap();
    assert!(store.get_ratchet_state("alice").is_ok());
    store.clear().unwrap();
    assert!(store.get_ratchet_state("alice").is_err());
}

#[test]
fn test_encoding_helpers() {
    let data = b"Hello, World!";
    assert_eq!(base64_decode(&base64_encode(data).unwrap()).unwrap(), data);
    assert_eq!(hex_decode(&hex_encode(data)).unwrap(), data);
}
