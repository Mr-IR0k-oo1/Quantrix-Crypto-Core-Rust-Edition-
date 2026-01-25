/// Integration tests for crypto-core
///
/// Tests the full protocol flow from handshake through encryption/decryption

use crypto_core::*;

#[test]
fn test_full_protocol_flow() {
    // Generate identity keys for Alice and Bob
    let alice_identity = IdentityKeyPair::generate()
        .expect("Alice identity generation failed");
    let bob_identity = IdentityKeyPair::generate()
        .expect("Bob identity generation failed");

    // Bob publishes prekey bundle
    let (bob_spk_pk, bob_spk_sk) = pqc_generate_kem_keypair()
        .expect("Bob SPK generation failed");
    let bob_signed_prekey = SignedPrekey::new(
        1,
        &(bob_spk_pk.clone(), bob_spk_sk),
        &bob_identity,
    ).expect("Bob signed prekey creation failed");

    // Alice initiates handshake
    let prekey_bundle = PrekeyBundle {
        identity_key: bob_identity.public_key().to_bytes(),
        signed_prekey: bob_signed_prekey.public_key.clone(),
        signed_prekey_signature: bob_signed_prekey.identity_signature.clone(),
        one_time_prekey: None,
    };

    let (handshake_init, shared_secret) = X3DH::initiate(&prekey_bundle)
        .expect("Handshake initiation failed");

    assert!(!handshake_init.dh1_ciphertext.is_empty());
    assert_eq!(shared_secret.len(), 32);

    // Initialize session with shared secret
    let ratchet_state = RatchetState {
        root_key: shared_secret.clone(),
        our_public_key: handshake_init.ephemeral_public_key.clone(),
        their_public_key: Some(bob_identity.public_key().to_bytes()),
        send_chain_key: Some(
            primitives::kdf::derive_key_with_label(&shared_secret, b"SEND_CHAIN")
                .expect("Chain key derivation failed")
        ),
        recv_chain_key: None,
        generation: 0,
        send_message_num: 0,
        recv_message_num: 0,
    };

    let mut alice_session = Session::with_defaults(ratchet_state);

    // Alice sends a message
    let plaintext = b"Hello from Alice!";
    let encrypted = alice_session.encrypt(plaintext)
        .expect("Encryption failed");

    assert!(!encrypted.ciphertext.is_empty());
    assert_eq!(encrypted.generation, 0);
    assert_eq!(encrypted.message_number, 0);

    // Bob would decrypt using his session (in this test, we just verify structure)
    assert_eq!(encrypted.nonce.len(), 12);
}

#[test]
fn test_forward_secrecy() {
    // Create a session
    let shared_secret = vec![0x42u8; 32];
    let chain_key = primitives::kdf::derive_key_with_label(&shared_secret, b"CHAIN")
        .expect("Chain key derivation failed");

    let ratchet_state = RatchetState {
        root_key: shared_secret,
        our_public_key: vec![0x43u8; 1184],
        their_public_key: None,
        send_chain_key: Some(chain_key),
        recv_chain_key: None,
        generation: 0,
        send_message_num: 0,
        recv_message_num: 0,
    };

    let mut session = Session::with_defaults(ratchet_state);

    // Encrypt two messages
    let msg1 = b"First message";
    let msg2 = b"Second message";

    let enc1 = session.encrypt(msg1).expect("Encryption 1 failed");
    let enc2 = session.encrypt(msg2).expect("Encryption 2 failed");

    // Ciphertexts should be different (different keys)
    assert_ne!(enc1.ciphertext, enc2.ciphertext);

    // Even if we modify enc1's ciphertext, the key is different for msg2
    assert_ne!(enc1.nonce, enc2.nonce);
}

#[test]
fn test_replay_detection() {
    let shared_secret = vec![0x42u8; 32];
    let chain_key = primitives::kdf::derive_key_with_label(&shared_secret, b"CHAIN")
        .expect("Chain key derivation failed");

    let ratchet_state = RatchetState {
        root_key: shared_secret,
        our_public_key: vec![0x43u8; 1184],
        their_public_key: None,
        send_chain_key: Some(chain_key.clone()),
        recv_chain_key: Some(chain_key),
        generation: 0,
        send_message_num: 0,
        recv_message_num: 0,
    };

    let mut session = Session::with_defaults(ratchet_state);

    // Encrypt and decrypt a message
    let plaintext = b"Test message";
    let encrypted = session.encrypt(plaintext).expect("Encryption failed");

    // Try to decrypt twice (replay)
    let decrypted1 = session.decrypt(&encrypted).expect("First decryption failed");
    assert_eq!(plaintext, &decrypted1[..]);

    // Second decryption should fail (replay)
    let result = session.decrypt(&encrypted);
    assert!(result.is_err());
}

#[test]
fn test_out_of_order_messages() {
    let shared_secret = vec![0x42u8; 32];
    let chain_key = primitives::kdf::derive_key_with_label(&shared_secret, b"CHAIN")
        .expect("Chain key derivation failed");

    let ratchet_state = RatchetState {
        root_key: shared_secret,
        our_public_key: vec![0x43u8; 1184],
        their_public_key: None,
        send_chain_key: Some(chain_key.clone()),
        recv_chain_key: Some(chain_key),
        generation: 0,
        send_message_num: 0,
        recv_message_num: 0,
    };

    let mut sender = Session::with_defaults(ratchet_state.clone());
    let mut receiver = Session::with_defaults(ratchet_state);

    // Send 3 messages
    let msg1 = b"First";
    let msg2 = b"Second";
    let msg3 = b"Third";

    let enc1 = sender.encrypt(msg1).expect("Encryption 1 failed");
    let enc2 = sender.encrypt(msg2).expect("Encryption 2 failed");
    let enc3 = sender.encrypt(msg3).expect("Encryption 3 failed");

    // Receive out of order: 3, 1, 2
    let dec3 = receiver.decrypt(&enc3).expect("Decryption 3 failed");
    assert_eq!(msg3, &dec3[..]);

    let dec1 = receiver.decrypt(&enc1).expect("Decryption 1 failed");
    assert_eq!(msg1, &dec1[..]);

    let dec2 = receiver.decrypt(&enc2).expect("Decryption 2 failed");
    assert_eq!(msg2, &dec2[..]);
}

#[test]
fn test_prekey_management() {
    let mut store = PrekeyStore::new();

    // Generate OTPKs
    let otpks = store.generate_one_time_keys(10)
        .expect("OTPK generation failed");

    assert_eq!(otpks.len(), 10);
    assert_eq!(store.one_time_keys_available(), 10);

    // Use an OTPK
    store.mark_one_time_key_used(otpks[0].id)
        .expect("Mark used failed");

    assert_eq!(store.one_time_keys_available(), 9);

    // Check rotation threshold
    let needs_rotation = store.needs_otpk_rotation();
    assert!(needs_rotation); // Only 9 left
}

#[test]
fn test_session_limits() {
    let limits = SessionLimits::default();

    // Valid message
    assert!(limits.validate_message_size(100));

    // Zero-size message
    assert!(!limits.validate_message_size(0));

    // Too large
    assert!(!limits.validate_message_size(limits.max_message_size + 1));
}

#[test]
fn test_identity_key_operations() {
    let keypair = IdentityKeyPair::generate()
        .expect("Keypair generation failed");

    let message = b"Important document";
    let signature = keypair.sign(message)
        .expect("Signing failed");

    let identity = IdentityKey::from_bytes(keypair.export_public_key())
        .expect("Identity creation failed");

    // Verify signature
    identity.verify(message, &signature)
        .expect("Verification failed");

    // Verify fails on wrong message
    let wrong_message = b"Different document";
    assert!(identity.verify(wrong_message, &signature).is_err());
}

#[test]
fn test_protocol_message_serialization() {
    let msg = ProtocolMessage {
        version: 0x00010000,
        message_type: 0,
        generation: 5,
        message_number: 42,
        kem_ciphertext: Some(vec![0xFF; 1088]),
        ephemeral_public_key: Some(vec![0xAA; 1184]),
        ciphertext: vec![0xBB; 100],
        nonce: vec![0xCC; 12],
    };

    let serialized = msg.serialize()
        .expect("Serialization failed");

    let deserialized = ProtocolMessage::deserialize(&serialized)
        .expect("Deserialization failed");

    assert_eq!(msg.generation, deserialized.generation);
    assert_eq!(msg.message_number, deserialized.message_number);
}

#[test]
fn test_storage_operations() {
    let mut store = MemoryKeyStore::new();

    // Store and retrieve secret
    let secret = vec![0x42; 32];
    store.store_secret("test_key", secret.clone())
        .expect("Store failed");

    let retrieved = store.get_secret("test_key")
        .expect("Get failed");

    assert_eq!(secret, retrieved);

    // Store and retrieve ratchet state
    let ratchet_state = RatchetState {
        root_key: vec![0x42; 32],
        our_public_key: vec![0x43; 1184],
        their_public_key: None,
        send_chain_key: Some(vec![0x44; 32]),
        recv_chain_key: Some(vec![0x45; 32]),
        generation: 5,
        send_message_num: 10,
        recv_message_num: 8,
    };

    store.store_ratchet_state("session1", &ratchet_state)
        .expect("Store ratchet failed");

    let retrieved_state = store.get_ratchet_state("session1")
        .expect("Get ratchet failed");

    assert_eq!(ratchet_state.generation, retrieved_state.generation);
}
