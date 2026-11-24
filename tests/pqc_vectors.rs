//! Known-answer and consistency vectors.
//!
//! Symmetric primitives are checked against published test vectors.
//! ML-KEM / ML-DSA are checked for FIPS 203/204 sizes, seed determinism and
//! correctness properties; the official NIST KATs for those algorithms are
//! exercised by the upstream RustCrypto `ml-kem` / `ml-dsa` test suites.
use crypto_core::constants::*;
use crypto_core::*;

fn unhex(s: &str) -> Vec<u8> {
    hex_decode(s).unwrap()
}

#[test]
fn hkdf_sha256_rfc5869_case1() {
    let okm = hkdf_sha256(
        Some(&unhex("000102030405060708090a0b0c")),
        &unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
        &unhex("f0f1f2f3f4f5f6f7f8f9"),
        42,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&okm),
        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
    );
}

#[test]
fn hkdf_sha256_rfc5869_case3_empty_salt_and_info() {
    let okm = hkdf_sha256(
        None,
        &unhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
        b"",
        42,
    )
    .unwrap();
    assert_eq!(
        hex_encode(&okm),
        "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8"
    );
}

#[test]
fn hmac_sha256_rfc4231_case1() {
    let tag = hmac_sha256(&[0x0b; 20], b"Hi There");
    assert_eq!(
        hex_encode(&tag),
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    );
}

#[test]
fn aes_256_gcm_nist_test_case_14() {
    // GCM spec (McGrew & Viega) test case 14: K = 0^256, IV = 0^96, P = 0^128
    let ct = encrypt(&[0u8; 16], &[0u8; 32], &[0u8; 12], None).unwrap();
    assert_eq!(
        hex_encode(&ct),
        "cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"
    );
    assert_eq!(decrypt(&ct, &[0u8; 32], &[0u8; 12], None).unwrap(), vec![0u8; 16]);
}

#[test]
fn ml_kem_768_sizes() {
    let (pk, sk) = pqc_generate_kem_keypair().unwrap();
    assert_eq!(pk.as_bytes().len(), 1184);
    assert_eq!(sk.as_bytes().len(), 64);
    let (ct, ss) = pqc_kem_encapsulate(&pk).unwrap();
    assert_eq!(ct.as_bytes().len(), 1088);
    assert_eq!(ss.as_bytes().len(), 32);
    assert_eq!(KEM_PUBLIC_KEY_SIZE, 1184);
    assert_eq!(KEM_CIPHERTEXT_SIZE, 1088);
}

#[test]
fn ml_kem_768_seed_is_deterministic() {
    let seed = (0u8..64).collect::<Vec<_>>();
    let sk1 = KemSecretKey::from_bytes(seed.clone()).unwrap();
    let sk2 = KemSecretKey::from_bytes(seed).unwrap();
    assert_eq!(sk1.public_key().unwrap(), sk2.public_key().unwrap());

    // A ciphertext made for the derived public key decapsulates with either copy.
    let (ct, ss) = pqc_kem_encapsulate(&sk1.public_key().unwrap()).unwrap();
    assert_eq!(pqc_kem_decapsulate(&sk2, &ct).unwrap().as_bytes(), ss.as_bytes());
}

#[test]
fn ml_kem_768_encapsulation_is_randomized() {
    let (pk, _) = pqc_generate_kem_keypair().unwrap();
    let (ct1, ss1) = pqc_kem_encapsulate(&pk).unwrap();
    let (ct2, ss2) = pqc_kem_encapsulate(&pk).unwrap();
    assert_ne!(ct1, ct2);
    assert_ne!(ss1.as_bytes(), ss2.as_bytes());
}

#[test]
fn ml_kem_768_rejects_malformed_public_key() {
    // Coefficients must be < q = 3329; 0xFF bytes encode out-of-range values.
    assert!(KemPublicKey::from_bytes(vec![0xFF; 1184]).is_err());
}

#[test]
fn ml_dsa_65_sizes_and_determinism() {
    let seed = vec![7u8; 32];
    let sk = SigSecretKey::from_bytes(seed.clone()).unwrap();
    let pk = sk.public_key().unwrap();
    assert_eq!(pk.as_bytes().len(), 1952);
    assert_eq!(SigSecretKey::from_bytes(seed).unwrap().public_key().unwrap(), pk);

    let s1 = pqc_sign(b"message", &sk).unwrap();
    let s2 = pqc_sign(b"message", &sk).unwrap();
    assert_eq!(s1.as_bytes().len(), 3309);
    assert_eq!(s1, s2, "deterministic ML-DSA signing");
    pqc_verify(b"message", &s1, &pk).unwrap();
}

#[test]
fn ml_dsa_65_context_strings_are_bound() {
    let (pk, sk) = pqc_generate_sig_keypair().unwrap();
    let sig = pqc_sign_with_context(b"m", b"ctx-1", &sk).unwrap();
    pqc_verify_with_context(b"m", b"ctx-1", &sig, &pk).unwrap();
    assert!(pqc_verify_with_context(b"m", b"ctx-2", &sig, &pk).is_err());
    // FIPS 204 limits context strings to 255 bytes.
    assert!(pqc_sign_with_context(b"m", &[0u8; 256], &sk).is_err());
}
