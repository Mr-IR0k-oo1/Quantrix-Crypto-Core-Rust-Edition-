
# Quantrix Crypto Core (Rust Edition) 🛡️

[![Rust](https://img.shields.io/badge/rust-1.87%2B-blue.svg)](https://www.rust-lang.org/)
[![Performance](https://img.shields.io/badge/performance-extreme-orange.svg)](https://github.com/quantrix/crypto-core)
[![Security](https://img.shields.io/badge/security-post--quantum-green.svg)](https://github.com/quantrix/crypto-core)
[![Status](https://img.shields.io/badge/status-active--development-yellow.svg)](https://github.com/quantrix/crypto-core)

> [!WARNING]
> **Active Development**: This project is currently in a pre-alpha state. API interfaces are subject to breaking changes, and the code has not yet undergone a formal security audit. **Use in production environments is not recommended at this time.**

**Quantrix Crypto Core** is a high-performance, military-grade cryptographic library designed for the next generation of secure communication. This "Rust Edition" represents the cutting-edge evolution of our cryptographic primitives, moving from legacy Python implementations to a low-level, memory-safe, and highly optimized engine.

## 🚀 Why the Shift to Rust?

The transition from Python to Rust was driven by the computational demands of **Post-Quantum Cryptography (PQC)** and the need for absolute memory safety in high-stakes environments.

### 📊 Measured Performance

Criterion results (`cargo bench`, release build, one Windows x86-64 laptop — numbers vary by machine):

| Operation                                   | Time     |
| :------------------------------------------ | :------- |
| ML-KEM-768 key generation                   | ~82 µs   |
| ML-KEM-768 encapsulation / decapsulation    | ~87 µs / ~200 µs |
| ML-DSA-65 sign / verify (64-byte message)   | ~1.1 ms / ~1.0 ms |
| Handshake: initiate / accept                | ~4.5 ms / ~0.96 ms |
| Encrypt one 256-byte message (same chain)   | ~3.7 µs  |
| Full round trip incl. KEM ratchet step      | ~0.83 ms |
| AES-256-GCM, 16 KiB                         | ~900 MiB/s |

---

## ✨ Core Features

### 🛡️ Post-Quantum Security

Equipped with NIST-finalized algorithms to withstand the threat of future quantum computers:

- **ML-KEM-768 (Kyber)**: High-speed key encapsulation.
- **ML-DSA-65 (Dilithium)**: Robust digital signatures.
- **Pure Rust**: RustCrypto [`ml-kem`](https://crates.io/crates/ml-kem) (FIPS 203) and [`ml-dsa`](https://crates.io/crates/ml-dsa) (FIPS 204) — no C toolchain, no FFI.

### 🔄 Double Ratchet Protocol

Full implementation of the Double Ratchet protocol for E2EE:

- **Forward Secrecy**: Compromising one key doesn't expose past messages.
- **Post-Compromise Security**: The system automatically heals and generates new keys after a compromise.
- **PQ X3DH handshake**: asynchronous session setup from a signed prekey bundle. The initiator encapsulates to the responder's signed prekey, identity KEM key and (optional) one-time prekey, signs the transcript with ML-DSA, and adds a key-confirmation tag.
- **Atomic decryption**: a message changes session state only after its AEAD tag verifies, so forged or replayed packets can never desynchronize a session.
- **Authenticated headers**: every header field is bound into the AES-GCM associated data.

### 🔒 Symmetric Excellence

- **AES-256-GCM**: Authenticated encryption with associated data for maximum integrity.
- **HKDF / HMAC**: Robust key derivation and message authentication using SHA-256.

### 🧠 Memory Hardening

- **Zeroize**: Sensitive data (private keys, shared secrets) is automatically wiped from memory as soon as it's no longer needed.
- **Opaque Storage**: Keys are handled in secure wrappers to prevent accidental leakage in logs or debug output.

---

## 🏗️ Architecture

```mermaid
graph TD
    A[Public Interface] --> B[Double Ratchet Engine]
    B --> C[PQC Layer]
    B --> D[Symmetric Layer]
    C --> C1[ML-KEM-768]
    C --> C2[ML-DSA-65]
    D --> D1[AES-GCM-256]
    D --> D2[HKDF-SHA256]
    E[Memory Safety] --- B
    E --- C
    E --- D
```

## 🛠️ Usage

### Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
crypto-core = { git = "https://github.com/quantrix/crypto-core" }
```

### Quick Start: Encrypted Session

```rust
use crypto_core::*;

fn main() -> Result<(), CryptoError> {
    // Bob: identity, signed prekey, one-time prekeys -> publish a bundle.
    let bob = IdentityKeyPair::generate()?;
    let spk = SignedPrekeyBundle::new(1, pqc_generate_kem_keypair()?, &bob)?;
    let mut bob_prekeys = PrekeyStore::with_signed_prekey(spk);
    let otpks = bob_prekeys.generate_one_time_keys(10)?;
    let bundle = PrekeyBundle::new(&bob, bob_prekeys.get_signed_prekey()?, Some(&otpks[0]))?;

    // Alice: verify the bundle, start a session, send the handshake + first message.
    let alice = IdentityKeyPair::generate()?;
    let (init, alice_hs) = X3DH::initiate(&alice, &bundle)?;
    let mut alice_session = Session::from_handshake(alice_hs, SessionLimits::default());
    let msg = alice_session.encrypt(b"hello Bob")?;

    // Bob: authenticate the handshake, open the session, decrypt.
    let bob_hs = X3DH::accept(&init, &bob, &mut bob_prekeys)?;
    let mut bob_session = Session::from_handshake(bob_hs, SessionLimits::default());
    assert_eq!(bob_session.peer_identity(), &alice.identity_key());
    assert_eq!(bob_session.decrypt(&msg)?, b"hello Bob");

    // Replies trigger a fresh ML-KEM ratchet step automatically.
    let reply = bob_session.encrypt(b"hi Alice")?;
    assert_eq!(alice_session.decrypt(&reply)?, b"hi Alice");
    Ok(())
}
```

Compare `IdentityKey::fingerprint()` out of band (or pin it on first use): the handshake proves *which* identity you are talking to, not that it is the person you expect.

### Known limitations

- Not audited. The upstream `ml-kem` / `ml-dsa` crates are not independently audited either.
- The initiator signs the handshake transcript, so handshakes are not deniable.
- A handshake without a one-time prekey can be replayed to the responder (creating a duplicate session the attacker cannot read) — publish one-time prekeys.
- `ProtocolMessage` is a legacy envelope type; use `EncryptedMessage` for session traffic.

## 🧪 Testing & Benchmarking

```bash
cargo test --release   # unit + integration tests
cargo bench            # criterion: kem_bench, aead_bench, ratchet_bench
```

Integration test suites: `handshake_tests`, `ratchet_tests`, `replay_tests`, `compromise_tests` (forward secrecy / post-compromise security), `pqc_vectors` (RFC 5869, RFC 4231 and AES-GCM known-answer vectors; ML-KEM/ML-DSA size and determinism checks).

> **Windows:** the default `x86_64-pc-windows-msvc` toolchain needs the Visual Studio C++ Build Tools (`link.exe`). Without them, use the GNU toolchain: `rustup default stable-x86_64-pc-windows-gnu`.

## 📜 License

This project is licensed under the MIT License - see the LICENSE file for details.

---

**Quantrix Cryptography** - _Securing the Future, One Ratchet at a Time._
