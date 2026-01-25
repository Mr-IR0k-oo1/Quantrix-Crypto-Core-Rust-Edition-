# crypto-core

Post-quantum End-to-End Encryption library with Double Ratchet protocol implementation.

**Status**: ⚠️ **Pre-production** (Under development, see [Known Issues](#known-issues))

## Overview

`crypto-core` provides quantum-safe encrypted communication for the Quantrix platform using:

- **Post-Quantum Cryptography**: ML-KEM-768 (key encapsulation) + Dilithium-3 (signatures)
- **Authenticated Encryption**: AES-256-GCM with per-message random nonces
- **Double Ratchet Protocol**: Forward-secret + post-compromise-secure asynchronous messaging
- **X3DH Handshake**: PQC variant for asynchronous session establishment
- **Out-of-Order Support**: Handles non-sequential message delivery with bounded replay protection

## Features

### ✅ Implemented

- [x] ML-KEM-768 key encapsulation (liboqs reference implementation)
- [x] Dilithium-3 digital signatures (liboqs reference implementation)
- [x] HKDF-SHA256 key derivation with domain separation
- [x] AES-256-GCM authenticated encryption
- [x] Cryptographically secure random number generation (getrandom)
- [x] Chain ratchet with HMAC-based key evolution
- [x] Message key derivation with automatic zeroization
- [x] Out-of-order message handling with skipped key cache
- [x] Prekey management (signed + one-time prekeys)
- [x] Identity key management (long-term Dilithium keypairs)
- [x] Session limits and DoS protection configuration
- [x] Error handling with security-aware categorization
- [x] Serialization support (bincode, serde)

### ⚠️ In Progress / Incomplete

- [ ] Complete PQC-X3DH handshake (DH3 identity component)
- [ ] Handshake mutual authentication and transcript validation
- [ ] Functional replay detection (current implementation broken)
- [ ] Ratchet state persistence with proper key lifecycle
- [ ] Session enforcement of rate limits
- [ ] Persistent key storage backend (memory-only currently)
- [ ] Full test coverage for security-critical paths

See [Known Issues](#known-issues) for details.

## Architecture

```
┌─────────────────────────────────────────────────────────┐
│                    Session Layer                        │
│  (Message encryption/decryption, replay detection)      │
└──────────────────┬──────────────────────────────────────┘
                   │
┌──────────────────┴──────────────────────────────────────┐
│                   Ratchet Layer                         │
│  ┌─────────────────────┐     ┌──────────────────────┐  │
│  │  KEM Ratchet        │     │  Chain Ratchet       │  │
│  │  (ML-KEM per-gen)   │     │  (HMAC per-message)  │  │
│  └─────────────────────┘     └──────────────────────┘  │
└──────────────────┬──────────────────────────────────────┘
                   │
┌──────────────────┴──────────────────────────────────────┐
│         Handshake & Key Management Layer                │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐ │
│  │  PQC-X3DH    │  │  Identity    │  │  Prekeys     │ │
│  │  Handshake   │  │  Long-term   │  │  Ephemeral   │ │
│  └──────────────┘  └──────────────┘  └──────────────┘ │
└──────────────────┬──────────────────────────────────────┘
                   │
┌──────────────────┴──────────────────────────────────────┐
│            Cryptographic Primitives Layer               │
│  ┌──────────┐  ┌────────┐  ┌──────────┐  ┌──────────┐ │
│  │   KDF    │  │  AEAD  │  │   RNG    │  │   PQC    │ │
│  │HKDF-SHA2 │  │AES-GCM │  │getrandom │  │KEM+SIG   │ │
│  └──────────┘  └────────┘  └──────────┘  └──────────┘ │
└──────────────────┬──────────────────────────────────────┘
                   │
┌──────────────────┴──────────────────────────────────────┐
│          FFI & External Libraries                       │
│  ┌──────────────────────────────────────────────────┐  │
│  │  liboqs (ML-KEM-768, Dilithium-3)                │  │
│  │  aes-gcm (AES-256-GCM)                           │  │
│  │  sha2 + hmac + hkdf (Key derivation)             │  │
│  └──────────────────────────────────────────────────┘  │
└───────────────────────────────────────────────────────────┘
```

## Security Model

### Forward Secrecy
Each message is encrypted with a unique key derived from the chain ratchet. Even if an attacker compromises the current chain key, they cannot decrypt past messages.

**Implementation**: Chain ratchet evolves key via `HMAC(CK[n], 0x01)` → `CK[n+1]`

### Post-Compromise Security
If the current session key is compromised, future messages remain secure due to the KEM ratchet, which performs new key encapsulation per generation.

**Implementation**: KEM ratchet evolves root key via `KDF(RK || KEM_SS)` after receiving peer's ciphertext

### Asynchronous Messaging
Parties don't need to exchange messages at the same time. Sessions are established via prekey bundles that parties publish in advance.

**Implementation**: PQC-X3DH handshake with signed + one-time prekeys (⚠️ incomplete)

### Quantum Resistance
All key agreement and authentication use post-quantum primitives resistant to attacks from quantum computers.

**Cryptography**:
- ML-KEM-768: ~128-bit post-quantum security
- Dilithium-3: ~128-bit post-quantum security (NIST FIPS 204)
- AES-256-GCM: 256-bit classical + quantum resistance
- HKDF-SHA256: Cryptographic KDF with domain separation

## Building

### Requirements
- Rust 1.70+
- liboqs (post-quantum cryptography library)

### From Source
```bash
cargo build --release
```

### Run Tests
```bash
cargo test
cargo test --all-features
```

### Benchmarks
```bash
cargo bench
```

## Usage

### Basic Session Encryption

```rust
use crypto_core::{
    Session, RatchetState, SessionLimits,
    primitives::random::random_key_32,
};

// Initialize ratchet state (from handshake)
let root_key = random_key_32()?;
let chain_key = random_key_32()?;

let ratchet_state = RatchetState {
    root_key: root_key.to_vec(),
    our_public_key: vec![0u8; 1184],
    their_public_key: None,
    send_chain_key: Some(chain_key.to_vec()),
    recv_chain_key: Some(chain_key.to_vec()),
    generation: 0,
    send_message_num: 0,
    recv_message_num: 0,
};

let mut session = Session::with_defaults(ratchet_state);

// Encrypt a message
let plaintext = b"Secret message";
let encrypted = session.encrypt(plaintext)?;

// Decrypt a message
let decrypted = session.decrypt(&encrypted)?;
assert_eq!(plaintext, &decrypted[..]);
```

### Handshake (Initiator)

```rust
use crypto_core::handshake::{X3DH, PrekeyBundle};

// Fetch recipient's prekey bundle
let prekey_bundle = PrekeyBundle {
    identity_key: recipient_identity_pk.to_bytes(),
    signed_prekey: recipient_signed_pk.to_bytes(),
    signed_prekey_signature: signature_bytes,
    one_time_prekey: Some(recipient_otpk.to_bytes()),
};

// Initiate handshake
let (handshake_init, shared_secret) = X3DH::initiate(&prekey_bundle)?;

// Share handshake_init with recipient
// Use shared_secret to initialize double ratchet
```

### Handshake (Responder) ⚠️

```rust
// ⚠️ INCOMPLETE: accept() currently fails due to DH3 not implemented
// See Known Issues section below
```

### Key Management

```rust
use crypto_core::{IdentityKeyPair, SignedPrekey};

// Generate long-term identity key
let identity = IdentityKeyPair::generate()?;

// Generate and rotate signed prekey
let kem_keypair = pqc::kem_generate_keypair()?;
let signed_prekey = SignedPrekey::new(1, &kem_keypair, &identity)?;

// Generate one-time prekeys
for i in 0..1000 {
    let (pk, sk) = pqc::kem_generate_keypair()?;
    let otpk = OneTimePrekey::new(i, &pk);
    // Store otpk.metadata() publicly
    // Store sk securely (OneTimePrekeyBundle)
}
```

## Security Considerations

### ✅ What We Do Well

1. **Cryptographic Primitives**: All primitives (KDF, AEAD, PQC) are correctly implemented using audited libraries
2. **Memory Safety**: Sensitive keys are zeroized on drop via `zeroize` crate
3. **Separation of Concerns**: Clear layering between primitives, ratchet, and session
4. **Domain Separation**: HKDF operations use unique labels to prevent key reuse
5. **Error Handling**: Comprehensive error types that distinguish security violations from operational errors

### ⚠️ Known Issues & Limitations

#### CRITICAL (Blocking Production)

1. **Handshake DH3 Not Implemented**
   - Identity key component of X3DH missing
   - `X3DH::accept()` always returns error
   - **Impact**: Sessions cannot be established
   - **Status**: Requires protocol redesign (see analysis_result.txt)

2. **Replay Detection Broken**
   - 64-bit sliding window creates collisions for messages beyond 64 in a generation
   - Same message number can be replayed if it collides with window bit position
   - **Impact**: Replay attacks possible within each generation
   - **Timeline**: Must fix before production use
   - **Fix**: Replace with per-generation message tracking

3. **Ratchet State Initialization Incomplete**
   - Ephemeral secret keys not persisted in RatchetState
   - KEM ratchet step generates new keys but doesn't store secrets
   - **Impact**: Ratchet state cannot be recovered after crash
   - **Fix**: Add ephemeral_secret_key to RatchetState

#### HIGH (Should Fix Soon)

4. **Session Limits Not Enforced**
   - `messages_per_kem_ratchet` limit not checked
   - `max_skipped_keys` limit not validated
   - **Impact**: Ratchet can accumulate unlimited skipped keys (memory DoS)
   - **Fix**: Add enforcement in session encryption/decryption

5. **Nonce Reuse Theoretical Vulnerability**
   - Random 96-bit nonces have birthday collision risk (~2^48 messages)
   - **Mitigation**: KEM ratchet limits to 1000 messages per generation (if enforced)
   - **Fix**: Enforce `messages_per_kem_ratchet` limit

6. **Signature Verification Missing**
   - Prekey bundle signatures not verified in handshake
   - **Impact**: Invalid prekeys accepted if signature invalid
   - **Fix**: Add `verify_prekey_binding()` call in X3DH

#### MEDIUM (Nice to Have)

7. **No Persistent Key Storage**
   - Only in-memory MemoryKeyStore implemented
   - No SQL/encrypted filesystem backend
   - **Fix**: Implement KeyStore trait for production backend

8. **Handshake State Machine Incomplete**
   - HandshakePhase and HandshakeTranscript imported but not fully used
   - No transcript hashing or validation
   - **Fix**: Complete handshake state tracking

9. **Skipped Keys Cleanup Missing**
   - Cached keys from old generations never automatically cleared
   - **Fix**: Implement generation-based cleanup policy

### ✅ Security Features That Work

- ✓ Forward secrecy via chain ratchet (if session limits enforced)
- ✓ Post-compromise security via KEM ratchet (if initialized correctly)
- ✓ Message authentication via AES-GCM
- ✓ Key derivation domain separation
- ✓ Cryptographically secure randomness
- ✓ Automatic secret zeroization

## Testing

### Current Coverage
- Primitive layer: ✓ Good (KDF, AEAD, RNG, PQC)
- Ratchet layer: ⚠️ Partial (chain ratchet OK, KEM ratchet incomplete)
- Handshake layer: ✗ Minimal (X3DH incomplete)
- Session layer: ⚠️ Partial (encryption works, replay detection broken)

### Test Files
```
tests/
├── handshake_tests.rs      # Handshake protocol tests
├── ratchet_tests.rs        # Ratchet state tests
├── replay_tests.rs         # Replay detection tests
├── compromise_tests.rs     # Post-compromise recovery tests
├── pqc_vectors.rs          # PQC test vectors
└── integration_test.rs     # End-to-end integration
```

## Performance

Approximate benchmarks on modern hardware:

| Operation | Time |
|-----------|------|
| KEM keypair generation | ~1ms |
| KEM encapsulation | ~0.5ms |
| KEM decapsulation | ~0.5ms |
| Signature generation | ~1ms |
| Signature verification | ~1ms |
| AES-256-GCM encrypt | <1μs per message |
| Chain key advancement | <1μs |
| HKDF-SHA256 (32B) | ~0.5μs |

See `benches/` directory for detailed benchmarks.

## Design Decisions

### Why ML-KEM-768 + Dilithium-3?

- **NIST PQC Standards**: Both finalists in NIST's post-quantum cryptography standardization
- **Conservative Parameters**: 768-bit ML-KEM and 3-level Dilithium provide ~128-bit security
- **Availability**: Widely implemented in liboqs with extensive testing
- **Performance**: Reasonable key/signature sizes for practical deployment

### Why Double Ratchet?

- **Forward Secrecy**: Compromising one session key doesn't break past messages
- **Post-Compromise Security**: New key agreements automatically recover security
- **Asynchronous**: Works with non-sequential message delivery
- **Proven Design**: Used by Signal, WhatsApp, and other major systems

### Why HKDF-SHA256?

- **RFC Standard**: RFC 5869 provides well-vetted design
- **Domain Separation**: Info/label parameter prevents key reuse
- **Simplicity**: Single-hash implementation reduces complexity
- **Compatibility**: Standard HMAC and SHA-256 widely available

### Why Not Pure Key Exchange?

In original X3DH, DH3 uses the identity key for key agreement (providing authentication).
With post-quantum cryptography where identity (Dilithium) and KEM (ML-KEM) are separate:

**Decision**: Use signature-based authentication instead of DH3
- Identity key signs prekey bundle
- Handshake verified by checking signature
- Simpler design, same security properties

(This is currently incomplete - see issue #1 in Known Issues)

## Contributing

This is a research/development project. Contributions are welcome with the understanding that:

1. **Code Quality**: All changes must maintain security standards
2. **Testing**: New features require comprehensive tests
3. **Documentation**: Security implications must be documented
4. **Review**: Security-critical code undergoes peer review

See `analysis_result.txt` for detailed security audit findings and recommended fixes.

## License

MIT License - See LICENSE file for details

## References

### Cryptographic Standards
- [NIST FIPS 204: Dilithium](https://csrc.nist.gov/publications/detail/fips/204/final)
- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/publications/detail/fips/203/final)
- [RFC 5869: HKDF](https://tools.ietf.org/html/rfc5869)
- [NIST SP 800-38D: GCM Mode](https://csrc.nist.gov/publications/detail/sp/800-38d/final)

### Protocol Design
- [Signal Protocol Specification](https://signal.org/docs/specifications/doubleratchet/)
- [Trevor Perrin's X3DH](https://signal.org/docs/specifications/x3dh/)
- [Extended Triple Diffie-Hellman (X3DH)](https://signal.org/docs/specifications/x3dh/)

### Post-Quantum Cryptography
- [LIBOQS Documentation](https://github.com/open-quantum-safe/liboqs)
- [Post-Quantum Cryptography NIST Standardization](https://csrc.nist.gov/projects/post-quantum-cryptography/)

## Security Audit

A comprehensive security audit has been performed. See `analysis_result.txt` for:
- File-by-file security analysis
- Cryptographic correctness verification
- Protocol compliance review
- Known issues and recommended fixes
- Timeline for production readiness

**Current Assessment**: Pre-production (critical issues must be fixed)

## Disclaimer

This library implements cutting-edge post-quantum cryptography and should be considered
experimental. **Do not use in production without**:

1. Addressing all CRITICAL issues in `analysis_result.txt`
2. Third-party cryptographic audit
3. Extensive security testing and fuzzing
4. Threat modeling for your specific use case

The authors provide no warranty or guarantee of security. Use at your own risk.

## Contact

For security issues or questions:
- See `analysis_result.txt` for detailed findings
- Check GitHub issues for known problems
- Submit security issues responsibly to maintainers

---

**Last Updated**: 2026-01-25
**Status**: Under Development
**Latest Audit**: See `analysis_result.txt`
