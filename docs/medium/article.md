<!--
MEDIUM PUBLISHING NOTES (delete this block before pasting)
- Title:     I Built Quantum-Safe Messaging in Pure Rust — Here's What I Learned
- Subtitle:  ML-KEM, ML-DSA and a post-quantum Double Ratchet, and why a full handshake takes under 1.5 ms
- Tags (max 5): Cryptography, Rust, Quantum Computing, Cybersecurity, Programming
- Cover image: images/01_cover.png (1400 x 700)
- How to post: Medium has no Markdown import. Paste section by section into the editor
  (headings, bold and code survive a paste from a Markdown preview), then upload each image
  where the "![...]" line is and paste its caption into the image caption field.
  Code blocks: type ``` on a new line in the Medium editor, then paste the code.
- Canonical link: if you also publish on your blog or GitHub Pages, set it under Story settings → Advanced.
-->

# I Built Quantum-Safe Messaging in Pure Rust — Here's What I Learned

### ML-KEM, ML-DSA and a post-quantum Double Ratchet, and why a full handshake takes under 1.5 ms

![Messaging that survives the quantum computer](images/01_cover.png)

Every encrypted message you send today, whether on WhatsApp, Signal or a banking app, is protected by math that a large enough quantum computer could break. That machine doesn't exist yet. The problem is that **it doesn't need to exist yet** for your data to be at risk.

This is the story of **Quantrix Crypto Core**, an end-to-end encryption library I built in Rust using the new NIST post-quantum standards. It won **Second Prize at VIT InnoHack 2026**. Below I walk through the threat, the design, the real benchmark numbers, and what I'd do differently.

---

## The threat: harvest now, decrypt later

![Harvest now, decrypt later](images/02_harvest_now_decrypt_later.png)
*An attacker doesn't need a quantum computer today. They only need storage.*

Almost all key exchange on the internet today uses **RSA** or **elliptic-curve Diffie–Hellman (ECDH)**. Both rely on problems (factoring, discrete logarithms) that **Shor's algorithm** solves efficiently on a quantum computer.

So a patient adversary can record encrypted traffic now and decrypt it once quantum hardware matures. Medical records, legal communications and government data must stay secret for 10–30 years. For that kind of data, the deadline to switch has already passed.

In August 2024 NIST published the first post-quantum standards:

- **FIPS 203: ML-KEM** (formerly CRYSTALS-Kyber), for key encapsulation
- **FIPS 204: ML-DSA** (formerly CRYSTALS-Dilithium), for digital signatures

Both are based on the hardness of **lattice problems** (Module Learning With Errors), and no efficient quantum attack on those is known. Quantrix is built on them.

---

## Why Rust?

The first version of this project was in Python. Two things pushed me to rewrite it:

1. **Performance.** Post-quantum keys are large and the math is heavy. Python made every handshake feel sluggish.
2. **Memory safety.** A crypto library that leaks a secret key through a buffer overflow or a stray log line has failed, however good its math is.

Rust gives both: C-level speed, and a compiler that rules out whole classes of memory bugs. Quantrix also uses no C code and no FFI. ML-KEM and ML-DSA come from the pure-Rust RustCrypto crates `ml-kem` and `ml-dsa`.

The library also guards secrets in two more ways:

- **Zeroize-on-drop.** Every secret key, shared secret and chain key is wiped from memory the moment it goes out of scope.
- **Redacted `Debug`.** A secret key prints as `KemSecretKey(<redacted>)`, so it can't leak into logs by accident.

---

## Architecture

![Quantrix architecture](images/03_architecture.png)
*Two protocol layers on top of two primitive layers, all inside Rust's memory-safety guarantees.*

Quantrix follows the design behind Signal: an **asynchronous handshake** to start a conversation, then a **Double Ratchet** to keep it secure. The difference is that every Diffie–Hellman step is replaced with a post-quantum equivalent.

| Job | Classical (Signal) | Quantrix |
|---|---|---|
| Key agreement | X25519 (ECDH) | **ML-KEM-768** |
| Signatures | Ed25519 / XEdDSA | **ML-DSA-65** |
| Message encryption | AES-256-CBC + HMAC | **AES-256-GCM** |
| Key derivation | HKDF-SHA-256 | **HKDF-SHA-256** |

*(Medium doesn't render Markdown tables. Paste this one as an image or a screenshot, or turn it into a bulleted list.)*

---

## Step 1: The handshake (PQ-X3DH)

Messaging has a hard constraint: **Bob may be offline** when Alice wants to talk to him. Signal solves this with X3DH, where Bob uploads "prekeys" to a server in advance. Quantrix does the same with post-quantum keys.

![PQ-X3DH handshake](images/04_handshake.png)
*Alice can start a fully authenticated session without Bob being online.*

1. **Bob publishes a prekey bundle:** his identity key, a signed prekey, and optionally a one-time prekey. Every key is **signed with ML-DSA**.
2. **Alice fetches and verifies the bundle.** If any signature fails, she stops.
3. **Alice encapsulates three times:** to Bob's signed prekey, his identity KEM key, and his one-time prekey. Each gives a shared secret.
4. **Everything both sides agree on is hashed into a transcript.** The session keys come from `HKDF(salt = transcript, secrets)`.
5. **Alice signs the transcript** with her ML-DSA identity key. A KEM ciphertext on its own says nothing about who sent it, so this is what authenticates her.
6. **Alice adds an HMAC key-confirmation tag**, so Bob detects any mismatch immediately.

Bob verifies, decapsulates, checks the tag, and only then **deletes the one-time prekey**, so the same handshake can never be accepted twice.

One subtlety surprised me. **ML-KEM uses implicit rejection.** A tampered ciphertext doesn't cause an error. It silently produces a *different, random* shared secret. That's a deliberate security feature, but it means you must authenticate the derived keys, which is exactly what the confirmation tag does.

---

## Step 2: The KEM Double Ratchet

A handshake gives you one key. A conversation needs thousands, and they have to keep healing even if a device is compromised.

![The KEM Double Ratchet](images/05_ratchet.png)
*Two ratchets: a slow "KEM ratchet" for healing and a fast "chain ratchet" per message.*

- **Symmetric chain ratchet:** each message key comes from an HMAC chain and is deleted after use. Steal today's key and you still can't read yesterday's messages. That's **forward secrecy**.
- **KEM ratchet:** each time the speaker changes, the sender encapsulates to the peer's newest ML-KEM key and mixes the result into the root key. An attacker who stole the state loses access after one round trip. That's **post-compromise security**.

Some engineering details I'm proud of:

- **Atomic decryption.** `decrypt()` works on a *copy* of the session state and commits it only after the AES-GCM tag verifies. A forged, replayed or corrupted packet can never desynchronize a session.
- **Authenticated headers.** Every header field (ratchet key, KEM ciphertext, counters) is bound into the AEAD associated data.
- **Bounded out-of-order delivery.** Skipped message keys are cached with a hard cap, so an attacker can't make you compute a million keys with one forged message number.

Here's what using it looks like:

```rust
use crypto_core::{Session, SessionLimits, X3DH};

// Alice starts a session from Bob's published (signed) prekey bundle
let (init, alice_hs) = X3DH::initiate(&alice_identity, &bob_bundle)?;
let mut alice = Session::from_handshake(alice_hs, SessionLimits::default());

// Bob authenticates it, decapsulates, and burns the one-time prekey
let bob_hs = X3DH::accept(&init, &bob_identity, &mut bob_prekey_store)?;
let mut bob = Session::from_handshake(bob_hs, SessionLimits::default());

let msg = alice.encrypt(b"hello from the post-quantum future")?;
assert_eq!(bob.decrypt(&msg)?, b"hello from the post-quantum future");
```

---

## The numbers: is post-quantum slow?

This was the question I most wanted to answer. I benchmarked everything with **Criterion.rs** (100 samples per operation, optimized build) on an ordinary laptop with an Intel Core i5-13420H.

![Benchmarks](images/06_benchmarks.png)
*Median time per operation. Note the log scale: the fastest and slowest operations differ by about 300×.*

- ML-KEM-768 keygen / encapsulate / decapsulate: **54.7 / 61.8 / 121.9 µs**
- ML-DSA-65 sign / verify (64-byte message): **906 / 152 µs**
- **Full handshake: Alice 1.49 ms, Bob 0.60 ms**
- Encrypt + decrypt within a chain (256 B): **5.2 µs**
- Round trip with two KEM ratchet steps: **0.51 ms**
- AES-256-GCM on 1 MiB: **about 1.1 GiB/s**

**Short answer: no.** A complete, mutually authenticated post-quantum handshake takes **under 1.5 milliseconds**. Within a conversation, a message costs about **5 microseconds**. Users would never notice.

### The real cost is size

![Key and signature sizes](images/07_sizes.png)
*Post-quantum objects are 17–52× larger than their elliptic-curve equivalents.*

An X25519 public key is 32 bytes. An ML-KEM-768 public key is 1,184. An ML-DSA-65 signature is 3,309 bytes, against 64 for Ed25519. In Quantrix a full handshake is about **11–12 KB**, and a message that starts a new ratchet chain carries about **2.3 KB** of header.

On a phone over 4G that's fine. On satellite links or IoT radios it's a real constraint, and it's the main open problem in post-quantum messaging.

---

## Testing

The test suite has **160 tests**, and all of them pass. They cover:

- known-answer vectors for HKDF (RFC 5869), HMAC (RFC 4231) and AES-GCM
- handshake failure cases: bad signatures, wrong recipient, replayed handshakes
- ratchet edge cases: out-of-order delivery, skip limits, long conversations
- replay and tampering: every bit-flip in a header or ciphertext must be rejected without changing state
- **state compromise:** steal a session's state, then show the attacker is locked out after the next KEM ratchet step

---

## What's next: going hybrid and Category 5

The honest weakness of Quantrix today is that it's **purely** post-quantum. If someone found a classical attack on lattice problems tomorrow, or a bug in an ML-KEM implementation, there would be no fallback. That's why Signal (PQXDH), Apple (iMessage PQ3) and Chrome (TLS X25519MLKEM768) all deploy **hybrids**.

The v0.2 roadmap:

- **Hybrid key exchange:** X25519 + ML-KEM-1024, combined X-Wing-style. Secure if *either* holds.
- **Composite signatures:** Ed25519 + ML-DSA-87. Both must verify.
- **NIST Category 5 parameters**, matching the NSA's CNSA 2.0 profile for national-security systems.
- **Hedged ML-DSA signing**, which resists fault and side-channel attacks.
- **Cipher-suite binding** in the handshake transcript, to prevent downgrade attacks.
- `#![forbid(unsafe_code)]` and property-based testing.

---

## Lessons learned

1. **Post-quantum crypto is ready for messaging.** CPU cost is a non-issue. Plan for bandwidth.
2. **KEMs aren't drop-in Diffie–Hellman.** They're one-way and they don't authenticate the sender. You need explicit signatures and key confirmation.
3. **Implicit rejection will surprise you.** Decapsulation "succeeding" doesn't mean the keys match.
4. **Make state changes atomic.** Most real-world ratchet bugs are desynchronization bugs, not math bugs.
5. **Be honest about limits.** Quantrix hasn't been formally verified or audited, and it isn't production-ready yet. Saying so up front is part of doing cryptography responsibly.

---

## Try it

The full source, tests and benchmarks are on GitHub:
**https://github.com/Mr-IR0k-oo1/Quantrix-Crypto-Core-Rust-Edition-**

```bash
git clone https://github.com/Mr-IR0k-oo1/Quantrix-Crypto-Core-Rust-Edition-
cd Quantrix-Crypto-Core-Rust-Edition-
cargo test
cargo bench
```

If you work on cryptography, Rust or secure messaging, I'd love feedback, especially on the protocol design. Issues and PRs are welcome.

*If this was useful, give it a clap and follow for the v0.2 hybrid write-up.*

---

*⚠️ Quantrix is a research project in pre-alpha. It has not been independently audited. Don't use it to protect real secrets yet.*
