# Quantrix Crypto Core v0.2 — Upgrade Plan & Report

**Date:** 2026-11-27 · **Branch:** main · **Scope chosen by user:** hybrid crypto + higher security levels + hardening + refreshed MeitY PDFs

---

## 1. Current state (v0.1, measured from the repo)

| Area | Today |
|---|---|
| KEM | ML-KEM-768 only (FIPS 203, NIST Cat. 3), `src/pqc/kem.rs` |
| Signatures | ML-DSA-65 only (FIPS 204, Cat. 3), **deterministic** signing, `src/pqc/signature.rs` |
| Handshake | PQ-X3DH: 2–3 KEM encapsulations + ML-DSA transcript signature + HMAC key confirmation (`src/handshake/pqc_x3dh.rs`) |
| Ratchet | KEM ratchet + HMAC chain, atomic decrypt, bounded skipped keys (`src/ratchet/ratchet.rs`) |
| Symmetric | AES-256-GCM, HKDF/HMAC-SHA256 |
| Code size | ~5,000 lines of src, ~6,000 including tests and benches |
| Build hygiene | **121 warnings** (79 undocumented error variants, 27 modules, 14 fields, 1 enum); no `forbid(unsafe_code)` |
| Tests | Unit tests, plus handshake / ratchet / replay / compromise / pqc_vector integration tests. `proptest` is a dev-dependency but **unused** |
| Docs | README; `docs/paper/make_paper.py` + `diagrams.py` (reportlab) generate the research paper and MeitY briefs |

### Weaknesses this plan fixes
1. **Single point of failure.** All security rests on lattice assumptions and one young implementation crate. A cryptanalytic break or an implementation bug in ML-KEM/ML-DSA breaks everything.
2. **Category 3, not 5.** NSA CNSA 2.0 (the reference profile for government and national-security systems) requires ML-KEM-1024 and ML-DSA-87.
3. **Deterministic signing.** FIPS 204 recommends *hedged* signing by default, because the deterministic variant is more exposed to fault and side-channel attacks.
4. **No cipher-suite binding** in the transcript. The suite isn't explicitly authenticated, so downgrade protection is weaker.
5. **Lint debt** (121 warnings) and no property-based tests.

---

## 2. Target state (v0.2)

| Area | After |
|---|---|
| KEM | **Hybrid X25519 + ML-KEM-1024** (X-Wing-style combiner) |
| Signatures | **Composite Ed25519 + ML-DSA-87**; both must verify |
| ML-DSA mode | **Hedged** (randomized) signing |
| Suite ID | `QX1-X25519MLKEM1024-ED25519MLDSA87-AES256GCM-SHA256` bound into every handshake transcript |
| Protocol version | 0.1 → 0.2 (exact-match while major = 0) |
| Unsafe code | `#![forbid(unsafe_code)]` |
| Lints | `#![deny(missing_docs)]`, clippy `-D warnings`, 0 warnings |
| Tests | + property tests, + hybrid/forgery/downgrade tests |

**Security claim after the upgrade:** session keys stay secret if **either** X25519 **or** ML-KEM-1024 is secure. Identities stay unforgeable if **either** Ed25519 **or** ML-DSA-87 is secure.

### Size and cost impact (estimated; the real numbers will come from `cargo bench`)

| Object | v0.1 | v0.2 |
|---|---|---|
| KEM public key | 1,184 B | 1,600 B (1568 + 32) |
| KEM ciphertext | 1,088 B | 1,600 B (1568 + 32) |
| Signature public key | 1,952 B | 2,624 B (2592 + 32) |
| Signature | 3,309 B | 4,691 B (4627 + 64) |
| Ratchet-step header overhead | ~2.3 KB | ~3.2 KB |
| Handshake / sign time | baseline | expected ~1.5–2× slower (to be measured) |

---

## 3. Implementation steps

### Step 1 — Dependencies *(already done)*
`Cargo.toml` now has `x25519-dalek 3.0.0` (static_secrets, zeroize), `ed25519-dalek 3.0.0` (zeroize) and `sha3 0.12.0`. All three are current RustCrypto/dalek releases with no known advisories. sha3 was already in the tree via ml-kem. The build passes.

### Step 2 — Category-5 PQ primitives
- `src/pqc/kem.rs`: `MlKem768` → `MlKem1024`.
- `src/pqc/signature.rs`: `MlDsa65` → `MlDsa87`. Replace `sign_deterministic` with hedged signing through `ExpandedSigningKey::sign_internal(&[&[0, ctx_len], ctx, msg], &rnd)`, where `rnd` is 32 bytes from `primitives::random::fill_random`. Contexts over 255 bytes are rejected. This sidesteps the rand_core 0.10 vs 0.8 mismatch of `sign_randomized`. `verify_with_context` stays as it is.
- `src/constants.rs`: new raw sizes (KEM pk/ct 1568, DSA pk 2592, sig 4627).

### Step 3 — New `src/hybrid/` module (same API as `pqc::kem` / `pqc::signature`)
**`hybrid/kem.rs` — X25519 + ML-KEM-1024**
- SK = 32-byte seed. `SHAKE256(seed)` yields a 64-byte ML-KEM seed and a 32-byte X25519 scalar.
- PK = `mlkem_pk ‖ x25519_pk`. CT = `mlkem_ct ‖ x25519_ephemeral_pk`.
- `ss = SHA3-256(ss_mlkem ‖ ss_x25519 ‖ ct_x25519 ‖ pk_x25519 ‖ "QX-HybridKEM-v1")`, modelled on the X-Wing combiner.
- Non-contributory X25519 outputs (low-order points) are rejected.

**`hybrid/signature.rs` — Ed25519 + ML-DSA-87 composite**
- SK = 32-byte seed. `SHAKE256(label ‖ seed)` yields the ML-DSA seed and the Ed25519 seed.
- `M' = "QX-CompositeSig-v1" ‖ len(ctx) ‖ ctx ‖ msg`. Both components sign `M'`, and ML-DSA also gets `ctx`.
- Verification requires **both** components to pass. Ed25519 uses `verify_strict`. The domain prefix stops component stripping and cross-protocol reuse.
- Secrets use `Zeroizing`, Debug output is redacted, and public keys are validated on parse (same patterns as `src/pqc/kem.rs`).

### Step 4 — Wire the protocol to the hybrid primitives
- Switch imports `crate::pqc::{kem, signature}` → `crate::hybrid::{kem, signature}` in `identity/`, `prekeys/`, `handshake/pqc_x3dh.rs`, `ratchet/ratchet.rs` and `session/`.
- `transcript_hash` adds `SUITE_ID` right after the label, so a downgrade or suite mismatch makes the signature and key confirmation fail.
- Protocol version → 0.2. `is_compatible` requires an exact match while major = 0.
- `lib.rs` exports the `hybrid` types. Raw `pqc::*` stays public.

### Step 5 — Hardening
- `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`. Document all 121 missing items, most of them in `src/error/crypto_error.rs`.
- `cargo clippy --all-targets -- -D warnings` clean.
- **`tests/proptest_tests.rs`:**
  - hybrid KEM round trip; a random ciphertext bit-flip changes the secret
  - composite signature round trip; any bit-flip in the message, context or either component fails
  - header and message decoders never panic on arbitrary bytes
  - ratchet: random out-of-order delivery within the skip window always decrypts; replays are always rejected
- **`tests/hybrid_tests.rs`:**
  - a valid ML-DSA component with a garbage Ed25519 component is rejected, and the reverse is too
  - low-order X25519 points are rejected
  - a suite-ID or version mismatch aborts the handshake
- Replace hard-coded sizes (`1184`, `1088`, `1952`, `3309`) in `tests/pqc_vectors.rs`, `tests/integration_test.rs`, `identity_key.rs:194` and `ratchet.rs:506` with constants.

### Step 6 — Benchmarks, README, PDFs
- `benches/kem_bench.rs`: add hybrid KEM and composite sign/verify benches next to raw ML-KEM-1024 / ML-DSA-87.
- Run `cargo bench`. Only measured numbers go into the docs.
- README: algorithms, sizes, hybrid rationale, new benchmark table, honest caveats.
- `docs/paper/make_paper.py` + `diagrams.py`:
  - update the algorithm sections to the hybrid Cat-5 suite
  - **new: threat model** (harvest-now-decrypt-later, lattice-break hedge, implementation-bug hedge, CNSA 2.0 alignment)
  - **new: comparison table** against Signal PQXDH/SPQR, Apple iMessage PQ3 and TLS X25519MLKEM768
  - **new diagram:** the hybrid KEM combiner and composite signature
  - replace the benchmark table and chart with v0.2 numbers (and keep v0.1 for comparison)
  - keep the VIT InnoHack '26 second-prize mention
  - regenerate `Quantrix_PQC_Research_Paper.pdf` and the MeitY brief(s)
- Copy this report to `docs/UPGRADE_PLAN_v0.2.md` in the repo.

---

## 4. Verification
1. `cargo build`: 0 warnings. `cargo clippy --all-targets -- -D warnings`: clean.
2. `cargo test`: all unit, integration, property and hybrid tests pass (output shown).
3. `cargo bench`: real numbers recorded in the README and PDFs.
4. `python docs/paper/make_paper.py`; render the pages to PNG and visually check the layout, diagrams and tables.
5. No commit or push unless you ask.

---

## 5. Risks & honest caveats
- **Custom constructions.** The hybrid combiner and composite signature follow X-Wing and the IETF composite-signature drafts closely, but they're not identical to any finalized standard and haven't been audited. The docs will say so.
- **Breaking change.** v0.1 sessions, stored identities and wire messages won't interoperate with v0.2.
- **Bigger and slower.** Cat-5 plus hybrid adds roughly 40% to message sizes and slows handshakes. It's still fine for messaging, and the exact figures will come from benchmarks.
- **Third-party crates.** The new dalek 3.0 majors came out recently; I'll check `cargo audit` if it's installed.

## 6. Order of work
Step 2 → 3 → 4 (the tests stay green at each step) → 5 → 6. After each step I run `cargo test` before moving on.
