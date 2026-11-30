"""Build the research paper PDF.  Usage: python make_paper.py OUT.pdf"""
import sys
from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import mm
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.enums import TA_JUSTIFY, TA_CENTER
from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
                                KeepTogether, XPreformatted)
import diagrams

OUT = sys.argv[1]
SERIF, SERIF_B, SERIF_I = "Times-Roman", "Times-Bold", "Times-Italic"
TITLE = ParagraphStyle("TITLE", fontName=SERIF_B, fontSize=17, leading=21, alignment=TA_CENTER, spaceAfter=8)
AUTH = ParagraphStyle("AUTH", fontName=SERIF, fontSize=11, leading=14, alignment=TA_CENTER)
B = ParagraphStyle("B", fontName=SERIF, fontSize=10.5, leading=13.6, alignment=TA_JUSTIFY, spaceAfter=5)
ABS = ParagraphStyle("ABS", parent=B, fontSize=9.8, leading=12.6, leftIndent=12 * mm, rightIndent=12 * mm)
H1 = ParagraphStyle("H1", fontName=SERIF_B, fontSize=12, leading=15, spaceBefore=9, spaceAfter=4, keepWithNext=1)
H2 = ParagraphStyle("H2", fontName=SERIF_B, fontSize=10.8, leading=13.5, spaceBefore=6, spaceAfter=3, keepWithNext=1)
EQ = ParagraphStyle("EQ", fontName="Courier", fontSize=8.6, leading=11.5, leftIndent=8 * mm, spaceAfter=5)
CELL = ParagraphStyle("CELL", fontName=SERIF, fontSize=9, leading=11)
CAP = ParagraphStyle("CAP", fontName=SERIF, fontSize=9, leading=11, alignment=TA_CENTER, spaceBefore=3, spaceAfter=9)
REF = ParagraphStyle("REF", fontName=SERIF, fontSize=9, leading=11.2, leftIndent=7 * mm, firstLineIndent=-7 * mm, spaceAfter=2.5)
BUL = ParagraphStyle("BUL", parent=B, leftIndent=12, bulletIndent=2, spaceAfter=2.5)


def p(t, s=B): return Paragraph(t, s)
def eq(*lines): return XPreformatted(chr(10).join(lines), EQ)
def bullets(items): return [Paragraph(i, BUL, bulletText="•") for i in items]
def fig(d, cap, scale=1.0):
    if scale != 1.0:
        d.scale(scale, scale)
        d.width, d.height = d.width * scale, d.height * scale
        d.hAlign = "CENTER"
    return KeepTogether([Spacer(1, 4), d, Paragraph(cap, CAP)])


def table(caption, rows, widths):
    t = Table([[Paragraph(str(c), CELL) for c in r] for r in rows], colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("LINEABOVE", (0, 0), (-1, 0), 1.0, colors.black),
        ("LINEBELOW", (0, 0), (-1, 0), 0.6, colors.black),
        ("LINEBELOW", (0, -1), (-1, -1), 1.0, colors.black),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
    ]))
    return KeepTogether([Paragraph(caption, CAP), t, Spacer(1, 8)])


def footer(c, d):
    c.saveState()
    c.setFont(SERIF, 9)
    c.drawCentredString(A4[0] / 2, 11 * mm, str(d.page))
    c.setFont(SERIF_I, 8)
    c.drawString(20 * mm, A4[1] - 11 * mm, "Preprint - not peer reviewed")
    c.restoreState()


s = []
# ---------------------------------------------------------------- title
s += [
    p("Quantrix: A Pure Post-Quantum Asynchronous Handshake and KEM Double Ratchet "
      "for End-to-End Encrypted Messaging, Implemented in Rust", TITLE),
    p("[Author Name(s)]", AUTH),
    p("<i>[Department, Institution, City, India]</i>", AUTH),
    p("<i>[email]</i>", AUTH),
    Spacer(1, 10),
    p("<b>Abstract</b> - Large-scale quantum computers would break the elliptic-curve key agreement and signatures "
      "that protect today's end-to-end encrypted messaging, and ciphertexts recorded now can be decrypted later. "
      "We present Quantrix, an open-source Rust library for end-to-end encrypted sessions in which every public-key "
      "operation uses the NIST post-quantum standards: ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204). Quantrix "
      "combines an X3DH-style asynchronous handshake, in which all prekeys are signed, the full transcript is "
      "hashed into the key derivation and signed by the initiator, and a key-confirmation tag is checked before "
      "one-time prekeys are consumed, with a KEM-based Double Ratchet that performs a fresh ML-KEM encapsulation "
      "on every change of speaker. Message headers are bound to the ciphertext as associated data, and decryption "
      "is transactional, so forged or replayed packets cannot alter session state. The implementation passes 160 "
      "automated tests, including negative tests for forgery, replay and tampering. On an Intel Core i5-13420H "
      "laptop, a handshake costs 1.49 ms (initiator) and 0.60 ms (responder), a message on an existing chain "
      "costs 2.2 microseconds to encrypt, and a round trip that includes a post-quantum ratchet step costs 0.51 ms. "
      "The main costs are bandwidth (about 11.7 KB per handshake and up to 2.3 KB of header per message) and the "
      "absence of a formal proof, both of which we discuss.", ABS),
    p("<b>Keywords</b> - post-quantum cryptography, ML-KEM, ML-DSA, secure messaging, X3DH, Double Ratchet, "
      "forward secrecy, post-compromise security, Rust", ABS),
]

# ---------------------------------------------------------------- 1
s += [p("1. Introduction", H1),
      p("Shor's algorithm [1] solves integer factorisation and discrete logarithms in polynomial time on a "
        "sufficiently large quantum computer, which would break RSA, finite-field and elliptic-curve "
        "Diffie-Hellman, and ECDSA. Messaging is exposed even before such a machine exists: an adversary can "
        "record encrypted traffic today and decrypt it once the capability arrives, a threat usually called "
        "<i>harvest now, decrypt later</i> [2]. In August 2024 NIST published the first post-quantum standards, "
        "ML-KEM [3] for key encapsulation and ML-DSA [4] for signatures, giving implementers stable targets."),
      p("Deployed secure messengers base their protocols on X3DH [7] and the Double Ratchet [8]. Recent "
        "deployments such as Signal's PQXDH [9] and Apple's iMessage PQ3 [14] add a post-quantum KEM to classical "
        "elliptic-curve key agreement (a <i>hybrid</i> design). Authentication in those protocols remains "
        "classical. This paper explores the other end of the design space: a protocol in which "
        "<i>all</i> public-key operations, including authentication, use the NIST post-quantum standards, "
        "implemented in a memory-safe language with no C dependencies."),
      p("Our contributions are:")]
s += bullets([
    "A pure post-quantum asynchronous handshake (Section 4.2). Prekeys are bound by ML-DSA signatures, "
    "session keys are derived from three ML-KEM encapsulations salted with a length-prefixed transcript hash, "
    "the initiator is authenticated by an ML-DSA signature over the transcript, and key confirmation is "
    "checked before one-time prekeys are consumed.",
    "A KEM-based Double Ratchet (Section 4.3) with authenticated headers, transactional decryption, and a "
    "bounded, oldest-first cache of skipped message keys.",
    "An open-source Rust implementation (Section 5) built on the RustCrypto ML-KEM and ML-DSA crates, with a "
    "160-test suite that includes negative tests for forgery, replay and state corruption (Section 7.1).",
    "Measurements of computation and computed communication costs (Sections 7.2 and 7.3), and a candid "
    "discussion of limitations, including the loss of initiator deniability and per-message bandwidth "
    "(Section 8).",
])

# ---------------------------------------------------------------- 2
s += [p("2. Background and Related Work", H1),
      p("2.1 ML-KEM and ML-DSA", H2),
      p("ML-KEM [3], standardised from CRYSTALS-Kyber [5], is an IND-CCA2-secure key-encapsulation mechanism "
        "based on the Module Learning With Errors problem. We use the ML-KEM-768 parameter set (NIST security "
        "category 3): public keys are 1184 bytes, ciphertexts 1088 bytes and shared secrets 32 bytes. Decapsulation "
        "uses implicit rejection, so a malformed ciphertext yields a pseudorandom secret rather than an error. "
        "ML-DSA [4], standardised from CRYSTALS-Dilithium [6], is a lattice-based signature scheme. We use ML-DSA-65 "
        "(category 3): public keys are 1952 bytes and signatures 3309 bytes. FIPS 204 lets a signature be bound to "
        "a <i>context string</i>, which we use for domain separation."),
      p("2.2 X3DH and the Double Ratchet", H2),
      p("X3DH [7] lets an initiator establish a shared key with an offline responder, who has published a "
        "<i>prekey bundle</i> holding an identity key, a signed prekey and optional one-time prekeys. The Double "
        "Ratchet [8] then derives a fresh key for every message from a symmetric hash chain, giving forward "
        "secrecy. Each change of speaker also mixes a new Diffie-Hellman output into a root key, which gives "
        "post-compromise security (recovery after a state compromise). Formal analyses of the Signal protocol "
        "include Cohn-Gordon et al. [10] and Alwen, Coretti and Dodis [11]."),
      p("2.3 Post-quantum messaging", H2),
      p("Diffie-Hellman cannot be replaced directly by a KEM, because a KEM is not symmetric and does not "
        "authenticate the encapsulator. Brendel et al. [12] studied post-quantum replacements for X3DH and "
        "identified the need for new primitives, such as split KEMs, to keep its properties. Hashimoto et al. [13] "
        "gave a generic post-quantum X3DH-like construction from KEMs and signatures that is secure against state "
        "leakage and deniable. Signal's PQXDH [9] adds an ML-KEM encapsulation to the classical X3DH secret, which "
        "protects confidentiality against a future quantum adversary while keeping elliptic-curve authentication. "
        "Apple's PQ3 [14] likewise combines elliptic-curve and post-quantum KEMs, both initially and in periodic "
        "ratchet steps. Quantrix differs from these deployments in being purely post-quantum, including "
        "authentication. It is closest in spirit to the KEM-plus-signature approach of [13], but it does not adopt "
        "that construction's deniability mechanisms (see Section 8)."),
      ]

# ---------------------------------------------------------------- 3
s += [p("3. Threat Model and Goals", H1),
      p("The adversary controls the network: it can read, drop, reorder, replay and inject messages, and it may "
        "later obtain a large quantum computer. It may compromise a party's stored state at some point in time "
        "(including ratchet secrets and chain keys) but not the party's random number generator after the "
        "compromise. Long-term identity keys are assumed to be distributed and verified by the application, for "
        "example by comparing fingerprints. Side channels and denial of service through resource exhaustion are "
        "addressed only partly (Section 8). Our goals are:")]
s += bullets([
    "<b>G1 Confidentiality and integrity</b> of messages against a quantum-capable network adversary.",
    "<b>G2 Mutual authentication</b>: the initiator explicitly, by signature; the responder implicitly, because "
    "only the holder of its KEM secret keys can derive the session keys.",
    "<b>G3 Forward secrecy</b>: compromising current state does not reveal earlier message keys.",
    "<b>G4 Post-compromise security</b>: after a compromise, security returns once uncompromised parties complete "
    "a ratchet round trip.",
    "<b>G5 Robustness</b>: forged, modified or replayed packets are rejected without changing session state, and "
    "the memory used for out-of-order delivery is bounded.",
])

# ---------------------------------------------------------------- 4
s += [p("4. Protocol Design", H1),
      p("4.1 Notation", H2),
      p("<i>KEM.Gen</i>, <i>KEM.Enc</i> and <i>KEM.Dec</i> denote ML-KEM-768. <i>Sign(sk, ctx, m)</i> and "
        "<i>Vfy(pk, ctx, m, sigma)</i> denote ML-DSA-65 with FIPS 204 context string <i>ctx</i>. "
        "<i>HKDF(salt, ikm, info, L)</i> is HKDF-SHA-256 [15], <i>HMAC</i> is HMAC-SHA-256 [16], and <i>H</i> is "
        "SHA-256. All labels are distinct ASCII strings (for example <font face='Courier'>PQC_TRANSCRIPT</font>), "
        "and || denotes concatenation."),
      p("4.2 Asynchronous handshake", H2),
      p("<b>Keys.</b> Each party holds an identity signing key pair (<i>IK</i><super>sig</super>) and an identity "
        "KEM key pair (<i>IK</i><super>kem</super>). The responder, Bob, also holds a signed prekey <i>SPK</i> "
        "(rotated periodically, with the previous one retained so that in-flight handshakes still succeed) and a "
        "pool of one-time prekeys <i>OPK</i>. Bob publishes the bundle"),
      eq("bundle = ( IK_B^sig, IK_B^kem, Sign(IK_B^sig, PQC_IDENTITY_SIG, IK_B^kem),",
         "           id_SPK, SPK_B, Sign(IK_B^sig, PQC_PREKEY_BINDING, id_SPK || SPK_B),",
         "           [ id_OPK, OPK_B ] )"),
      p("<b>Initiation.</b> Alice verifies both signatures and aborts if either fails. She then encapsulates to "
        "each of Bob's KEM keys and generates her first ratchet key pair:"),
      eq("(c1, k1) = KEM.Enc(SPK_B);   (c2, k2) = KEM.Enc(IK_B^kem);   [(c3, k3) = KEM.Enc(OPK_B)]",
         "(RPK_A, RSK_A) = KEM.Gen()"),
      p("Every public value is hashed into a transcript <i>T</i>. Each field is prefixed with its 64-bit length, "
        "and optional fields carry a presence flag, so different field boundaries never produce the same input:"),
      eq("T = H( PQC_TRANSCRIPT, version, IK_A^sig, IK_B^sig, IK_B^kem, id_SPK, SPK_B,",
         "       [id_OPK, OPK_B], c1, c2, [c3], RPK_A )"),
      p("The session keys are derived with the transcript as the HKDF salt:"),
      eq("RK0 || CK0 || K_conf = HKDF(salt = T, ikm = k1 || k2 [|| k3], PQC_HANDSHAKE_INIT, 96)",
         "sigma = Sign(IK_A^sig, PQC_TRANSCRIPT, T)",
         "tau   = HMAC(K_conf, PQC_KEY_CONFIRM || T)"),
      p("Alice sends <i>HandshakeInit</i> = (version, <i>IK</i><sub>A</sub><super>sig</super>, "
        "<i>IK</i><sub>B</sub><super>sig</super>, id<sub>SPK</sub>, [id<sub>OPK</sub>], c1, c2, [c3], "
        "<i>RPK</i><sub>A</sub>, sigma, tau)."),
      p("<b>Acceptance.</b> Bob checks the version and that the message names his identity, looks up the signed "
        "prekey by id (current or previous) and the one-time prekey, recomputes <i>T</i>, verifies sigma, "
        "decapsulates c1, c2 and c3, derives the same keys and checks tau in constant time. Only when every check "
        "passes is the one-time prekey deleted. A rejected message therefore cannot exhaust Bob's one-time "
        "prekeys, and an accepted message cannot be accepted again. Figure 1 summarises the exchange."),
      fig(diagrams.handshake(), "Fig. 1. Message flow of the post-quantum handshake.", scale=0.82),
      p("4.3 KEM Double Ratchet", H2),
      p("The handshake yields the root key RK0, Alice's first sending chain CK0 (Bob's first receiving chain), "
        "Alice's ratchet key pair, and the transcript hash, which every message then authenticates as session "
        "associated data. Each party keeps a root key, sending and receiving chain keys, its own current ratchet "
        "key pair and the peer's latest ratchet public key."),
      p("<b>Symmetric chain.</b> For each message the chain key advances, and the message key is expanded into an "
        "AES-256-GCM key and nonce:"),
      eq("CK_{n+1} = HMAC(CK_n, 0x01);   MK_n = HMAC(CK_n, 0x02)",
         "key || nonce = HKDF(salt = none, ikm = MK_n, PQC_MESSAGE_KEY, 32 + 12)"),
      p("Every message key is used exactly once, so a nonce derived from it is never reused with the same key."),
      p("<b>KEM ratchet step.</b> When a party receives a message under a new ratchet public key <i>RPK</i>, it "
        "decapsulates the KEM ciphertext in the header with its own ratchet secret and derives a new root key and "
        "receiving chain. When it next sends, it encapsulates to the peer's latest ratchet key and generates a "
        "fresh key pair of its own:"),
      eq("receive:  k      = KEM.Dec(RSK_self, c)",
         "          RK'  || CK_recv = HKDF(salt = RK,  ikm = k, PQC_ROOT_KEY, 64)",
         "send:     (c, k) = KEM.Enc(RPK_peer)",
         "          RK'' || CK_send = HKDF(salt = RK', ikm = k, PQC_ROOT_KEY, 64)",
         "          (RPK_self, RSK_self) = KEM.Gen()"),
      p("This mirrors the Diffie-Hellman ratchet of [8]. The asymmetry of a KEM is handled by sending the "
        "ciphertext c together with the sender's new public key, which the peer will encapsulate to on its next "
        "reply. Figure 2 shows the key schedule."),
      fig(diagrams.ratchet(), "Fig. 2. Key schedule of the KEM Double Ratchet."),
      p("<b>Header authentication and transactional decryption.</b> A header holds the sender's ratchet public "
        "key, the KEM ciphertext of the current sending chain (absent on the initiator's first chain), the length "
        "of the previous sending chain and the message number (Fig. 3). The AEAD associated data is "
        "len(AD) || AD || encode(header), where AD is the transcript hash and encode is a canonical, "
        "length-prefixed encoding. Decryption runs on a copy of the ratchet state, and the copy replaces the "
        "original only after the AES-GCM tag verifies. A forged header, for example one carrying a fake ratchet "
        "key, therefore cannot advance or corrupt the session."),
      fig(diagrams.packet(), "Fig. 3. Encrypted message layout."),
      p("<b>Out-of-order delivery.</b> When a message number is ahead of the receiving chain, the intermediate "
        "message keys are derived and cached, keyed by (H(RPK), n). At most <i>max_skip</i> keys (default 1000) "
        "may be skipped per chain. The cache has a fixed capacity and evicts the oldest entry first. Message "
        "numbers below the chain position that are not in the cache are rejected as replays."),
      ]

# ---------------------------------------------------------------- 5
s += [p("5. Implementation", H1),
      p("Quantrix is a Rust 2021 crate of about 5,000 lines (excluding tests). ML-KEM and ML-DSA come from the "
        "pure-Rust RustCrypto crates <font face='Courier'>ml-kem</font> 0.3.4 and <font face='Courier'>ml-dsa</font> "
        "0.1.2 [19], and AES-GCM, SHA-2, HMAC and HKDF from RustCrypto as well. The crate has no C or assembly "
        "dependencies, so it builds with the standard Rust toolchain on every supported target. Secret keys are "
        "stored as seeds: 64 bytes for ML-KEM and 32 bytes for ML-DSA, expanded on use. All secret material is wrapped in "
        "<font face='Courier'>Zeroizing</font> containers that clear memory when dropped, and <i>Debug</i> output "
        "redacts secrets. MAC tags are compared in constant time. Session state can be serialised for storage. "
        "Figure 4 shows the module structure."),
      fig(diagrams.architecture(), "Fig. 4. Module architecture of the Quantrix library."),
      p("The public API is small: <font face='Courier'>X3DH::initiate</font> and "
        "<font face='Courier'>X3DH::accept</font> run the handshake, and "
        "<font face='Courier'>Session::from_handshake</font>, <font face='Courier'>encrypt</font>, "
        "<font face='Courier'>decrypt</font>, <font face='Courier'>to_bytes</font> and "
        "<font face='Courier'>from_bytes</font> manage sessions. Configurable <font face='Courier'>SessionLimits</font> "
        "bound the message size, the skipped-key cache and the per-chain skip distance."),
      ]

# ---------------------------------------------------------------- 6
s += [p("6. Security Analysis", H1),
      p("We give an informal argument for each goal and map it to the mechanism and to the tests that exercise it "
        "(Table 1). The argument is <i>not</i> a proof: a reduction-based or symbolic analysis remains future work "
        "(Section 9)."),
      p("<b>G1, G2.</b> The session keys depend on k1 and k2, which only the holders of SPK<sub>B</sub> and "
        "IK<sub>B</sub><super>kem</super> can recover, given the IND-CCA2 security of ML-KEM. This makes Bob "
        "implicitly authenticated, assuming Alice verified the bundle signatures against an identity she trusts. "
        "Alice is explicitly authenticated by sigma, an ML-DSA signature over <i>T</i>, which covers both "
        "identities, every prekey, every ciphertext and her ratchet key. Any substitution changes <i>T</i>, which "
        "invalidates sigma and the derived keys and so causes tau to fail. Context strings keep signatures made for "
        "one purpose (identity binding, prekey binding, transcript) from verifying in another. After the "
        "handshake, AES-256-GCM with header-bound associated data protects every message."),
      p("<b>G3.</b> Chain keys are advanced with a one-way function and the old value is overwritten. Message keys "
        "are deleted after use, except for skipped keys held in the bounded cache, which are exposed by a "
        "compromise until they are used or evicted. This is the same trade-off as in [8]."),
      p("<b>G4.</b> Suppose an adversary learns Bob's full state, including RK and his ratchet secret. Alice's "
        "next reply encapsulates to Bob's current ratchet key, which the adversary can decapsulate. However, Alice "
        "also generates a fresh key pair. Bob's next reply encapsulates to that new key, and the resulting secret "
        "is unknown to a passive adversary, so the root key heals. Healing therefore takes at most one round trip "
        "after the compromise. An active adversary that impersonates a party immediately after compromise is not "
        "prevented, as in [8]."),
      p("<b>G5.</b> The canonical header encoding is part of the AEAD associated data, so any change to the header "
        "causes tag failure. Because state is committed only after the tag verifies, forgeries leave the session "
        "unchanged. Replays are rejected through the chain position and single-use cached keys. The skip bound and "
        "cache capacity limit the work and memory an attacker can force per message."),
      table("Table 1. Security goals, mechanisms and the tests that exercise them.", [
          ["Goal", "Mechanism", "Tests (examples)"],
          ["G1 Confidentiality / integrity", "ML-KEM key agreement; AES-256-GCM with header and transcript AD",
           "every_header_field_is_authenticated; message_from_another_session_is_rejected"],
          ["G2 Authentication", "Signed prekeys; ML-DSA over transcript T; key-confirmation tag",
           "forged bundle, wrong responder, modified transcript rejected (12 handshake tests)"],
          ["G3 Forward secrecy", "One-way chain; message keys deleted after use",
           "compromise tests: earlier messages stay unreadable (6 tests)"],
          ["G4 Post-compromise security", "Fresh ML-KEM encapsulation and key pair on every change of speaker",
           "post_compromise_security_heals_after_one_round_trip; attacker_cannot_impersonate_with_stolen_state_after_healing"],
          ["G5 Robustness", "Transactional decryption; replay rejection; skip and cache bounds",
           "12 replay/tamper tests; skip-limit and eviction tests"],
      ], [38 * mm, 66 * mm, 66 * mm]),
      ]

# ---------------------------------------------------------------- 7
s += [p("7. Evaluation", H1),
      p("7.1 Correctness testing", H2),
      p("The suite contains 160 tests: 99 unit tests, 60 integration tests and 1 documentation example, and all "
        "pass. Integration tests cover the handshake (12), the ratchet (9), replay and tampering (12), state "
        "compromise (6), known-answer vectors (10) and end-to-end sessions with persistence (11). The known-answer "
        "tests check HKDF against RFC 5869 [15], HMAC against RFC 4231 [17] and AES-GCM against a GCM reference "
        "vector [18]. For ML-KEM and ML-DSA they check sizes and round-trip behaviour; conformance of those "
        "primitives to FIPS 203/204 relies on the upstream crates' own test vectors."),
      p("7.2 Computation cost", H2),
      p("Benchmarks used Criterion.rs 0.5.1 [20] (100 samples per operation) on an Intel Core i5-13420H laptop with "
        "16 GB RAM, running Windows 11 and rustc 1.98.1. They ran on a single thread with an optimised build "
        "(opt-level 3, LTO). Table 2 lists medians with 95% confidence intervals, and Fig. 5 compares the main "
        "operations. ML-DSA signing uses rejection sampling, so its cost varies with the key and message. A separate "
        "abbreviated run with a different random key gave a 432 microsecond median, against 906 microseconds "
        "here."),
      table("Table 2. Median time per operation, with 95% confidence interval (Criterion.rs).", [
          ["Operation", "Median", "95% CI"],
          ["ML-KEM-768 KeyGen / Encaps / Decaps", "54.70 / 61.82 / 121.89 us", "54.13-55.37 / 60.10-63.75 / 120.63-123.36 us"],
          ["ML-DSA-65 KeyGen", "288.26 us", "284.70-292.01 us"],
          ["ML-DSA-65 Sign / Verify (64 B)", "906.03 / 152.44 us", "888.16-928.22 / 150.90-154.20 us"],
          ["Handshake: initiate", "1.489 ms", "1.464-1.515 ms"],
          ["Handshake: accept", "600.56 us", "585.55-616.62 us"],
          ["Encrypt, same chain (256 B)", "2.22 us", "2.20-2.25 us"],
          ["Encrypt + decrypt, same chain (256 B)", "5.15 us", "5.10-5.21 us"],
          ["Round trip with two KEM ratchet steps (256 B each way)", "506.28 us", "502.20-510.61 us"],
          ["AES-256-GCM encrypt 1 KiB / 16 KiB / 1 MiB", "0.786 / 9.75 / 863.3 us", "1.21 / 1.57 / 1.13 GiB/s"],
          ["HKDF-SHA-256 (64 B out) / HMAC-SHA-256 (32 B)", "501.0 / 186.2 ns", "495.6-506.3 / 184.5-188.1 ns"],
      ], [72 * mm, 42 * mm, 56 * mm]),
      fig(diagrams.perf_bars([
          ("ML-KEM-768 encapsulate", 61.820, diagrams.AMBER),
          ("ML-KEM-768 decapsulate", 121.89, diagrams.AMBER),
          ("ML-DSA-65 sign (64 B)", 906.03, diagrams.AMBER),
          ("ML-DSA-65 verify (64 B)", 152.44, diagrams.AMBER),
          ("Handshake: initiate", 1488.8, diagrams.BLUE),
          ("Handshake: accept", 600.56, diagrams.BLUE),
          ("Round trip with KEM ratchet (256 B)", 506.28, diagrams.BLUE),
          ("Encrypt + decrypt, same chain (256 B)", 5.1530, diagrams.GREEN),
      ]), "Fig. 5. Median cost of the main operations (linear scale)."),
      p("The initiator's handshake cost is dominated by three encapsulations, one key generation, two signature "
        "verifications and one signature. The responder performs one verification and three decapsulations, which "
        "makes acceptance about 2.5 times cheaper. Within a chain, a message costs microseconds. A change of speaker "
        "adds one encapsulation and one key generation at the sender and one decapsulation at the receiver. The "
        "measured round trip, which contains two such steps, is about 0.5 ms."),
      p("7.3 Communication cost", H2),
      p("Table 3 gives the size of the cryptographic payload, computed from the FIPS 203/204 parameter sizes and "
        "the protocol fields. Identifiers are 4 bytes each. Serialisation framing is excluded, and the reference "
        "JSON serialisation adds more."),
      table("Table 3. Cryptographic payload sizes (bytes), computed from the protocol fields.", [
          ["Item", "With one-time prekey", "Without"],
          ["Prekey bundle (fetched by the initiator)", "12,130", "10,942"],
          ["HandshakeInit (initiator to responder)", "11,705", "10,613"],
          ["Message header, chain started by a KEM ratchet step (every message)", "2,280", "-"],
          ["Message header, initiator's first chain (no KEM ciphertext)", "1,192", "-"],
          ["AEAD expansion per message", "16", "16"],
      ], [100 * mm, 38 * mm, 32 * mm]),
      p("For comparison, X25519 keys are 32 bytes. The cost of post-quantum security here lies mainly in bandwidth "
        "rather than computation. Because the ratchet public key and the current KEM ciphertext are repeated in "
        "every header of a chain, a chain's first message can be lost or reordered without breaking decryption. The "
        "price is about 2.3 KB on every message (Section 8)."),
      ]

# ---------------------------------------------------------------- 8
s += [p("8. Discussion and Limitations", H1)]
s += bullets([
    "<b>No formal proof.</b> Section 6 is an informal argument. The protocol has not been analysed in a "
    "computational model (as in [10], [11], [13]) or with a symbolic tool such as ProVerif [21] or Tamarin [22].",
    "<b>Initiator deniability is lost.</b> Alice signs the transcript with her long-term ML-DSA key, which is "
    "transferable evidence that she started a session with Bob. Classical X3DH is designed to avoid this. "
    "Deniable post-quantum alternatives exist, for example the ring-signature-based approach of [13].",
    "<b>Pure rather than hybrid.</b> If ML-KEM or ML-DSA were broken classically, Quantrix would have no fallback. "
    "Hybrid deployments [9], [14] hedge against this, and a hybrid mode (X25519 + ML-KEM) is a natural extension.",
    "<b>Bandwidth.</b> Handshakes of about 11-12 KB and headers of up to 2.3 KB may matter on constrained links. "
    "Sending the KEM ciphertext only until the peer acknowledges the new chain, or ratcheting less often as in "
    "PQ3 [14], would reduce the overhead.",
    "<b>Replay without one-time prekeys.</b> As in X3DH, a handshake that uses no one-time prekey can be replayed "
    "to the responder. The duplicate session is unreadable to the attacker, but applications should keep the "
    "one-time prekey pool stocked.",
    "<b>Implementation assurance.</b> Neither Quantrix nor the ML-KEM/ML-DSA crates it uses has been audited, and "
    "constant-time behaviour has not been measured on target hardware. Identity verification, key distribution "
    "and group messaging are left to the application.",
])

# ---------------------------------------------------------------- 9
s += [p("9. Conclusion and Future Work", H1),
      p("We have described Quantrix, a pure post-quantum asynchronous handshake and KEM Double Ratchet built "
        "on ML-KEM-768 and ML-DSA-65 and implemented in memory-safe Rust. On a mid-range laptop the computational "
        "overhead is small: a handshake takes under 1.5 ms for the initiator and 0.6 ms for the responder, and a "
        "full ratchet round trip about 0.5 ms (Table 2). The dominant cost is message size (Table 3). Future work "
        "includes a symbolic and computational security analysis, a deniable authentication option, an optional "
        "hybrid mode, reduced header overhead, full ACVP test-vector coverage, side-channel evaluation on embedded "
        "and mobile targets, and group messaging."),
      p("Acknowledgments", H1),
      p("This project was awarded Second Prize at VIT InnoHack 2026. [Add funding, mentors and other "
        "acknowledgments here.]"),
      p("Code Availability", H1),
      p("Source code, tests and benchmarks: https://github.com/Mr-IR0k-oo1/Quantrix-Crypto-Core-Rust-Edition-"),
      ]

# ---------------------------------------------------------------- references
REFS = [
    "P. W. Shor, \"Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum "
    "computer,\" <i>SIAM J. Comput.</i>, vol. 26, no. 5, pp. 1484-1509, 1997.",
    "M. Mosca, \"Cybersecurity in an era with quantum computers: Will we be ready?\" <i>IEEE Security &amp; "
    "Privacy</i>, vol. 16, no. 5, pp. 38-41, 2018.",
    "National Institute of Standards and Technology, \"Module-Lattice-Based Key-Encapsulation Mechanism "
    "Standard,\" FIPS 203, Aug. 2024.",
    "National Institute of Standards and Technology, \"Module-Lattice-Based Digital Signature Standard,\" "
    "FIPS 204, Aug. 2024.",
    "J. Bos, L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, J. M. Schanck, P. Schwabe, G. Seiler and D. Stehle, "
    "\"CRYSTALS - Kyber: A CCA-secure module-lattice-based KEM,\" in <i>Proc. IEEE EuroS&amp;P</i>, 2018, "
    "pp. 353-367.",
    "L. Ducas, E. Kiltz, T. Lepoint, V. Lyubashevsky, P. Schwabe, G. Seiler and D. Stehle, \"CRYSTALS-Dilithium: "
    "A lattice-based digital signature scheme,\" <i>IACR Trans. Cryptographic Hardware and Embedded Systems</i>, "
    "vol. 2018, no. 1, pp. 238-268, 2018.",
    "M. Marlinspike and T. Perrin, \"The X3DH Key Agreement Protocol,\" Signal specification, rev. 1, 2016.",
    "T. Perrin and M. Marlinspike, \"The Double Ratchet Algorithm,\" Signal specification, rev. 1, 2016.",
    "E. Kret and R. Schmidt, \"The PQXDH Key Agreement Protocol,\" Signal specification, 2023.",
    "K. Cohn-Gordon, C. Cremers, B. Dowling, L. Garratt and D. Stebila, \"A formal security analysis of the "
    "Signal messaging protocol,\" <i>J. Cryptology</i>, vol. 33, pp. 1914-1983, 2020.",
    "J. Alwen, S. Coretti and Y. Dodis, \"The Double Ratchet: Security notions, proofs, and modularization for "
    "the Signal protocol,\" in <i>Proc. EUROCRYPT 2019</i>, LNCS 11476, pp. 129-158.",
    "J. Brendel, M. Fischlin, F. Gunther, C. Janson and D. Stebila, \"Towards post-quantum security for "
    "Signal's X3DH handshake,\" in <i>Proc. SAC 2020</i>, LNCS 12804, pp. 404-430.",
    "K. Hashimoto, S. Katsumata, K. Kwiatkowski and T. Prest, \"An efficient and generic construction for "
    "Signal's handshake (X3DH): Post-quantum, state leakage secure, and deniable,\" in <i>Proc. PKC 2021</i>, "
    "LNCS 12711, pp. 410-440.",
    "Apple Security Engineering and Architecture, \"iMessage with PQ3: The new state of the art in "
    "quantum-secure messaging at scale,\" Apple Security Research blog, Feb. 2024.",
    "H. Krawczyk and P. Eronen, \"HMAC-based Extract-and-Expand Key Derivation Function (HKDF),\" RFC 5869, 2010.",
    "H. Krawczyk, M. Bellare and R. Canetti, \"HMAC: Keyed-Hashing for Message Authentication,\" RFC 2104, 1997.",
    "M. Nystrom, \"Identifiers and Test Vectors for HMAC-SHA-224, HMAC-SHA-256, HMAC-SHA-384, and "
    "HMAC-SHA-512,\" RFC 4231, 2005.",
    "M. Dworkin, \"Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC,\" "
    "NIST SP 800-38D, 2007.",
    "RustCrypto project, \"ml-kem\" (v0.3.4) and \"ml-dsa\" (v0.1.2) Rust crates, https://github.com/RustCrypto.",
    "Criterion.rs: statistics-driven micro-benchmarking for Rust, v0.5.1, https://github.com/bheisler/criterion.rs.",
    "B. Blanchet, \"Modeling and verifying security protocols with the applied pi calculus and ProVerif,\" "
    "<i>Foundations and Trends in Privacy and Security</i>, vol. 1, no. 1-2, pp. 1-135, 2016.",
    "S. Meier, B. Schmidt, C. Cremers and D. Basin, \"The TAMARIN prover for the symbolic analysis of security "
    "protocols,\" in <i>Proc. CAV 2013</i>, LNCS 8044, pp. 696-701.",
]
s.append(p("References", H1))
s += [Paragraph(f"[{i}]&nbsp;&nbsp;{r}", REF) for i, r in enumerate(REFS, 1)]

SimpleDocTemplate(OUT, pagesize=A4, leftMargin=20 * mm, rightMargin=20 * mm, topMargin=18 * mm,
                  bottomMargin=18 * mm, title="Quantrix: A Pure Post-Quantum Handshake and KEM Double Ratchet",
                  author="[Author]", subject="Post-quantum secure messaging").build(
    s, onFirstPage=footer, onLaterPages=footer)
print("ok", OUT)
