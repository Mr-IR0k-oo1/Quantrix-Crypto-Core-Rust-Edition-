/// Cryptographic constants for the Post-Quantum Double Ratchet protocol.
///
/// All key sizes are in bytes. Protocol labels are used for domain separation
/// with HKDF to prevent key reuse across different purposes.

// ============================================================================
// POST-QUANTUM CRYPTOGRAPHY KEY SIZES (ML-KEM-768 / FIPS 203, ML-DSA-65 / FIPS 204)
// ============================================================================

/// ML-KEM-768 public key size (1184 bytes)
pub const KEM_PUBLIC_KEY_SIZE: usize = 1184;

/// ML-KEM-768 secret key size: the 64-byte FIPS 203 seed (d || z)
pub const KEM_SECRET_KEY_SIZE: usize = 64;

/// ML-KEM-768 ciphertext size (1088 bytes)
pub const KEM_CIPHERTEXT_SIZE: usize = 1088;

/// ML-KEM-768 shared secret size (32 bytes)
pub const KEM_SHARED_SECRET_SIZE: usize = 32;

/// ML-DSA-65 public key size (1952 bytes)
pub const SIGNATURE_PUBLIC_KEY_SIZE: usize = 1952;

/// ML-DSA-65 secret key size: the 32-byte FIPS 204 seed (xi)
pub const SIGNATURE_SECRET_KEY_SIZE: usize = 32;

/// ML-DSA-65 signature size (3309 bytes)
pub const SIGNATURE_SIZE: usize = 3309;

// ============================================================================
// SYMMETRIC ENCRYPTION (AES-256-GCM)
// ============================================================================

/// AES-256 key size (32 bytes = 256 bits)
pub const SYMMETRIC_KEY_SIZE: usize = 32;

/// AES-GCM nonce size (12 bytes = 96 bits)
pub const SYMMETRIC_NONCE_SIZE: usize = 12;

/// AES-GCM tag size (16 bytes = 128 bits)
pub const SYMMETRIC_TAG_SIZE: usize = 16;

// ============================================================================
// KEY DERIVATION & HASH
// ============================================================================

/// SHA-256 hash output size (32 bytes)
pub const HASH_SIZE: usize = 32;

/// HMAC-SHA256 output size (32 bytes)
pub const HMAC_SIZE: usize = 32;

/// HKDF info parameter size (typically 16-32 bytes)
pub const HKDF_INFO_SIZE: usize = 32;

// ============================================================================
// DOUBLE RATCHET PROTOCOL
// ============================================================================

/// Chain key size (32 bytes = 256 bits)
pub const CHAIN_KEY_SIZE: usize = 32;

/// Message key size (32 bytes = 256 bits)
pub const MESSAGE_KEY_SIZE: usize = 32;

/// Root key size (32 bytes = 256 bits)
pub const ROOT_KEY_SIZE: usize = 32;

/// KEM ratchet key size (32 bytes)
pub const RATCHET_KEY_SIZE: usize = 32;

// ============================================================================
// PREKEYS & SESSION MANAGEMENT
// ============================================================================

/// One-time prekey rotation threshold (250 keys)
pub const PREKEY_ROTATION_THRESHOLD: usize = 250;

/// One-time prekey pool target size (1000 keys)
pub const PREKEY_POOL_TARGET: usize = 1000;

/// Signed prekey rotation interval (7 days in seconds)
pub const SIGNED_PREKEY_ROTATION_INTERVAL: u64 = 7 * 24 * 60 * 60;

/// Maximum number of skipped message keys (1000)
pub const MAX_SKIPPED_KEYS: usize = 1000;

/// Replay detection window (128 messages)
pub const REPLAY_WINDOW_SIZE: u32 = 128;

// ============================================================================
// PROTOCOL FRAME & MESSAGE LIMITS
// ============================================================================

/// Maximum plaintext message size (1 MB)
pub const MAX_MESSAGE_SIZE: usize = 1024 * 1024;

/// Minimum plaintext message size (1 byte)
pub const MIN_MESSAGE_SIZE: usize = 1;

/// Maximum ciphertext size (message + tag + nonce overhead)
pub const MAX_CIPHERTEXT_SIZE: usize = MAX_MESSAGE_SIZE + SYMMETRIC_TAG_SIZE + SYMMETRIC_NONCE_SIZE;

/// Maximum ratchet metadata size (1 KB)
pub const MAX_RATCHET_METADATA_SIZE: usize = 1024;

// ============================================================================
// DOMAIN SEPARATION LABELS (for HKDF and HMAC)
// ============================================================================

/// Label for handshake initialization key derivation
pub const LABEL_HANDSHAKE_INIT: &[u8] = b"PQC_HANDSHAKE_INIT";

/// Label for root key derivation from KEM shared secret
pub const LABEL_ROOT_KEY: &[u8] = b"PQC_ROOT_KEY";

/// Label for chain key initialization
pub const LABEL_CHAIN_KEY: &[u8] = b"PQC_CHAIN_KEY";

/// Label for expanding a message key into an AEAD key and nonce
pub const LABEL_MESSAGE_KEY: &[u8] = b"PQC_MESSAGE_KEY";

/// Label for KEM ratchet key
pub const LABEL_KEM_RATCHET: &[u8] = b"PQC_KEM_RATCHET";

/// Signing context for signed prekey bindings
pub const LABEL_PREKEY_BINDING: &[u8] = b"PQC_PREKEY_BINDING";

/// Signing context for binding the identity KEM key to the identity signing key
pub const LABEL_IDENTITY_SIG: &[u8] = b"PQC_IDENTITY_SIG";

/// Label for protocol transcript hashing / transcript signatures
pub const LABEL_TRANSCRIPT: &[u8] = b"PQC_TRANSCRIPT";

/// Label for key confirmation in handshake
pub const LABEL_KEY_CONFIRM: &[u8] = b"PQC_KEY_CONFIRM";

/// Label prefix for message-header associated data
pub const LABEL_MESSAGE_HEADER: &[u8] = b"PQC_MESSAGE_HEADER";

// ============================================================================
// REPLAY DETECTION
// ============================================================================

/// Replay window block index for distributed window
pub const REPLAY_WINDOW_BLOCKS: usize = 4; // 4 blocks × 32 bits = 128-bit window

/// Bits per replay window block
pub const REPLAY_WINDOW_BLOCK_BITS: usize = 32;

// ============================================================================
// PROTOCOL VERSIONING
// ============================================================================

/// Major version of the protocol (0 = experimental)
pub const PROTOCOL_VERSION_MAJOR: u16 = 0;

/// Minor version of the protocol (1 = initial release)
pub const PROTOCOL_VERSION_MINOR: u16 = 1;

/// Current protocol version combined
pub const PROTOCOL_VERSION: u32 = ((PROTOCOL_VERSION_MAJOR as u32) << 16) | (PROTOCOL_VERSION_MINOR as u32);

// ============================================================================
// CRYPTOGRAPHIC BOUNDARIES
// ============================================================================

/// Maximum age of a chain key before forced ratchet (KEM operation)
pub const CHAIN_KEY_MAX_AGE: u32 = 100;

/// Maximum number of messages per chain key before new KEM ratchet
pub const MESSAGES_PER_KEM_RATCHET: u32 = 1000;

/// Maximum number of message keys that may be skipped in one receiving chain
/// (bounds the work an attacker-chosen message number can cause)
pub const MAX_FORWARD_RATCHET_ITERATIONS: u32 = 1000;

/// Minimum random bytes for nonce generation
pub const SECURE_RANDOM_SIZE: usize = 32;
