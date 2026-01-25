/// Centralized error type for all cryptographic operations.
///
/// `CryptoError` provides fine-grained error categorization for:
/// - Cryptographic operation failures
/// - Protocol violations
/// - Key management errors
/// - Replay and ordering attacks
/// - State consistency issues

use thiserror::Error;

#[derive(Error, Debug, Clone)]
pub enum CryptoError {
    // ========================================================================
    // KEY GENERATION & MANAGEMENT
    // ========================================================================

    #[error("KEM public key generation failed")]
    KEMPublicKeyGenerationFailed,

    #[error("KEM keypair generation failed")]
    KEMKeypairGenerationFailed,

    #[error("KEM encapsulation failed")]
    KEMEncapsulationFailed,

    #[error("KEM decapsulation failed")]
    KEMDecapsulationFailed,

    #[error("KEM shared secret derivation failed")]
    KEMSharedSecretFailed,

    #[error("Invalid KEM public key: {0}")]
    InvalidKEMPublicKey(String),

    #[error("Invalid KEM secret key: {0}")]
    InvalidKEMSecretKey(String),

    #[error("Invalid KEM ciphertext: {0}")]
    InvalidKEMCiphertext(String),

    // ========================================================================
    // SIGNATURE OPERATIONS
    // ========================================================================

    #[error("Dilithium keypair generation failed")]
    DilithiumKeypairGenerationFailed,

    #[error("Dilithium signature operation failed: {0}")]
    DilithiumSignatureFailed(String),

    #[error("Dilithium signature verification failed")]
    DilithiumSignatureVerificationFailed,

    #[error("Invalid Dilithium public key")]
    InvalidDilithiumPublicKey,

    #[error("Invalid Dilithium secret key")]
    InvalidDilithiumSecretKey,

    #[error("Invalid signature format")]
    InvalidSignatureFormat,

    // ========================================================================
    // SYMMETRIC ENCRYPTION (AES-256-GCM)
    // ========================================================================

    #[error("AES-GCM encryption failed: {0}")]
    AESEncryptionFailed(String),

    #[error("AES-GCM decryption failed: {0}")]
    AESDecryptionFailed(String),

    #[error("Invalid AES key size: expected {expected}, got {got}")]
    InvalidAESKeySize { expected: usize, got: usize },

    #[error("Invalid AES nonce size: expected {expected}, got {got}")]
    InvalidAESNonceSize { expected: usize, got: usize },

    #[error("Invalid AES ciphertext: {0}")]
    InvalidAESCiphertext(String),

    // ========================================================================
    // KEY DERIVATION
    // ========================================================================

    #[error("HKDF key derivation failed: {0}")]
    HKDFDerivationFailed(String),

    #[error("HMAC-SHA256 operation failed")]
    HMACOperationFailed,

    #[error("Invalid HKDF input key material")]
    InvalidHKDFInput,

    #[error("Key derivation output size exceeds maximum")]
    KDFOutputTooLarge,

    // ========================================================================
    // RANDOMNESS & ENTROPY
    // ========================================================================

    #[error("Random number generation failed: {0}")]
    RandomGenerationFailed(String),

    #[error("Insufficient entropy available")]
    InsufficientEntropy,

    // ========================================================================
    // DOUBLE RATCHET PROTOCOL
    // ========================================================================

    #[error("Ratchet not initialized")]
    RatchetNotInitialized,

    #[error("Invalid ratchet state")]
    InvalidRatchetState,

    #[error("Ratchet operation failed: {0}")]
    RatchetOperationFailed(String),

    #[error("Failed to perform KEM ratchet step")]
    KemRatchetStepFailed,

    #[error("Failed to perform chain ratchet step")]
    ChainRatchetStepFailed,

    #[error("Chain key exhausted (max messages reached)")]
    ChainKeyExhausted,

    #[error("Skipped keys cache overflow")]
    SkippedKeysCacheOverflow,

    // ========================================================================
    // REPLAY & ORDERING ATTACKS
    // ========================================================================

    #[error("Replay attack detected: message number {message_num} already received")]
    ReplayAttack { message_num: u64 },

    #[error("Out-of-order message: expected {expected}, got {got}")]
    OutOfOrderMessage { expected: u64, got: u64 },

    #[error("Message too far in future: generation {generation}")]
    MessageTooFarInFuture { generation: u64 },

    #[error("Insufficient replay detection state")]
    InsufficientReplayState,

    // ========================================================================
    // HANDSHAKE PROTOCOL
    // ========================================================================

    #[error("Handshake initialization failed")]
    HandshakeInitFailed,

    #[error("Handshake message parsing failed: {0}")]
    HandshakeParsingFailed(String),

    #[error("Handshake verification failed: {0}")]
    HandshakeVerificationFailed(String),

    #[error("Invalid handshake state")]
    InvalidHandshakeState,

    #[error("Handshake transcript validation failed")]
    HandshakeTranscriptMismatch,

    #[error("Handshake identity verification failed")]
    HandshakeIdentityVerificationFailed,

    #[error("Prekey binding signature verification failed")]
    PrekeyBindingVerificationFailed,

    // ========================================================================
    // SESSION MANAGEMENT
    // ========================================================================

    #[error("Session not established")]
    SessionNotEstablished,

    #[error("Session already established")]
    SessionAlreadyEstablished,

    #[error("Session state corruption detected")]
    SessionStateCorrupted,

    #[error("Session limits exceeded")]
    SessionLimitsExceeded,

    #[error("Session expired")]
    SessionExpired,

    // ========================================================================
    // IDENTITY & VERIFICATION
    // ========================================================================

    #[error("Identity key not found")]
    IdentityKeyNotFound,

    #[error("Identity verification failed")]
    IdentityVerificationFailed,

    #[error("Identity key mismatch")]
    IdentityKeyMismatch,

    #[error("Invalid identity key format")]
    InvalidIdentityKeyFormat,

    // ========================================================================
    // PREKEYS
    // ========================================================================

    #[error("Signed prekey not found")]
    SignedPrekeyNotFound,

    #[error("Signed prekey expired")]
    SignedPrekeyExpired,

    #[error("One-time prekey not found")]
    OneTimePrekeyNotFound,

    #[error("Prekey pool exhausted")]
    PrekeyPoolExhausted,

    #[error("Invalid prekey format")]
    InvalidPrekeyFormat,

    #[error("Prekey signature verification failed")]
    PrekeySignatureVerificationFailed,

    // ========================================================================
    // SERIALIZATION & ENCODING
    // ========================================================================

    #[error("Serialization failed: {0}")]
    SerializationFailed(String),

    #[error("Deserialization failed: {0}")]
    DeserializationFailed(String),

    #[error("Invalid message format")]
    InvalidMessageFormat,

    #[error("Invalid message header")]
    InvalidMessageHeader,

    #[error("Message size exceeds maximum: {size}")]
    MessageSizeExceeded { size: usize },

    #[error("Message size too small: {size}")]
    MessageSizeTooSmall { size: usize },

    #[error("Base64 encoding failed: {0}")]
    Base64EncodingFailed(String),

    #[error("Base64 decoding failed: {0}")]
    Base64DecodingFailed(String),

    #[error("Hex encoding failed: {0}")]
    HexEncodingFailed(String),

    #[error("Hex decoding failed: {0}")]
    HexDecodingFailed(String),

    // ========================================================================
    // STORAGE & PERSISTENCE
    // ========================================================================

    #[error("Storage operation failed: {0}")]
    StorageOperationFailed(String),

    #[error("Key not found in storage")]
    KeyNotFoundInStorage,

    #[error("Storage backend error: {0}")]
    StorageBackendError(String),

    #[error("Storage persistence failed")]
    StoragePersistenceFailed,

    // ========================================================================
    // PROTOCOL VIOLATIONS
    // ========================================================================

    #[error("Protocol version mismatch")]
    ProtocolVersionMismatch,

    #[error("Invalid protocol state for operation")]
    InvalidProtocolState,

    #[error("Protocol constraint violation: {0}")]
    ProtocolConstraintViolation(String),

    #[error("Algorithm not supported: {0}")]
    UnsupportedAlgorithm(String),

    // ========================================================================
    // INTERNAL ERRORS
    // ========================================================================

    #[error("Internal error: {0}")]
    InternalError(String),

    #[error("Unrecoverable cryptographic failure")]
    UnrecoverableFailure,

    #[error("State machine invariant violated")]
    InvariantViolation,

    // ========================================================================
    // FFI ERRORS
    // ========================================================================

    #[error("FFI call failed: {0}")]
    FFICallFailed(String),

    #[error("FFI pointer invalid")]
    FFIPointerInvalid,

    #[error("FFI conversion failed: {0}")]
    FFIConversionFailed(String),
}

impl CryptoError {
    /// Check if this error represents a security violation (attack detected)
    pub fn is_security_violation(&self) -> bool {
        matches!(
            self,
            CryptoError::ReplayAttack { .. }
                | CryptoError::OutOfOrderMessage { .. }
                | CryptoError::DilithiumSignatureVerificationFailed
                | CryptoError::HandshakeIdentityVerificationFailed
                | CryptoError::IdentityVerificationFailed
                | CryptoError::IdentityKeyMismatch
                | CryptoError::PrekeySignatureVerificationFailed
                | CryptoError::SessionStateCorrupted
                | CryptoError::MessageTooFarInFuture { .. }
        )
    }

    /// Check if this error is recoverable
    pub fn is_recoverable(&self) -> bool {
        !matches!(
            self,
            CryptoError::UnrecoverableFailure
                | CryptoError::InvariantViolation
                | CryptoError::FFIPointerInvalid
        )
    }

    /// Get the error category for logging/metrics
    pub fn category(&self) -> &'static str {
        match self {
            CryptoError::KEMPublicKeyGenerationFailed
            | CryptoError::KEMKeypairGenerationFailed
            | CryptoError::KEMEncapsulationFailed
            | CryptoError::KEMDecapsulationFailed
            | CryptoError::KEMSharedSecretFailed
            | CryptoError::InvalidKEMPublicKey(_)
            | CryptoError::InvalidKEMSecretKey(_)
            | CryptoError::InvalidKEMCiphertext(_) => "kem_error",

            CryptoError::DilithiumKeypairGenerationFailed
            | CryptoError::DilithiumSignatureFailed(_)
            | CryptoError::DilithiumSignatureVerificationFailed
            | CryptoError::InvalidDilithiumPublicKey
            | CryptoError::InvalidDilithiumSecretKey
            | CryptoError::InvalidSignatureFormat => "signature_error",

            CryptoError::AESEncryptionFailed(_)
            | CryptoError::AESDecryptionFailed(_)
            | CryptoError::InvalidAESKeySize { .. }
            | CryptoError::InvalidAESNonceSize { .. }
            | CryptoError::InvalidAESCiphertext(_) => "aes_error",

            CryptoError::HKDFDerivationFailed(_)
            | CryptoError::HMACOperationFailed
            | CryptoError::InvalidHKDFInput
            | CryptoError::KDFOutputTooLarge => "kdf_error",

            CryptoError::RandomGenerationFailed(_) | CryptoError::InsufficientEntropy => "rng_error",

            CryptoError::RatchetNotInitialized
            | CryptoError::InvalidRatchetState
            | CryptoError::RatchetOperationFailed(_)
            | CryptoError::KemRatchetStepFailed
            | CryptoError::ChainRatchetStepFailed
            | CryptoError::ChainKeyExhausted
            | CryptoError::SkippedKeysCacheOverflow => "ratchet_error",

            CryptoError::ReplayAttack { .. }
            | CryptoError::OutOfOrderMessage { .. }
            | CryptoError::MessageTooFarInFuture { .. }
            | CryptoError::InsufficientReplayState => "replay_error",

            CryptoError::HandshakeInitFailed
            | CryptoError::HandshakeParsingFailed(_)
            | CryptoError::HandshakeVerificationFailed(_)
            | CryptoError::InvalidHandshakeState
            | CryptoError::HandshakeTranscriptMismatch
            | CryptoError::HandshakeIdentityVerificationFailed
            | CryptoError::PrekeyBindingVerificationFailed => "handshake_error",

            CryptoError::SessionNotEstablished
            | CryptoError::SessionAlreadyEstablished
            | CryptoError::SessionStateCorrupted
            | CryptoError::SessionLimitsExceeded
            | CryptoError::SessionExpired => "session_error",

            CryptoError::IdentityKeyNotFound
            | CryptoError::IdentityVerificationFailed
            | CryptoError::IdentityKeyMismatch
            | CryptoError::InvalidIdentityKeyFormat => "identity_error",

            CryptoError::SignedPrekeyNotFound
            | CryptoError::SignedPrekeyExpired
            | CryptoError::OneTimePrekeyNotFound
            | CryptoError::PrekeyPoolExhausted
            | CryptoError::InvalidPrekeyFormat
            | CryptoError::PrekeySignatureVerificationFailed => "prekey_error",

            CryptoError::SerializationFailed(_)
            | CryptoError::DeserializationFailed(_)
            | CryptoError::InvalidMessageFormat
            | CryptoError::InvalidMessageHeader
            | CryptoError::MessageSizeExceeded { .. }
            | CryptoError::MessageSizeTooSmall { .. }
            | CryptoError::Base64EncodingFailed(_)
            | CryptoError::Base64DecodingFailed(_)
            | CryptoError::HexEncodingFailed(_)
            | CryptoError::HexDecodingFailed(_) => "serialization_error",

            CryptoError::StorageOperationFailed(_)
            | CryptoError::KeyNotFoundInStorage
            | CryptoError::StorageBackendError(_)
            | CryptoError::StoragePersistenceFailed => "storage_error",

            CryptoError::ProtocolVersionMismatch
            | CryptoError::InvalidProtocolState
            | CryptoError::ProtocolConstraintViolation(_)
            | CryptoError::UnsupportedAlgorithm(_) => "protocol_error",

            CryptoError::InternalError(_)
            | CryptoError::UnrecoverableFailure
            | CryptoError::InvariantViolation => "internal_error",

            CryptoError::FFICallFailed(_) | CryptoError::FFIPointerInvalid | CryptoError::FFIConversionFailed(_) => {
                "ffi_error"
            }
        }
    }
}

/// Result type for all cryptographic operations
pub type CryptoResult<T> = Result<T, CryptoError>;
