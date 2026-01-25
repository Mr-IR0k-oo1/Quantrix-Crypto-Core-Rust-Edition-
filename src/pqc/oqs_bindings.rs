/// Low-level FFI bindings to liboqs post-quantum cryptography library.
///
/// This module contains all unsafe FFI calls to liboqs. All higher-level
/// abstractions in `kem.rs` and `signature.rs` are built on top of these
/// unsafe operations, which are carefully validated and error-checked.

use crate::constants::{
    KEM_CIPHERTEXT_SIZE, KEM_PUBLIC_KEY_SIZE, KEM_SECRET_KEY_SIZE, KEM_SHARED_SECRET_SIZE,
    SIGNATURE_PUBLIC_KEY_SIZE, SIGNATURE_SECRET_KEY_SIZE, SIGNATURE_SIZE,
};
use crate::error::{CryptoError, CryptoResult};
use std::ffi::CString;

/// Wrapper around liboqs KEM operations for ML-KEM-768.
pub mod kem_ffi {
    use super::*;
    use liboqs_sys::*;

    const KEM_ALGORITHM: &[u8] = b"ML-KEM-768\0";

    /// Generate ML-KEM-768 keypair
    pub fn generate_keypair() -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        unsafe {
            OQS_init();

            let kem = OQS_KEM_new(KEM_ALGORITHM.as_ptr() as *mut u8);
            if kem.is_null() {
                return Err(CryptoError::KEMKeypairGenerationFailed);
            }

            let kem_ref = &*kem;
            let mut pk = vec![0u8; kem_ref.length_public_key];
            let mut sk = vec![0u8; kem_ref.length_secret_key];

            let ret = OQS_KEM_keypair(kem, pk.as_mut_ptr(), sk.as_mut_ptr());
            OQS_KEM_free(kem);

            if ret != 0 {
                return Err(CryptoError::KEMKeypairGenerationFailed);
            }

            // Verify sizes match our constants
            if pk.len() != KEM_PUBLIC_KEY_SIZE || sk.len() != KEM_SECRET_KEY_SIZE {
                return Err(CryptoError::KEMKeypairGenerationFailed);
            }

            Ok((pk, sk))
        }
    }

    /// Encapsulate: generate shared secret and ciphertext using public key
    pub fn encapsulate(public_key: &[u8]) -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        if public_key.len() != KEM_PUBLIC_KEY_SIZE {
            return Err(CryptoError::InvalidKEMPublicKey(
                format!("Expected {} bytes, got {}", KEM_PUBLIC_KEY_SIZE, public_key.len()),
            ));
        }

        unsafe {
            OQS_init();

            let kem = OQS_KEM_new(KEM_ALGORITHM.as_ptr() as *mut u8);
            if kem.is_null() {
                return Err(CryptoError::KEMEncapsulationFailed);
            }

            let kem_ref = &*kem;
            let mut ct = vec![0u8; kem_ref.length_ciphertext];
            let mut ss = vec![0u8; kem_ref.length_shared_secret];

            let ret = OQS_KEM_encaps(
                kem,
                ct.as_mut_ptr(),
                ss.as_mut_ptr(),
                public_key.as_ptr() as *mut u8,
            );
            OQS_KEM_free(kem);

            if ret != 0 {
                return Err(CryptoError::KEMEncapsulationFailed);
            }

            if ct.len() != KEM_CIPHERTEXT_SIZE || ss.len() != KEM_SHARED_SECRET_SIZE {
                return Err(CryptoError::KEMEncapsulationFailed);
            }

            Ok((ct, ss))
        }
    }

    /// Decapsulate: recover shared secret using secret key and ciphertext
    pub fn decapsulate(secret_key: &[u8], ciphertext: &[u8]) -> CryptoResult<Vec<u8>> {
        if secret_key.len() != KEM_SECRET_KEY_SIZE {
            return Err(CryptoError::InvalidKEMSecretKey(
                format!("Expected {} bytes, got {}", KEM_SECRET_KEY_SIZE, secret_key.len()),
            ));
        }

        if ciphertext.len() != KEM_CIPHERTEXT_SIZE {
            return Err(CryptoError::InvalidKEMCiphertext(
                format!("Expected {} bytes, got {}", KEM_CIPHERTEXT_SIZE, ciphertext.len()),
            ));
        }

        unsafe {
            OQS_init();

            let kem = OQS_KEM_new(KEM_ALGORITHM.as_ptr() as *mut u8);
            if kem.is_null() {
                return Err(CryptoError::KEMDecapsulationFailed);
            }

            let kem_ref = &*kem;
            let mut ss = vec![0u8; kem_ref.length_shared_secret];

            let ret = OQS_KEM_decaps(
                kem,
                ss.as_mut_ptr(),
                ciphertext.as_ptr() as *mut u8,
                secret_key.as_ptr() as *mut u8,
            );
            OQS_KEM_free(kem);

            if ret != 0 {
                return Err(CryptoError::KEMDecapsulationFailed);
            }

            if ss.len() != KEM_SHARED_SECRET_SIZE {
                return Err(CryptoError::KEMDecapsulationFailed);
            }

            Ok(ss)
        }
    }
}

/// Wrapper around liboqs signature operations for Dilithium-3.
pub mod sig_ffi {
    use super::*;
    use liboqs_sys::*;

    const SIG_ALGORITHM: &[u8] = b"Dilithium3\0";

    /// Generate Dilithium-3 keypair
    pub fn generate_keypair() -> CryptoResult<(Vec<u8>, Vec<u8>)> {
        unsafe {
            OQS_init();

            let sig = OQS_SIG_new(SIG_ALGORITHM.as_ptr() as *mut u8);
            if sig.is_null() {
                return Err(CryptoError::DilithiumKeypairGenerationFailed);
            }

            let sig_ref = &*sig;
            let mut pk = vec![0u8; sig_ref.length_public_key];
            let mut sk = vec![0u8; sig_ref.length_secret_key];

            let ret = OQS_SIG_keypair(sig, pk.as_mut_ptr(), sk.as_mut_ptr());
            OQS_SIG_free(sig);

            if ret != 0 {
                return Err(CryptoError::DilithiumKeypairGenerationFailed);
            }

            if pk.len() != SIGNATURE_PUBLIC_KEY_SIZE || sk.len() != SIGNATURE_SECRET_KEY_SIZE {
                return Err(CryptoError::DilithiumKeypairGenerationFailed);
            }

            Ok((pk, sk))
        }
    }

    /// Sign a message with Dilithium-3
    pub fn sign(message: &[u8], secret_key: &[u8]) -> CryptoResult<Vec<u8>> {
        if secret_key.len() != SIGNATURE_SECRET_KEY_SIZE {
            return Err(CryptoError::InvalidDilithiumSecretKey);
        }

        unsafe {
            OQS_init();

            let sig = OQS_SIG_new(SIG_ALGORITHM.as_ptr() as *mut u8);
            if sig.is_null() {
                return Err(CryptoError::DilithiumSignatureFailed("Failed to create context".to_string()));
            }

            let sig_ref = &*sig;
            let mut signature = vec![0u8; sig_ref.length_signature];
            let mut sig_len = 0usize;

            let ret = OQS_SIG_sign(
                sig,
                signature.as_mut_ptr(),
                &mut sig_len,
                message.as_ptr(),
                message.len(),
                secret_key.as_ptr() as *mut u8,
            );
            OQS_SIG_free(sig);

            if ret != 0 {
                return Err(CryptoError::DilithiumSignatureFailed("Signing failed".to_string()));
            }

            signature.truncate(sig_len);

            if sig_len != SIGNATURE_SIZE {
                return Err(CryptoError::DilithiumSignatureFailed("Signature size mismatch".to_string()));
            }

            Ok(signature)
        }
    }

    /// Verify a Dilithium-3 signature
    pub fn verify(message: &[u8], signature: &[u8], public_key: &[u8]) -> CryptoResult<()> {
        if public_key.len() != SIGNATURE_PUBLIC_KEY_SIZE {
            return Err(CryptoError::InvalidDilithiumPublicKey);
        }

        if signature.len() != SIGNATURE_SIZE {
            return Err(CryptoError::InvalidSignatureFormat);
        }

        unsafe {
            OQS_init();

            let sig = OQS_SIG_new(SIG_ALGORITHM.as_ptr() as *mut u8);
            if sig.is_null() {
                return Err(CryptoError::DilithiumSignatureVerificationFailed);
            }

            let ret = OQS_SIG_verify(
                sig,
                message.as_ptr(),
                message.len(),
                signature.as_ptr() as *mut u8,
                signature.len(),
                public_key.as_ptr() as *mut u8,
            );
            OQS_SIG_free(sig);

            if ret != 0 {
                return Err(CryptoError::DilithiumSignatureVerificationFailed);
            }

            Ok(())
        }
    }
}
