/// Prekey store for managing signed and one-time prekeys.
///
/// The prekey store tracks:
/// - The current signed prekey
/// - One-time prekeys and their usage status
/// - Rotation and exhaustion

use super::one_time_prekey::{OneTimePrekey, OneTimePrekeyBundle};
use super::signed_prekey::{SignedPrekey, SignedPrekeyBundle};
use crate::constants::{PREKEY_POOL_TARGET, PREKEY_ROTATION_THRESHOLD};
use crate::error::CryptoResult;
use crate::identity::IdentityKeyPair;
use std::collections::HashMap;

/// Prekey store state
pub struct PrekeyStore {
    /// Current signed prekey
    current_signed_prekey: Option<SignedPrekeyBundle>,
    /// One-time prekeys: id -> bundle
    one_time_keys: HashMap<u32, OneTimePrekeyBundle>,
    /// Used OTPK IDs (for audit trail)
    used_otpk_ids: Vec<u32>,
    /// Next available ID
    next_id: u32,
}

impl PrekeyStore {
    /// Create a new empty prekey store
    pub fn new() -> Self {
        PrekeyStore {
            current_signed_prekey: None,
            one_time_keys: HashMap::new(),
            used_otpk_ids: Vec::new(),
            next_id: 1,
        }
    }

    /// Initialize with a signed prekey
    pub fn with_signed_prekey(signed_prekey: SignedPrekeyBundle) -> Self {
        let mut store = Self::new();
        store.current_signed_prekey = Some(signed_prekey);
        store
    }

    /// Get current signed prekey
    pub fn get_signed_prekey(&self) -> CryptoResult<&SignedPrekey> {
        self.current_signed_prekey
            .as_ref()
            .map(|bundle| &bundle.metadata)
            .ok_or(crate::error::CryptoError::SignedPrekeyNotFound)
    }

    /// Get signed prekey secret key for using it
    pub fn get_signed_prekey_secret(&self) -> CryptoResult<&crate::pqc::kem::SecretKey> {
        self.current_signed_prekey
            .as_ref()
            .map(|bundle| bundle.secret_key())
            .ok_or(crate::error::CryptoError::SignedPrekeyNotFound)
    }

    /// Rotate signed prekey
    pub fn rotate_signed_prekey(
        &mut self,
        new_prekey: SignedPrekeyBundle,
    ) -> CryptoResult<()> {
        self.current_signed_prekey = Some(new_prekey);
        Ok(())
    }

    /// Add a one-time prekey
    pub fn add_one_time_key(&mut self, bundle: OneTimePrekeyBundle) {
        self.one_time_keys.insert(bundle.metadata().id, bundle);
    }

    /// Add multiple one-time prekeys
    pub fn add_one_time_keys(&mut self, bundles: Vec<OneTimePrekeyBundle>) {
        for bundle in bundles {
            self.add_one_time_key(bundle);
        }
    }

    /// Get a one-time prekey for use (does not consume it)
    pub fn get_one_time_key(&self, id: u32) -> CryptoResult<&OneTimePrekeyBundle> {
        self.one_time_keys
            .get(&id)
            .ok_or(crate::error::CryptoError::OneTimePrekeyNotFound)
    }

    /// Mark a one-time prekey as used (remove it)
    pub fn mark_one_time_key_used(&mut self, id: u32) -> CryptoResult<()> {
        if self.one_time_keys.remove(&id).is_some() {
            self.used_otpk_ids.push(id);
            Ok(())
        } else {
            Err(crate::error::CryptoError::OneTimePrekeyNotFound)
        }
    }

    /// Get number of remaining one-time keys
    pub fn one_time_keys_available(&self) -> usize {
        self.one_time_keys.len()
    }

    /// Check if we need to generate more OTPKs
    pub fn needs_otpk_rotation(&self) -> bool {
        self.one_time_keys.len() < PREKEY_ROTATION_THRESHOLD
    }

    /// Get next OTPK ID to use
    pub fn next_otpk_id(&mut self) -> u32 {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        id
    }

    /// Generate new one-time prekeys (batch)
    pub fn generate_one_time_keys(
        &mut self,
        count: usize,
    ) -> CryptoResult<Vec<OneTimePrekey>> {
        let mut new_keys = Vec::new();

        for _ in 0..count {
            let id = self.next_otpk_id();
            let kem_keypair = crate::pqc::kem_generate_keypair()?;
            let bundle = OneTimePrekeyBundle::new(id, kem_keypair);
            
            new_keys.push(bundle.metadata().clone());
            self.add_one_time_key(bundle);
        }

        Ok(new_keys)
    }

    /// Get audit trail of used OTPKs
    pub fn used_otpk_ids(&self) -> &[u32] {
        &self.used_otpk_ids
    }
}

impl Default for PrekeyStore {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signed_prekey_storage() {
        let identity = IdentityKeyPair::generate().expect("Identity generation failed");
        let kem_keypair = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let bundle =
            SignedPrekeyBundle::new(1, kem_keypair, &identity).expect("Bundle creation failed");

        let store = PrekeyStore::with_signed_prekey(bundle);
        let retrieved = store.get_signed_prekey().expect("Get failed");
        assert_eq!(retrieved.id, 1);
    }

    #[test]
    fn test_one_time_key_management() {
        let mut store = PrekeyStore::new();

        // Add some OTPKs
        let kem_keypair1 = crate::pqc::kem_generate_keypair().expect("KEM generation failed");
        let kem_keypair2 = crate::pqc::kem_generate_keypair().expect("KEM generation failed");

        let bundle1 = OneTimePrekeyBundle::new(1, kem_keypair1);
        let bundle2 = OneTimePrekeyBundle::new(2, kem_keypair2);

        store.add_one_time_key(bundle1);
        store.add_one_time_key(bundle2);

        assert_eq!(store.one_time_keys_available(), 2);

        // Get one
        assert!(store.get_one_time_key(1).is_ok());

        // Mark as used
        store.mark_one_time_key_used(1).expect("Mark failed");
        assert_eq!(store.one_time_keys_available(), 1);
        assert!(store.get_one_time_key(1).is_err());
    }

    #[test]
    fn test_otpk_generation() {
        let mut store = PrekeyStore::new();
        let keys = store.generate_one_time_keys(10).expect("Generation failed");

        assert_eq!(keys.len(), 10);
        assert_eq!(store.one_time_keys_available(), 10);
    }

    #[test]
    fn test_rotation_threshold() {
        let mut store = PrekeyStore::new();
        let _keys = store
            .generate_one_time_keys(PREKEY_ROTATION_THRESHOLD - 1)
            .expect("Generation failed");

        assert!(store.needs_otpk_rotation());

        let _more_keys = store
            .generate_one_time_keys(PREKEY_POOL_TARGET)
            .expect("Generation failed");

        assert!(!store.needs_otpk_rotation());
    }
}
