//! Shared helpers for integration tests.
#![allow(dead_code)]

use crypto_core::*;

/// A responder (Bob) with an identity, a prekey store and a published bundle
pub struct Responder {
    pub identity: IdentityKeyPair,
    pub store: PrekeyStore,
    pub bundle: PrekeyBundle,
}

/// Create a responder; `with_otpk` controls whether the bundle carries a one-time prekey
pub fn responder(with_otpk: bool) -> Responder {
    let identity = IdentityKeyPair::generate().expect("identity");
    let spk = SignedPrekeyBundle::new(1, pqc_generate_kem_keypair().expect("kem"), &identity)
        .expect("signed prekey");
    let mut store = PrekeyStore::with_signed_prekey(spk);
    let otpks = store.generate_one_time_keys(3).expect("otpks");
    let bundle = PrekeyBundle::new(
        &identity,
        store.get_signed_prekey().expect("spk"),
        if with_otpk { Some(&otpks[0]) } else { None },
    )
    .expect("bundle");
    Responder {
        identity,
        store,
        bundle,
    }
}

/// Run a full handshake and return (alice identity, bob identity, alice session, bob session)
pub fn established() -> (IdentityKeyPair, IdentityKeyPair, Session, Session) {
    established_with(SessionLimits::default())
}

/// Like [`established`] with custom limits
pub fn established_with(limits: SessionLimits) -> (IdentityKeyPair, IdentityKeyPair, Session, Session) {
    let alice = IdentityKeyPair::generate().expect("alice identity");
    let mut bob = responder(true);
    let (init, a) = X3DH::initiate(&alice, &bob.bundle).expect("initiate");
    let b = X3DH::accept(&init, &bob.identity, &mut bob.store).expect("accept");
    (
        alice,
        bob.identity,
        Session::from_handshake(a, limits.clone()),
        Session::from_handshake(b, limits),
    )
}
