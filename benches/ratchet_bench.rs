//! Protocol benchmarks: handshake, per-message encryption, and KEM ratchet steps.
use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use crypto_core::*;

struct Responder {
    identity: IdentityKeyPair,
    store: PrekeyStore,
    bundle: PrekeyBundle,
}

fn responder() -> Responder {
    let identity = IdentityKeyPair::generate().unwrap();
    let spk = SignedPrekeyBundle::new(1, pqc_generate_kem_keypair().unwrap(), &identity).unwrap();
    let mut store = PrekeyStore::with_signed_prekey(spk);
    let otpk = store.generate_one_time_keys(1).unwrap();
    let bundle = PrekeyBundle::new(&identity, store.get_signed_prekey().unwrap(), Some(&otpk[0])).unwrap();
    Responder { identity, store, bundle }
}

fn sessions() -> (Session, Session) {
    let alice = IdentityKeyPair::generate().unwrap();
    let mut bob = responder();
    let (init, a) = X3DH::initiate(&alice, &bob.bundle).unwrap();
    let b = X3DH::accept(&init, &bob.identity, &mut bob.store).unwrap();
    (
        Session::from_handshake(a, SessionLimits::default()),
        Session::from_handshake(b, SessionLimits::default()),
    )
}

fn handshake(c: &mut Criterion) {
    let mut g = c.benchmark_group("handshake");
    let alice = IdentityKeyPair::generate().unwrap();
    let bob = responder();
    g.bench_function("initiate", |b| {
        b.iter(|| X3DH::initiate(black_box(&alice), black_box(&bob.bundle)).unwrap())
    });
    g.bench_function("accept", |b| {
        b.iter_batched(
            || {
                let r = responder();
                let (init, _) = X3DH::initiate(&alice, &r.bundle).unwrap();
                (r, init)
            },
            |(mut r, init)| X3DH::accept(&init, &r.identity, &mut r.store).unwrap(),
            BatchSize::SmallInput,
        )
    });
    g.finish();
}

fn messages(c: &mut Criterion) {
    let mut g = c.benchmark_group("session");
    let msg = [0x42u8; 256];

    // Same-chain messages: one HMAC chain step + AES-GCM per message.
    g.bench_function("encrypt_same_chain_256B", |b| {
        let (mut alice, _bob) = sessions();
        b.iter(|| alice.encrypt(black_box(&msg)).unwrap())
    });
    g.bench_function("encrypt_decrypt_same_chain_256B", |b| {
        let (mut alice, mut bob) = sessions();
        b.iter(|| {
            let m = alice.encrypt(&msg).unwrap();
            bob.decrypt(black_box(&m)).unwrap()
        })
    });

    // Full round trip: each direction change performs a KEM ratchet step
    // (encapsulate + keygen on send, decapsulate on receive).
    g.bench_function("round_trip_with_kem_ratchet_256B", |b| {
        let (mut alice, mut bob) = sessions();
        b.iter(|| {
            let m = alice.encrypt(&msg).unwrap();
            bob.decrypt(&m).unwrap();
            let r = bob.encrypt(&msg).unwrap();
            alice.decrypt(black_box(&r)).unwrap()
        })
    });
    g.finish();
}

criterion_group!(benches, handshake, messages);
criterion_main!(benches);
