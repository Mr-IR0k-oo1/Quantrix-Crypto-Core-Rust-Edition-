//! Post-quantum primitive benchmarks: ML-KEM-768 and ML-DSA-65.
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use crypto_core::*;

fn ml_kem(c: &mut Criterion) {
    let mut g = c.benchmark_group("ml_kem_768");
    let (pk, sk) = pqc_generate_kem_keypair().unwrap();
    let (ct, _) = pqc_kem_encapsulate(&pk).unwrap();

    g.bench_function("keygen", |b| b.iter(|| pqc_generate_kem_keypair().unwrap()));
    g.bench_function("encapsulate", |b| {
        b.iter(|| pqc_kem_encapsulate(black_box(&pk)).unwrap())
    });
    g.bench_function("decapsulate", |b| {
        b.iter(|| pqc_kem_decapsulate(black_box(&sk), black_box(&ct)).unwrap())
    });
    g.finish();
}

fn ml_dsa(c: &mut Criterion) {
    let mut g = c.benchmark_group("ml_dsa_65");
    let (pk, sk) = pqc_generate_sig_keypair().unwrap();
    let msg = [0x42u8; 64];
    let sig = pqc_sign(&msg, &sk).unwrap();

    g.bench_function("keygen", |b| b.iter(|| pqc_generate_sig_keypair().unwrap()));
    g.bench_function("sign_64B", |b| b.iter(|| pqc_sign(black_box(&msg), &sk).unwrap()));
    g.bench_function("verify_64B", |b| {
        b.iter(|| pqc_verify(black_box(&msg), black_box(&sig), &pk).unwrap())
    });
    g.finish();
}

criterion_group!(benches, ml_kem, ml_dsa);
criterion_main!(benches);
