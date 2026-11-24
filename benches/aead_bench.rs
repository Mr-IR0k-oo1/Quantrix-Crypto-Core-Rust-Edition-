//! Symmetric primitive benchmarks: AES-256-GCM and HKDF/HMAC-SHA256.
use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use crypto_core::*;

fn aes_gcm(c: &mut Criterion) {
    let mut g = c.benchmark_group("aes_256_gcm");
    let key = [7u8; 32];
    let nonce = [9u8; 12];
    for size in [64usize, 1024, 16 * 1024, 1024 * 1024] {
        let pt = vec![0xA5u8; size];
        let ct = encrypt(&pt, &key, &nonce, Some(b"ad")).unwrap();
        g.throughput(Throughput::Bytes(size as u64));
        g.bench_with_input(BenchmarkId::new("encrypt", size), &pt, |b, pt| {
            b.iter(|| encrypt(black_box(pt), &key, &nonce, Some(b"ad")).unwrap())
        });
        g.bench_with_input(BenchmarkId::new("decrypt", size), &ct, |b, ct| {
            b.iter(|| decrypt(black_box(ct), &key, &nonce, Some(b"ad")).unwrap())
        });
    }
    g.finish();
}

fn kdf(c: &mut Criterion) {
    let mut g = c.benchmark_group("kdf");
    g.bench_function("hkdf_sha256_64B", |b| {
        b.iter(|| hkdf_sha256(Some(&[1u8; 32]), black_box(&[2u8; 32]), b"label", 64).unwrap())
    });
    g.bench_function("hmac_sha256_32B", |b| {
        b.iter(|| hmac_sha256(black_box(&[1u8; 32]), black_box(&[2u8; 32])))
    });
    g.finish();
}

criterion_group!(benches, aes_gcm, kdf);
criterion_main!(benches);
