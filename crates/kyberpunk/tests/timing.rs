//! Timing-leak check, dudect style: time a secret-key operation on two input
//! classes, interleaved at random, and compare the classes with Welch's t-test.
//! |t| above 10 means the time almost certainly depends on the class.
//!
//! What it covers: `kem::open` (our composition plus the backend's
//! decapsulation) for every suite, on (1) ciphertexts that hit ML-KEM's
//! implicit rejection against ones that fail only at the AEAD tag (gating),
//! and (2) a fixed ciphertext against fresh ones (report only, see that test). Not covered: `sig::sign`, whose ML-DSA rejection loop is
//! variable-time by design (FIPS 204) without depending on the key in a
//! usable way, and the backend's own primitives in isolation (AWS-LC checks
//! those). A statistical smoke test, not a proof.
//!
//! Slow; run in release mode:
//!   cargo test --release -p kyberpunk --test timing -- --ignored --nocapture

use std::hint::black_box;
use std::time::Instant;

use kyberpunk::kem;

const N: usize = 20_000;
const LIMIT: f64 = 10.0;

/// xorshift64: only picks which class to measure next.
fn coin(state: &mut u64) -> bool {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state & 1 == 1
}

/// Welch's t over two samples, after dropping the slowest 10% of all
/// measurements (interrupts, migrations), as dudect does. Also returns the
/// difference of the means in nanoseconds and the mean of the first class.
fn welch_t(a: &[f64], b: &[f64]) -> (f64, f64, f64) {
    let mut all: Vec<f64> = a.iter().chain(b).copied().collect();
    all.sort_by(f64::total_cmp);
    let cut = all[all.len() * 9 / 10];
    let stats = |x: &[f64]| {
        let x: Vec<f64> = x.iter().copied().filter(|&v| v <= cut).collect();
        let n = x.len() as f64;
        let mean = x.iter().sum::<f64>() / n;
        let var = x.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / (n - 1.0);
        (n, mean, var)
    };
    let ((na, ma, va), (nb, mb, vb)) = (stats(a), stats(b));
    ((ma - mb) / (va / na + vb / nb).sqrt(), ma - mb, ma)
}

/// Times `op` N times per class, classes interleaved at random. `input(class,
/// i)` is copied into one reused buffer before timing, so both classes read
/// from the same, equally cached memory: otherwise a fixed input (hot in
/// cache) against many fresh ones (cold) shows up as a difference.
fn t_statistic<'a>(
    input: impl Fn(bool, usize) -> &'a [u8],
    mut op: impl FnMut(&[u8]),
) -> (f64, f64, f64) {
    let mut buf = Vec::new();
    let (mut a, mut b) = (Vec::with_capacity(N), Vec::with_capacity(N));
    let mut seed = 0x9e37_79b9_7f4a_7c15;
    while a.len() < N || b.len() < N {
        let class = coin(&mut seed);
        let i = if class { b.len() } else { a.len() };
        if i == N {
            continue;
        }
        buf.clear();
        buf.extend_from_slice(input(class, i));
        let start = Instant::now();
        op(&buf);
        let ns = start.elapsed().as_nanos() as f64;
        if class { b.push(ns) } else { a.push(ns) }
    }
    welch_t(&a, &b)
}

/// Report only, does not fail. Known finding (6 Dec 2026, Apple M-series and
/// GitHub's x86 runners): for X25519 + ML-KEM-768, a repeated ciphertext opens
/// about 9 ns faster than fresh ones out of about 18,000 ns (0.05%), which
/// reaches |t| = 8 at 20,000 samples and 11-20 at 80,000. Every component
/// tested alone with fixed vs fresh inputs at 80,000 samples is clean
/// (|t| < 5): X25519 agreement, ML-KEM-768 decapsulation, SHA3-256 over the
/// combiner input, ChaCha20-Poly1305 open under fixed vs fresh keys. Only
/// public values (the ciphertext) and per-message ones (the derived key)
/// vary, so this looks microarchitectural (allocator, prefetcher), not a
/// secret-dependent branch. Listed for the audit.
#[test]
#[ignore = "slow; run in release mode, see the module docs"]
fn kem_open_fixed_vs_fresh_ciphertext() {
    for &suite in kem::Suite::ALL {
        let (pk, sk) = kem::generate_keypair_with(suite).unwrap();
        let fixed = kem::seal(&pk, &[7; 32], b"").unwrap();
        let fresh: Vec<Vec<u8>> = (0..N)
            .map(|_| kem::seal(&pk, &[7; 32], b"").unwrap())
            .collect();
        let (t, diff, mean) = t_statistic(
            |class, i| if class { &fresh[i] } else { &fixed },
            |ct| {
                black_box(kem::open(&sk, black_box(ct), b"")).unwrap();
            },
        );
        println!(
            "{suite:?} open, fixed vs fresh ciphertext: t = {t:.2} ({diff:+.0} ns of {mean:.0} ns), report only"
        );
    }
}

/// Both classes fail at the AEAD, so the error path is the same; the only
/// difference is whether ML-KEM decapsulation took the implicit-rejection
/// path (corrupted ML-KEM ciphertext) or not (corrupted AEAD tag). FIPS 203
/// requires that difference to be invisible.
#[test]
#[ignore = "slow; run in release mode, see the module docs"]
fn kem_open_implicit_rejection_vs_bad_tag() {
    for &suite in kem::Suite::ALL {
        let (pk, sk) = kem::generate_keypair_with(suite).unwrap();
        // Empty plaintext: the AEAD part is just the 16-byte tag at the end.
        let valid: Vec<Vec<u8>> = (0..N).map(|_| kem::seal(&pk, b"", b"").unwrap()).collect();
        let corrupt = |at: usize| -> Vec<Vec<u8>> {
            valid
                .iter()
                .map(|ct| {
                    let mut bad = ct.clone();
                    bad[at] ^= 1;
                    bad
                })
                .collect()
        };
        // overhead / 2 lies inside the ML-KEM ciphertext for both suites.
        let rejected = corrupt(suite.overhead() / 2);
        let bad_tag = corrupt(suite.overhead() - 1);
        let (t, diff, mean) = t_statistic(
            |class, i| if class { &rejected[i] } else { &bad_tag[i] },
            |ct| {
                assert!(black_box(kem::open(&sk, black_box(ct), b"")).is_err());
            },
        );
        println!(
            "{suite:?} open, implicit rejection vs bad tag: t = {t:.2} ({diff:+.0} ns of {mean:.0} ns)"
        );
        assert!(t.abs() < LIMIT, "{suite:?}: t = {t:.2}");
    }
}

/// The harness must catch a real leak: extra work when the input's first byte is set.
#[test]
#[ignore = "slow; run in release mode, see the module docs"]
fn harness_detects_a_deliberate_leak() {
    let (zero, one) = ([0u8; 32], [1u8; 32]);
    let (t, diff, mean) = t_statistic(
        |class, _| if class { &one } else { &zero },
        |x| {
            let rounds = if x[0] == 1 { 2_000 } else { 1_000 };
            let mut acc = 0u64;
            for i in 0..rounds {
                acc = black_box(acc.wrapping_mul(31).wrapping_add(i));
            }
            black_box(acc);
        },
    );
    println!("deliberate leak: t = {t:.2} ({diff:+.0} ns of {mean:.0} ns)");
    assert!(t.abs() > LIMIT, "harness missed a leak: t = {t:.2}");
}
