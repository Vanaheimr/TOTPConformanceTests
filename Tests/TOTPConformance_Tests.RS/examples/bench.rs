// Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
// This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
// SPDX-License-Identifier: Apache-2.0

// Rust microbenchmark and dudect (Welch's t-test) constant-time verification.
use std::hint::black_box;
use std::time::Instant;

use serde_json::json;
use vanaheimr_totp::{generate_totps_at, verify_totp_at, HashAlgorithm, TotpOptions};

const SECRET: &str = "secure!Charging!";
const TIMESTAMP: i64 = 1_716_423_785_000;
const EXPORTER: [u8; 32] = [0x42; 32];

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let na = a.len() as f64;
    let nb = b.len() as f64;
    let ma = a.iter().sum::<f64>() / na;
    let mb = b.iter().sum::<f64>() / nb;
    let va = a.iter().map(|x| (x - ma).powi(2)).sum::<f64>() / (na - 1.0);
    let vb = b.iter().map(|x| (x - mb).powi(2)).sum::<f64>() / (nb - 1.0);
    let denom = (va / na + vb / nb).sqrt();
    if denom == 0.0 {
        0.0
    } else {
        (ma - mb) / denom
    }
}

fn dudect<FA, FB>(mut fn_a: FA, mut fn_b: FB, samples: usize, batch: usize) -> serde_json::Value
where
    FA: FnMut() -> bool,
    FB: FnMut() -> bool,
{
    for _ in 0..500 {
        black_box(fn_a());
        black_box(fn_b());
    }
    let mut order = vec![0u8; samples * 2];
    for x in &mut order[samples..] {
        *x = 1;
    }
    let mut state: u32 = 0x5eed_2026;
    for i in (1..order.len()).rev() {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let j = (state as usize) % (i + 1);
        order.swap(i, j);
    }

    let mut ta = Vec::with_capacity(samples);
    let mut tb = Vec::with_capacity(samples);
    for cls in order {
        let t0 = Instant::now();
        if cls == 0 {
            for _ in 0..batch {
                black_box(fn_a());
            }
            ta.push(t0.elapsed().as_nanos() as f64);
        } else {
            for _ in 0..batch {
                black_box(fn_b());
            }
            tb.push(t0.elapsed().as_nanos() as f64);
        }
    }

    let mut combined = Vec::with_capacity(ta.len() + tb.len());
    combined.extend_from_slice(&ta);
    combined.extend_from_slice(&tb);
    combined.sort_by(|x, y| x.total_cmp(y));
    let cutoff = combined[(combined.len() * 95) / 100];

    let ca: Vec<f64> = ta.into_iter().filter(|&x| x <= cutoff).collect();
    let cb: Vec<f64> = tb.into_iter().filter(|&x| x <= cutoff).collect();
    let t = welch_t(&ca, &cb);
    json!({
        "t": (t * 1000.0).round() / 1000.0,
        "absT": (t.abs() * 1000.0).round() / 1000.0,
        "samplesPerClass": ca.len().min(cb.len()),
        "pass": t.abs() < 4.5
    })
}

fn bench<F, R>(mut f: F, iterations: usize) -> serde_json::Value
where
    F: FnMut() -> R,
{
    for _ in 0..1000 {
        black_box(f());
    }
    let t0 = Instant::now();
    for _ in 0..iterations {
        black_box(f());
    }
    let elapsed_ns = t0.elapsed().as_nanos() as f64;
    let us_per_op = (elapsed_ns / iterations as f64) / 1_000.0;
    let ops_per_sec = iterations as f64 / (elapsed_ns / 1e9);
    json!({
        "usPerOp": (us_per_op * 1000.0).round() / 1000.0,
        "opsPerSec": (ops_per_sec * 10.0).round() / 10.0
    })
}

fn main() {
    let algs = [
        ("sha256", HashAlgorithm::Sha256),
        ("sha384", HashAlgorithm::Sha384),
        ("sha512", HashAlgorithm::Sha512),
        ("sha3-256", HashAlgorithm::Sha3_256),
        ("sha3-384", HashAlgorithm::Sha3_384),
        ("sha3-512", HashAlgorithm::Sha3_512),
    ];
    let mut benchmarks = serde_json::Map::new();
    for (name, alg) in algs {
        let opts = TotpOptions::new(SECRET).hash_algorithm(alg);
        benchmarks.insert(
            format!("generate_{name}"),
            bench(|| generate_totps_at(&opts, TIMESTAMP).unwrap(), 50_000),
        );
    }

    let cb_opts = TotpOptions::new(SECRET).tls_exporter_material(&EXPORTER);
    benchmarks.insert(
        "generate_sha256_tls_cb".into(),
        bench(|| generate_totps_at(&cb_opts, TIMESTAMP).unwrap(), 50_000),
    );

    let default_opts = TotpOptions::new(SECRET);
    let totps = generate_totps_at(&default_opts, TIMESTAMP).unwrap();
    benchmarks.insert(
        "verify_sha256".into(),
        bench(|| verify_totp_at(&totps.current, &default_opts, TIMESTAMP).unwrap(), 50_000),
    );

    let wrong_0 = "!".repeat(totps.current.len());
    let mut wrong_11 = totps.current[..totps.current.len() - 1].to_string();
    wrong_11.push(if totps.current.ends_with('!') { '?' } else { '!' });

    let dudect_results = json!({
        "prefix_0_vs_11": dudect(
            || verify_totp_at(&wrong_0, &default_opts, TIMESTAMP).unwrap(),
            || verify_totp_at(&wrong_11, &default_opts, TIMESTAMP).unwrap(),
            10_000,
            16,
        ),
        "slot_prev_vs_next": dudect(
            || verify_totp_at(&totps.previous, &default_opts, TIMESTAMP).unwrap(),
            || verify_totp_at(&totps.next, &default_opts, TIMESTAMP).unwrap(),
            10_000,
            16,
        ),
    });

    println!(
        "{}",
        json!({
            "language": "rust",
            "runtime": "rustc (release)",
            "benchmarks": benchmarks,
            "dudect": dudect_results
        })
    );
}
