# TOTP Cross-Language Benchmarks & Constant-Time Verification (`dudect`)

Measured on **2026-12-29** (`Windows 11 (AMD64)`). Reproducible via:

```bash
python benchmarks/run.py --write-doc
```

## Runtimes

| Language | Implementation | Runtime |
|---|---|---|
| csharp | `TOTP.NET` + `Hermod` | `.NET 11.0.1` |
| typescript | `@vanaheimr/totp` (`@noble/hashes`) | `v26.12.1` |
| rust | `vanaheimr-totp` (`--release`) | `rustc (release)` |
| python | `vanaheimr-totp` (CPython stdlib `hashlib`/`hmac`) | `3.14.5` |
| go | `github.com/Vanaheimr/TOTP.GO` (stdlib `crypto/sha3`) | `go1.24.4 (linux/amd64)` |

## Throughput (tokens/s — higher is faster; µs/op in parentheses)

Each `Generate` operation computes the full 3-slot triple (`previous`, `current`, `next`) with default Base62 length 12.

| Operation | csharp | typescript | rust | python | go |
|---|---:|---:|---:|---:|---:|
| Generate (SHA-256) | 124,482/s (8.03 µs) | 21,996/s (45.46 µs) | 311,078/s (3.21 µs) | 16,805/s (59.51 µs) | 94,006/s (10.64 µs) |
| Generate (SHA-384) | 71,996/s (13.89 µs) | 9,022/s (110.84 µs) | 126,118/s (7.93 µs) | 14,985/s (66.73 µs) | 54,510/s (18.34 µs) |
| Generate (SHA-512) | 141,019/s (7.09 µs) | 13,475/s (74.21 µs) | 102,646/s (9.74 µs) | 14,124/s (70.80 µs) | 53,573/s (18.67 µs) |
| Generate (SHA3-256) | 111,448/s (8.97 µs) | 13,324/s (75.05 µs) | 92,643/s (10.79 µs) | 14,860/s (67.30 µs) | 41,098/s (24.33 µs) |
| Generate (SHA3-384) | 117,897/s (8.48 µs) | 15,845/s (63.11 µs) | 85,016/s (11.76 µs) | 15,382/s (65.01 µs) | 45,348/s (22.05 µs) |
| Generate (SHA3-512) | 124,815/s (8.01 µs) | 13,124/s (76.20 µs) | 101,614/s (9.84 µs) | 13,688/s (73.06 µs) | 45,667/s (21.90 µs) |
| Generate (SHA-256 + TLS CB) | 154,491/s (6.47 µs) | 12,685/s (78.83 µs) | 224,174/s (4.46 µs) | 10,964/s (91.20 µs) | 83,078/s (12.04 µs) |
| VerifyTOTP (SHA-256) | 277,232/s (3.61 µs) | 21,983/s (45.49 µs) | 317,654/s (3.15 µs) | 13,715/s (72.91 µs) | 109,045/s (9.17 µs) |

## Constant-Time Verification (Welch's *t*-test / `dudect`)

Interleaved randomized sampling with 95th-percentile outlier cropping (per Reparaz et al., *Dude, is my code constant time?*, DATE 2017).
A timing-leak-free implementation stays within **`|t| < 4.5`**.

| Language | Check | Welch *t* | `|t|` | Samples / class | Verdict |
|---|---|---:|---:|---:|---|
| csharp | `prefix_0_vs_11` | -3.496 | 3.496 | 7,587 | PASS (`|t| < 4.5`) |
| csharp | `slot_prev_vs_next` | -2.651 | 2.651 | 7,591 | PASS (`|t| < 4.5`) |
| csharp | `hermod_known_vs_unknown_login` | +3.961 | 3.961 | 4,744 | PASS (`|t| < 4.5`) |
| typescript | `prefix_0_vs_11` | -0.161 | 0.161 | 5,685 | PASS (`|t| < 4.5`) |
| typescript | `slot_prev_vs_next` | -1.096 | 1.096 | 5,689 | PASS (`|t| < 4.5`) |
| rust | `prefix_0_vs_11` | +0.170 | 0.170 | 9,484 | PASS (`|t| < 4.5`) |
| rust | `slot_prev_vs_next` | -1.333 | 1.333 | 9,484 | PASS (`|t| < 4.5`) |
| python | `prefix_0_vs_11` | -0.963 | 0.963 | 7,589 | PASS (`|t| < 4.5`) |
| python | `slot_prev_vs_next` | -0.225 | 0.225 | 7,592 | PASS (`|t| < 4.5`) |
| go | `prefix_0_vs_11` | +0.336 | 0.336 | 9,495 | PASS (`|t| < 4.5`) |
| go | `slot_prev_vs_next` | -1.057 | 1.057 | 9,474 | PASS (`|t| < 4.5`) |

**Negative control (deliberately leaky early-exit string compare):** `t = -739.616`, `|t| = 739.616` → **DETECTED (control works)**.

> Note: On a shared/virtualized host, occasional OS scheduling jitter can nudge individual `|t|` readings near the threshold; re-running on an idle machine gives the cleanest signal. Note also that Go ran inside WSL2 Linux on this host while C#/TS/Rust/Python ran natively on Windows.
