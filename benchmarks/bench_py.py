# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
# SPDX-License-Identifier: Apache-2.0

"""Python microbenchmark and dudect (Welch's t-test) constant-time check."""

from __future__ import annotations

import json
import math
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "libs" / "TOTP.PY" / "src"))

from vanaheimr_totp import HashAlgorithm, TotpOptions, generate_totps_at, verify_totp_at  # noqa: E402

SECRET = "secure!Charging!"
TIMESTAMP = 1_716_423_785_000
EXPORTER = bytes.fromhex("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")


def welch_t(a: list[int], b: list[int]) -> float:
    na, nb = len(a), len(b)
    ma = sum(a) / na
    mb = sum(b) / nb
    va = sum((x - ma) ** 2 for x in a) / (na - 1)
    vb = sum((x - mb) ** 2 for x in b) / (nb - 1)
    denom = math.sqrt(va / na + vb / nb)
    return 0.0 if denom == 0.0 else (ma - mb) / denom


def dudect(fn_a, fn_b, samples: int = 8000, batch: int = 8) -> dict:
    # Warmup
    for _ in range(400):
        fn_a()
        fn_b()

    rng = random.Random(0x5EED2026)
    order = [0] * samples + [1] * samples
    rng.shuffle(order)

    ta: list[int] = []
    tb: list[int] = []
    for cls in order:
        if cls == 0:
            t0 = time.perf_counter_ns()
            for _ in range(batch):
                fn_a()
            ta.append(time.perf_counter_ns() - t0)
        else:
            t0 = time.perf_counter_ns()
            for _ in range(batch):
                fn_b()
            tb.append(time.perf_counter_ns() - t0)

    # Crop top 5% OS-scheduler outliers per Reparaz et al. (dudect)
    combined = sorted(ta + tb)
    cutoff = combined[int(len(combined) * 0.95)]
    ca = [x for x in ta if x <= cutoff]
    cb = [x for x in tb if x <= cutoff]
    t_val = welch_t(ca, cb)
    return {
        "t": round(t_val, 3),
        "absT": round(abs(t_val), 3),
        "samplesPerClass": min(len(ca), len(cb)),
        "pass": abs(t_val) < 4.5,
    }


def bench(fn, iterations: int = 10_000) -> dict:
    for _ in range(500):
        fn()
    t0 = time.perf_counter_ns()
    for _ in range(iterations):
        fn()
    elapsed_ns = time.perf_counter_ns() - t0
    us_per_op = (elapsed_ns / iterations) / 1_000.0
    ops_per_sec = iterations / (elapsed_ns / 1_000_000_000.0)
    return {"usPerOp": round(us_per_op, 3), "opsPerSec": round(ops_per_sec, 1)}


def main() -> None:
    algs = [
        ("sha256", HashAlgorithm.SHA256),
        ("sha384", HashAlgorithm.SHA384),
        ("sha512", HashAlgorithm.SHA512),
        ("sha3-256", HashAlgorithm.SHA3_256),
        ("sha3-384", HashAlgorithm.SHA3_384),
        ("sha3-512", HashAlgorithm.SHA3_512),
    ]
    benchmarks: dict[str, dict] = {}
    for name, alg in algs:
        opts = TotpOptions(SECRET, hash_algorithm=alg)
        benchmarks[f"generate_{name}"] = bench(lambda o=opts: generate_totps_at(o, TIMESTAMP))

    cb_opts = TotpOptions(SECRET, tls_exporter_material=EXPORTER)
    benchmarks["generate_sha256_tls_cb"] = bench(lambda: generate_totps_at(cb_opts, TIMESTAMP))

    default_opts = TotpOptions(SECRET)
    totps = generate_totps_at(default_opts, TIMESTAMP)
    benchmarks["verify_sha256"] = bench(lambda: verify_totp_at(totps.current, default_opts, TIMESTAMP))

    wrong_0 = "!" * len(totps.current)
    wrong_11 = totps.current[:-1] + ("!" if totps.current[-1] != "!" else "?")

    dudect_results = {
        "prefix_0_vs_11": dudect(
            lambda: verify_totp_at(wrong_0, default_opts, TIMESTAMP),
            lambda: verify_totp_at(wrong_11, default_opts, TIMESTAMP),
        ),
        "slot_prev_vs_next": dudect(
            lambda: verify_totp_at(totps.previous, default_opts, TIMESTAMP),
            lambda: verify_totp_at(totps.next, default_opts, TIMESTAMP),
        ),
    }

    print(json.dumps({"language": "python", "runtime": sys.version.split()[0], "benchmarks": benchmarks, "dudect": dudect_results}))


if __name__ == "__main__":
    main()
