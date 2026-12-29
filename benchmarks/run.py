# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
# SPDX-License-Identifier: Apache-2.0

"""Cross-language TOTP benchmark & dudect (Welch's t-test) orchestrator.

Runs throughput benchmarks (SHA-256/384/512, SHA3-256/384/512, TLS channel
binding, VerifyTOTP) and dudect constant-time checks across all 5 languages
(C#, TypeScript, Rust, Python, Go) plus a deliberately leaky baseline control
proving the Welch's t-test detector has statistical power.
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import random
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _leaky_baseline_control() -> dict:
    """Deliberately non-constant-time comparison control to prove dudect detects leaks."""
    target = "A" * 255
    miss_0 = "B" + "A" * 254
    miss_254 = "A" * 254 + "B"

    def leaky_eq(a: str, b: str) -> bool:
        for i in range(len(a)):
            if a[i] != b[i]:
                return False
        return True

    samples = 4000
    batch = 32
    rng = random.Random(0x5EED2026)
    order = [0] * samples + [1] * samples
    rng.shuffle(order)

    ta: list[int] = []
    tb: list[int] = []
    for cls in order:
        t0 = time.perf_counter_ns()
        if cls == 0:
            for _ in range(batch):
                leaky_eq(miss_0, target)
            ta.append(time.perf_counter_ns() - t0)
        else:
            for _ in range(batch):
                leaky_eq(miss_254, target)
            tb.append(time.perf_counter_ns() - t0)

    combined = sorted(ta + tb)
    cutoff = combined[int(len(combined) * 0.95)]
    ca = [x for x in ta if x <= cutoff]
    cb = [x for x in tb if x <= cutoff]
    na, nb = len(ca), len(cb)
    ma, mb = sum(ca) / na, sum(cb) / nb
    va = sum((x - ma) ** 2 for x in ca) / (na - 1)
    vb = sum((x - mb) ** 2 for x in cb) / (nb - 1)
    t_val = (ma - mb) / math.sqrt(va / na + vb / nb)
    return {
        "t": round(t_val, 3),
        "absT": round(abs(t_val), 3),
        "detectedLeak": abs(t_val) >= 4.5,
    }


def _run_json(cmd: list[str], cwd: Path | None = None, env: dict[str, str] | None = None) -> dict:
    proc = subprocess.run(
        cmd,
        cwd=cwd or ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=True,
    )
    for line in reversed(proc.stdout.strip().splitlines()):
        line = line.strip()
        if line.startswith("{"):
            return json.loads(line)
    raise RuntimeError(f"No JSON output from {cmd}:\n{proc.stdout}\n{proc.stderr}")


def run_go() -> dict:
    go_dir = ROOT / "Tests" / "TOTPConformance_Tests.GO"
    if shutil.which("go"):
        return _run_json(["go", "run", "./cmd/bench"], cwd=go_dir)
    if platform.system() == "Windows" and shutil.which("wsl"):
        wsl_path = "/mnt/" + go_dir.drive[0].lower() + go_dir.as_posix()[2:]
        return _run_json(["wsl", "-d", "Debian", "--", "bash", "-lc", f"cd '{wsl_path}' && go run ./cmd/bench"])
    raise RuntimeError("Neither native 'go' nor WSL 'go' is available")


def run_all() -> dict:
    env = dict(os.environ, DOTNET_CLI_TELEMETRY_OPTOUT="1")
    results = [
        _run_json(["dotnet", "run", "-c", "Release", "--project", "benchmarks/Bench.NET/Bench.NET.csproj"], env=env),
        _run_json(["node", "benchmarks/bench_ts.mjs"]),
        _run_json(["cargo", "run", "--release", "--example", "bench", "--manifest-path", "Tests/TOTPConformance_Tests.RS/Cargo.toml"]),
        _run_json([sys.executable, "benchmarks/bench_py.py"]),
        run_go(),
    ]
    control = _leaky_baseline_control()
    return {
        "generatedAt": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "platform": f"{platform.system()} {platform.release()} ({platform.machine()})",
        "results": results,
        "leakyControl": control,
    }


def render_markdown(report: dict) -> str:
    rows = report["results"]
    langs = [r["language"] for r in rows]
    metrics = [
        ("generate_sha256", "Generate (SHA-256)"),
        ("generate_sha384", "Generate (SHA-384)"),
        ("generate_sha512", "Generate (SHA-512)"),
        ("generate_sha3-256", "Generate (SHA3-256)"),
        ("generate_sha3-384", "Generate (SHA3-384)"),
        ("generate_sha3-512", "Generate (SHA3-512)"),
        ("generate_sha256_tls_cb", "Generate (SHA-256 + TLS CB)"),
        ("verify_sha256", "VerifyTOTP (SHA-256)"),
    ]

    lines = [
        "# TOTP Cross-Language Benchmarks & Constant-Time Verification (`dudect`)",
        "",
        f"Measured on **{report['generatedAt']}** (`{report['platform']}`). Reproducible via:",
        "",
        "```bash",
        "python benchmarks/run.py --write-doc",
        "```",
        "",
        "## Runtimes",
        "",
        "| Language | Implementation | Runtime |",
        "|---|---|---|",
    ]
    impl_names = {
        "csharp": "`TOTP.NET` + `Hermod`",
        "typescript": "`@vanaheimr/totp` (`@noble/hashes`)",
        "rust": "`vanaheimr-totp` (`--release`)",
        "python": "`vanaheimr-totp` (CPython stdlib `hashlib`/`hmac`)",
        "go": "`github.com/Vanaheimr/TOTP.GO` (stdlib `crypto/sha3`)",
    }
    for r in rows:
        lines.append(f"| {r['language']} | {impl_names[r['language']]} | `{r['runtime']}` |")

    lines += [
        "",
        "## Throughput (tokens/s — higher is faster; µs/op in parentheses)",
        "",
        "Each `Generate` operation computes the full 3-slot triple (`previous`, `current`, `next`) with default Base62 length 12.",
        "",
        "| Operation | " + " | ".join(langs) + " |",
        "|---|" + "|".join("---:" for _ in langs) + "|",
    ]
    for key, label in metrics:
        cells = []
        for r in rows:
            m = r["benchmarks"][key]
            cells.append(f"{m['opsPerSec']:,.0f}/s ({m['usPerOp']:.2f} µs)")
        lines.append(f"| {label} | " + " | ".join(cells) + " |")

    lines += [
        "",
        "## Constant-Time Verification (Welch's *t*-test / `dudect`)",
        "",
        "Interleaved randomized sampling with 95th-percentile outlier cropping (per Reparaz et al., *Dude, is my code constant time?*, DATE 2017).",
        "A timing-leak-free implementation stays within **`|t| < 4.5`**.",
        "",
        "| Language | Check | Welch *t* | `|t|` | Samples / class | Verdict |",
        "|---|---|---:|---:|---:|---|",
    ]
    for r in rows:
        for check, res in r["dudect"].items():
            verdict = "PASS (`|t| < 4.5`)" if res["pass"] else "WARN (`|t| >= 4.5`)"
            lines.append(
                f"| {r['language']} | `{check}` | {res['t']:+.3f} | {res['absT']:.3f} | {res['samplesPerClass']:,} | {verdict} |"
            )

    ctrl = report["leakyControl"]
    ctrl_verdict = "DETECTED (control works)" if ctrl["detectedLeak"] else "NOT DETECTED"
    lines += [
        "",
        f"**Negative control (deliberately leaky early-exit string compare):** `t = {ctrl['t']:+.3f}`, `|t| = {ctrl['absT']:.3f}` → **{ctrl_verdict}**.",
        "",
        "> Note: On a shared/virtualized host, occasional OS scheduling jitter can nudge individual `|t|` readings near the threshold; re-running on an idle machine gives the cleanest signal. Note also that Go ran inside WSL2 Linux on this host while C#/TS/Rust/Python ran natively on Windows.",
        "",
    ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write-doc", action="store_true", help="Write docs/benchmarks.md")
    parser.add_argument("--check-dudect", action="store_true", help="Exit nonzero if any dudect check exceeds |t| >= 4.5")
    args = parser.parse_args()

    report = run_all()
    md = render_markdown(report)
    print(md)

    if args.write_doc:
        (ROOT / "docs" / "benchmarks.md").write_text(md, encoding="utf-8", newline="\n")

    if args.check_dudect:
        failed = [
            f"{r['language']}:{k} (|t|={v['absT']})"
            for r in report["results"]
            for k, v in r["dudect"].items()
            if not v["pass"]
        ]
        if failed or not report["leakyControl"]["detectedLeak"]:
            print("DUDECT FAILED:", failed, file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
