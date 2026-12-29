"""Collect real runner outcomes. A missing case or unapproved skip fails the run."""

import json
import os
import re
import shutil
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

import catalog
import exchange

ROOT = catalog.ROOT
TS = ROOT / "Tests/TOTPConformance_Tests.TS"
OUT = ROOT / "artifacts"
NPM = shutil.which("npm.cmd" if os.name == "nt" else "npm")
LANGS = list(exchange.ADAPTERS)
WS = "ReconnectAcrossClockCorrectionAndKeyRotation"


def call(*args, cwd=ROOT, **kwargs):
    print('Running', args[0], args[1], flush=True)
    proc = subprocess.run(
        list(map(str, args)),
        cwd=cwd,
        timeout=1200,
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        **kwargs,
    )
    log = proc.stdout.decode("utf-8", errors="replace")
    if proc.returncode:
        print(log[-3000:], file=sys.stderr)
        raise RuntimeError(f"{args[0]} failed ({proc.returncode})")
    return log


def names(key):
    file, section, label = key.split("/")
    i = catalog.SECTIONS.index(section)
    group = ["round-trip", "parse", "reject", "reject input"][i]
    py = ["roundtrip", "parse", "reject", "reject_input"][i]
    if file == "totp-test-vectors.json":
        net, ts, rs, py = (
            "GenerateTOTPs",
            "Generation vectors",
            "generation:",
            "generation",
        )
    elif file == "totp-invalid-inputs.json":
        net, ts, rs, py = (
            "RejectsInvalidInput",
            "Invalid input vectors",
            "invalid input:",
            "invalid_input",
        )
    elif file == "totp-http-verification-vectors.json":
        net, ts, rs, py = (
            "VerifierAnswers",
            "HTTP verification vectors verify:",
            "http verification:",
            "verify",
        )
    elif file == "totp-http-auth-vectors.json":
        net = [
            "BuildsAndRoundTripsHeader",
            "ParsesLenientForm",
            "RejectsInvalidHeader",
            "RejectsInvalidInput",
        ][i]
        ts, rs = (
            f"HTTP authentication vectors {group}:",
            f"http authentication: {group}:",
        )
    elif file == "totp-http-header-vectors.json":
        net = [
            "BuildsAndRoundTripsTotpHeader",
            "ParsesLenientTotpHeader",
            "RejectsInvalidTotpHeader",
            "RejectsInvalidTotpHeaderInput",
        ][i]
        ts, rs = f"TOTP request header vectors {group}:", f"http header: {group}:"
        py = "header_" + py
    else:
        raise ValueError(key)
    go = {
        "totp-test-vectors.json": "Generation",
        "totp-invalid-inputs.json": "InvalidInput",
        "totp-http-verification-vectors.json": "HTTPVerification",
        "totp-http-auth-vectors.json": "HTTPAuth",
        "totp-http-header-vectors.json": "HTTPHeader",
    }[file]
    prefix = (
        ["roundtrip/", "parse/", "reject/", "reject-input/"][i]
        if go in ("HTTPAuth", "HTTPHeader")
        else ""
    )
    return [
        f"{net}({label})",
        f"{ts} {label}",
        f"{rs} {label}",
        f"test_{py}_" + re.sub("[^a-zA-Z0-9]", "_", label),
        f"Test{go}Vectors/{prefix}{label}",
    ]


def collect():
    OUT.mkdir(exist_ok=True)
    call(
        sys.executable,
        catalog.ANNEX.parent / "tools/generate-test-vectors.py",
        "--check",
    )
    call(
        "dotnet",
        "build",
        exchange.NET,
        "-c",
        "Release",
        "-m:1",
        "--disable-build-servers",
    )
    call(
        "dotnet",
        "test",
        "Tests/TOTPConformance_Tests/TOTPConformance_Tests.csproj",
        "-c",
        "Release",
        "-m:1",
        "--disable-build-servers",
        "--results-directory",
        OUT,
        "--logger",
        "trx;LogFileName=net.trx",
    )
    net = [
        (x.attrib["testName"], x.attrib["outcome"])
        for x in ET.parse(OUT / "net.trx").iter()
        if x.tag.endswith("}UnitTestResult")
    ]
    call(NPM, "--prefix", "libs/TOTP.TS", "run", "build")
    call(NPM, "--prefix", TS, "run", "typecheck")
    call(
        NPM,
        "--prefix",
        TS,
        "test",
        "--",
        "--reporter=json",
        f"--outputFile={OUT / 'ts.json'}",
    )
    ts = [
        (test["fullName"], test["status"])
        for suite in json.loads((OUT / "ts.json").read_bytes())["testResults"]
        for test in suite["assertionResults"]
    ]
    call("cargo", "build", "--locked", "--example", "exchange", cwd=exchange.RS)
    log = call(
        "cargo", "test", "--locked", cwd=exchange.RS, env=dict(os.environ, NO_COLOR="1")
    )
    rs = re.findall(
        r"^test (.+?)(?: \(not representable in this API\))? +\.\.\. (ok|ignored)\s*$",
        log,
        re.MULTILINE,
    )
    log = call(
        sys.executable,
        "-m",
        "unittest",
        "discover",
        "-s",
        "Tests/TOTPConformance_Tests.PY",
        "-v",
    )
    py = re.findall(r"^(test_\w+) \(.*?\) \.\.\. (ok|skipped)", log, re.MULTILINE)
    if (WS, "Passed") not in net:
        raise ValueError("Missing WebSocket integration test")
    runs = [net, ts, rs, py]
    if "totp.go" in LANGS:
        call("go", "build", "-o", exchange.GO_BIN, "./cmd/exchange", cwd=exchange.GO)
        go = [
            json.loads(line)
            for line in call(
                "go", "test", "-count=1", "-json", ".", cwd=exchange.GO
            ).splitlines()
        ]
        runs.append(
            [
                (r["Test"], r["Action"])
                for r in go
                if "Test" in r and r["Action"] in ("pass", "skip") and "/" in r["Test"]
            ]
        )
    return runs


def reconcile(manifest, runs):
    extension = {key for key, _ in exchange.fixtures()}
    results = {}
    counts = {}
    for idx, lang in enumerate(LANGS):
        observed = runs[idx]
        success, skip = [
            ("Passed", "NotExecuted"),
            ("passed", "skipped"),
            ("ok", "ignored"),
            ("ok", "skipped"),
            ("pass", "skip"),
        ][idx]
        expected_skips = 0
        used = set()
        for key, case in manifest["cases"].items():
            na = lang in case.get("notApplicable", [])
            if key not in extension:
                name = names(key)[idx]
                if name in used or observed.count((name, skip if na else success)) != 1:
                    raise ValueError(
                        f"{lang} missing, duplicate or wrong result for {key} ({name})"
                    )
                used.add(name)
                expected_skips += int(na)
            results.setdefault(key, {})[lang] = "notApplicable" if na else "passed"
        if sum(status != success for _, status in observed) != expected_skips:
            raise ValueError(f"Unexpected skip or failure in {lang}")
        counts[lang] = {
            "passed": len(observed) - expected_skips,
            "skipped": expected_skips,
        }
    return results, counts


def main():
    os.chdir(ROOT)
    OUT.mkdir(exist_ok=True)
    target = OUT / "report.json"
    target.unlink(missing_ok=True)
    manifest = catalog.check()
    runs = collect()
    pairs = exchange.run()
    results, counts = reconcile(manifest, runs)
    repos = {}
    modules = [
        Path(row.split("\t")[1])
        for row in call("git", "ls-files", "--stage", "--", "libs").splitlines()
        if row.startswith("160000 ")
    ]
    for path in [Path("."), *modules]:
        repos[str(path.as_posix())] = {
            "commit": call("git", "rev-parse", "HEAD", cwd=path).strip(),
            "dirty": bool(call("git", "status", "--porcelain", cwd=path)),
        }
    report = {
        "version": 1,
        "scope": "source",
        "repositories": repos,
        "manifest": catalog.digest(
            (ROOT / "docs/vector-manifest.json").read_bytes().replace(b"\r\n", b"\n")
        ),
        "tools": {
            tool: call(tool, "--version").strip()
            for tool in ["node", "dotnet", "cargo"]
        },
        "harnesses": counts,
        "cases": results,
        "pairs": pairs,
        "WS-01": "passed",
    }
    report["tools"]["python"] = sys.version.split()[0]
    if "totp.go" in LANGS:
        report["tools"]["go"] = call("go", "version").strip()
        if "libs/TOTP.GO" not in repos:
            repos["libs/TOTP.GO"] = {"commit": "unregistered", "dirty": True}
    target.write_bytes((json.dumps(report, indent=2, sort_keys=True) + "\n").encode())
    print(counts, len(results), "cases", len(pairs), "pairs")


if __name__ == "__main__":
    main()
