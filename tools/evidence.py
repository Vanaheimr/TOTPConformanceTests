"""Sign a deterministic offline review bundle. Never include a private key."""

import argparse
import json
import zipfile
from pathlib import Path

import catalog
from conformance import LANGS, OUT, ROOT
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def matrix(report, manifest, packages):
    lines = [
        "# TOTP compatibility matrix",
        "",
        "Source harness results and local package checks.",
        "Counts include 15 exchange cases per language. Skips are reported separately.",
        "",
        "| Requirement | " + " | ".join(LANGS) + " |",
        "|---" * (len(LANGS) + 1) + "|",
    ]
    for entry in manifest["files"].values():
        items = [
            report["cases"][k]
            for k, v in manifest["cases"].items()
            if v["rule"] == entry["rule"]
        ]
        counts = []
        for lang in LANGS:
            passed = sum(row[lang] == "passed" for row in items)
            counts.append(
                f"{passed} passed"
                + (f", {len(items) - passed} N/A" if passed < len(items) else "")
            )
        lines.append(
            f"| {entry['rule']} · {entry['label']} | " + " | ".join(counts) + " |"
        )
    lines += [
        "",
        "## Exchange scenarios",
        "",
        "Each cell counts passed clock and rotation checks.",
        "",
        "| Producer / consumer | " + " | ".join(LANGS) + " |",
        "|---" * (len(LANGS) + 1) + "|",
    ]
    for src in LANGS:
        lines.append(
            f"| {src} | "
            + " | ".join(str(len(report["pairs"][src + "/" + dst])) for dst in LANGS)
            + " |"
        )
    lines += [
        "",
        "WS-01 passed on the live Hermod server.",
        "",
        "## Installed artifacts",
        "",
    ]
    lines += [f"- {p['package']} passed ({p['suite']})" for p in packages]
    lines += ["", "## Source provenance", ""]
    lines += [
        f"- {repo} at {info['commit']}"
        + (" with local changes" if info["dirty"] else "")
        for repo, info in report["repositories"].items()
    ]
    return "\n".join(lines) + "\n"


def make(key, test):
    manifest = catalog.check()
    report = json.loads((OUT / "report.json").read_bytes())
    files = {
        "report.json": (OUT / "report.json").read_bytes(),
        "verify.mjs": (ROOT / "tools/verify.mjs").read_bytes(),
    }
    for name in ("vector-manifest.json", "requirements.md"):
        files[name] = (ROOT / "docs" / name).read_bytes().replace(b"\r\n", b"\n")
    if report["manifest"] != catalog.digest(files["vector-manifest.json"]):
        raise ValueError("Vector manifest changed since the test run")
    if set(manifest["cases"]) != set(report["cases"]) or report["WS-01"] != "passed":
        raise ValueError("Incomplete report")
    for identifier, case in manifest["cases"].items():
        statuses = {
            lang: "notApplicable" if lang in case.get("notApplicable", []) else "passed"
            for lang in LANGS
        }
        if report["cases"][identifier] != statuses:
            raise ValueError(identifier)
    if any(len(report["pairs"][a + "/" + b]) != 12 for a in LANGS for b in LANGS):
        raise ValueError("Incomplete exchange matrix")
    for family in catalog.RULES:
        files["schemas/" + family + ".json"] = json.dumps(
            catalog.schema(family), sort_keys=True
        ).encode()
    for name in manifest["files"]:
        files["vectors/" + name] = (catalog.ANNEX / name).read_bytes()
    packages = []
    for kind in ("nuget", "npm", "crate", "wheel"):
        p = json.loads((OUT / "packed" / (kind + ".json")).read_bytes())
        name = p["package"]
        if (
            Path(name).name != name
            or p["result"] != "passed"
            or p["published"] is not None
        ):
            raise ValueError(kind)
        data = (OUT / "packed" / name).read_bytes()
        if catalog.digest(data) != p["sha256"]:
            raise ValueError(name)
        files["packages/" + name] = data
        packages.append(p)
    files["packages.json"] = json.dumps(packages, sort_keys=True).encode()
    files["matrix.md"] = matrix(report, manifest, packages).encode()
    files["signature-info.json"] = json.dumps(
        {"algorithm": "Ed25519", "testOnly": test}
    ).encode()
    files["checksums.json"] = json.dumps(
        {n: catalog.digest(data) for n, data in files.items()}, sort_keys=True, indent=2
    ).encode()
    files["checksums.sig"] = key.sign(files["checksums.json"])
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    (OUT / "public.pem").write_bytes(public)
    (OUT / "matrix.md").write_bytes(files["matrix.md"])
    with zipfile.ZipFile(OUT / "review.zip", "w") as archive:
        for name, data in sorted(files.items()):
            archive.writestr(zipfile.ZipInfo(name), data)
    print(
        "Review bundle created.",
        "Ephemeral test key only." if test else "External signing key.",
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument(
        "--key", type=Path, help="PEM Ed25519 signing key outside the repository"
    )
    group.add_argument(
        "--test-key", action="store_true", help="generate and discard a local test key"
    )
    args = parser.parse_args()
    key = (
        Ed25519PrivateKey.generate()
        if args.test_key
        else serialization.load_pem_private_key(args.key.read_bytes(), password=None)
    )
    if not isinstance(key, Ed25519PrivateKey):
        parser.error("Expected an Ed25519 key")
    make(key, args.test_key)
