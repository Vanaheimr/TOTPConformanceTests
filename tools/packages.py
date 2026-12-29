"""Exercise installed packages in fresh consumers. No publishing or credentials."""

import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path
from urllib.request import urlopen

from catalog import ANNEX, ROOT, digest
from conformance import NPM, OUT, call

LIB = ROOT / "libs"
TEST = ROOT / "Tests"
IGNORE = shutil.ignore_patterns(
    ".git", "node_modules", "bin", "obj", "target", "__pycache__", "dist"
)


def replace(file, old, new):
    text = file.read_text(encoding="utf-8")
    if old not in text:
        raise ValueError(f"{file.name} does not match expected consumer layout")
    file.write_text(text.replace(old, new), encoding="utf-8")


def published_npm(work, name, version):
    # Exact versions can be available before npm's package index is refreshed.
    registry = "https://registry.npmjs.org"
    with urlopen(f"{registry}/{name}/{version}", timeout=60) as response:
        metadata = json.load(response)
    if metadata["name"] != name or metadata["version"] != version:
        raise ValueError("Unexpected npm package or version")
    dist = metadata["dist"]
    url = f"{registry}/{name}/-/totp-{version}.tgz"
    if dist["tarball"] != url:
        raise ValueError("Unexpected npm tarball URL")
    with urlopen(url, timeout=60) as response:
        data = response.read()
    integrity = base64.b64encode(hashlib.sha512(data).digest()).decode("ascii")
    if dist["integrity"] != f"sha512-{integrity}":
        raise ValueError("npm registry integrity mismatch")
    filename = name.removeprefix("@").replace("/", "-")
    (work / f"{filename}-{version}.tgz").write_bytes(data)


def npm(work, version):
    d = work / "Tests/TOTPConformance_Tests.TS"
    shutil.copytree(TEST / d.name, d, ignore=IGNORE)
    manifest = LIB / "TOTP.TS/package.json"
    name = json.loads(manifest.read_text(encoding="utf-8"))["name"]
    if version:
        if tuple(map(int, version.split("."))) < (0, 6, 0):
            name = "@open-charging-cloud/totp"
        published_npm(work, name, version)
    else:
        call(NPM, "run", "build", cwd=LIB / "TOTP.TS")
        call(
            NPM,
            "pack",
            "--ignore-scripts",
            "--pack-destination",
            work,
            cwd=LIB / "TOTP.TS",
        )
    (package,) = work.glob("*.tgz")
    replace(
        d / "test/conformance.test.ts",
        "../../../libs/TOTP.TS/src/index",
        name,
    )
    call(NPM, "ci", "--ignore-scripts", cwd=d)
    call(
        NPM,
        "install",
        "--engine-strict",
        "--no-save",
        "--ignore-scripts",
        package,
        cwd=d,
    )
    call(NPM, "test", cwd=d)
    return package


def wheel(work, version):
    if version:
        call(
            sys.executable,
            "-m",
            "pip",
            "download",
            "--only-binary=:all:",
            "--no-deps",
            f"open-charging-cloud-totp=={version}",
            cwd=work,
        )
    else:
        call(
            sys.executable,
            "-m",
            "build",
            "--no-isolation",
            "--outdir",
            work,
            LIB / "TOTP.PY",
        )
    (package,) = work.glob("*.whl")
    d = work / "Tests/TOTPConformance_Tests.PY"
    shutil.copytree(TEST / d.name, d, ignore=IGNORE)
    call(
        sys.executable,
        "-m",
        "pip",
        "install",
        "--no-index",
        "--no-deps",
        "--target",
        work / "installed",
        package,
    )
    call(
        sys.executable,
        "-m",
        "unittest",
        "discover",
        "-s",
        d,
        cwd=work,
        env=dict(os.environ, PYTHONPATH=str(work / "installed"), PYTHONNOUSERSITE="1"),
    )
    return package


def crate(work, version):
    d = work / "Tests/TOTPConformance_Tests.RS"
    shutil.copytree(TEST / d.name, d, ignore=IGNORE)
    if version:
        replace(
            d / "Cargo.toml", 'path = "../../libs/TOTP.RS"', f'version = "={version}"'
        )
        call("cargo", "fetch", cwd=d)
        import tomllib

        lock = tomllib.loads((d / "Cargo.lock").read_text())
        (item,) = [
            p for p in lock["package"] if p["name"] == "open-charging-cloud-totp"
        ]
        package = work / f"open-charging-cloud-totp-{version}.crate"
        with urlopen(
            f"https://static.crates.io/crates/open-charging-cloud-totp/{package.name}",
            timeout=60,
        ) as f:
            package.write_bytes(f.read())
        if digest(package.read_bytes()) != item["checksum"]:
            raise ValueError("Cargo registry checksum mismatch")
    else:
        call(
            "cargo",
            "package",
            "--locked",
            "--allow-dirty",
            "--no-verify",
            "--target-dir",
            work / "cargo",
            cwd=LIB / "TOTP.RS",
        )
        (package,) = (work / "cargo/package").glob("*.crate")
        with tarfile.open(package) as archive:
            archive.extractall(work / "extract", filter="data")
        shutil.copytree(work / "extract" / package.stem, work / "libs/TOTP.RS")
    call("cargo", "test", "--locked", cwd=d)
    return package


def nuget(work, version):
    name = "org.GraphDefined.Vanaheimr.TOTP"
    lib = LIB / "TOTP.NET"
    if version:
        package = work / f"{name.lower()}.{version}.nupkg"
        with urlopen(
            f"https://api.nuget.org/v3-flatcontainer/{name.lower()}/{version}/{package.name}",
            timeout=60,
        ) as f:
            package.write_bytes(f.read())
    else:
        call(
            "dotnet",
            "pack",
            "TOTP/TOTP.csproj",
            "-c",
            "Release",
            "-m:1",
            "-o",
            work,
            "--disable-build-servers",
            cwd=lib,
        )
        (package,) = work.glob("*.nupkg")
        version = package.name[len(name) + 1 : -len(".nupkg")]
    d = work / "TOTPTests"
    shutil.copytree(lib / d.name, d, ignore=IGNORE)
    shutil.copy(lib / "Directory.Packages.props", work)
    replace(
        work / "Directory.Packages.props",
        "</ItemGroup>",
        f'<PackageVersion Include="{name}" Version="[{version}]" /></ItemGroup>',
    )
    replace(
        d / "TOTPTests.csproj",
        r'<ProjectReference Include="..\TOTP\TOTP.csproj" />',
        f'<PackageReference Include="{name}" />',
    )
    # Resolve the subject from the isolated feed only, including for repeated local versions.
    (work / "NuGet.Config").write_text(f"""<configuration>
      <packageSources><clear/><add key="local" value="."/>
      <add key="nuget" value="https://api.nuget.org/v3/index.json"/></packageSources>
      <packageSourceMapping>
        <packageSource key="local"><package pattern="{name}"/></packageSource>
        <packageSource key="nuget"><package pattern="*"/></packageSource>
      </packageSourceMapping></configuration>""")
    call(
        "dotnet",
        "test",
        "-c",
        "Release",
        "-m:1",
        "--disable-build-servers",
        cwd=d,
        env=dict(os.environ, NUGET_PACKAGES=str(work / "packages")),
    )
    return package


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("kind", choices=["nuget", "npm", "crate", "wheel"])
    parser.add_argument("--published", help="exact registry version, e.g. 0.6.0")
    args = parser.parse_args()
    if args.published and not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.published):
        parser.error("use an exact stable release")
    directory = OUT / ("published" if args.published else "packed")
    directory.mkdir(parents=True, exist_ok=True)
    evidence = directory / (args.kind + ".json")
    evidence.unlink(missing_ok=True)
    with tempfile.TemporaryDirectory(dir=OUT) as temp:
        path = Path(temp)
        (path / "Directory.Build.props").write_text("<Project />")
        shutil.copytree(ANNEX, path / ANNEX.relative_to(ROOT))
        file = globals()[args.kind](path, args.published)
        shutil.copy(file, directory)
        data = {
            "package": file.name,
            "sha256": digest(file.read_bytes()),
            "published": args.published,
            "suite": "TOTP.NET standalone"
            if args.kind == "nuget"
            else "canonical harness",
            "result": "passed",
        }
        evidence.write_bytes(json.dumps(data, sort_keys=True).encode())
        print(data)
