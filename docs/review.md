# Reproducing a TOTP review

Use a recursive checkout, Python 3.14 in a virtual environment, Node.js >=24.11.0,
.NET 11, stable Rust and Go >=1.24 for checkouts containing TOTP.GO.
The original standalone harnesses retain their own platform requirements.
Run from the root of the checkout.

```sh
python -m pip install -r tools/requirements.txt
npm --prefix Tests/TOTPConformance_Tests.TS ci
npm --prefix libs/TOTP.TS ci
python tools/test_catalog.py
python tools/conformance.py
python tools/packages.py nuget
python tools/packages.py npm
python tools/packages.py wheel
python tools/packages.py crate
python tools/test_evidence.py
python tools/evidence.py --test-key
```

The [requirements table](requirements.md) and [versioned manifest](vector-manifest.json)
use file, section and ID together. The catalogue assigns stable error codes to
expected failures while preserving the original exception messages in the APIs.
Run `python tools/catalog.py --update` only after reviewing a generator change,
regenerating all mirrors and confirming each new case independently. The suite
checks the draft 2020-12 schemas, content hashes, names and runner outcomes.
A newly ignored or missing case fails the review. The schemas are exported in
the review archive. A failed run exits nonzero and does not issue a pass report.

## What is exercised

* The native harnesses check token generation, invalid inputs, wire formats and
  server verification. Hermod uses 28 TCP upgrades and six direct verification
  cases with supplied exporter bytes. WS-01 adds six new upgrade attempts against
  the same live server after disconnect, time changes and credential replacement.
* The exchange adapters use only public fixtures. Each producer emits actual
  serialized configuration text and tokens. Every consumer reads that text and
  verifies them at the indicated times. Only outcomes enter the report.
* TIME-01 includes the last millisecond inside the next slot, the first outside,
  the previous slot boundary, one millisecond earlier and resynchronization.
  ROT-01 models pre-activation, dual acceptance, retirement and a changed
  interval. The test harness owns the grace policy. The libraries verify
  individual credentials. No system time, live account or server configuration
  outside the test fixture changes.
* The standalone .NET test assembly consumes the NuGet archive directly.
  The other three package jobs run the canonical language harnesses. The
  npm, Python and Rust jobs use fresh installations or extracted crate contents.
  For published versions run e.g. `python tools/packages.py npm --published 0.6.0`
  once the release exists. The npm check uses `@vanaheimr/totp` from 0.6.0
  onward and `@open-charging-cloud/totp` for earlier releases.
  The other kinds accept the same flag. This tests
  against the current annex. An older version may lack required capabilities.
* The evidence workflow checks macOS, the Node floor, Chromium, Firefox, WebKit
  and a Rust wasm32-unknown-unknown build without std. The browser test checks
  generation in a browser bundle. The WebAssembly check is compile-only.

## Offline evidence

The workflow exposes the compatibility matrix in its summary. The archive
contains the matrix, the report, schemas, requirement mappings, public fixtures,
four tested package files, their hashes and a detached Ed25519 signature over
the file inventory. It is an offline evidence check. Rebuilding and executing
the native suites still requires the corresponding toolchains and dependencies.

For a release, run all steps from one clean checkout and use
`python tools/evidence.py --key /private/path/ed25519.pem` in a trusted
environment. Pass a dedicated Ed25519 PKCS#8 PEM file kept outside the checkout.
The signing key never enters the bundle. Distribute the trusted public key
independently. The ephemeral test key is discarded and has no release authority.

Extract artifacts/review.zip into an empty directory. From a trusted checkout
run the following with Node >=24.11.0 and the independently trusted public key.

```sh
node tools/verify.mjs /path/to/extracted-review /trusted/release-public.pem
```

For the test-only round trip use artifacts/public.pem and append
`--allow-test-key`. Test signatures are refused by default. This check covers
the signature, file inventory, hashes, case membership and expected results.
It cannot attest to the identity of an ephemeral signer. The ZIP is byte-stable
for identical inputs and signing key. Different builds can have different package
bytes, tool versions and source revisions.

## Coordinating changes

Commit the specification and its generator first. Commit the implementations
and regenerated mirrors next. Update the parent gitlinks last. The helper
`node tools/advance-pins.mjs` previews the three reviewed base revisions.
Its explicit `--apply` mode fetches them, fast-forwards and stages their pins.
It does not commit or push. Run it before committing the Hermod changes,
then stage the final Hermod revision again. Preserve any concurrent work.
