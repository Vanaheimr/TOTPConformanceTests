# Time-based One-Time Passwords (TOTPs) Conformance Tests

[![CI](https://github.com/Vanaheimr/TOTPConformanceTests/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/TOTPConformanceTests/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/TOTPConformanceTests/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/TOTPConformanceTests/actions/workflows/nightly.yml)

Conformance test suite for the **Open Charging Technology TOTP token format** — the
machine-to-machine Time-based One-Time Password format shared by five
implementations:

 * **[TOTP.NET](https://github.com/Vanaheimr/TOTP.NET)** (`org.GraphDefined.Vanaheimr.TOTP`, standalone C#/.NET core) + **[Vanaheimr Hermod](https://github.com/Vanaheimr/Hermod)** (`TOTPGenerator`, HTTP/WebSocket/SSH integration)
 * **[TOTP.TS](https://github.com/Vanaheimr/TOTP.TS)** (`@vanaheimr/totp`, TypeScript/Node)
 * **[TOTP.RS](https://github.com/Vanaheimr/TOTP.RS)** (`open-charging-cloud-totp`, Rust, a port of TOTP.TS)
 * **[TOTP.PY](https://github.com/Vanaheimr/TOTP.PY)** (`open-charging-cloud-totp`, Python, a pure-stdlib port of TOTP.TS/TOTP.RS)
 * **[TOTP.GO](https://github.com/Vanaheimr/TOTP.GO)** (`github.com/Vanaheimr/TOTP.GO`, Go 1.24+, pure-stdlib port with zero external dependencies)

All derive **byte-identical tokens** for the same shared secret, time slot,
length, alphabet and hash algorithm. That agreement used to rest on
hand-duplicated expected values in the two test suites; it now rests on a
**written specification** with a **normative test-vector annex** — maintained
in [OpenChargingTechnology/Whitepapers → TimeBasedOneTimePasswords](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords)
and consumed here as the `libs/specification` submodule — and a harness per
implementation running against the very same vectors, so a divergence fails
in a test run instead of in the field.

The format is used for OCPP QR-code based payment/authorization flows (secure
dynamic QR codes on charging station displays), as a time-limited replacement
for legacy HTTP Basic Auth, and to strengthen OCPI-style token
authentication.

## Interoperability and audit evidence

[Compatibility matrix](docs/compatibility.md) · [Requirements](docs/requirements.md) ·
[Offline review and release checks](docs/review.md)

The combined run matches each native outcome to its expected vector ID.
The exchange adapters additionally check legacy and canonical configuration
round trips, URL and C25 expansion, clock correction and credential rotation.
Run the combined suite after installing the dependencies in the review guide.

    python tools/conformance.py

## What is in here

| Directory | Content |
|-----------|---------|
| [`libs/specification`](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords) | **The specification** (git submodule → `TimeBasedOneTimePasswords/` in OpenChargingTechnology/Whitepapers): the token format (v1.0, final — frozen by deployed verifiers, described exactly as implemented), the HTTP bindings (v1.0, final — Basic migration path, the `Authorization: TOTP` auth-params scheme, the `TOTP` request header), the **normative test-vector annex** this suite executes (53 generation vectors including the OCPP 2.1 "TOTP algorithm, version 1" profile, 32 invalid-input vectors, the HTTP header vectors, 34 server verification vectors — generated, never hand-edited), and the vector generator (an independent reference implementation verifying the hand-cross-validated anchors before writing anything). |
| `Tests/TOTPConformance_Tests/` | The **C# harness** (NUnit): runs Hermod's `TOTPGenerator` against the vectors, its WebSocket server against the verification vectors (a live server, its clock moved to the vectors' instant, 28 TCP upgrade cases plus 6 direct verifier cases with exporter material), plus format property tests and characterization tests pinning the known deviations. |
| `Tests/TOTPConformance_Tests.TS/` | The **TypeScript harness** (vitest): runs TOTP.ts against the same vectors, plus the same format property tests. The verification vectors run against `verifyTOTP()`, with the login lookup of a server in the harness. |
| `Tests/TOTPConformance_Tests.RS/` | The **Rust harness** (libtest-mimic, one trial per vector): runs TOTP.rs against the same vectors, plus the same format property tests; the verification vectors against `verify_totp_at()`. It skips two invalid inputs its types cannot represent. |
| `Tests/TOTPConformance_Tests.PY/` | The **Python harness** (`unittest`, one test per vector): runs TOTP.py against the same vectors, plus the same format property tests; the verification vectors against `verify_totp_at()`. Zero skips, zero external dependencies. |
| `Tests/TOTPConformance_Tests.GO/` | The **Go harness** (`testing`, one subtest per vector): runs TOTP.go against the same vectors; the verification vectors against `VerifyTOTPAt()`. Skips `length-fractional` (`int` cannot represent `12.5`), zero external dependencies. |
| [`docs/spec-deviations.md`](docs/spec-deviations.md) | What the implementations deviate in, pinned by characterization tests so a fix cannot go unnoticed. The input validation gaps this suite found in Hermod are fixed; remaining: a theoretical year-9999 `EndTime` overflow. |
| [`docs/ocpp-totp-comparison.md`](docs/ocpp-totp-comparison.md) | The format's origin story, held to account: OCPP 2.1 (use case C25) already uses this token format for dynamic QR-code payments — its "TOTP algorithm, version 1" is the sha256/Base62 profile of the spec. The document maps the OCPP text to spec and implementations and lists where the OCPP text should be modernized (shared-secret minimum, URL placeholder vocabulary, test vectors, ...). |
| [`specs/`](specs/) | Verbatim extract of the TOTP-related sections of OCPP 2.1 Edition 2, Part 2 (use case C25, "TOTP algorithm, version 1", `WebPaymentsCtrlr`) — redistributed under the source document's CC BY-ND 4.0 license, © Open Charge Alliance. |
| `libs/` | Git submodules: the implementations under test (`TOTP.NET`, `Hermod`, `TOTP.TS`, `TOTP.RS`, `TOTP.PY`, `TOTP.GO`), the specification, and the foundations Hermod builds on. |

## Submodules

| Submodule | Purpose |
|-----------|---------|
| [`libs/specification`](https://github.com/OpenChargingTechnology/Whitepapers) | The specification and its normative test-vector annex (`TimeBasedOneTimePasswords/`) |
| [`libs/TOTP.NET`](https://github.com/Vanaheimr/TOTP.NET) | Standalone C#/.NET core library (`org.GraphDefined.Vanaheimr.TOTP`), referenced by Hermod |
| [`libs/Hermod`](https://github.com/Vanaheimr/Hermod) | Implementation under test #1: `TOTPGenerator` & HTTP/WebSocket server verification (C#, built on `TOTP.NET`) |
| [`libs/TOTP.TS`](https://github.com/Vanaheimr/TOTP.TS) | Implementation under test #2: `@vanaheimr/totp` (TypeScript) |
| [`libs/TOTP.RS`](https://github.com/Vanaheimr/TOTP.RS) | Implementation under test #3: `open-charging-cloud-totp` (Rust) |
| [`libs/TOTP.PY`](https://github.com/Vanaheimr/TOTP.PY) | Implementation under test #4: `open-charging-cloud-totp` (Python) |
| [`libs/TOTP.GO`](https://github.com/Vanaheimr/TOTP.GO) | Implementation under test #5: `github.com/Vanaheimr/TOTP.GO` (Go) |
| [`libs/Styx`](https://github.com/Vanaheimr/Styx) | Foundation of Hermod |
| [`libs/MetrologicalCBOR.NET`](https://github.com/Vanaheimr/MetrologicalCBOR.NET) | Foundation of Styx, which references it as a sibling directory and does not build without it |

```bash
git clone --recurse-submodules https://github.com/Vanaheimr/TOTPConformanceTests.git
```

## Building and testing

The C# harness (requires the .NET 11 SDK):

```bash
dotnet test TOTPConformanceTests.slnx
```

The TypeScript harness (requires Node.js >=24.11.0). It imports TOTP.TS **from
source**, so the implementation's own runtime dependencies have to be
installed as well — Node resolves them from `libs/TOTP.TS/node_modules`:

```bash
npm --prefix Tests/TOTPConformance_Tests.TS ci
```

```bash
npm --prefix libs/TOTP.TS ci
```

```bash
npm --prefix Tests/TOTPConformance_Tests.TS test
```

The Rust harness (requires Rust 1.89+):

```bash
cargo test --manifest-path Tests/TOTPConformance_Tests.RS/Cargo.toml
```

The Python harness (requires Python >= 3.10, zero external dependencies):

```bash
python -m unittest discover -s Tests/TOTPConformance_Tests.PY -v
```

The Go harness (requires Go >= 1.24, zero external dependencies):

```bash
cd Tests/TOTPConformance_Tests.GO && go test -race -v ./...
```

The vector drift guard (requires Python >= 3.10; also verifies the anchors):

```bash
python libs/specification/TimeBasedOneTimePasswords/tools/generate-test-vectors.py --check
```

Regenerating after a vector change additionally refreshes the vendored
copies inside the implementation submodules:

```bash
python libs/specification/TimeBasedOneTimePasswords/tools/generate-test-vectors.py --mirror libs/TOTP.NET/TOTPTests/TestVectors --mirror libs/Hermod/HermodTests/TOTP/TestVectors --mirror libs/TOTP.TS/test/vectors --mirror libs/TOTP.RS/tests/vectors --mirror libs/TOTP.PY/tests/vectors --mirror libs/TOTP.GO/tests/vectors
```

(then commit the repositories in order: specification, implementations, the
pins here).

## How the vectors stay trustworthy

1. The generator re-derives the **anchor vectors** — the token sets that were
   hand-cross-validated between Hermod and TOTP.ts before this suite
   existed — and refuses to write when even one mismatches.
2. Every emitted vector is then confirmed by **all** implementation
   harnesses. For the server verification vectors the generator decides each
   outcome with a verifier of its own, and refuses to write when it
   disagrees with the outcome the vector was written to show. Hermod
   answers them as a live WebSocket server; TOTP.ts, TOTP.rs and TOTP.py parse
   the header and verify the token, with the login lookup in the harness.
3. CI runs the generator in `--check` mode against the pinned specification
   submodule, so hand-edits of the annex and generator drift are caught.
4. The CI gate runs against the pinned submodules on Windows and Debian 13
   (the platform Hermod runs on in production); the nightly workflow advances
   all submodules — the specification included — to their upstream HEADs
   and runs all harnesses again, so a format-breaking change in Hermod, Styx,
   TOTP.ts, TOTP.rs or TOTP.py master, or an annex change without follow-up here, is noticed
   even on a day nobody pushes to this repository. A red night opens an issue
   labelled `upstream drift` that names the failing jobs and steps; the next
   green night closes it.
5. The implementation repositories run their **own** test suites against
   vendored copies of the vector files (their hand-duplicated expected values
   are gone); the generator's `--mirror` invocation refreshes the copies in
   the checked-out submodules, and `VendoredCopiesTests` fails when a copy
   drifts — see the
   [annex README](https://github.com/OpenChargingTechnology/Whitepapers/tree/master/TimeBasedOneTimePasswords/test-vectors).

Vectors marked `requires: [...]` are skipped by harnesses without the named
capability — at present none: Hermod, TOTP.ts, TOTP.rs and TOTP.py all implement
`tlsChannelBinding`, `httpAuthentication` and `httpVerification`; invalid-input
vectors marked
`knownDeviations`/`notApplicable` are skipped by the named implementation and
pinned by characterization tests instead — the semantics are documented in
the annex README.

## License

Apache License 2.0 — see [LICENSE](LICENSE).

Exceptions: the OCPP specification extract in
[`specs/`](specs/OCPP-2.1-Ed2-Part2-TOTP-extract.md) is © Open Charge
Alliance and redistributed under
[CC BY-ND 4.0](https://creativecommons.org/licenses/by-nd/4.0/), as declared
by the source document. The specification itself (the `libs/specification`
submodule) is published in OpenChargingTechnology/Whitepapers under
[CC-BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/).
