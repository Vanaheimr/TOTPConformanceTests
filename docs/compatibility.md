# TOTP compatibility matrix

Local checks on 2026-12-29. See the [evidence workflow](../.github/workflows/evidence.yml) for per-commit results.

Source harness results and local package checks.
Counts include 15 exchange cases per language. Skips are reported separately.

| Requirement | hermod | totp.ts | totp.rs | totp.py | totp.go |
|---|---|---|---|---|---|
| FMT-04 · Token triple and time metadata | 53 passed | 53 passed | 53 passed | 53 passed | 53 passed |
| FMT-05 · Input validation | 31 passed, 1 N/A | 32 passed | 30 passed, 2 N/A | 32 passed | 31 passed, 1 N/A |
| HTTP-05 · Authorization formatting and parsing | 69 passed | 69 passed | 69 passed | 69 passed | 69 passed |
| HTTP-06 · Standalone header | 38 passed | 38 passed | 38 passed | 38 passed | 38 passed |
| HTTP-08 · Verification and login identity | 34 passed | 34 passed | 34 passed | 34 passed | 34 passed |
| CFG-B · Configuration interchange | 10 passed | 10 passed | 10 passed | 10 passed | 10 passed |
| URL-01 · Template substitution | 3 passed | 3 passed | 3 passed | 3 passed | 3 passed |
| C25-01 · QR URL profile | 2 passed | 2 passed | 2 passed | 2 passed | 2 passed |

## Exchange scenarios

Each cell counts passed clock and rotation checks.

| Producer / consumer | hermod | totp.ts | totp.rs | totp.py | totp.go |
|---|---|---|---|---|---|
| hermod | 12 | 12 | 12 | 12 | 12 |
| totp.ts | 12 | 12 | 12 | 12 | 12 |
| totp.rs | 12 | 12 | 12 | 12 | 12 |
| totp.py | 12 | 12 | 12 | 12 | 12 |
| totp.go | 12 | 12 | 12 | 12 | 12 |

WS-01 passed on the live Hermod server.

## Installed artifacts

- org.GraphDefined.Vanaheimr.TOTP.0.1.0.nupkg passed (TOTP.NET standalone)
- open-charging-cloud-totp-0.6.0.tgz passed (canonical harness)
- open-charging-cloud-totp-0.1.0.crate passed (canonical harness)
- open_charging_cloud_totp-0.1.0-py3-none-any.whl passed (canonical harness)
