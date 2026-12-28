# Copyright (c) 2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
# This file is part of TOTPConformanceTests <https://github.com/Vanaheimr/TOTPConformanceTests>
# SPDX-License-Identifier: Apache-2.0

"""Runs TOTP.py against the canonical vectors: the normative annex in the
libs/specification submodule. The counterpart to the C#, TypeScript and Rust
harnesses, with one test per vector.
"""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
VECTORS_DIR = (
    REPO_ROOT
    / "libs"
    / "specification"
    / "TimeBasedOneTimePasswords"
    / "test-vectors"
)
TOTP_PY_SRC = REPO_ROOT / "libs" / "TOTP.PY" / "src"

if str(TOTP_PY_SRC) not in sys.path:
    sys.path.insert(0, str(TOTP_PY_SRC))

from open_charging_cloud_totp import (  # noqa: E402
    DEFAULT_ALPHABET,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
    TLS_EXPORTER_LABEL,
    AuthorizationError,
    HashAlgorithm,
    TotpError,
    TotpHeaderError,
    TotpHeaderType,
    TotpOptions,
    Totps,
    format_totp_authorization,
    format_totp_header,
    generate_totps_at,
    parse_totp_authorization,
    parse_totp_header,
    verify_totp_at,
)

IMPLEMENTATION_NAME = "totp.py"

CAPABILITIES = frozenset(
    {"tlsChannelBinding", "httpAuthentication", "httpTotpHeader", "httpVerification"}
)
KNOWN_CAPABILITIES = frozenset(
    {"tlsChannelBinding", "httpAuthentication", "httpTotpHeader", "httpVerification"}
)


def _load(file_name: str) -> dict[str, Any]:
    path = VECTORS_DIR / file_name
    if not path.is_file():
        raise FileNotFoundError(f"{path} not found - submodules checked out?")
    return json.loads(path.read_text(encoding="utf-8"))


def _generate(inp: dict[str, Any]) -> Totps:
    material_hex = inp.get("tlsExporterMaterialHex")
    material = bytes.fromhex(material_hex) if material_hex is not None else None
    options = TotpOptions(
        shared_secret=inp["sharedSecret"],
        validity_time=(
            inp["validityTimeSeconds"]
            if "validityTimeSeconds" in inp
            else DEFAULT_VALIDITY_TIME
        ),
        totp_length=(
            inp["totpLength"] if "totpLength" in inp else DEFAULT_TOTP_LENGTH
        ),
        alphabet=inp["alphabet"] if "alphabet" in inp else DEFAULT_ALPHABET,
        hash_algorithm=(
            inp["hashAlgorithm"]
            if "hashAlgorithm" in inp
            else DEFAULT_HASH_ALGORITHM
        ),
        tls_exporter_material=material,
    )
    return generate_totps_at(options, inp["unixTimestampMillis"])


def _verify_request(
    verifier: dict[str, Any],
    authorization: str | None,
    tls_exporter_material_hex: str | None = None,
) -> dict[str, Any]:
    if authorization is None:
        return {"outcome": "rejected"}

    try:
        credentials = parse_totp_authorization(authorization)
    except AuthorizationError:
        return {"outcome": "malformed"}

    config = verifier["logins"].get(credentials.login)
    if config is None:
        return {"outcome": "rejected"}

    requires_binding = config.get("tlsChannelBinding", False)
    material = (
        bytes.fromhex(tls_exporter_material_hex)
        if requires_binding and tls_exporter_material_hex
        else None
    )

    options = TotpOptions(
        shared_secret=config["sharedSecret"],
        validity_time=config.get("validityTimeSeconds", DEFAULT_VALIDITY_TIME),
        totp_length=config.get("totpLength", DEFAULT_TOTP_LENGTH),
        alphabet=config.get("alphabet", DEFAULT_ALPHABET),
        hash_algorithm=config.get("hashAlgorithm", DEFAULT_HASH_ALGORITHM),
        tls_exporter_material=material,
        tls_channel_binding=requires_binding,
    )

    accepted = verify_totp_at(
        credentials.totp, options, verifier["unixTimestampMillis"]
    )
    if accepted:
        return {"outcome": "accepted", "login": credentials.login}
    return {"outcome": "rejected"}


def _safe_name(prefix: str, vector_id: str) -> str:
    cleaned = "".join(c if c.isalnum() else "_" for c in vector_id)
    return f"test_{prefix}_{cleaned}"


_GENERATION_FILE = _load("totp-test-vectors.json")
_INVALID_FILE = _load("totp-invalid-inputs.json")
_HTTP_AUTH_FILE = _load("totp-http-auth-vectors.json")
_HTTP_HEADER_FILE = _load("totp-http-header-vectors.json")
_HTTP_VERIFY_FILE = _load("totp-http-verification-vectors.json")


class GenerationVectorTests(unittest.TestCase):
    def test_generation_vectors_are_loaded(self) -> None:
        self.assertGreaterEqual(len(_GENERATION_FILE["vectors"]), 30)


def _attach_generation_tests() -> None:
    for vector in _GENERATION_FILE["vectors"]:
        missing = [c for c in vector.get("requires", []) if c not in CAPABILITIES]

        def _make_test(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                totps = _generate(v["input"])
                expected = v["expected"]
                self.assertEqual(totps.previous, expected["previous"])
                self.assertEqual(totps.current, expected["current"])
                self.assertEqual(totps.next, expected["next"])
                self.assertEqual(
                    totps.remaining_time, expected["remainingTimeSeconds"]
                )
                self.assertEqual(totps.end_time, expected["endTimeUnixSeconds"])

            return _test

        setattr(
            GenerationVectorTests,
            _safe_name("generation", vector["id"]),
            _make_test(vector, missing),
        )


class InvalidInputVectorTests(unittest.TestCase):
    def test_invalid_input_vectors_are_loaded(self) -> None:
        self.assertGreaterEqual(len(_INVALID_FILE["vectors"]), 15)


def _attach_invalid_input_tests() -> None:
    for vector in _INVALID_FILE["vectors"]:
        def _make_test(v: dict[str, Any]):
            def _test(self: unittest.TestCase) -> None:
                if IMPLEMENTATION_NAME in v.get("notApplicable", []):
                    self.skipTest("not representable in this API")
                if IMPLEMENTATION_NAME in v.get("knownDeviations", []):
                    self.skipTest("documented deviation, see docs/spec-deviations.md")
                with self.assertRaises(TotpError) as ctx:
                    _generate(v["input"])
                self.assertEqual(str(ctx.exception), v["expectedError"])

            return _test

        setattr(
            InvalidInputVectorTests,
            _safe_name("invalid_input", vector["id"]),
            _make_test(vector),
        )


class HttpAuthVectorTests(unittest.TestCase):
    def test_http_auth_vectors_are_loaded(self) -> None:
        self.assertGreaterEqual(len(_HTTP_AUTH_FILE["vectors"]), 5)
        self.assertGreaterEqual(len(_HTTP_AUTH_FILE["parseVectors"]), 10)
        self.assertGreaterEqual(len(_HTTP_AUTH_FILE["invalidHeaders"]), 16)


def _attach_http_auth_tests() -> None:
    missing = [c for c in _HTTP_AUTH_FILE.get("requires", []) if c not in CAPABILITIES]

    for vector in _HTTP_AUTH_FILE["vectors"]:
        def _make_roundtrip(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                login = v["input"]["login"]
                totp = v["input"]["totp"]
                header = format_totp_authorization(login, totp)
                self.assertEqual(header, v["expected"]["header"])
                parsed = parse_totp_authorization(header)
                self.assertEqual(parsed.login, login)
                self.assertEqual(parsed.totp, totp)

            return _test

        setattr(
            HttpAuthVectorTests,
            _safe_name("roundtrip", vector["id"]),
            _make_roundtrip(vector, missing),
        )

    for vector in _HTTP_AUTH_FILE["parseVectors"]:
        def _make_parse(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                parsed = parse_totp_authorization(v["header"])
                self.assertEqual(parsed.login, v["expected"]["login"])
                self.assertEqual(parsed.totp, v["expected"]["totp"])

            return _test

        setattr(
            HttpAuthVectorTests,
            _safe_name("parse", vector["id"]),
            _make_parse(vector, missing),
        )

    for vector in _HTTP_AUTH_FILE["invalidHeaders"]:
        def _make_invalid(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                with self.assertRaises(AuthorizationError):
                    parse_totp_authorization(v["header"])

            return _test

        setattr(
            HttpAuthVectorTests,
            _safe_name("reject", vector["id"]),
            _make_invalid(vector, missing),
        )

    for vector in _HTTP_AUTH_FILE.get("invalidInputs", []):
        def _make_invalid_input(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                with self.assertRaises(AuthorizationError):
                    format_totp_authorization(
                        v["input"]["login"], v["input"]["totp"]
                    )

            return _test

        setattr(
            HttpAuthVectorTests,
            _safe_name("reject_input", vector["id"]),
            _make_invalid_input(vector, missing),
        )


class HttpHeaderVectorTests(unittest.TestCase):
    def test_http_header_vectors_are_loaded(self) -> None:
        self.assertGreaterEqual(len(_HTTP_HEADER_FILE["vectors"]), 4)
        self.assertGreaterEqual(len(_HTTP_HEADER_FILE["parseVectors"]), 3)
        self.assertGreaterEqual(len(_HTTP_HEADER_FILE["invalidHeaders"]), 10)
        self.assertGreaterEqual(len(_HTTP_HEADER_FILE["invalidInputs"]), 4)


def _attach_http_header_tests() -> None:
    missing = [c for c in _HTTP_HEADER_FILE.get("requires", []) if c not in CAPABILITIES]

    for vector in _HTTP_HEADER_FILE["vectors"]:
        def _make_roundtrip(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                htype = TotpHeaderType(v["input"]["type"])
                val = v["input"]["value"]
                header = format_totp_header(htype, val)
                self.assertEqual(header, v["expected"]["header"])
                parsed = parse_totp_header(header)
                self.assertEqual(parsed.header_type, htype)
                self.assertEqual(parsed.value, val)

            return _test

        setattr(
            HttpHeaderVectorTests,
            _safe_name("header_roundtrip", vector["id"]),
            _make_roundtrip(vector, missing),
        )

    for vector in _HTTP_HEADER_FILE["parseVectors"]:
        def _make_parse(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                parsed = parse_totp_header(v["header"])
                self.assertEqual(
                    parsed.header_type, TotpHeaderType(v["expected"]["type"])
                )
                self.assertEqual(parsed.value, v["expected"]["value"])

            return _test

        setattr(
            HttpHeaderVectorTests,
            _safe_name("header_parse", vector["id"]),
            _make_parse(vector, missing),
        )

    for vector in _HTTP_HEADER_FILE["invalidHeaders"]:
        def _make_invalid(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                with self.assertRaises(TotpHeaderError):
                    parse_totp_header(v["header"])

            return _test

        setattr(
            HttpHeaderVectorTests,
            _safe_name("header_reject", vector["id"]),
            _make_invalid(vector, missing),
        )

    for vector in _HTTP_HEADER_FILE["invalidInputs"]:
        def _make_invalid_input(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                with self.assertRaises(TotpHeaderError):
                    format_totp_header(v["input"]["type"], v["input"]["value"])

            return _test

        setattr(
            HttpHeaderVectorTests,
            _safe_name("header_reject_input", vector["id"]),
            _make_invalid_input(vector, missing),
        )


class HttpVerificationVectorTests(unittest.TestCase):
    def test_http_verification_vectors_are_loaded(self) -> None:
        self.assertGreaterEqual(len(_HTTP_VERIFY_FILE["vectors"]), 20)


def _attach_http_verification_tests() -> None:
    missing = [c for c in _HTTP_VERIFY_FILE.get("requires", []) if c not in CAPABILITIES]
    verifier = _HTTP_VERIFY_FILE["verifier"]

    for vector in _HTTP_VERIFY_FILE["vectors"]:
        def _make_verify(v: dict[str, Any], miss: list[str]):
            def _test(self: unittest.TestCase) -> None:
                if miss:
                    self.skipTest(f"requires: {', '.join(miss)}")
                actual = _verify_request(
                    verifier,
                    v.get("authorization"),
                    v.get("tlsExporterMaterialHex"),
                )
                self.assertEqual(actual, v["expected"])

            return _test

        setattr(
            HttpVerificationVectorTests,
            _safe_name("verify", vector["id"]),
            _make_verify(vector, missing),
        )


class FormatPropertyTests(unittest.TestCase):
    SHARED_SECRET = "secure!Charging!"
    TIMESTAMP = 1_716_423_785_000

    def test_defaults_to_hmac_sha256(self) -> None:
        default = generate_totps_at(
            TotpOptions(self.SHARED_SECRET), self.TIMESTAMP
        ).current
        sha256 = generate_totps_at(
            TotpOptions(self.SHARED_SECRET, hash_algorithm=HashAlgorithm.SHA256),
            self.TIMESTAMP,
        ).current
        self.assertEqual(default, sha256)

    def test_overlaps_previous_current_next_across_adjacent_slots(self) -> None:
        options = TotpOptions(self.SHARED_SECRET)
        nxt = generate_totps_at(options, self.TIMESTAMP).next
        current = generate_totps_at(options, self.TIMESTAMP + 30_000).current
        previous = generate_totps_at(options, self.TIMESTAMP + 60_000).previous
        self.assertEqual(current, nxt)
        self.assertEqual(previous, nxt)

    def test_reads_hash_as_ring_buffer(self) -> None:
        options = TotpOptions(self.SHARED_SECRET, totp_length=96)
        totp = generate_totps_at(options, self.TIMESTAMP).current
        self.assertEqual(totp, totp[:32] * 3)

    def test_empty_tls_exporter_material_equals_no_material(self) -> None:
        raw = generate_totps_at(TotpOptions(self.SHARED_SECRET), self.TIMESTAMP)
        empty = generate_totps_at(
            TotpOptions(self.SHARED_SECRET, tls_exporter_material=b""),
            self.TIMESTAMP,
        )
        self.assertEqual(empty, raw)

    def test_channel_binding_changes_the_token(self) -> None:
        raw = generate_totps_at(TotpOptions(self.SHARED_SECRET), self.TIMESTAMP)
        bound = generate_totps_at(
            TotpOptions(self.SHARED_SECRET, tls_exporter_material=bytes(range(32))),
            self.TIMESTAMP,
        )
        self.assertNotEqual(bound.previous, raw.previous)
        self.assertNotEqual(bound.current, raw.current)
        self.assertNotEqual(bound.next, raw.next)

    def test_tls_exporter_label_is_frozen(self) -> None:
        self.assertEqual(
            TLS_EXPORTER_LABEL, "EXPORTER-Time-Based-One-Time-Password-v1"
        )

    def test_whitespace_matches_specification_list_across_bmp(self) -> None:
        spec_ws = frozenset(
            "\t\n\u000B\u000C\r \u00A0\u1680"
            "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A"
            "\u2028\u2029\u202F\u205F\u3000"
        )
        rejected = frozenset("\u0085\uFEFF")
        plain = generate_totps_at(
            TotpOptions(self.SHARED_SECRET), self.TIMESTAMP
        ).current
        expected_error = (
            "The given shared secret must not contain any whitespace characters!"
        )

        for codepoint in range(0x10000):
            if 0xD800 <= codepoint <= 0xDFFF:
                continue
            c = chr(codepoint)
            if c.isalnum():
                continue

            if c in spec_ws:
                self.assertEqual(
                    generate_totps_at(
                        TotpOptions(f"{c}{self.SHARED_SECRET}"), self.TIMESTAMP
                    ).current,
                    plain,
                )
                self.assertEqual(
                    generate_totps_at(
                        TotpOptions(f"{self.SHARED_SECRET}{c}"), self.TIMESTAMP
                    ).current,
                    plain,
                )
                with self.assertRaises(TotpError) as ctx:
                    generate_totps_at(
                        TotpOptions(f"secure!{c}Charging!"), self.TIMESTAMP
                    )
                self.assertEqual(str(ctx.exception), expected_error)
            elif c in rejected:
                for candidate in (
                    f"{c}{self.SHARED_SECRET}",
                    f"{self.SHARED_SECRET}{c}",
                    f"secure!{c}Charging!",
                ):
                    with self.assertRaises(TotpError) as ctx:
                        generate_totps_at(TotpOptions(candidate), self.TIMESTAMP)
                    self.assertEqual(str(ctx.exception), expected_error)
            else:
                leading = generate_totps_at(
                    TotpOptions(f"{c}{self.SHARED_SECRET}"), self.TIMESTAMP
                ).current
                generate_totps_at(
                    TotpOptions(f"{self.SHARED_SECRET}{c}"), self.TIMESTAMP
                )
                inner = generate_totps_at(
                    TotpOptions(f"secure!{c}Charging!"), self.TIMESTAMP
                ).current
                # Trailing NUL changes nothing in HMAC because keys are zero-padded.
                self.assertNotEqual(leading, plain, f"U+{codepoint:04X}")
                self.assertNotEqual(inner, plain, f"U+{codepoint:04X}")

    def test_alphabet_and_login_whitespace_matches_specification_across_bmp(self) -> None:
        spec_ws = frozenset(
            "\t\n\u000B\u000C\r \u00A0\u1680"
            "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A"
            "\u2028\u2029\u202F\u205F\u3000"
        )
        rejected = frozenset("\u0085\uFEFF")
        base_alpha = "0123456789"
        base_login = "station-01"
        sample_totp = "CN63y502maVh"
        plain_alpha = generate_totps_at(
            TotpOptions(self.SHARED_SECRET, alphabet=base_alpha), self.TIMESTAMP
        ).current
        plain_header = format_totp_authorization(base_login, sample_totp)

        for codepoint in range(0x10000):
            if 0xD800 <= codepoint <= 0xDFFF:
                continue
            c = chr(codepoint)
            if c.isalnum():
                continue

            if c in spec_ws:
                self.assertEqual(
                    generate_totps_at(
                        TotpOptions(self.SHARED_SECRET, alphabet=f"{c}{base_alpha}"),
                        self.TIMESTAMP,
                    ).current,
                    plain_alpha,
                )
                self.assertEqual(
                    generate_totps_at(
                        TotpOptions(self.SHARED_SECRET, alphabet=f"{base_alpha}{c}"),
                        self.TIMESTAMP,
                    ).current,
                    plain_alpha,
                )
                with self.assertRaises(TotpError):
                    generate_totps_at(
                        TotpOptions(self.SHARED_SECRET, alphabet=f"0123{c}456789"),
                        self.TIMESTAMP,
                    )
                self.assertEqual(
                    format_totp_authorization(f"{c}{base_login}", sample_totp),
                    plain_header,
                )
                self.assertEqual(
                    format_totp_authorization(f"{base_login}{c}", sample_totp),
                    plain_header,
                )
            elif c in rejected:
                with self.assertRaises(TotpError):
                    generate_totps_at(
                        TotpOptions(self.SHARED_SECRET, alphabet=f"{c}{base_alpha}"),
                        self.TIMESTAMP,
                    )
                with self.assertRaises(AuthorizationError):
                    format_totp_authorization(f"{c}{base_login}", sample_totp)
                with self.assertRaises(AuthorizationError):
                    format_totp_authorization(f"stat{c}ion", sample_totp)
            else:
                generate_totps_at(
                    TotpOptions(self.SHARED_SECRET, alphabet=f"{c}{base_alpha}"),
                    self.TIMESTAMP,
                )
                self.assertNotEqual(
                    format_totp_authorization(f"{c}{base_login}", sample_totp),
                    plain_header,
                    f"U+{codepoint:04X}",
                )

    def test_vector_files_require_only_known_capabilities(self) -> None:
        all_requires: list[str] = []
        for data in (
            _GENERATION_FILE,
            _INVALID_FILE,
            _HTTP_AUTH_FILE,
            _HTTP_HEADER_FILE,
            _HTTP_VERIFY_FILE,
        ):
            all_requires.extend(data.get("requires", []))
            for vector in data.get("vectors", []):
                all_requires.extend(vector.get("requires", []))

        unknown = [c for c in all_requires if c not in KNOWN_CAPABILITIES]
        self.assertEqual(unknown, [], f"unknown capabilities: {unknown}")


_attach_generation_tests()
_attach_invalid_input_tests()
_attach_http_auth_tests()
_attach_http_header_tests()
_attach_http_verification_tests()


if __name__ == "__main__":
    unittest.main()
