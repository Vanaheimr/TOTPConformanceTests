"""Checked-in catalogue and traceability. Keep composite IDs stable across releases."""

import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
ANNEX = ROOT / "libs/specification/TimeBasedOneTimePasswords/test-vectors"
SECTIONS = ["vectors", "parseVectors", "invalidHeaders", "invalidInputs"]
RULES = {
    "test-vectors": (
        "FMT-04",
        "Token format §§3–4, 6",
        "Token triple and time metadata",
    ),
    "invalid-inputs": ("FMT-05", "Token format §5", "Input validation"),
    "http-auth-vectors": (
        "HTTP-05",
        "HTTP §5.1",
        "Authorization formatting and parsing",
    ),
    "http-header-vectors": ("HTTP-06", "HTTP §6.1", "Standalone header"),
    "http-verification-vectors": (
        "HTTP-08",
        "HTTP §§5.3, 6.2, 8",
        "Verification and login identity",
    ),
    "config-vectors": (
        "CFG-B",
        "Token format Appendix B.1",
        "Configuration interchange",
    ),
    "url-template-vectors": ("URL-01", "Exchange profile v1", "Template substitution"),
    "ocpp-v1-vectors": ("C25-01", "OCPP 2.1 C25", "QR URL profile"),
}
CODES = {
    "The given shared secret must not be null or empty!": "SECRET_EMPTY",
    "The given shared secret must not contain any whitespace characters!": "SECRET_WHITESPACE",
    "The length of the given shared secret must be at least 16 characters!": "SECRET_SHORT",
    "The given alphabet must not be null or empty!": "ALPHABET_EMPTY",
    "The given alphabet must not contain duplicate characters!": "ALPHABET_DUPLICATE",
    "The given alphabet must contain at least 4 characters!": "ALPHABET_SHORT",
    "The given alphabet must not contain any whitespace characters!": "ALPHABET_WHITESPACE",
    "The given alphabet must not contain any characters outside the Basic Multilingual Plane!": "ALPHABET_BMP",
    "The expected length of the TOTP must be between 4 and 255 characters!": "LENGTH_RANGE",
    "The validity time must be a positive integer number of seconds!": "VALIDITY_SECONDS",
    "The timestamp must be a non-negative Unix timestamp in milliseconds!": "TIMESTAMP_RANGE",
    "The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!": "HASH_UNKNOWN",
}


def obj(fields, optional=()):
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": fields,
        "required": sorted(set(fields) - set(optional)),
    }


def array(item):
    return {"type": "array", "minItems": 1, "items": item, "uniqueItems": True}


def schema(family):
    text = {"type": "string"}
    integer = {"type": "integer"}
    number = {"type": "number"}
    common = {"$comment": text, "specification": text, "description": text}
    identifier = {"type": "string", "minLength": 1}
    material = {"type": "string", "pattern": "^([a-fA-F0-9]{2})*$"}
    source = {
        "sharedSecret": text,
        "unixTimestampMillis": integer,
        "totpLength": number,
        "hashAlgorithm": text,
        "validityTimeSeconds": number,
        "alphabet": text,
        "tlsExporterMaterialHex": material,
    }

    def cases(fields, optional=()):
        return array(obj({"id": identifier, "description": text, **fields}, optional))

    if family in ("test-vectors", "invalid-inputs"):
        fields = {"input": obj(source, list(source)[2:])}
        if family == "test-vectors":
            fields.update(
                expected=obj(
                    {
                        "previous": text,
                        "current": text,
                        "next": text,
                        "remainingTimeSeconds": number,
                        "endTimeUnixSeconds": integer,
                    }
                ),
                requires=array({"const": "tlsChannelBinding"}),
            )
            common["vectors"] = cases(fields, ["requires"])
        else:
            fields.update(
                expectedError={"enum": list(CODES)},
                notApplicable=array(
                    {"enum": ["hermod", "totp.rs", "totp.ts", "totp.py", "totp.go"]}
                ),
            )
            common["vectors"] = cases(fields, ["notApplicable"])
    elif family == "http-verification-vectors":
        common["requires"] = {"const": ["httpVerification"]}
        common["verifier"] = obj(
            {
                "unixTimestampMillis": integer,
                "logins": {"type": "object", "minProperties": 1},
            }
        )
        common["vectors"] = cases(
            {
                "authorization": {"type": ["string", "null"]},
                "tlsExporterMaterialHex": material,
                "expected": {
                    "oneOf": [
                        obj({"outcome": {"const": "accepted"}, "login": text}),
                        obj({"outcome": {"enum": ["rejected", "malformed"]}}),
                    ]
                },
            },
            ["tlsExporterMaterialHex"],
        )
    elif family.startswith("http-"):
        auth = family == "http-auth-vectors"
        common["requires"] = {
            "const": ["httpAuthentication" if auth else "httpTotpHeader"]
        }
        fields = obj(
            {"login": text, "totp": text} if auth else {"type": integer, "value": text}
        )
        common.update(
            vectors=cases({"input": fields, "expected": obj({"header": text})}),
            parseVectors=cases({"header": text, "expected": fields}),
            invalidHeaders=cases({"header": text}),
            invalidInputs=cases({"input": fields}),
        )
    else:
        del common["description"]
        common.update(
            profile={"const": family.removesuffix("-vectors")}, version={"const": 1}
        )
        values = (
            {"json": text, "expected": {"type": ["object", "null"]}}
            if family == "config-vectors"
            else {
                "template": text,
                "config": obj({"sharedSecret": text, "length": integer}),
                "params": obj(
                    dict.fromkeys(
                        ["version", "chargingStationId", "evseId", "evRoamingEVSEId"],
                        text,
                    )
                ),
                "timestamp": integer,
                "expected": text,
            }
        )
        common["vectors"] = array(obj({"id": identifier, **values}))
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", **obj(common)}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def catalogue(annex=ANNEX):
    result = {"version": 1, "files": {}, "cases": {}}
    for family, (rule, section, label) in RULES.items():
        name = f"totp-{family}.json"
        data = (annex / name).read_bytes()
        doc = json.loads(data)
        spec = schema(family)
        Draft202012Validator.check_schema(spec)
        Draft202012Validator(spec).validate(doc)
        result["files"][name] = {
            "sha256": digest(data),
            "rule": rule,
            "section": section,
            "label": label,
        }
        for group in SECTIONS:
            for v in doc.get(group, []):
                key = f"{name}/{group}/{v['id']}"
                if key in result["cases"]:
                    raise ValueError(f"duplicate vector {key}")
                case = {"rule": rule}
                if "expectedError" in v:
                    case["error"] = CODES[v["expectedError"]]
                if group in ("invalidHeaders", "invalidInputs"):
                    case["error"] = (
                        "HTTP_HEADER_INVALID"
                        if group == "invalidHeaders"
                        else "HTTP_INPUT_INVALID"
                    )
                if v.get("expected", 1) is None:
                    case["error"] = "CONFIG_INVALID"
                if "notApplicable" in v:
                    case["notApplicable"] = v["notApplicable"]
                result["cases"][key] = case
    if set(result["files"]) != {p.name for p in annex.glob("*.json")}:
        raise ValueError("Unregistered vector file")
    return result


def trace(manifest):
    rows = [
        "# Requirements traceability",
        "",
        "Generated by tools/catalog.py. Each case ID in the manifest links to its result in report.json.",
        "",
        "| Rule | Reference | Behaviour | Cases |",
        "|---|---|---|---:|",
    ]
    for name, f in manifest["files"].items():
        count = sum(key.startswith(name + "/") for key in manifest["cases"])
        rows.append(
            f"| {f['rule']} | {f['section']} | [{f['label']}](../libs/specification/TimeBasedOneTimePasswords/test-vectors/{name}) | {count} |"
        )
    rows += [
        "| WS-01 | HTTP §§5, 8 | ReconnectAcrossClockCorrectionAndKeyRotation (Hermod) | 1 |",
        "| TIME-01 | Token format §7 | clock-* | 6 per pair |",
        "| ROT-01 | Exchange policy v1 | rotation-* | 6 per pair |",
    ]
    return "\n".join(rows) + "\n"


def check(update=False):
    data = catalogue()
    for path, content in [
        (ROOT / "docs/vector-manifest.json", json.dumps(data, indent=2) + "\n"),
        (ROOT / "docs/requirements.md", trace(data)),
    ]:
        if update:
            path.write_text(content, encoding="utf-8", newline="\n")
        elif path.read_text(encoding="utf-8") != content:
            raise ValueError(
                f"Review drift in {path.name} and run tools/catalog.py --update"
            )
    return data


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--update", action="store_true")
    print(len(check(parser.parse_args().update)["cases"]), "unique cases")
