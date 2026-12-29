"""Run public wire fixtures through each producer and every consumer."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ANNEX = ROOT / "libs/specification/TimeBasedOneTimePasswords/test-vectors"
RS = ROOT / "Tests/TOTPConformance_Tests.RS"
NET = ROOT / "Tests/Exchange"
GO = ROOT / "Tests/TOTPConformance_Tests.GO"
GO_BIN = ROOT / "artifacts" / ("exchange-go.exe" if os.name == "nt" else "exchange-go")
DLL = NET / "bin/Release/net11.0/Exchange.dll"
ADAPTERS = {
    "hermod": ["dotnet", str(DLL)],
    "totp.ts": ["node", str(NET / "adapter.mjs")],
    "totp.rs": [
        str(
            RS
            / "target/debug/examples"
            / ("exchange.exe" if os.name == "nt" else "exchange")
        )
    ],
    "totp.py": [sys.executable, str(NET / "adapter.py")],
}

if (ROOT / "libs/TOTP.GO/go.mod").is_file():
    ADAPTERS["totp.go"] = [str(GO_BIN)]


def batch(language, rows):
    proc = subprocess.run(
        ADAPTERS[language],
        input=json.dumps(rows),
        cwd=ROOT,
        timeout=90,
        encoding="utf-8",
        stdout=subprocess.PIPE,
        check=True,
    )
    values = [json.loads(line) for line in proc.stdout.splitlines()]
    if len(values) != len(rows):
        raise ValueError(f"{language} returned an incomplete batch")
    return values


def fixtures():
    for name in ("config", "url-template", "ocpp-v1"):
        filename = f"totp-{name}-vectors.json"
        for v in json.loads((ANNEX / filename).read_bytes())["vectors"]:
            yield f"{filename}/vectors/{v['id']}", v


def check_config(raw, expected):
    if expected is None:
        return raw is None
    if not isinstance(raw, str):
        return False
    data = json.loads(raw)
    return data == expected and type(data.get("validityTime", 30)) is int


def run():
    # The rotation policy belongs to this profile. Consumers verify each active
    # configuration independently. No production service or system clock is touched.
    now = 1718611200000
    profiles = [
        {"sharedSecret": "secure!Charging!", "validityTime": 30, "length": 12},
        {
            "sharedSecret": "rotation.second.public",
            "validityTime": 30,
            "length": 16,
            "hashAlgorithm": "sha384",
        },
    ]
    rows = {
        k: (
            {"json": v["json"]}
            if "json" in v
            else {**v, "json": json.dumps(v["config"])}
        )
        for k, v in fixtures()
    }
    cases = list(fixtures())
    expected = [v["expected"] for _, v in cases]
    emit = [{"json": json.dumps(p)} for p in profiles]
    emit += [dict(r, timestamp=now) for r in emit]
    results = {}
    for producer in ADAPTERS:
        output = batch(producer, list(rows.values()) + emit)
        for (key, _), target, actual in zip(cases, expected, output[:-4], strict=True):
            ok = (
                check_config(actual, target)
                if "config-vectors" in key
                else actual == target
            )
            if not ok:
                raise ValueError(f"{producer} failed {key}")
        configs, tokens = output[-4:-2], output[-2:]
        if not all(check_config(c, p) for c, p in zip(configs, profiles)):
            raise ValueError(f"{producer} failed canonical serialization")
        # Each list of keys models the active credentials at the receiving endpoint.
        scenarios = {
            "clock-current": (0, 0, [0], True),
            "clock-forward": (0, 59999, [0], True),
            "clock-expired": (0, 60000, [0], False),
            "clock-backward": (0, -30000, [0], True),
            "clock-too-early": (0, -30001, [0], False),
            "clock-resync": (0, 1, [0], True),
            "rotation-before": (1, 0, [0], False),
            "rotation-grace-old": (0, 5000, [0, 1], True),
            "rotation-grace-new": (1, 5000, [0, 1], True),
            "rotation-retired": (0, 10000, [1], False),
            "rotation-current": (1, 10000, [1], True),
            "rotation-interval-changed": (0, 0, [2], False),
        }
        configs.append(json.dumps(dict(profiles[0], validityTime=60)))
        requests = [
            {"json": configs[key], "timestamp": now + offset, "token": tokens[index]}
            for index, offset, keys, _ in scenarios.values()
            for key in keys
        ]
        for consumer in ADAPTERS:
            decisions = iter(batch(consumer, requests))
            for name, (_, _, keys, want) in scenarios.items():
                replies = [next(decisions) for _ in keys]
                if not all(type(v) is bool for v in replies) or any(replies) != want:
                    raise ValueError(f"{producer} -> {consumer} failed {name}")
            results[f"{producer}/{consumer}"] = list(scenarios)
    return results


if __name__ == "__main__":
    print(f"{len(run())} producer/consumer pairs passed")
