"""Batch adapter for public exchange fixtures."""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "libs/TOTP.PY/src"))
from open_charging_cloud_totp import (
    TotpConfig,
    TotpError,
    generate_totps_at,
    process_url_template,
    verify_totp_at,
)


def execute(row):
    try:
        config = TotpConfig.from_json(row["json"])
    except TotpError:
        if "timestamp" in row:
            raise
        return None
    if "timestamp" not in row:
        return config.to_json()
    options = config.to_options()
    if "token" in row:
        return verify_totp_at(row["token"], options, row["timestamp"])
    current = generate_totps_at(options, row["timestamp"]).current
    if "template" not in row:
        return current
    p = row["params"]
    return process_url_template(
        row["template"],
        current,
        version=p["version"],
        charging_station_id=p["chargingStationId"],
        evse_id=p["evseId"],
        ev_roaming_evse_id=p["evRoamingEVSEId"],
    )


for request in json.load(sys.stdin):
    print(json.dumps(execute(request)))
