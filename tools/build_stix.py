"""Build iocs/iocs.stix2.json (STIX 2.1) from iocs/iocs.csv.

Standard library only. IDs are UUIDv5 derived from the indicator value,
so re-running the script on the same CSV produces the same bundle.

    python tools/build_stix.py
"""

import csv
import json
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CSV_PATH = ROOT / "iocs" / "iocs.csv"
OUT_PATH = ROOT / "iocs" / "iocs.stix2.json"

TIMESTAMP = "2026-12-05T00:00:00.000Z"
NAMESPACE = uuid.UUID("6f1c3a52-6e1e-4b8e-9a3e-7d1b2f0c9a11")
AUTHOR = "oakridge-i"
CAMPAIGN = "Telegram vote-for-a-teacher phishing (vote-*.click)"
TLP_CLEAR = "marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487"


def sid(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(NAMESPACE, kind + ':' + key)}"


def quote(value: str) -> str:
    return value.replace("\\", "\\\\").replace("'", "\\'")


def pattern_for(row: dict) -> str | None:
    kind, value = row["type"], row["value"]
    if kind == "domain":
        return f"[domain-name:value = '{quote(value)}']"
    if kind == "ipv4":
        return f"[ipv4-addr:value = '{quote(value)}']"
    if kind == "url":
        return f"[url:value = '{quote(value)}']"
    if kind == "url-pattern":
        return f"[url:value MATCHES '{quote(value)}']"
    if kind == "filename":
        return f"[file:name = '{quote(value)}']"
    # http-header, http-body, string: no clean STIX pattern, CSV only
    return None


def common(kind: str, key: str) -> dict:
    return {
        "type": kind,
        "spec_version": "2.1",
        "id": sid(kind, key),
        "created": TIMESTAMP,
        "modified": TIMESTAMP,
    }


def main() -> None:
    identity = common("identity", AUTHOR) | {
        "name": AUTHOR,
        "identity_class": "individual",
    }
    campaign = common("campaign", CAMPAIGN) | {
        "name": CAMPAIGN,
        "description": (
            "Fake award-vote landing pages that load a patched Telegram Web K "
            "client to take over Telegram accounts and steal Stars, gifts and "
            "crypto wallet logins."
        ),
        "first_seen": "2026-11-25T00:00:00.000Z",
        "created_by_ref": identity["id"],
        "object_marking_refs": [TLP_CLEAR],
    }

    objects = [identity, campaign]
    refs = [campaign["id"]]

    with CSV_PATH.open(newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            pattern = pattern_for(row)
            if pattern is None:
                continue
            key = row["type"] + ":" + row["value"]
            indicator = common("indicator", key) | {
                "name": f"{row['role']}: {row['value']}",
                "description": row["notes"],
                "indicator_types": ["malicious-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": TIMESTAMP,
                "created_by_ref": identity["id"],
                "object_marking_refs": [TLP_CLEAR],
                "labels": [row["role"]],
            }
            relationship = common("relationship", key) | {
                "relationship_type": "indicates",
                "source_ref": indicator["id"],
                "target_ref": campaign["id"],
                "created_by_ref": identity["id"],
            }
            objects += [indicator, relationship]
            refs += [indicator["id"], relationship["id"]]

    report = common("report", CAMPAIGN) | {
        "name": "Telegram vote-for-a-teacher phishing campaign",
        "published": TIMESTAMP,
        "report_types": ["campaign", "indicator"],
        "object_refs": refs,
        "created_by_ref": identity["id"],
        "object_marking_refs": [TLP_CLEAR],
    }
    objects.append(report)

    bundle = {
        "type": "bundle",
        "id": sid("bundle", CAMPAIGN),
        "objects": objects,
    }
    OUT_PATH.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")
    indicators = sum(o["type"] == "indicator" for o in objects)
    print(f"wrote {OUT_PATH.relative_to(ROOT)}: {indicators} indicators")


if __name__ == "__main__":
    main()
