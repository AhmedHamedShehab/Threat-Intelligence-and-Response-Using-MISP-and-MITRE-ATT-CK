import json
import os
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def load_iocs():
    configured = os.getenv("IOC_FILE")
    path = Path(configured) if configured else PROJECT_ROOT / "data" / "iocs" / "iocs.json"
    if not path.is_absolute():
        path = PROJECT_ROOT / path
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []


def enrich(event, iocs):
    fields = ("src_ip", "dest_ip", "domain", "url", "sha256", "file_hash")
    matches = []
    for field in fields:
        value = str(event.get(field, "")).strip().lower()
        if not value:
            continue
        for ioc in iocs:
            if value == str(ioc.get("value", "")).strip().lower():
                matches.append({
                    "type": ioc.get("type", "unknown"),
                    "value": value,
                    "source": ioc.get("source", "unknown"),
                    "description": ioc.get("description", ""),
                    "mitre": ioc.get("mitre", []),
                })
    result = dict(event)
    result.update(
        ioc_match=bool(matches),
        matched_iocs=matches,
        severity="high" if matches else "informational",
        index="threat_intel",
        sourcetype="misp:threat:event",
    )
    return result
