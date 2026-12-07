import argparse
import json
import os
from pathlib import Path
from ioc_engine import load_iocs, enrich

ROOT = Path(__file__).resolve().parents[1]


def run(reset=False):
    events_path = ROOT / "data" / "logs" / "sample_events.json"
    events = json.loads(events_path.read_text(encoding="utf-8"))
    iocs = load_iocs()
    configured = os.getenv("LOG_FILE")
    output = Path(configured) if configured else ROOT / "data" / "logs" / "threat_events.jsonl"
    if not output.is_absolute():
        output = ROOT / output
    output.parent.mkdir(parents=True, exist_ok=True)
    mode = "w" if reset or not output.exists() else "a"
    counts = {"matched": 0, "unmatched": 0}
    with output.open(mode, encoding="utf-8") as stream:
        for event in events:
            result = enrich(event, iocs)
            stream.write(json.dumps(result, ensure_ascii=False) + "\n")
            counts["matched" if result["ioc_match"] else "unmatched"] += 1
            status = "MATCH" if result["ioc_match"] else "NO MATCH"
            print(f"[{status}] {event['event_id']} — {len(result['matched_iocs'])} IOC(s)")
    print(f"Summary: {counts['matched']} matched, {counts['unmatched']} unmatched")
    print(f"Wrote normalized events to {output}")
    return counts


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Run the safe IOC matching demonstration")
    parser.add_argument("--reset", action="store_true", help="Replace previous output instead of appending")
    args = parser.parse_args()
    run(reset=args.reset)
