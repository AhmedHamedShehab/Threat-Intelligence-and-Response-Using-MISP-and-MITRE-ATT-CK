from flask import Flask, jsonify, render_template_string
from pathlib import Path
import json
import subprocess
import sys
from ioc_engine import load_iocs

app = Flask(__name__)
ROOT = Path(__file__).resolve().parents[1]
LOG = ROOT / "data" / "logs" / "threat_events.jsonl"

HTML = r'''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Threat Intelligence Lab</title>
<style>
body{font:16px Arial,sans-serif;background:#0b1220;color:#e8eef8;padding:30px;margin:0}h1{font-size:32px;margin-bottom:8px}.muted{color:#aabbd1}.cards{display:grid;grid-template-columns:repeat(4,minmax(140px,1fr));gap:15px;margin:25px 0}.card{background:#192a43;padding:20px;border-radius:12px;border:1px solid #304563}.n{font-size:30px;font-weight:bold;margin-top:9px}table{margin-top:25px;width:100%;border-collapse:collapse;background:#192a43}td,th{padding:13px;border-bottom:1px solid #34445d;text-align:left}th{color:#aabbd1}.bad{color:#ff9292;font-weight:bold}.good{color:#8be0b1}.btn{background:#315d91;color:white;border:0;border-radius:8px;padding:12px 18px;font-weight:bold;cursor:pointer}.note{margin-top:22px;padding:13px;background:#2b2630;border-left:4px solid #d6a64b;color:#f1d7a5}@media(max-width:750px){.cards{grid-template-columns:repeat(2,1fr)}table{font-size:12px}}
</style></head><body>
<h1>Threat Intelligence &amp; Response</h1><p class="muted">MISP IOC matching · MITRE ATT&amp;CK context · Splunk-ready telemetry</p>
<div class="cards"><div class="card">IOC INDICATORS<div class="n">{{ n }}</div></div><div class="card">EVENTS PROCESSED<div class="n">{{ total }}</div></div><div class="card">IOC MATCHES<div class="n">{{ matches }}</div></div><div class="card">HIGH SEVERITY<div class="n">{{ high }}</div></div></div>
<button class="btn" onclick="runDemo()">Run detection demo</button> <span id="status" class="muted"></span>
<table><tr><th>Event</th><th>Type</th><th>Indicator</th><th>Result</th><th>ATT&amp;CK</th></tr>{% for e in events %}<tr><td>{{ e.get('event_id') }}</td><td>{{ e.get('event_type') }}</td><td>{{ e.get('dest_ip') or e.get('domain') or e.get('sha256','-') }}</td><td class="{{ 'bad' if e.get('ioc_match') else 'good' }}">{{ 'IOC MATCH' if e.get('ioc_match') else 'No match' }}</td><td>{{ ', '.join(e.get('mitre_techniques',[])) }}</td></tr>{% endfor %}</table>
<div class="note">Academic lab: event data is synthetic. No malware is executed and no live malicious infrastructure is contacted.</div>
<script>async function runDemo(){document.getElementById('status').textContent='Running...';try{await fetch('/api/run',{method:'POST'});location.reload()}catch(e){document.getElementById('status').textContent='Run failed: '+e}}</script>
</body></html>'''


def get_events():
    if not LOG.exists():
        return []
    rows = []
    for line in LOG.read_text(encoding="utf-8").splitlines():
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return rows


@app.route("/")
def home():
    events = get_events()
    return render_template_string(
        HTML,
        n=len(load_iocs()),
        total=len(events),
        matches=sum(bool(x.get("ioc_match")) for x in events),
        high=sum(x.get("severity") == "high" for x in events),
        events=events[-50:][::-1],
    )


@app.route("/api/status")
def status():
    events = get_events()
    return jsonify(service="up", iocs=len(load_iocs()), events=len(events), matches=sum(bool(x.get("ioc_match")) for x in events))


@app.route("/api/run", methods=["POST"])
def run():
    subprocess.run([sys.executable, str(Path(__file__).with_name("detector.py"))], check=True)
    return jsonify(status="completed")


@app.route("/api/sync-misp", methods=["POST"])
def sync_misp():
    from misp_sync import sync
    return jsonify(sync())


if __name__ == "__main__":
    # Populate the SIEM-monitored file on first startup; keep subsequent runs append-only.
    if not LOG.exists() or LOG.stat().st_size == 0:
        subprocess.run([sys.executable, str(Path(__file__).with_name("detector.py")), "--reset"], check=True)
    app.run(host="0.0.0.0", port=8080)
