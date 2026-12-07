# Playbook 01 — Phishing / Malicious Link
**ATT&CK:** T1566.002 Spearphishing Link; T1204.001 Malicious Link.

## Detection
- Ingest mail, DNS and proxy logs into Splunk.
- Match domains/URLs against MISP `to_ids` attributes.
- Correlate user, host and timestamp; alert on exact matches.

## Analysis
- Validate source, confidence, first/last seen and expiry in MISP.
- Check click, download, credential submission and related hosts.
- Review DNS, proxy, browser and endpoint telemetry.

## Containment
- Block confirmed domains/URLs at DNS, proxy and email controls.
- Isolate the endpoint through EDR if compromise is suspected.
- Reset credentials only if evidence indicates exposure.

## Eradication and recovery
- Remove confirmed messages/artifacts using approved tools.
- Patch affected software; restore access after validation.
- Monitor for repeat activity and document lessons learned.

**Lab event:** EVT-1001 uses the reserved invalid domain `updates-example.invalid`.
