# Automated Test Execution Report

**Execution date:** 2026-12-07

## Results

- Unit tests: **4 passed, 0 failed**
- Detector sample events: **4 processed**
- IOC matches: **3**
- Benign control events correctly ignored: **1**
- Python compilation: **passed**

| Event | Scenario | Expected / observed |
|---|---|---|
| EVT-1001 | Reserved phishing-domain indicator | MATCH |
| EVT-1002 | Reserved documentation IP indicator | MATCH |
| EVT-1003 | Synthetic SHA-256 indicator | MATCH |
| EVT-1004 | Benign `example.com` control | NO MATCH |

## Scope limitation

Docker is not installed in the build environment. Therefore the MISP and Splunk containers, MISP API sync, Splunk indexing and live platform screenshots were not executed or verified here. The supplied screenshots are clearly labeled illustrative mockups. This report does not claim a live MISP/Splunk deployment.
