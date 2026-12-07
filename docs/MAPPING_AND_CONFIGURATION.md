# Configuration and MITRE ATT&CK Mapping

## Data flow
MISP -> PyMISP adapter -> IOC normalization -> exact-match detector -> JSONL -> Splunk monitor -> SIEM search/triage.

## Mapping
| Scenario | ATT&CK technique | ID | Lab evidence |
|---|---|---|---|
| Spearphishing link | Spearphishing Link | T1566.002 | EVT-1001 |
| User opens malicious link | Malicious Link | T1204.001 | Scenario context |
| Malicious file execution | User Execution: Malicious File | T1204.002 | EVT-1003 |
| PowerShell | PowerShell | T1059.001 | Context only; not executed |
| C2 over web | Web Protocols | T1071.001 | EVT-1002 |
| C2 over DNS | DNS | T1071.004 | DNS scenario context |

Technique labels are contextual mappings, not proof of adversary activity.

## MISP
Create an analyst account, review feed sources/licensing, add attributes (IP/domain/URL/hash), mark appropriate attributes `to_ids=true`, tag events, then create an automation API key. Store the key in `.env`, never in source control.

## Splunk
`inputs.conf` monitors `/var/log/misp-lab/threat_events.jsonl`; `props.conf` extracts JSON fields; `indexes.conf` creates `threat_intel`; saved searches provide match and severity summaries.

Search:
```spl
index=threat_intel | table _time event_id event_type ioc_match severity src_ip dest_ip domain matched_iocs
```
IOC matches:
```spl
index=threat_intel ioc_match=true
```

## Limitations
Exact matching does not detect unknown threats. MISP sync needs a reachable instance and API key. Splunk first startup may take several minutes. Review sharing policy and feed licenses before production use.
