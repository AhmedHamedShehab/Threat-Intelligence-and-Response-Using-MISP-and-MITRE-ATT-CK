# MISP + MITRE ATT&CK + Splunk Threat Intelligence Lab

## Start the complete stack (Windows)
1. Install and start Docker Desktop (Docker Compose v2 enabled).
2. Extract this folder.
3. Double-click `START_ALL.bat`.
4. The script starts the official MISP Docker project, then starts Splunk and the IOC bridge.
5. Open MISP at `http://localhost`, the lab dashboard at `http://localhost:8080`, and Splunk at `http://localhost:8000`.

The first deployment downloads large container images and may take several minutes. The MISP helper pauses for the upstream setup; follow the official MISP README for current first-login instructions. Do not rely on hard-coded default credentials.

## Login and configuration
- Splunk username: `admin`
- Splunk password: value of `SPLUNK_PASSWORD` in `.env` (created from `.env.example` on first run). Change it before use.
- To connect the bridge to MISP, create an automation API key in MISP and set `MISP_URL` and `MISP_API_KEY` in `.env`. When the bridge is in Docker and MISP is published on the host, `http://host.docker.internal` may be used as the host URL on Docker Desktop. Restart with `docker compose up -d --build`.
- Trigger optional MISP synchronization with `POST http://localhost:8080/api/sync-misp`. The API key stays in `.env`; never commit it.

## What is included
- Python IOC detection and enrichment engine.
- Optional PyMISP adapter for IDS-enabled MISP attributes.
- Splunk app inputs, JSON field extraction, index and saved searches.
- Synthetic indicators/events for repeatable offline testing.
- MITRE ATT&CK mapping and phishing + malware/C2 response playbooks.
- Technical report (DOCX/PDF), final presentation, evidence checklist and illustrative dashboard images.
- Unit tests and a saved JSONL event output.

## Verified in this build environment
The Python detector was executed successfully: 3 synthetic indicators matched and 1 benign control event did not match. All 4 automated unit tests passed. Python source compilation passed.

## Not claimed as live-tested
This build environment does not have Docker installed, so MISP and Splunk containers could not be launched here. The PNGs in `screenshots/` are explicitly illustrative mockups, not live screenshots from MISP or Splunk. Do not submit them as proof of a live deployment. If your instructor requires real platform screenshots, the stack must be launched on a machine with Docker Desktop and captures taken from those live interfaces.

## Useful commands
```bash
docker compose ps
docker compose logs -f
docker compose down
python app/detector.py --reset
python -m unittest discover -s tests -v
```

## Safety
The bundled data uses reserved documentation IP ranges, `.invalid` and `example.com` domains, and a synthetic file hash. No malware is included or executed and no live malicious infrastructure is contacted.

## Official references
- MISP Docker: https://github.com/MISP/misp-docker
- MITRE ATT&CK: https://attack.mitre.org/
- Splunk Docker: https://splunk.github.io/docker-splunk/
- Splunk monitor inputs: https://docs.splunk.com/Documentation/Splunk/latest/Data/Monitorfilesanddirectories
