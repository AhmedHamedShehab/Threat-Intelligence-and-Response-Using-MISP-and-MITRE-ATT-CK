#!/usr/bin/env bash
set -e
[ -d misp-docker ] || git clone https://github.com/MISP/misp-docker.git
cd misp-docker
[ -f .env ] || cp template.env .env
docker compose pull && docker compose up -d
echo "Follow official MISP README for current login details."
