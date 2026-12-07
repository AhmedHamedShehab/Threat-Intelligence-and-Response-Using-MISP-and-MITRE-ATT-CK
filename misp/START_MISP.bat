@echo off
cd /d "%~dp0"
where git >nul 2>nul
if errorlevel 1 (echo Install Git for Windows first. & pause & exit /b 1)
if not exist misp-docker git clone https://github.com/MISP/misp-docker.git
cd misp-docker
if not exist .env copy template.env .env
docker compose pull
docker compose up -d
echo Follow the official MISP README for login/setup credentials.
pause
