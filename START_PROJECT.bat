@echo off
cd /d "%~dp0"
if not exist .env copy .env.example .env
docker compose up -d --build
if errorlevel 1 (echo Start failed. Ensure Docker Desktop is running. & pause & exit /b 1)
echo Dashboard http://localhost:8080
echo Splunk    http://localhost:8000
echo Wait a few minutes for Splunk's first startup.
pause
