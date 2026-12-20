@echo off
title Secure Web Server - Demo
cd /d "%~dp0"
echo [1/4] Installing requirement (cryptography)...
python -m pip install -q -r requirements.txt
if errorlevel 1 (echo Python not found. Install Python 3 from python.org and tick "Add to PATH". & pause & exit /b)
echo [2/4] Creating certificates (local CA + server certificate)...
python certs.py
echo [3/4] Starting the secure web server in a new window...
start "Secure Web Server" cmd /k python server.py
timeout /t 3 /nobreak >nul
echo [4/4] Running automated security tests...
python test_security.py --no-browser
start "" "report.html"
start "" "https://localhost:8443"
start "" "http://localhost:8081"
echo.
echo Done. The report, the secure site and the insecure demo page are open.
pause
