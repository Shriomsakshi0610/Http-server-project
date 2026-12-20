@echo off
cd /d "%~dp0"
python certs.py
echo Adding the demo CA to YOUR Windows user certificate store (Chrome and Edge will then show the padlock).
certutil -user -addstore Root certs\ca.crt
echo To remove it later run:  certutil -user -delstore Root "CNS Project Demo Root CA"
pause
