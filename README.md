# Secure Web Server with HTTPS (HTTP, TLS/SSL) – CNS Project

A working model of a secure web server. One click creates the certificates, starts the server,
redirects HTTP to HTTPS, simulates an attacker sniffing the network, runs 10 security checks
and opens a test report.

## How to run (Windows)

1. Install Python 3 from python.org (tick **"Add Python to PATH"** during install).
2. Unzip this folder and double-click **`start_demo.bat`**.
3. It opens:
   - `report.html` – the automated test report (show this first in the demo)
   - `https://localhost:8443` – the secure site (shows TLS version, cipher and certificate)
   - `http://localhost:8081` – the same login page over insecure HTTP, for comparison

The browser will show a warning on the HTTPS page because the certificate comes from our own demo CA.
Click *Advanced → Continue*, or run **`trust_certificate.bat`** once to trust the demo CA so the padlock appears
(Chrome/Edge). To undo: `certutil -user -delstore Root "CNS Project Demo Root CA"`.

Linux / macOS: `./start_demo.sh`

## What is automated

| Step | File | What happens |
|---|---|---|
| Certificates | `certs.py` | Creates a local Certificate Authority and a server certificate for `localhost` (ECDSA P-256, SHA-256), signed by that CA |
| Secure server | `server.py` | HTTPS on 8443 with TLS 1.2/1.3 only, ECDHE + AES-GCM/ChaCha20 ciphers, HSTS and security headers |
| Redirect | `server.py` | HTTP on 8080 answers every request with `301` to HTTPS |
| Insecure demo | `server.py` | Same login page on plain HTTP 8081, only to show the danger |
| Logging | `logs/access.log` | Every request is logged (passwords are never logged) |
| Testing | `test_security.py` | 10 automated checks and `report.html` |

## The 10 automated checks

1. Certificate chain and hostname are valid.
2. A client that does not trust the CA refuses the connection (same as the browser warning).
3. TLS 1.3 is negotiated.
4. TLS 1.2 works only with a forward-secret AEAD cipher (ECDHE + GCM).
5. TLS 1.0 / 1.1 are refused.
6. A weak cipher (AES128-SHA) is refused.
7. HTTP is redirected to HTTPS with 301.
8. HSTS and other security headers are present.
9. **Sniffing attack on HTTP:** a proxy in the middle captures the password in plain text.
10. **Sniffing attack on HTTPS:** the same proxy captures only encrypted bytes; the password is not found.

## Architecture

```
Browser ──HTTP :8080──► Redirect server ──301──► HTTPS
Browser ══TLS 1.3 :8443══► Secure server (certificate from demo CA, HSTS, strong ciphers)
Browser ──HTTP :8081──► Insecure demo server (comparison only)
Attacker simulation: client ─► sniffing proxy (9081 / 9443) ─► server  (records what an eavesdropper sees)
```

## Demo script (2 minutes)

1. Run `start_demo.bat`; point at the console: certificates created, server started, 10/10 checks passed.
2. Open `report.html`: explain checks 3–6 (only modern TLS and strong ciphers) and 7–8 (redirect, HSTS).
3. Show the **Attacker view**: over HTTP the password `MySecret@123` is readable; over HTTPS it is random bytes.
4. Open `https://localhost:8443`: the page itself shows the TLS version, cipher suite and certificate.
5. Open `http://localhost:8081`, log in, then log in on the HTTPS login page: same form, but only one is safe.
6. Optional: capture the loopback interface in Wireshark (Npcap) to show the same result live.
