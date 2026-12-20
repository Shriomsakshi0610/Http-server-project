# Deploying Secure Web Server (Educational Edition) to Render

This repository contains **two intentionally separate versions** of the project:

| Version | Entry File | Purpose |
| --- | --- | --- |
| **Local Windows Academic Demo** (preserved untouched) | `server.py`, `certs.py`, `test_security.py`, `start_demo.bat` | Demonstrates raw TLS 1.2/1.3 handshakes, self-signed Root CA, certificate verification, HTTP 301 redirect, and HTTP vs. HTTPS sniffing simulations on `localhost`. |
| **Render Public Educational Edition** (new) | `render_app.py`, `test_render_app.py` | Safe, read-only Flask + Gunicorn web dashboard deployed publicly behind Render's TLS-terminating load balancer. |

---

## Security Boundaries of the Render Edition

- **No local keys or certificates deployed:** `certs/`, `*.key`, `*.pem`, `*.crt`, and `logs/` are excluded by `.gitignore`. `render_app.py` never imports `certs.py` or `server.py`.
- **No insecure login page or sniffing proxy:** Only read-only educational routes are exposed (`/`, `/redirect-demo`, `/redirect-demo/upgrade`, `/api/status`, `/health`, `/styles.css`).
- **No credentials or hardcoded demo passwords:** `render_app.py` accepts no credential submissions and contains no passwords.
- **Honest TLS visibility:** On Render, public HTTPS terminates at Render's edge load balancer before traffic reaches Gunicorn over an internal HTTP connection. **The Python/Flask application cannot directly observe the browser's TLS version, cipher suite, or handshake**, and the dashboard/API explicitly state this.

---

## Architecture on Render

```text
Browser / Client
   │
   │  Public HTTPS (TLS 1.2 / 1.3 + publicly trusted certificate)
   ▼
Render Load Balancer (terminates TLS, redirects HTTP → HTTPS at edge)
   │
   │  Internal HTTP + X-Forwarded-Proto: https
   ▼
Gunicorn (0.0.0.0:$PORT, --workers 1 --threads 2)
   │
   ▼
Flask app (render_app:app)
```

---

## Render Web Service Settings

Create a new **Web Service** on Render connected to this GitHub repository and configure:

| Setting | Value |
| --- | --- |
| **Runtime** | `Python 3` |
| **Build Command** | `pip install -r requirements.txt` |
| **Start Command** | `gunicorn render_app:app --bind 0.0.0.0:$PORT --workers 1 --threads 2` |
| **Health Check Path** | `/health` |

> **Important:** Render injects `PORT` automatically (and sets `RENDER=true` and `RENDER_EXTERNAL_URL`). When `render_app.py` is run directly for local testing, it binds to `0.0.0.0` and reads `os.environ.get("PORT", 10000)`.

---

## Environment Variables (Optional)

All environment variables have safe defaults and can be configured in the Render Dashboard under **Environment**:

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `10000` | Listening port (set automatically by Render). |
| `TRUST_PROXY_HEADERS` | `true` when `RENDER=true`, else `false` | Controls whether `X-Forwarded-Proto` is trusted. Keep `false` when exposed directly without a trusted reverse proxy. |
| `ENABLE_HTTPS_REDIRECT` | `false` | Opt-in app-level `301` redirect from `http` to `https` using `RENDER_EXTERNAL_URL` or `ALLOWED_HOSTS`. `/health` is always exempt. Render already performs edge redirection. |
| `ENABLE_HSTS` | `false` | Opt-in `Strict-Transport-Security` header. Only emitted when HTTPS is actually detected. |
| `HSTS_MAX_AGE` | `300` | HSTS `max-age` in seconds. Start short (e.g., `300`) while verifying, then increase (e.g., `31536000`) once confirmed. |
| `HSTS_INCLUDE_SUBDOMAINS` | `false` | Leave `false` on shared `*.onrender.com` domains. Only consider `true` for a dedicated custom domain where all subdomains serve HTTPS. |
| `ALLOWED_HOSTS` | *(empty)* | Comma-separated host allowlist used as a fallback if `RENDER_EXTERNAL_URL` is not set. Prevents open-redirect / Host-header injection. |
| `MAX_CONTENT_LENGTH` | `65536` | Maximum request body size in bytes (default: 64 KiB). Oversized requests return HTTP `413`. |

---

## Why HSTS Is Opt-In (Not Blindly Enabled)

Sending `Strict-Transport-Security` with a long `max-age` or `includeSubDomains` unconditionally can lock browsers out of local HTTP testing or affect unintended subdomains on shared domains. `render_app.py` therefore:

1. Disables HSTS unless `ENABLE_HSTS=true`.
2. Emits the header **only** when HTTPS is confirmed (via `request.is_secure` or trusted `X-Forwarded-Proto: https`).
3. Defaults to a reversible `max-age=300` and keeps `includeSubDomains` disabled by default.

Once your Render HTTPS URL is live and verified, you can set:

```text
ENABLE_HSTS=true
HSTS_MAX_AGE=31536000
```

(Only add `HSTS_INCLUDE_SUBDOMAINS=true` if you use your own custom domain and every subdomain supports HTTPS.)

---

## Local Verification Before Deploying

### 1. Run the Render app tests

```bash
python -m pip install -r requirements.txt
python test_render_app.py
```

### 2. Run locally

- **Windows (Flask direct runner for local verification only):**
  ```powershell
  python render_app.py
  ```
  Then open `http://127.0.0.1:10000`, `http://127.0.0.1:10000/redirect-demo`, `http://127.0.0.1:10000/api/status`, and `http://127.0.0.1:10000/health`.

- **Linux / macOS / WSL (with Gunicorn, matching Render):**
  ```bash
  PORT=10000 gunicorn render_app:app --bind 0.0.0.0:$PORT --workers 1 --threads 2
  ```

### 3. Verify the local Windows academic demo is still intact

```powershell
start_demo.bat
# or run only the local automated security tests:
run_tests.bat
```

### 4. Inspect Git tracking before pushing

```bash
git status
git ls-files
```

Confirm that **none** of the following are tracked by Git:
- `certs/`, `*.key`, `*.pem`, `*.crt`, `*.csr`, `*.p12`, `*.pfx`
- `logs/`, `*.log`
- `report.html`
- `.env` files

---

## Post-Deployment Verification on Render

After deploying manually from the Render Dashboard:

1. Check `/health` returns HTTP `200` with `{"status": "ok", ...}`.
2. Open your `https://<your-service>.onrender.com/` dashboard and verify:
   - The browser shows a valid, publicly trusted TLS certificate issued via Render.
   - The dashboard notes that TLS terminates at Render's load balancer and that the Flask app cannot directly inspect the browser's handshake/cipher suite.
3. Visit `/redirect-demo` and `/redirect-demo/upgrade` to confirm safe HTTPS redirect behavior.
4. Visit `/api/status` and confirm `"browser_tls_handshake_visible_to_app": false` and `"credentials_collected": false`.
5. Confirm `/login` returns HTTP `404` and `POST /` returns HTTP `405`.
6. Check response headers (e.g., `curl -sI https://<your-service>.onrender.com/`) for `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Content-Security-Policy`, and `Permissions-Policy`.

---

## Troubleshooting

- **Health check fails during deploy:** Verify the Health Check Path is `/health` and the Start Command uses `--bind 0.0.0.0:$PORT`. `/health` is exempt from app-level HTTPS redirects.
- **Redirect loop:** Leave `ENABLE_HTTPS_REDIRECT=false` (Render already redirects HTTP to HTTPS at the edge). If enabling it manually, verify `TRUST_PROXY_HEADERS` is `true` and `RENDER_EXTERNAL_URL` is set.
- **Gunicorn fails on native Windows:** Gunicorn requires POSIX process controls and is meant for Linux (Render). Use `python render_app.py` or `python test_render_app.py` on Windows.
- **Note about the preserved local demo files:** `server.py`, `test_security.py`, and `README.md` still contain the original classroom placeholder credential used solely for the local `127.0.0.1` sniffing demonstration. That code is **never** imported, executed, or exposed by `render_app.py`.
