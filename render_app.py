"""Render-ready public educational web application for Secure Web Server (HTTPS/TLS).

This module is completely separate from the local Windows academic demonstration
(server.py, certs.py, test_security.py). It intentionally:
  * Does NOT generate, load, or expose any private keys, certificates, or logs.
  * Does NOT expose an insecure HTTP login server or sniffing proxy.
  * Does NOT include hardcoded demo passwords or collect real credentials.
  * Does NOT claim to directly inspect the browser's TLS handshake or cipher suite
    when public TLS terminates at Render's load balancer.

Production start command on Render:
    gunicorn render_app:app --bind 0.0.0.0:$PORT --workers 1 --threads 2
"""
from __future__ import annotations

import os
import re
from urllib.parse import urlsplit, urlunsplit

from flask import Flask, Response, jsonify, redirect, render_template_string, request
from werkzeug.exceptions import HTTPException

# ---------------------------------------------------------------------------
# Configuration (all controlled via environment variables with safe defaults)
# ---------------------------------------------------------------------------
APP_NAME = "Secure Web Server — Educational Edition"
APP_VERSION = "1.0.0"

DEFAULT_MAX_CONTENT_LENGTH = 64 * 1024  # 64 KiB
DEFAULT_HSTS_MAX_AGE = 300  # Conservative 5-minute rollout default
HOST_SAFE_RE = re.compile(r"^[A-Za-z0-9.-]+(?::\d{1,5})?$")


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int, minimum: int = 0) -> int:
    raw = os.environ.get(name)
    if raw is None or not raw.strip():
        return default
    try:
        value = int(raw.strip())
    except ValueError:
        return default
    return value if value >= minimum else default


def _allowed_hosts() -> set[str]:
    hosts: set[str] = set()
    raw = os.environ.get("ALLOWED_HOSTS", "")
    for item in raw.split(","):
        cleaned = item.strip().lower()
        if cleaned:
            hosts.add(cleaned)
    external_url = os.environ.get("RENDER_EXTERNAL_URL", "").strip()
    if external_url:
        parsed = urlsplit(external_url)
        if parsed.netloc:
            hosts.add(parsed.netloc.lower())
    return hosts


def create_app() -> Flask:
    application = Flask(__name__)

    # Strict production defaults — never enable debug mode in production.
    application.config["DEBUG"] = False
    application.config["TESTING"] = False
    application.config["PROPAGATE_EXCEPTIONS"] = False
    application.config["MAX_CONTENT_LENGTH"] = _env_int(
        "MAX_CONTENT_LENGTH", DEFAULT_MAX_CONTENT_LENGTH, minimum=1024
    )
    application.config["MAX_FORM_MEMORY_SIZE"] = _env_int(
        "MAX_FORM_MEMORY_SIZE", 16 * 1024, minimum=1024
    )
    application.config["TRUST_PROXY_HEADERS"] = _env_bool(
        "TRUST_PROXY_HEADERS", default=_env_bool("RENDER", default=False)
    )
    application.config["ENABLE_HTTPS_REDIRECT"] = _env_bool(
        "ENABLE_HTTPS_REDIRECT", default=False
    )
    application.config["ENABLE_HSTS"] = _env_bool("ENABLE_HSTS", default=False)
    application.config["HSTS_MAX_AGE"] = _env_int(
        "HSTS_MAX_AGE", DEFAULT_HSTS_MAX_AGE, minimum=0
    )
    # Never blindly set includeSubDomains on shared hosting domains (e.g. *.onrender.com).
    application.config["HSTS_INCLUDE_SUBDOMAINS"] = _env_bool(
        "HSTS_INCLUDE_SUBDOMAINS", default=False
    )

    def forwarded_proto() -> str | None:
        if not application.config["TRUST_PROXY_HEADERS"]:
            return None
        raw = request.headers.get("X-Forwarded-Proto", "")
        if not raw:
            return None
        # Use the left-most value representing the original client-facing scheme.
        proto = raw.split(",")[0].strip().lower()
        return proto if proto in {"http", "https"} else None

    def is_public_https() -> bool:
        if request.is_secure:
            return True
        return forwarded_proto() == "https"

    def build_safe_https_url(path: str, query: str = "") -> str | None:
        """Build an HTTPS redirect target without risking open redirects."""
        external_url = os.environ.get("RENDER_EXTERNAL_URL", "").strip()
        safe_path = (
            path
            if path.startswith("/") and not path.startswith("//") and "\\" not in path
            else "/"
        )
        if external_url:
            parsed = urlsplit(external_url)
            if parsed.scheme in {"http", "https"} and parsed.netloc:
                return urlunsplit(("https", parsed.netloc, safe_path, query, ""))

        allowed = _allowed_hosts()
        host = request.host.strip().lower()
        if allowed and host in allowed and HOST_SAFE_RE.match(host):
            return urlunsplit(("https", host, safe_path, query, ""))

        return None

    def wants_json() -> bool:
        return request.path.startswith("/api/") or request.path == "/health"

    # ------------------------------------------------------------------
    # Optional HTTP -> HTTPS redirect (opt-in, always exempts /health)
    # ------------------------------------------------------------------
    @application.before_request
    def enforce_https_if_configured():
        if not application.config["ENABLE_HTTPS_REDIRECT"]:
            return None
        if request.path == "/health":
            return None
        proto = forwarded_proto()
        if request.is_secure or proto != "http":
            return None
        target = build_safe_https_url(request.path, request.query_string.decode("latin-1"))
        if not target:
            return None
        return redirect(target, code=301)

    # ------------------------------------------------------------------
    # Security headers (HSTS enabled only when explicitly opted in + HTTPS)
    # ------------------------------------------------------------------
    @application.after_request
    def apply_security_headers(response: Response) -> Response:
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'self'; img-src 'self' data:; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        )
        response.headers.setdefault(
            "Permissions-Policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        )
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")

        if request.path == "/styles.css":
            response.headers.setdefault("Cache-Control", "public, max-age=3600")
        else:
            response.headers.setdefault("Cache-Control", "no-store")

        if (
            application.config["ENABLE_HSTS"]
            and is_public_https()
            and application.config["HSTS_MAX_AGE"] > 0
        ):
            hsts = f"max-age={application.config['HSTS_MAX_AGE']}"
            if application.config["HSTS_INCLUDE_SUBDOMAINS"]:
                hsts += "; includeSubDomains"
            response.headers.setdefault("Strict-Transport-Security", hsts)

        # Avoid advertising server internals from Flask/Werkzeug defaults.
        response.headers.pop("X-Powered-By", None)
        return response

    # ------------------------------------------------------------------
    # Static stylesheet served with strict CSP (no 'unsafe-inline')
    # ------------------------------------------------------------------
    @application.route("/styles.css", methods=["GET", "HEAD"])
    def styles():
        return Response(STYLESHEET, mimetype="text/css; charset=utf-8")

    # ------------------------------------------------------------------
    # Health check (always returns 200 OK; exempt from HTTPS redirect)
    # ------------------------------------------------------------------
    @application.route("/health", methods=["GET", "HEAD"])
    def health():
        return (
            jsonify(
                {
                    "status": "ok",
                    "service": "secure-web-server-educational",
                    "tls_termination": "external-proxy",
                }
            ),
            200,
        )

    # ------------------------------------------------------------------
    # Read-only status API (honest about TLS termination boundary)
    # ------------------------------------------------------------------
    @application.route("/api/status", methods=["GET", "HEAD"])
    def api_status():
        proto = forwarded_proto()
        return (
            jsonify(
                {
                    "app": APP_NAME,
                    "version": APP_VERSION,
                    "mode": "public-educational-render",
                    "app_layer_scheme": request.scheme,
                    "trusted_forwarded_proto": proto,
                    "public_https_detected": is_public_https(),
                    "trust_proxy_headers": application.config["TRUST_PROXY_HEADERS"],
                    "tls_termination": "external-load-balancer",
                    "browser_tls_handshake_visible_to_app": False,
                    "note": (
                        "When deployed on Render, public HTTPS/TLS terminates at "
                        "Render's load balancer. This Python/Flask application "
                        "cannot directly observe the browser's TLS version, "
                        "cipher suite, or handshake."
                    ),
                    "credentials_collected": False,
                    "insecure_http_login_exposed": False,
                    "sniffing_proxy_exposed": False,
                    "hsts_enabled_by_app": bool(
                        application.config["ENABLE_HSTS"] and is_public_https()
                    ),
                    "https_redirect_enabled_by_app": bool(
                        application.config["ENABLE_HTTPS_REDIRECT"]
                    ),
                }
            ),
            200,
        )

    # ------------------------------------------------------------------
    # Main educational dashboard
    # ------------------------------------------------------------------
    @application.route("/", methods=["GET", "HEAD"])
    def dashboard():
        proto = forwarded_proto()
        public_https = is_public_https()
        hsts_active = bool(
            application.config["ENABLE_HSTS"]
            and public_https
            and application.config["HSTS_MAX_AGE"] > 0
        )
        return render_template_string(
            DASHBOARD_TEMPLATE,
            app_name=APP_NAME,
            active_nav="overview",
            app_scheme=request.scheme,
            forwarded_proto=proto,
            public_https=public_https,
            trust_proxy_headers=application.config["TRUST_PROXY_HEADERS"],
            hsts_enabled=application.config["ENABLE_HSTS"],
            hsts_active=hsts_active,
            hsts_max_age=application.config["HSTS_MAX_AGE"],
            redirect_enabled=application.config["ENABLE_HTTPS_REDIRECT"],
            max_content_kb=application.config["MAX_CONTENT_LENGTH"] // 1024,
        )

    # ------------------------------------------------------------------
    # Safe HTTP-to-HTTPS behavior demonstration
    # ------------------------------------------------------------------
    @application.route("/redirect-demo", methods=["GET", "HEAD"])
    def redirect_demo():
        proto = forwarded_proto()
        public_https = is_public_https()
        upgraded = request.args.get("upgraded") == "1"
        safe_target = build_safe_https_url("/redirect-demo", "upgraded=1")
        display_target = safe_target or "https://<your-render-service>.onrender.com/redirect-demo?upgraded=1"
        return render_template_string(
            REDIRECT_DEMO_TEMPLATE,
            app_name=APP_NAME,
            active_nav="redirect",
            app_scheme=request.scheme,
            forwarded_proto=proto,
            public_https=public_https,
            trust_proxy_headers=application.config["TRUST_PROXY_HEADERS"],
            redirect_enabled=application.config["ENABLE_HTTPS_REDIRECT"],
            hsts_enabled=application.config["ENABLE_HSTS"],
            hsts_max_age=application.config["HSTS_MAX_AGE"],
            upgraded=upgraded,
            display_target=display_target,
            has_safe_target=safe_target is not None,
        )

    @application.route("/redirect-demo/upgrade", methods=["GET", "HEAD"])
    def redirect_demo_upgrade():
        """Demonstrates a safe 301 redirect without triggering broken local HTTPS links."""
        if is_public_https():
            return redirect("/redirect-demo?upgraded=1", code=301)
        safe_target = build_safe_https_url("/redirect-demo", "upgraded=1")
        if safe_target:
            return redirect(safe_target, code=301)
        # Running locally over plain HTTP without RENDER_EXTERNAL_URL / ALLOWED_HOSTS:
        # return a safe educational explanation instead of breaking localhost or
        # redirecting using an untrusted Host header.
        return redirect("/redirect-demo?upgraded=1", code=302)

    # ------------------------------------------------------------------
    # Error handlers (never leak stack traces or internal details)
    # ------------------------------------------------------------------
    def _error_response(status_code: int, title: str, message: str):
        if wants_json():
            return jsonify({"error": title, "status": status_code, "message": message}), status_code
        body = render_template_string(
            ERROR_TEMPLATE,
            app_name=APP_NAME,
            active_nav="",
            status_code=status_code,
            title=title,
            message=message,
        )
        return Response(body, status=status_code, mimetype="text/html; charset=utf-8")

    @application.errorhandler(400)
    def handle_400(_err):
        return _error_response(400, "Bad Request", "The request could not be understood.")

    @application.errorhandler(403)
    def handle_403(_err):
        return _error_response(403, "Forbidden", "Access to this resource is not permitted.")

    @application.errorhandler(404)
    def handle_404(_err):
        return _error_response(404, "Not Found", "The requested page does not exist.")

    @application.errorhandler(405)
    def handle_405(_err):
        return _error_response(
            405,
            "Method Not Allowed",
            "This public educational site is read-only and does not accept credential or form submissions.",
        )

    @application.errorhandler(413)
    def handle_413(_err):
        return _error_response(
            413,
            "Payload Too Large",
            "The request body exceeds the configured maximum size limit.",
        )

    @application.errorhandler(HTTPException)
    def handle_http_exception(err: HTTPException):
        return _error_response(
            err.code or 500,
            err.name or "HTTP Error",
            err.description or "The request could not be completed.",
        )

    @application.errorhandler(Exception)
    def handle_unexpected(_err):
        application.logger.exception("Unhandled server error")
        return _error_response(
            500,
            "Internal Server Error",
            "An unexpected error occurred. No internal details are exposed.",
        )

    return application


# ---------------------------------------------------------------------------
# Pure CSS stylesheet (served from /styles.css — zero inline styles or JS)
# ---------------------------------------------------------------------------
STYLESHEET = """\
:root {
  --bg: #f3f6fa;
  --surface: #ffffff;
  --surface-alt: #f8fafc;
  --border: #d9e2ec;
  --text: #102a43;
  --muted: #486581;
  --primary: #0b5cab;
  --primary-soft: #e6f0fb;
  --ok-bg: #e6f6ec;
  --ok-text: #115e34;
  --ok-border: #b7e4c7;
  --warn-bg: #fff6e5;
  --warn-text: #7c4a03;
  --warn-border: #f3d28f;
  --bad-bg: #fdecec;
  --bad-text: #8b1e1e;
  --bad-border: #f5c2c2;
  --code-bg: #102030;
  --code-text: #d9e8f5;
  --radius: 12px;
}

* { box-sizing: border-box; }

body {
  margin: 0;
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, Arial, sans-serif;
  background: var(--bg);
  color: var(--text);
  line-height: 1.55;
}

a { color: var(--primary); text-decoration: none; }
a:hover { text-decoration: underline; }

.topbar {
  background: #0f2537;
  color: #fff;
  border-bottom: 3px solid #2b82d9;
}

.topbar-inner {
  max-width: 1080px;
  margin: 0 auto;
  padding: 18px 24px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 12px;
}

.brand {
  font-size: 1.15rem;
  font-weight: 700;
  letter-spacing: 0.01em;
}

.brand-sub {
  font-size: 0.85rem;
  color: #b7cde0;
}

.nav {
  display: flex;
  flex-wrap: wrap;
  gap: 8px;
}

.nav a {
  color: #d9e8f5;
  padding: 7px 12px;
  border-radius: 8px;
  font-size: 0.92rem;
  font-weight: 500;
}

.nav a:hover {
  background: rgba(255, 255, 255, 0.12);
  text-decoration: none;
}

.nav a.active {
  background: #2b82d9;
  color: #fff;
}

.container {
  max-width: 1080px;
  margin: 26px auto 48px;
  padding: 0 24px;
}

.card {
  background: var(--surface);
  border: 1px solid var(--border);
  border-radius: var(--radius);
  padding: 22px 24px;
  margin-bottom: 20px;
  box-shadow: 0 1px 4px rgba(16, 42, 67, 0.05);
}

h1 {
  margin: 0 0 8px;
  font-size: 1.65rem;
  line-height: 1.25;
}

h2 {
  margin: 0 0 12px;
  font-size: 1.25rem;
}

h3 {
  margin: 0 0 8px;
  font-size: 1.05rem;
}

p { margin: 0 0 12px; }
p:last-child { margin-bottom: 0; }

.lead {
  color: var(--muted);
  font-size: 1rem;
}

.banner {
  border-radius: 10px;
  padding: 13px 16px;
  margin: 14px 0 0;
  border: 1px solid transparent;
  font-size: 0.95rem;
}

.banner.ok {
  background: var(--ok-bg);
  color: var(--ok-text);
  border-color: var(--ok-border);
}

.banner.warn {
  background: var(--warn-bg);
  color: var(--warn-text);
  border-color: var(--warn-border);
}

.banner.bad {
  background: var(--bad-bg);
  color: var(--bad-text);
  border-color: var(--bad-border);
}

.banner.info {
  background: var(--primary-soft);
  color: var(--text);
  border-color: #c2daf5;
}

.grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(290px, 1fr));
  gap: 16px;
  margin-top: 14px;
}

.grid-2 {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: 16px;
  margin-top: 14px;
}

.tile {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 10px;
  padding: 16px 18px;
}

.badge {
  display: inline-block;
  font-size: 0.76rem;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  padding: 2px 8px;
  border-radius: 999px;
  margin-bottom: 8px;
}

.badge-http { background: var(--bad-bg); color: var(--bad-text); }
.badge-https { background: var(--ok-bg); color: var(--ok-text); }
.badge-tls { background: var(--primary-soft); color: var(--primary); }
.badge-info { background: #e8eef4; color: var(--text); }

table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 10px;
  font-size: 0.94rem;
}

th, td {
  text-align: left;
  padding: 10px 12px;
  border-bottom: 1px solid var(--border);
  vertical-align: top;
}

th {
  background: var(--surface-alt);
  color: var(--muted);
  font-weight: 600;
  font-size: 0.85rem;
  text-transform: uppercase;
  letter-spacing: 0.03em;
}

pre {
  background: var(--code-bg);
  color: var(--code-text);
  padding: 14px 16px;
  border-radius: 10px;
  overflow-x: auto;
  font-size: 0.86rem;
  line-height: 1.5;
  margin: 10px 0 0;
}

code {
  background: #e8eef4;
  color: #102a43;
  padding: 1px 5px;
  border-radius: 4px;
  font-size: 0.9em;
}

pre code {
  background: transparent;
  color: inherit;
  padding: 0;
}

.flow {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 8px;
  margin: 14px 0;
}

.flow-step {
  background: var(--surface-alt);
  border: 1px solid var(--border);
  border-radius: 8px;
  padding: 10px 14px;
  font-size: 0.9rem;
  font-weight: 600;
}

.flow-step.tls {
  background: var(--ok-bg);
  border-color: var(--ok-border);
  color: var(--ok-text);
}

.flow-step.proxy {
  background: var(--primary-soft);
  border-color: #c2daf5;
}

.flow-arrow {
  color: var(--muted);
  font-weight: 700;
}

.btn {
  display: inline-block;
  background: var(--primary);
  color: #fff;
  padding: 10px 16px;
  border-radius: 8px;
  font-weight: 600;
  font-size: 0.94rem;
  margin-top: 10px;
}

.btn:hover {
  background: #084987;
  text-decoration: none;
}

.btn-secondary {
  background: #e8eef4;
  color: var(--text);
  margin-left: 8px;
}

.btn-secondary:hover {
  background: #d9e2ec;
}

ul {
  margin: 8px 0 0 20px;
  padding: 0;
}

li { margin-bottom: 6px; }

.mt-sm { margin-top: 12px; }
.mt-md { margin-top: 14px; }

.footer {
  max-width: 1080px;
  margin: 0 auto 32px;
  padding: 0 24px;
  color: var(--muted);
  font-size: 0.86rem;
  text-align: center;
}
"""

# ---------------------------------------------------------------------------
# HTML templates (auto-escaped by Jinja2; zero inline scripts or styles)
# ---------------------------------------------------------------------------
BASE_HEADER = """\
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{{ page_title }}</title>
  <link rel="stylesheet" href="/styles.css">
</head>
<body>
  <header class="topbar">
    <div class="topbar-inner">
      <div>
        <div class="brand">{{ app_name }}</div>
        <div class="brand-sub">Cryptography &amp; Network Security &middot; Public Educational Deployment</div>
      </div>
      <nav class="nav" aria-label="Primary navigation">
        <a href="/" class="{{ 'active' if active_nav == 'overview' else '' }}">Dashboard</a>
        <a href="/redirect-demo" class="{{ 'active' if active_nav == 'redirect' else '' }}">HTTP &rarr; HTTPS Demo</a>
        <a href="/api/status">Status JSON</a>
        <a href="/health">Health</a>
      </nav>
    </div>
  </header>
  <main class="container">
"""

BASE_FOOTER = """\
  </main>
  <footer class="footer">
    Public educational demo running on Flask + Gunicorn. No credentials are collected,
    no local private keys or certificates are deployed, and no sniffing proxy or insecure
    login page is exposed publicly.
  </footer>
</body>
</html>
"""

DASHBOARD_TEMPLATE = (
    BASE_HEADER.replace("{{ page_title }}", "Secure Web Server — Educational Dashboard")
    + """
    <section class="card">
      <h1>Secure Web Server with HTTPS</h1>
      <p class="lead">
        A safe, public educational dashboard explaining how HTTP, HTTPS, TLS, certificates,
        encryption, and authentication protect web traffic.
      </p>
      {% if public_https %}
      <div class="banner ok">
        <strong>Public HTTPS detected via trusted proxy headers.</strong>
        On Render, the public TLS connection terminates at Render&rsquo;s load balancer before
        requests are forwarded to Gunicorn over Render&rsquo;s internal network.
      </div>
      {% else %}
      <div class="banner info">
        <strong>Direct / local HTTP connection detected.</strong>
        When deployed publicly on Render, Render handles public HTTPS termination at its edge
        load balancer. In local development without a TLS proxy, this app runs over plain HTTP.
      </div>
      {% endif %}
      <div class="banner warn">
        <strong>Important TLS Visibility Note:</strong>
        This Python/Flask application <strong>cannot directly observe</strong> the browser&rsquo;s
        TLS version, cipher suite, key exchange, or handshake when TLS terminates at Render&rsquo;s
        load balancer. Those details are negotiated solely between the browser and Render&rsquo;s edge.
        To inspect live TLS handshakes and cipher suites directly, run the separate local Windows
        academic demonstration (<code>server.py</code> + <code>test_security.py</code>).
      </div>
    </section>

    <section class="card">
      <h2>Request Architecture on Render</h2>
      <p>
        In cloud deployments such as Render, TLS termination is decoupled from the Python WSGI process.
      </p>
      <div class="flow" aria-label="Render request flow">
        <div class="flow-step">Browser / Client</div>
        <div class="flow-arrow">&rarr;</div>
        <div class="flow-step tls">Public HTTPS (TLS 1.2/1.3 at Render Edge)</div>
        <div class="flow-arrow">&rarr;</div>
        <div class="flow-step proxy">Render Load Balancer (terminates TLS)</div>
        <div class="flow-arrow">&rarr;</div>
        <div class="flow-step">Gunicorn &rarr; render_app:app (HTTP internally)</div>
      </div>
      <table>
        <thead>
          <tr><th>Observed Property</th><th>Value</th><th>Meaning</th></tr>
        </thead>
        <tbody>
          <tr>
            <td>App-layer scheme (<code>request.scheme</code>)</td>
            <td><code>{{ app_scheme }}</code></td>
            <td>Scheme seen directly by Flask/Gunicorn inside the container.</td>
          </tr>
          <tr>
            <td>Trusted <code>X-Forwarded-Proto</code></td>
            <td><code>{{ forwarded_proto if forwarded_proto else 'not trusted / absent' }}</code></td>
            <td>Proxy-reported client scheme (trusted only when <code>TRUST_PROXY_HEADERS</code> is enabled).</td>
          </tr>
          <tr>
            <td>Browser TLS handshake visible to Python?</td>
            <td><code>No (external termination)</code></td>
            <td>Gunicorn receives plaintext HTTP from Render&rsquo;s internal proxy, not the browser&rsquo;s TLS socket.</td>
          </tr>
          <tr>
            <td>App-managed HSTS header</td>
            <td><code>{{ 'Active' if hsts_active else ('Configured, waiting for HTTPS' if hsts_enabled else 'Disabled by default') }}</code></td>
            <td>Opt-in via <code>ENABLE_HSTS=true</code>; only emitted when HTTPS is detected (<code>max-age={{ hsts_max_age }}</code>).</td>
          </tr>
          <tr>
            <td>App-managed HTTP&rarr;HTTPS redirect</td>
            <td><code>{{ 'Enabled' if redirect_enabled else 'Handled at Render edge (app opt-in disabled)' }}</code></td>
            <td>Opt-in via <code>ENABLE_HTTPS_REDIRECT=true</code>; <code>/health</code> is always exempt.</td>
          </tr>
          <tr>
            <td>Request body size limit</td>
            <td><code>{{ max_content_kb }} KiB</code></td>
            <td>Enforced by Flask&rsquo;s <code>MAX_CONTENT_LENGTH</code> to guard against oversized payloads.</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>Core Concepts</h2>
      <div class="grid">
        <article class="tile">
          <span class="badge badge-http">Plaintext</span>
          <h3>1. HTTP</h3>
          <p>
            <strong>Hypertext Transfer Protocol</strong> carries web requests and responses in
            readable plain text (typically port <code>80</code>). On its own, HTTP provides no
            confidentiality, no integrity protection against tampering, and no cryptographic proof
            of the server&rsquo;s identity.
          </p>
        </article>

        <article class="tile">
          <span class="badge badge-https">Protected</span>
          <h3>2. HTTPS</h3>
          <p>
            <strong>HTTP over TLS</strong> wraps HTTP messages inside a Transport Layer Security
            tunnel (typically port <code>443</code>). Anyone eavesdropping on the network path
            between browser and server sees encrypted records rather than readable URLs, headers,
            or bodies.
          </p>
        </article>

        <article class="tile">
          <span class="badge badge-tls">Protocol</span>
          <h3>3. TLS (1.2 / 1.3)</h3>
          <p>
            <strong>Transport Layer Security</strong> negotiates protocol version, verifies server
            identity, establishes ephemeral session keys (providing <em>forward secrecy</em> via
            ECDHE), and protects data with AEAD ciphers such as AES-GCM or ChaCha20-Poly1305.
            Legacy SSL, TLS 1.0, and TLS 1.1 are deprecated and must be rejected.
          </p>
        </article>

        <article class="tile">
          <span class="badge badge-tls">PKI</span>
          <h3>4. Certificates &amp; CAs</h3>
          <p>
            An <strong>X.509 certificate</strong> binds a domain name (Subject Alternative Name)
            to a public key and is signed by a trusted <strong>Certificate Authority (CA)</strong>.
            Browsers verify the signature chain, validity window, and hostname. Render provisions
            publicly trusted certificates automatically; the local demo builds its own demo Root CA.
          </p>
        </article>

        <article class="tile">
          <span class="badge badge-https">Confidentiality</span>
          <h3>5. Encryption</h3>
          <p>
            TLS combines <strong>asymmetric cryptography</strong> (key agreement and certificate
            signatures during the handshake) with fast <strong>symmetric AEAD encryption</strong>
            for application data. AEAD provides both confidentiality and tamper detection on every
            record sent across the wire.
          </p>
        </article>

        <article class="tile">
          <span class="badge badge-info">Identity</span>
          <h3>6. Authentication</h3>
          <p>
            TLS primarily authenticates the <strong>server</strong> to the browser by proving
            control of the certificate&rsquo;s private key. User authentication (logins, MFA,
            passkeys, salted password hashes) is a separate application layer that depends on
            HTTPS to avoid exposing credentials in transit.
          </p>
        </article>
      </div>
    </section>

    <section class="card">
      <h2>Conceptual Comparison: HTTP vs HTTPS on the Network</h2>
      <p class="lead">
        Static illustrative example only &mdash; <strong>not</strong> live traffic capture.
        This public site intentionally collects no credentials and does not expose a sniffing proxy
        or insecure login endpoint.
      </p>
      <div class="grid-2">
        <div class="tile">
          <span class="badge badge-http">Illustrative Plain HTTP</span>
          <p>A passive observer on the same network could read HTTP message contents:</p>
          <pre><code>POST /example HTTP/1.1
Host: example.invalid
Content-Type: application/x-www-form-urlencoded

field=&lt;readable-example-payload&gt;</code></pre>
        </div>
        <div class="tile">
          <span class="badge badge-https">Illustrative HTTPS (TLS)</span>
          <p>A passive observer sees only opaque TLS record framing and ciphertext:</p>
          <pre><code>17 03 03 00 5a  [encrypted application data]
a9 4f 1c 83 7b 0e d2 94 55 18 c3 61 ...
(payload, headers, and path are unreadable)</code></pre>
        </div>
      </div>
      <p class="mt-md">
        <a class="btn" href="/redirect-demo">Explore HTTP &rarr; HTTPS Redirect Behavior</a>
        <a class="btn btn-secondary" href="/api/status">View Status JSON</a>
      </p>
    </section>

    <section class="card">
      <h2>Local Academic Demo vs. Render Public Edition</h2>
      <table>
        <thead>
          <tr><th>Aspect</th><th>Local Windows Demo (<code>server.py</code>)</th><th>Render Edition (<code>render_app.py</code>)</th></tr>
        </thead>
        <tbody>
          <tr>
            <td>Server stack</td>
            <td>Python <code>ThreadingHTTPServer</code> + <code>ssl.SSLContext</code></td>
            <td>Gunicorn WSGI + Flask behind Render&rsquo;s load balancer</td>
          </tr>
          <tr>
            <td>Public TLS termination</td>
            <td>Handled directly inside Python on <code>localhost:8443</code></td>
            <td>Handled by Render&rsquo;s edge load balancer</td>
          </tr>
          <tr>
            <td>TLS handshake inspection</td>
            <td>Direct socket inspection (<code>c.version()</code>, <code>c.cipher()</code>)</td>
            <td>Not directly observable by Python (honestly reported)</td>
          </tr>
          <tr>
            <td>Certificates &amp; keys</td>
            <td>Local self-signed CA created by <code>certs.py</code> (gitignored)</td>
            <td>Managed by Render; zero local keys/certs deployed</td>
          </tr>
          <tr>
            <td>Insecure HTTP login &amp; proxy</td>
            <td>Local-only comparison on <code>127.0.0.1</code></td>
            <td>Intentionally excluded / not exposed publicly</td>
          </tr>
          <tr>
            <td>Credentials / passwords</td>
            <td>Local classroom demo only</td>
            <td>None &mdash; no login form or hardcoded demo passwords</td>
          </tr>
          <tr>
            <td>HSTS</td>
            <td>Always sent on local HTTPS test endpoint</td>
            <td>Opt-in via env var; emitted only over HTTPS</td>
          </tr>
        </tbody>
      </table>
    </section>
"""
    + BASE_FOOTER
)

REDIRECT_DEMO_TEMPLATE = (
    BASE_HEADER.replace("{{ page_title }}", "HTTP to HTTPS Redirect Demonstration")
    + """
    <section class="card">
      <h1>HTTP-to-HTTPS Redirect Behavior</h1>
      <p class="lead">
        How public browsers are safely upgraded from plaintext HTTP to encrypted HTTPS without
        exposing an insecure application server.
      </p>
      {% if upgraded %}
      <div class="banner ok">
        <strong>Redirect flow completed.</strong>
        {% if public_https %}
        Your request arrived over public HTTPS (via Render&rsquo;s TLS-terminating proxy).
        {% else %}
        In this local HTTP environment, the app safely simulated the upgrade step without
        forcing an unreachable <code>https://localhost</code> connection.
        {% endif %}
      </div>
      {% endif %}
      <div class="banner warn">
        <strong>TLS Termination Note:</strong>
        Render handles public HTTPS termination and certificate management at its load balancer.
        Because TLS ends before reaching Gunicorn, this Flask application cannot inspect the
        browser&rsquo;s TLS version, cipher suite, or handshake.
      </div>
    </section>

    <section class="card">
      <h2>How Redirects Work in Production</h2>
      <div class="flow">
        <div class="flow-step">Client requests http://&hellip;</div>
        <div class="flow-arrow">&rarr;</div>
        <div class="flow-step proxy">Edge / Proxy checks scheme</div>
        <div class="flow-arrow">&rarr;</div>
        <div class="flow-step tls">301 Moved Permanently &rarr; https://&hellip;</div>
        <div class="flow-arrow">&rarr;</div>
        <div class="flow-step tls">New TLS session established at edge</div>
      </div>
      <p>Example redirect response returned when upgrading plain HTTP to HTTPS:</p>
      <pre><code>HTTP/1.1 301 Moved Permanently
Location: {{ display_target }}
Cache-Control: no-store
Content-Length: 0</code></pre>
      <p class="mt-sm">
        <strong>Open-redirect &amp; host-header safety:</strong> When optional app-level redirects
        are enabled (<code>ENABLE_HTTPS_REDIRECT=true</code>), this app builds the redirect target
        from <code>RENDER_EXTERNAL_URL</code> or an explicit <code>ALLOWED_HOSTS</code> allowlist
        rather than blindly trusting arbitrary <code>Host</code> headers. The <code>/health</code>
        endpoint is always exempt so platform health checks succeed.
      </p>
      <a class="btn" href="/redirect-demo/upgrade">Run Safe Redirect Demonstration</a>
      <a class="btn btn-secondary" href="/">Back to Dashboard</a>
    </section>

    <section class="card">
      <h2>Current Request &amp; Header Settings</h2>
      <table>
        <thead>
          <tr><th>Setting</th><th>Current State</th><th>Why It Matters</th></tr>
        </thead>
        <tbody>
          <tr>
            <td><code>request.scheme</code></td>
            <td><code>{{ app_scheme }}</code></td>
            <td>Internal scheme seen by Flask/Gunicorn.</td>
          </tr>
          <tr>
            <td><code>X-Forwarded-Proto</code> (trusted)</td>
            <td><code>{{ forwarded_proto if forwarded_proto else 'absent / not trusted' }}</code></td>
            <td>Only trusted when <code>TRUST_PROXY_HEADERS=true</code> (defaults to true when <code>RENDER=true</code>).</td>
          </tr>
          <tr>
            <td><code>ENABLE_HTTPS_REDIRECT</code></td>
            <td><code>{{ 'true' if redirect_enabled else 'false (default)' }}</code></td>
            <td>Render already handles public HTTP&rarr;HTTPS redirection at the edge.</td>
          </tr>
          <tr>
            <td><code>ENABLE_HSTS</code></td>
            <td><code>{{ 'true' if hsts_enabled else 'false (default)' }}</code></td>
            <td>HSTS is opt-in and only emitted on HTTPS responses (<code>max-age={{ hsts_max_age }}</code>).</td>
          </tr>
          <tr>
            <td>Redirect target available?</td>
            <td><code>{{ 'Yes (validated)' if has_safe_target else 'Not configured (local safe mode)' }}</code></td>
            <td>Set <code>RENDER_EXTERNAL_URL</code> or <code>ALLOWED_HOSTS</code> to enable strict 301 targets.</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>Why HSTS Is Not Enabled Blindly</h2>
      <p>
        <strong>HTTP Strict Transport Security (HSTS)</strong> instructs browsers to remember to
        connect only over HTTPS for <code>max-age</code> seconds. Enabling it prematurely with a
        long duration or <code>includeSubDomains</code> can break non-HTTPS local testing or
        unintended subdomains on shared hosting platforms. This app therefore:
      </p>
      <ul>
        <li>Keeps HSTS <strong>disabled by default</strong> unless <code>ENABLE_HSTS=true</code>.</li>
        <li>Only emits <code>Strict-Transport-Security</code> when HTTPS is actually detected.</li>
        <li>Defaults to a short, reversible <code>max-age=300</code> until verified on your deployment.</li>
        <li>Keeps <code>includeSubDomains</code> <strong>off by default</strong> on shared <code>*.onrender.com</code> domains.</li>
      </ul>
    </section>
"""
    + BASE_FOOTER
)

ERROR_TEMPLATE = (
    BASE_HEADER.replace("{{ page_title }}", "Error — Secure Web Server")
    + """
    <section class="card">
      <div class="banner bad">
        <strong>HTTP {{ status_code }} &mdash; {{ title }}</strong>
      </div>
      <p class="mt-md">{{ message }}</p>
      <a class="btn" href="/">Return to Dashboard</a>
    </section>
"""
    + BASE_FOOTER
)


app = create_app()


if __name__ == "__main__":
    # Production deployments on Render MUST use Gunicorn:
    #   gunicorn render_app:app --bind 0.0.0.0:$PORT --workers 1 --threads 2
    # This block is provided only for convenient local verification.
    port = _env_int("PORT", 10000, minimum=1)
    if port > 65535:
        port = 10000
    app.run(host="0.0.0.0", port=port, debug=False, use_reloader=False)
