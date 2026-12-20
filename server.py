"""Secure Web Server with HTTPS (CNS course project).

Starts three servers:
  * HTTPS server      https://localhost:8443  (TLS 1.2/1.3 only, strong ciphers, HSTS)
  * Redirect server   http://localhost:8080   (sends every request to HTTPS with 301)
  * Insecure demo     http://localhost:8081   (same login page over plain HTTP, for comparison only)
"""
import html, json, os, ssl, sys, threading, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import certs

HOST = "127.0.0.1"
HTTPS_PORT, REDIRECT_PORT, INSECURE_PORT = 8443, 8080, 8081
BASE = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE, "logs", "access.log")

SECURITY_HEADERS = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'",
    "Referrer-Policy": "no-referrer",
}

STYLE = """<style>
body{font-family:Segoe UI,Arial,sans-serif;background:#f4f6f8;margin:0;color:#1d2630}
.wrap{max-width:720px;margin:40px auto;background:#fff;border-radius:12px;padding:28px 32px;box-shadow:0 2px 12px #0001}
h1{margin:0 0 6px;font-size:24px} .sub{color:#5b6670;margin-bottom:18px}
.ok{background:#e7f6ee;color:#14633a;padding:10px 14px;border-radius:8px;font-weight:600}
.bad{background:#fdecec;color:#8a1c1c;padding:10px 14px;border-radius:8px;font-weight:600}
table{border-collapse:collapse;width:100%;margin:14px 0} td{border-bottom:1px solid #e3e7eb;padding:8px 6px}
td:first-child{color:#5b6670;width:38%} input{width:100%;padding:9px;margin:6px 0 12px;border:1px solid #c9d1d9;border-radius:6px;box-sizing:border-box}
button{background:#1565c0;color:#fff;border:0;padding:10px 18px;border-radius:6px;font-size:15px;cursor:pointer}
a{color:#1565c0}</style>"""


def log(kind, handler, extra=""):
    os.makedirs(os.path.dirname(LOG_FILE), exist_ok=True)
    line = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} [{kind}] {handler.client_address[0]} {handler.command} {handler.path} {extra}"
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")
    print(line)


def page(title, body):
    return f"<!doctype html><html><head><meta charset='utf-8'><title>{title}</title>{STYLE}</head><body><div class='wrap'>{body}</div></body></html>"


LOGIN_FORM = """<form method='post' action='/login'>
<label>Username</label><input name='username' value='student'>
<label>Password</label><input name='password' type='password' value='MySecret@123'>
<button type='submit'>Log in</button></form>"""


class SecureHandler(BaseHTTPRequestHandler):
    server_version = "SecureWebServer/1.0"
    sys_version = ""

    def log_message(self, *a):
        pass

    def send_page(self, code, body, ctype="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def tls_info(self):
        c = self.connection
        name, proto, bits = c.cipher()
        return {"protocol": c.version(), "cipher": name, "key_bits": bits}

    def do_GET(self):
        log("HTTPS", self)
        info = self.tls_info()
        if self.path == "/api/tls":
            return self.send_page(200, json.dumps({**info, "certificate": certs.describe()}), "application/json")
        if self.path.startswith("/login"):
            return self.send_page(200, page("Secure login", "<h1>Secure login</h1><div class='sub'>This form is sent over HTTPS, so the password is encrypted on the network.</div>" + LOGIN_FORM))
        cert = certs.describe()
        rows = "".join(f"<tr><td>{k}</td><td>{html.escape(str(v))}</td></tr>" for k, v in [
            ("Protocol", info["protocol"]), ("Cipher suite", info["cipher"]), ("Key size", f"{info['key_bits']} bits"),
            ("Certificate subject", cert["subject"]), ("Issued by (CA)", cert["issuer"]),
            ("Valid", f"{cert['valid_from']} to {cert['valid_to']}"), ("Key / signature", f"{cert['key']} / {cert['signature']}"),
            ("HSTS", SECURITY_HEADERS["Strict-Transport-Security"])])
        body = (f"<h1>Secure Web Server</h1><div class='sub'>Cryptography and Network Security project</div>"
                f"<div class='ok'>This connection is encrypted with {info['protocol']}</div>"
                f"<table>{rows}</table><a href='/login'>Open the secure login page</a>")
        self.send_page(200, page("Secure Web Server", body))

    do_HEAD = do_GET

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        user = form.get("username", [""])[0]
        log("HTTPS", self, f"login user={user} (password not logged)")
        body = (f"<h1>Login received securely</h1><div class='ok'>Welcome, {html.escape(user)}. "
                f"Your password travelled encrypted with {self.tls_info()['protocol']}.</div>"
                "<p>Anyone sniffing the network saw only encrypted bytes.</p><a href='/'>Back</a>")
        self.send_page(200, page("Logged in", body))


class RedirectHandler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _redirect(self):
        log("REDIRECT", self, "-> 301 to HTTPS")
        self.send_response(301)
        self.send_header("Location", f"https://localhost:{HTTPS_PORT}{self.path}")
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = do_HEAD = _redirect


class InsecureHandler(BaseHTTPRequestHandler):
    """Plain HTTP version of the login page, used only to show the danger of HTTP."""
    def log_message(self, *a):
        pass

    def _send(self, body):
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers(); self.wfile.write(data)

    def do_GET(self):
        log("INSECURE-HTTP", self)
        self._send(page("Insecure login", "<h1>Insecure login (plain HTTP)</h1><div class='bad'>Not secure: this form is sent as plain text.</div><br>" + LOGIN_FORM))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        form = parse_qs(self.rfile.read(length).decode())
        log("INSECURE-HTTP", self, "login over plain HTTP")
        self._send(page("Logged in", f"<h1>Logged in over HTTP</h1><div class='bad'>Your password was sent in plain text. Anyone on the network could read it.</div><a href='/'>Back</a>"))


def make_tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2          # SSL, TLS 1.0 and 1.1 are refused
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")          # TLS 1.2: forward secrecy + AEAD only
    ctx.options |= ssl.OP_NO_COMPRESSION                    # protects against CRIME
    ctx.load_cert_chain(certs.SRV_CRT, certs.SRV_KEY)
    return ctx


class QuietServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        pass  # rejected handshakes and dropped connections are expected; keep the console clean


def start(handler, port, tls=False):
    srv = QuietServer((HOST, port), handler)
    if tls:
        srv.socket = make_tls_context().wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def main():
    if certs.create_certificates():
        print("[setup] Created a local CA and a server certificate in certs/")
    servers = [start(SecureHandler, HTTPS_PORT, tls=True), start(RedirectHandler, REDIRECT_PORT), start(InsecureHandler, INSECURE_PORT)]
    print(f"""
==============================================================
 Secure Web Server is running
   HTTPS (secure)        : https://localhost:{HTTPS_PORT}
   HTTP redirect         : http://localhost:{REDIRECT_PORT}  -> HTTPS
   Insecure demo (HTTP)  : http://localhost:{INSECURE_PORT}  (for comparison only)
 Press Ctrl+C to stop.
==============================================================""")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        for s in servers:
            s.shutdown()
        print("Stopped.")


if __name__ == "__main__":
    sys.exit(main())
