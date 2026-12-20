"""Automated security tests for the Secure Web Server.

Runs 9 tests (certificate, TLS versions, ciphers, redirect, headers, and an
attacker sniffing simulation) and writes report.html.
"""
import warnings; warnings.filterwarnings("ignore", category=DeprecationWarning)
import datetime, html, http.client, os, socket, ssl, sys, threading, time, webbrowser

import certs
import server

BASE = os.path.dirname(os.path.abspath(__file__))
REPORT = os.path.join(BASE, "report.html")
PASSWORD = "MySecret@123"
LOGIN_BODY = f"username=student&password={PASSWORD}"
results = []


def record(name, ok, detail, kind="PASS"):
    status = kind if ok else "FAIL"
    results.append((name, status, detail))
    print(f"  [{status:7}] {name}: {detail}")


def port_open(port):
    with socket.socket() as s:
        s.settimeout(0.5)
        return s.connect_ex(("127.0.0.1", port)) == 0


def trusted_ctx(**kw):
    ctx = ssl.create_default_context(cafile=certs.CA_CRT)
    for k, v in kw.items():
        setattr(ctx, k, v)
    return ctx


def tls_connect(ctx, port=server.HTTPS_PORT, host="localhost"):
    raw = socket.create_connection(("127.0.0.1", port), timeout=5)
    return ctx.wrap_socket(raw, server_hostname=host)


# ---------------- attacker simulation: a sniffing proxy in the middle ----------------
class SniffingProxy:
    """Sits between client and server, forwards traffic and records what it sees."""
    def __init__(self, listen_port, target_port):
        self.captured = bytearray()
        self.sock = socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", listen_port)); self.sock.listen(5)
        self.target_port = target_port
        threading.Thread(target=self._accept, daemon=True).start()

    def _pipe(self, src, dst, record):
        try:
            while True:
                data = src.recv(4096)
                if not data:
                    break
                if record:
                    self.captured += data
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try: s.shutdown(socket.SHUT_RDWR)
                except OSError: pass

    def _accept(self):
        while True:
            try:
                client, _ = self.sock.accept()
            except OSError:
                return
            upstream = socket.create_connection(("127.0.0.1", self.target_port))
            threading.Thread(target=self._pipe, args=(client, upstream, True), daemon=True).start()
            threading.Thread(target=self._pipe, args=(upstream, client, False), daemon=True).start()

    def close(self):
        self.sock.close()


def preview(data, n=160):
    text = "".join(chr(b) if 32 <= b < 127 else "." for b in data[:n])
    return text


def run():
    print("\nSecure Web Server - automated security tests\n" + "=" * 60)
    started_here = False
    if not port_open(server.HTTPS_PORT):
        certs.create_certificates()
        server.start(server.SecureHandler, server.HTTPS_PORT, tls=True)
        server.start(server.RedirectHandler, server.REDIRECT_PORT)
        server.start(server.InsecureHandler, server.INSECURE_PORT)
        started_here = True
        time.sleep(0.5)

    # T1 certificate chain and hostname
    try:
        s = tls_connect(trusted_ctx()); cert = s.getpeercert(); s.close()
        cn = dict(x[0] for x in cert["subject"])["commonName"]
        issuer = dict(x[0] for x in cert["issuer"])["commonName"]
        record("Certificate verification", True, f"chain valid: '{cn}' signed by '{issuer}', hostname matches")
    except Exception as e:
        record("Certificate verification", False, str(e))

    # T2 untrusted client rejects (authentication works)
    try:
        s = tls_connect(ssl.create_default_context()); s.close()
        record("Untrusted certificate is flagged", False, "connection accepted without the CA")
    except ssl.SSLCertVerificationError as e:
        record("Untrusted certificate is flagged", True, "a client that does not trust our CA refuses the connection (like the browser warning)")

    # T3 TLS 1.3
    try:
        s = tls_connect(trusted_ctx()); v, c = s.version(), s.cipher()[0]; s.close()
        record("TLS 1.3 handshake", v == "TLSv1.3", f"negotiated {v} with {c}")
    except Exception as e:
        record("TLS 1.3 handshake", False, str(e))

    # T4 TLS 1.2 with forward-secret AEAD cipher
    try:
        s = tls_connect(trusted_ctx(maximum_version=ssl.TLSVersion.TLSv1_2)); v, c = s.version(), s.cipher()[0]; s.close()
        record("TLS 1.2 with strong cipher", v == "TLSv1.2" and c.startswith("ECDHE") and ("GCM" in c or "CHACHA" in c), f"negotiated {v} with {c}")
    except Exception as e:
        record("TLS 1.2 with strong cipher", False, str(e))

    # T5 old protocols refused
    try:
        ctx = trusted_ctx(minimum_version=ssl.TLSVersion.TLSv1, maximum_version=ssl.TLSVersion.TLSv1_1)
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
        s = tls_connect(ctx); v = s.version(); s.close()
        record("TLS 1.0/1.1 refused", False, f"server accepted {v}")
    except (ssl.SSLError, ConnectionResetError, OSError) as e:
        record("TLS 1.0/1.1 refused", True, "server rejected the outdated protocol handshake")

    # T6 weak cipher refused
    try:
        ctx = trusted_ctx(maximum_version=ssl.TLSVersion.TLSv1_2); ctx.set_ciphers("AES128-SHA:@SECLEVEL=0")
        s = tls_connect(ctx); c = s.cipher()[0]; s.close()
        record("Weak cipher refused", False, f"server accepted {c}")
    except (ssl.SSLError, ConnectionResetError, OSError):
        record("Weak cipher refused", True, "AES128-SHA (no forward secrecy, CBC) was rejected")

    # T7 HTTP redirect
    try:
        conn = http.client.HTTPConnection("127.0.0.1", server.REDIRECT_PORT, timeout=5)
        conn.request("GET", "/login"); r = conn.getresponse(); loc = r.getheader("Location"); conn.close()
        record("HTTP to HTTPS redirect", r.status == 301 and loc.startswith("https://"), f"{r.status} -> {loc}")
    except Exception as e:
        record("HTTP to HTTPS redirect", False, str(e))

    # T8 security headers
    try:
        conn = http.client.HTTPSConnection("localhost", server.HTTPS_PORT, context=trusted_ctx(), timeout=5)
        conn.request("GET", "/"); r = conn.getresponse(); r.read()
        missing = [h for h in server.SECURITY_HEADERS if not r.getheader(h)]
        record("Security headers (HSTS etc.)", not missing, "all present: " + ", ".join(server.SECURITY_HEADERS) if not missing else f"missing {missing}")
        conn.close()
    except Exception as e:
        record("Security headers (HSTS etc.)", False, str(e))

    # T9 attacker sniffing: HTTP vs HTTPS
    sniff_http, sniff_https = SniffingProxy(9081, server.INSECURE_PORT), SniffingProxy(9443, server.HTTPS_PORT)
    hdrs = {"Content-Type": "application/x-www-form-urlencoded"}
    c = http.client.HTTPConnection("127.0.0.1", 9081, timeout=5); c.request("POST", "/login", LOGIN_BODY, hdrs); c.getresponse().read(); c.close()
    raw = socket.create_connection(("127.0.0.1", 9443), timeout=5)
    s = trusted_ctx().wrap_socket(raw, server_hostname="localhost")
    s.sendall(f"POST /login HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(LOGIN_BODY)}\r\nConnection: close\r\n\r\n{LOGIN_BODY}".encode())
    while s.recv(4096):
        pass
    s.close(); time.sleep(0.3)
    leaked_http = PASSWORD.encode() in sniff_http.captured
    leaked_https = PASSWORD.encode() in sniff_https.captured
    print(f"\n  Attacker view over HTTP : {preview(sniff_http.captured[sniff_http.captured.find(b'password')-20:], 90)}")
    print(f"  Attacker view over HTTPS: {preview(sniff_https.captured[-120:], 90)}\n")
    record("Sniffing attack on plain HTTP", leaked_http, f"password '{PASSWORD}' visible to attacker" if leaked_http else "not visible", kind="SHOWN")
    record("Sniffing attack on HTTPS", not leaked_https, f"attacker captured {len(sniff_https.captured)} bytes, password NOT found (encrypted)")
    sniff_http.close(); sniff_https.close()

    write_report(sniff_http.captured, sniff_https.captured)
    passed = sum(1 for r in results if r[1] in ("PASS", "SHOWN"))
    print("=" * 60 + f"\n  {passed}/{len(results)} checks passed. Report: {REPORT}\n")
    return passed == len(results)


def write_report(http_bytes, https_bytes):
    cert = certs.describe()
    rows = "".join(f"<tr><td>{i}</td><td>{html.escape(n)}</td><td class='{s.lower()}'>{s}</td><td>{html.escape(d)}</td></tr>"
                   for i, (n, s, d) in enumerate(results, 1))
    pos = http_bytes.find(b"password")
    http_view = html.escape(preview(http_bytes[max(0, pos - 60):], 200))
    https_view = html.escape(preview(https_bytes[-200:], 200))
    doc = f"""<!doctype html><html><head><meta charset='utf-8'><title>Security Test Report</title><style>
body{{font-family:Segoe UI,Arial,sans-serif;background:#f4f6f8;color:#1d2630;margin:0}}
.wrap{{max-width:980px;margin:30px auto;background:#fff;padding:28px 34px;border-radius:12px}}
table{{border-collapse:collapse;width:100%}} td,th{{border-bottom:1px solid #e3e7eb;padding:8px;text-align:left;vertical-align:top}}
.pass,.shown{{color:#14633a;font-weight:700}} .fail{{color:#a11;font-weight:700}}
pre{{background:#101820;color:#d7e3ee;padding:12px;border-radius:8px;white-space:pre-wrap;word-break:break-all}}
.cols{{display:flex;gap:18px}} .cols>div{{flex:1}} h2{{margin-top:26px}}</style></head><body><div class='wrap'>
<h1>Secure Web Server &ndash; Security Test Report</h1>
<p>Generated {datetime.datetime.now():%d %b %Y, %H:%M} &middot; Server: https://localhost:{server.HTTPS_PORT}</p>
<h2>Test results</h2><table><tr><th>#</th><th>Test</th><th>Result</th><th>Details</th></tr>{rows}</table>
<h2>Attacker view (sniffing simulation)</h2>
<div class='cols'><div><b>Plain HTTP &ndash; password readable</b><pre>{http_view}</pre></div>
<div><b>HTTPS &ndash; only encrypted bytes</b><pre>{https_view}</pre></div></div>
<h2>Server certificate</h2><table>{''.join(f'<tr><td>{k}</td><td>{html.escape(str(v))}</td></tr>' for k, v in cert.items())}</table>
</div></body></html>"""
    with open(REPORT, "w", encoding="utf-8") as f:
        f.write(doc)


if __name__ == "__main__":
    ok = run()
    if "--no-browser" not in sys.argv:
        webbrowser.open("file://" + REPORT)
    sys.exit(0 if ok else 1)
