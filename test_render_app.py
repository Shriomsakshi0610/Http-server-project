"""Automated tests for the separate Render educational Flask app (render_app.py).

These tests verify the public cloud-deployment edition WITHOUT modifying or
replacing the local Windows TLS/sniffing tests in test_security.py.

Run with:
    python test_render_app.py
"""
from __future__ import annotations

import os
import unittest

from render_app import create_app


class RenderAppTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._env_backup = os.environ.copy()
        for key in (
            "RENDER",
            "RENDER_EXTERNAL_URL",
            "TRUST_PROXY_HEADERS",
            "ENABLE_HTTPS_REDIRECT",
            "ENABLE_HSTS",
            "HSTS_MAX_AGE",
            "HSTS_INCLUDE_SUBDOMAINS",
            "ALLOWED_HOSTS",
            "MAX_CONTENT_LENGTH",
        ):
            os.environ.pop(key, None)

    def tearDown(self) -> None:
        os.environ.clear()
        os.environ.update(self._env_backup)

    def test_health_endpoint(self) -> None:
        client = create_app().test_client()
        resp = client.get("/health")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertEqual(data["status"], "ok")
        self.assertEqual(data["tls_termination"], "external-proxy")

    def test_dashboard_content_and_honest_tls_note(self) -> None:
        client = create_app().test_client()
        resp = client.get("/")
        self.assertEqual(resp.status_code, 200)
        body = resp.get_data(as_text=True)
        for topic in ("HTTP", "HTTPS", "TLS", "Certificates", "Encryption", "Authentication"):
            self.assertIn(topic, body)
        self.assertIn("cannot directly observe", body)
        self.assertIn("Render", body)
        # Ensure no hardcoded demo password or login form is present.
        self.assertNotIn("type='password'", body)
        self.assertNotIn('type="password"', body)
        self.assertNotIn("MySecret@123", body)
        self.assertNotIn("style=", body)

    def test_stylesheet_route(self) -> None:
        client = create_app().test_client()
        resp = client.get("/styles.css")
        self.assertEqual(resp.status_code, 200)
        self.assertIn("text/css", resp.content_type)

    def test_api_status_never_claims_tls_visibility(self) -> None:
        client = create_app().test_client()
        resp = client.get("/api/status")
        self.assertEqual(resp.status_code, 200)
        data = resp.get_json()
        self.assertFalse(data["browser_tls_handshake_visible_to_app"])
        self.assertFalse(data["credentials_collected"])
        self.assertFalse(data["insecure_http_login_exposed"])
        self.assertFalse(data["sniffing_proxy_exposed"])

    def test_baseline_security_headers_and_no_blind_hsts(self) -> None:
        client = create_app().test_client()
        resp = client.get("/")
        self.assertEqual(resp.headers.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(resp.headers.get("X-Frame-Options"), "DENY")
        self.assertEqual(resp.headers.get("Referrer-Policy"), "no-referrer")
        self.assertIn("default-src 'none'", resp.headers.get("Content-Security-Policy", ""))
        self.assertIsNotNone(resp.headers.get("Permissions-Policy"))
        self.assertEqual(resp.headers.get("Cross-Origin-Opener-Policy"), "same-origin")
        self.assertEqual(resp.headers.get("Cross-Origin-Resource-Policy"), "same-origin")
        self.assertNotIn("Strict-Transport-Security", resp.headers)

    def test_hsts_only_on_https_when_explicitly_enabled(self) -> None:
        os.environ["TRUST_PROXY_HEADERS"] = "true"
        os.environ["ENABLE_HSTS"] = "true"
        os.environ["HSTS_MAX_AGE"] = "300"
        client = create_app().test_client()

        http_resp = client.get("/", headers={"X-Forwarded-Proto": "http"})
        self.assertNotIn("Strict-Transport-Security", http_resp.headers)

        https_resp = client.get("/", headers={"X-Forwarded-Proto": "https"})
        self.assertEqual(https_resp.headers.get("Strict-Transport-Security"), "max-age=300")
        self.assertNotIn("includeSubDomains", https_resp.headers.get("Strict-Transport-Security", ""))

    def test_spoofed_forwarded_proto_ignored_by_default(self) -> None:
        os.environ["ENABLE_HSTS"] = "true"
        client = create_app().test_client()
        resp = client.get("/", headers={"X-Forwarded-Proto": "https"})
        self.assertNotIn("Strict-Transport-Security", resp.headers)

    def test_https_redirect_exempts_health_and_uses_safe_target(self) -> None:
        os.environ["RENDER"] = "true"
        os.environ["RENDER_EXTERNAL_URL"] = "https://example-demo.onrender.com"
        os.environ["ENABLE_HTTPS_REDIRECT"] = "true"
        client = create_app().test_client()

        health_resp = client.get("/health", headers={"X-Forwarded-Proto": "http"})
        self.assertEqual(health_resp.status_code, 200)

        page_resp = client.get(
            "/redirect-demo?tab=1",
            headers={"X-Forwarded-Proto": "http", "Host": "evil.example"},
        )
        self.assertEqual(page_resp.status_code, 301)
        self.assertEqual(
            page_resp.headers.get("Location"),
            "https://example-demo.onrender.com/redirect-demo?tab=1",
        )

    def test_redirect_demo_and_upgrade_route(self) -> None:
        client = create_app().test_client()
        demo = client.get("/redirect-demo")
        self.assertEqual(demo.status_code, 200)
        self.assertIn("HTTP-to-HTTPS Redirect Behavior", demo.get_data(as_text=True))

        # Local safe fallback returns 302 to relative path rather than broken https://localhost.
        upgrade = client.get("/redirect-demo/upgrade")
        self.assertEqual(upgrade.status_code, 302)
        self.assertTrue(upgrade.headers["Location"].endswith("/redirect-demo?upgraded=1"))

    def test_redirect_upgrade_returns_301_with_render_url(self) -> None:
        os.environ["RENDER_EXTERNAL_URL"] = "https://example-demo.onrender.com"
        client = create_app().test_client()
        upgrade = client.get("/redirect-demo/upgrade")
        self.assertEqual(upgrade.status_code, 301)
        self.assertEqual(
            upgrade.headers["Location"],
            "https://example-demo.onrender.com/redirect-demo?upgraded=1",
        )

    def test_no_insecure_login_endpoint_exposed(self) -> None:
        client = create_app().test_client()
        self.assertEqual(client.get("/login").status_code, 404)
        self.assertEqual(client.post("/login", data={"username": "a"}).status_code, 404)
        self.assertEqual(client.post("/").status_code, 405)

    def test_request_size_limit_and_json_errors(self) -> None:
        os.environ["MAX_CONTENT_LENGTH"] = "2048"
        client = create_app().test_client()
        big_resp = client.post(
            "/api/status",
            data="x" * 4096,
            content_type="text/plain",
        )
        self.assertEqual(big_resp.status_code, 413)
        self.assertEqual(big_resp.get_json()["status"], 413)

        not_found = client.get("/api/does-not-exist")
        self.assertEqual(not_found.status_code, 404)
        self.assertEqual(not_found.get_json()["status"], 404)


if __name__ == "__main__":
    unittest.main(verbosity=2)
