from __future__ import annotations

import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from trstctl_sdk import ProblemError, TrstctlClient


class Handler(BaseHTTPRequestHandler):
    calls: list[dict[str, Any]] = []
    # When set, the next secret create is turned away once with Retry-After: 1.
    busy_once = False
    secret_value = "initial-fixture-value"
    version = 1
    workload_response: dict[str, Any] = {}

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _read_json(self) -> Any:
        size = int(self.headers.get("Content-Length") or "0")
        return json.loads(self.rfile.read(size).decode("utf-8") or "{}")

    def _send(self, status: int, body: Any | None = None, headers: dict[str, str] | None = None) -> None:
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        if body is None:
            self.end_headers()
            return
        raw = json.dumps(body).encode("utf-8")
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _capture(self, body: Any | None = None) -> None:
        Handler.calls.append(
            {
                "method": self.command,
                "path": self.path,
                "authorization": self.headers.get("Authorization"),
                "tenant": self.headers.get("X-Tenant-ID"),
                "idempotency": self.headers.get("Idempotency-Key"),
                "user_agent": self.headers.get("User-Agent"),
                "body": body,
            }
        )

    def _authorized(self) -> bool:
        return self.headers.get("Authorization") == "Bearer test-token"

    def do_GET(self) -> None:
        self._capture()
        if self.path == "/problem":
            self._send(429, {"title": "rate limited", "detail": "slow down"}, {"Retry-After": "7"})
            return
        if not self._authorized():
            self._send(401, {"title": "unauthorized"})
            return
        if self.path in ("/api/v1/broker/agent-identities", "/api/v1/broker/agent-identities/certificate-7"):
            self._send(200, Handler.workload_response)
            return
        if self.path == "/api/v1/secrets/store":
            self._send(200, {"items": [{"name": "sdk/python/password", "version": Handler.version}]})
            return
        if self.path == "/api/v1/secrets/store/sdk/python/password":
            self._send(200, {"name": "sdk/python/password", "value": Handler.secret_value, "version": Handler.version})
            return
        self._send(404, {"title": "missing"})

    def do_POST(self) -> None:
        body = self._read_json()
        self._capture(body)
        if not self._authorized():
            self._send(401, {"title": "unauthorized"})
            return
        if self.path in ("/api/v1/broker/agent-identities", "/api/v1/workloads/attested-issuance", "/api/v1/ephemeral"):
            self._send(201, Handler.workload_response)
            return
        if self.path == "/api/v1/secrets/pki":
            self._send(201, {"serial": "01", "common_name": body["common_name"], "certificate": "-----BEGIN CERTIFICATE-----", "private_key": "-----BEGIN PRIVATE KEY-----"})
            return
        if self.path == "/api/v1/certificates/bulk-revoke":
            ok = body == {"certificate_ids": ["c-1"], "reason": "superseded"}
            self._send(200 if ok else 400, {"total_matched": 1, "total_revoked": 1, "total_skipped": 0, "total_failed": 0,
                                            "items": [{"id": "c-1", "status": "revoked"}]} if ok else {"title": "bad body"})
            return
        if self.path == "/api/v1/secrets/store" and Handler.busy_once:
            Handler.busy_once = False
            self._send(503, {"title": "busy"}, {"Retry-After": "1"})
            return
        if self.path == "/api/v1/secrets/store":
            Handler.secret_value = body["value"]
            Handler.version = 1
            self._send(201, {"name": body["name"], "version": 1})
            return
        self._send(404, {"title": "missing"})

    def do_PUT(self) -> None:
        body = self._read_json()
        self._capture(body)
        if not self._authorized():
            self._send(401, {"title": "unauthorized"})
            return
        if self.path == "/api/v1/secrets/store/sdk/python/password":
            Handler.secret_value = body["value"]
            Handler.version += 1
            self._send(200, {"name": "sdk/python/password", "version": Handler.version})
            return
        self._send(404, {"title": "missing"})

    def do_DELETE(self) -> None:
        self._capture()
        if not self._authorized():
            self._send(401, {"title": "unauthorized"})
            return
        if self.path == "/api/v1/secrets/store/sdk/python/password":
            self._send(204)
            return
        self._send(404, {"title": "missing"})


class ClientTests(unittest.TestCase):
    def setUp(self) -> None:
        Handler.calls = []
        Handler.busy_once = False
        Handler.secret_value = "initial-fixture-value"
        Handler.version = 1
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def test_issue_and_secret_round_trip_sends_auth_and_idempotency(self) -> None:
        client = TrstctlClient(base_url=self.base_url, token="test-token", tenant="tenant-1", retry={"max_attempts": 1})
        issued = client.issue_pki_secret("sdk.test", ttl_seconds=300, idempotency_key="issue-key")
        self.assertEqual(issued["serial"], "01")
        client.create_secret("sdk/python/password", "initial-fixture-value", idempotency_key="create-key")
        self.assertEqual(client.get_secret("sdk/python/password")["value"], "initial-fixture-value")
        self.assertEqual(client.rotate_secret("sdk/python/password", "rotated-fixture-value", idempotency_key="rotate-key")["version"], 2)
        self.assertEqual(client.get_secret("sdk/python/password")["value"], "rotated-fixture-value")
        client.delete_secret("sdk/python/password", idempotency_key="delete-key")

        mutations = [c for c in Handler.calls if c["method"] != "GET"]
        self.assertEqual([c["idempotency"] for c in mutations], ["issue-key", "create-key", "rotate-key", "delete-key"])
        self.assertTrue(all(c["authorization"] == "Bearer test-token" for c in Handler.calls))
        self.assertTrue(all(c["tenant"] == "tenant-1" for c in Handler.calls))
        self.assertTrue(all(c["user_agent"] == "trstctl-python-sdk/1" for c in Handler.calls))

    def test_revoke_certificates_and_a_retry_that_honors_retry_after(self) -> None:
        client = TrstctlClient(base_url=self.base_url, token="test-token", retry={"max_attempts": 3, "base_delay_seconds": 0.01, "max_delay_seconds": 5})
        revoked = client.revoke_certificates(["c-1"], "superseded", idempotency_key="revoke-key")
        self.assertEqual(revoked["total_revoked"], 1)
        with self.assertRaises(ValueError):
            client.revoke_certificates([], "superseded")

        Handler.calls = []
        Handler.busy_once = True
        started = time.monotonic()
        client.create_secret("sdk/python/password", "v1")
        waited = time.monotonic() - started
        creates = [c for c in Handler.calls if c["method"] == "POST" and c["path"] == "/api/v1/secrets/store"]
        self.assertEqual(len(creates), 2)
        self.assertTrue(creates[0]["idempotency"])
        self.assertEqual(creates[0]["idempotency"], creates[1]["idempotency"])
        self.assertGreaterEqual(waited, 1.0)

    def test_http_error_body_closes_before_retry_and_on_final_failure(self) -> None:
        from io import BytesIO
        from unittest.mock import patch
        from urllib.error import HTTPError

        client = TrstctlClient(base_url=self.base_url, retry={"max_attempts": 2})
        busy = BytesIO(b'{"title":"busy"}')
        limited = BytesIO(b'{"title":"wait"}')
        errors = [
            HTTPError(self.base_url, 503, "busy", {"Retry-After": "1"}, busy),
            HTTPError(self.base_url, 429, "wait", {"Retry-After": "7"}, limited),
        ]
        for response in errors:
            self.addCleanup(response.close)

        def waiting(_: float) -> None:
            self.assertTrue(busy.closed)
            self.assertFalse(limited.closed)

        with patch.object(client.opener, "open", side_effect=errors), patch("trstctl_sdk.client.time.sleep", side_effect=waiting) as sleep:
            with self.assertRaises(ProblemError) as caught:
                client.request("GET", "/problem")
        sleep.assert_called_once()
        self.assertTrue(limited.closed)
        self.assertEqual(caught.exception.http_status, 429)
        self.assertEqual(caught.exception.retry_after_seconds, 7)
        self.assertEqual(caught.exception.title, "wait")

    def test_http_error_body_closes_when_read_fails(self) -> None:
        from io import BytesIO
        from unittest.mock import patch
        from urllib.error import HTTPError

        class BrokenStream(BytesIO):
            def read(self, size: int = -1) -> bytes:
                raise OSError("interrupted response")

        client = TrstctlClient(base_url=self.base_url)
        stream = BrokenStream()
        response = HTTPError(self.base_url, 503, "unavailable", {}, stream)
        self.addCleanup(response.close)
        with patch.object(client.opener, "open", side_effect=response):
            with self.assertRaisesRegex(OSError, "interrupted response"):
                client.request("GET", "/problem")
        self.assertTrue(stream.closed)

    def test_problem_error_parses_retry_after(self) -> None:
        client = TrstctlClient(base_url=self.base_url, retry={"max_attempts": 1})
        with self.assertRaises(ProblemError) as raised:
            client.request("GET", "/problem")
        self.assertEqual(raised.exception.http_status, 429)
        self.assertEqual(raised.exception.title, "rate limited")
        self.assertEqual(raised.exception.retry_after_seconds, 7)

    def test_workload_handoff_preserves_exact_signed_id_and_absent_legacy_field(self) -> None:
        identity = "spiffe://served.test/_trstctl/v1/tenant/11111111-1111-4111-8111-111111111111/attested/method/k8s_sat/subject/ns/QA/sa/Web"
        client = TrstctlClient(base_url=self.base_url, token="test-token", retry={"max_attempts": 1})
        for method, path, is_list in (
            ("POST", "/api/v1/broker/agent-identities", False),
            ("POST", "/api/v1/workloads/attested-issuance", False),
            ("POST", "/api/v1/ephemeral", False),
            ("GET", "/api/v1/broker/agent-identities/certificate-7", False),
            ("GET", "/api/v1/broker/agent-identities", True),
        ):
            for retained in (False, True):
                with self.subTest(method=method, path=path, retained=retained):
                    # Transport fixture only, not an attestation/signing proof.
                    row = {"subject": "friendly-label"}
                    if not retained:
                        row["spiffe_id"] = identity
                    Handler.workload_response = {"items": [row], "next_cursor": ""} if is_list else row
                    before = len(Handler.calls)
                    got = client.request(method, path, body={} if method == "POST" else None)
                    self.assertEqual(got, Handler.workload_response)
                    self.assertEqual(len(Handler.calls), before + 1)
                    self.assertEqual(Handler.calls[-1]["path"], path)
                    self.assertEqual(bool(Handler.calls[-1]["idempotency"]), method == "POST")



class CleartextBaseUrlTests(unittest.TestCase):
    """C0393: the bearer token never goes over http:// to a non-loopback host."""

    def test_refused_unless_loopback_or_opted_in(self) -> None:
        import os

        os.environ.pop("TRSTCTL_ALLOW_INSECURE_HTTP", None)
        with self.assertRaises(ValueError):
            TrstctlClient(base_url="http://control.example.com", token="t")
        TrstctlClient(base_url="http://127.0.0.1:1", token="t")
        TrstctlClient(base_url="http://localhost:1", token="t")
        TrstctlClient(base_url="http://[::1]:1", token="t")
        TrstctlClient(base_url="https://control.example.com", token="t")
        TrstctlClient(base_url="http://control.example.com", token="t", allow_insecure_http=True)

if __name__ == "__main__":
    unittest.main()


class CAFileTests(unittest.TestCase):
    """A self-hosted control plane presents a private-CA certificate; the SDK must
    validate against a named bundle rather than the system store (DP2-038)."""

    def test_from_env_reads_the_ca_file_like_the_cli(self) -> None:
        import os
        import ssl
        import tempfile

        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as fh:
            # Any well-formed certificate serves as a bundle for construction; the
            # point is that the opener carries an SSLContext built from it.
            fh.write(ssl.get_server_certificate(("localhost", 0)) if False else _SELF_SIGNED_PEM)
            path = fh.name
        old = dict(os.environ)
        try:
            os.environ["TRSTCTL_SERVER"] = "https://cp.example:8443"
            os.environ["TRSTCTL_TOKEN"] = "trst_test"
            os.environ["TRSTCTL_CA_FILE"] = path
            client = TrstctlClient.from_env()
            handlers = [h for h in client.opener.handlers if h.__class__.__name__ == "HTTPSHandler"]
            self.assertTrue(handlers, "from_env must install an HTTPS handler carrying the CA bundle")
            context = getattr(handlers[0], "_context", None)
            self.assertIsNotNone(context)
            self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        finally:
            os.environ.clear()
            os.environ.update(old)
            os.unlink(path)

    def test_missing_ca_file_keeps_the_default_opener(self) -> None:
        client = TrstctlClient(base_url="https://cp.example:8443", token="trst_test")
        self.assertIsNotNone(client.opener)


_SELF_SIGNED_PEM = """-----BEGIN CERTIFICATE-----
MIIBfTCCASOgAwIBAgIQGS1GVv2HGs/qeD7ctYlnLjAKBggqhkjOPQQDAjAdMRsw
GQYDVQQDExJ0cnN0Y3RsIElzc3VpbmcgQ0EwHhcNMjYwOTA2MTcyMjU0WhcNMjYx
MjA1MTcyNzU0WjAdMRswGQYDVQQDExJ0cnN0Y3RsIElzc3VpbmcgQ0EwWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAASADgAEUmPOH5A9/dw3vOfsxjfRnQ0QuHnXDRVx
USP60ZLvPxtXjJUgzMzQIy4sBTPJIipl7A8VceivDFNahAOOo0UwQzAOBgNVHQ8B
Af8EBAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADAdBgNVHQ4EFgQU+YQjb83F9HyK
BJGeVKcgbUo/mnkwCgYIKoZIzj0EAwIDSAAwRQIhAIGd5y0wdnRijXMhPVvwWgui
H2S18RE+O70u+pmApt+VAiAv0HUEGDgxBf3NrJdMNSN2BI+015UQlsy0Td6bWsRP
Ug==
-----END CERTIFICATE-----
"""


class _Redirector(BaseHTTPRequestHandler):
    target = ""
    seen: list[dict[str, Any]] = []

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        if self.path.startswith("/landed"):
            _Redirector.seen.append({"authorization": self.headers.get("Authorization"), "tenant": self.headers.get("X-Tenant-ID")})
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
            return
        self.send_response(302)
        self.send_header("Location", _Redirector.target)
        self.send_header("Content-Length", "0")
        self.end_headers()


class RedirectTests(unittest.TestCase):
    """C0191: a redirect never carries the bearer token to another address."""

    def setUp(self) -> None:
        _Redirector.seen = []
        self.first = ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
        self.second = ThreadingHTTPServer(("127.0.0.1", 0), _Redirector)
        self.threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (self.first, self.second)]
        for thread in self.threads:
            thread.start()
        _Redirector.target = f"http://127.0.0.1:{self.second.server_port}/landed"

    def tearDown(self) -> None:
        for server in (self.first, self.second):
            server.shutdown()
            server.server_close()
        for thread in self.threads:
            thread.join(timeout=5)

    def test_default_client_refuses_the_redirect(self) -> None:
        client = TrstctlClient(base_url=f"http://127.0.0.1:{self.first.server_port}", token="test-token", tenant="tenant-1", retry={"max_attempts": 1})
        with self.assertRaises(ProblemError) as raised:
            client.request("GET", "/api/v1/profiles")
        self.assertEqual(raised.exception.http_status, 302)
        self.assertEqual(_Redirector.seen, [])

    def test_a_following_opener_still_withholds_credentials(self) -> None:
        from urllib import request as urlrequest

        client = TrstctlClient(base_url=f"http://127.0.0.1:{self.first.server_port}", token="test-token", tenant="tenant-1",
                               retry={"max_attempts": 1}, opener=urlrequest.build_opener())
        client.request("GET", "/api/v1/profiles")
        self.assertEqual(_Redirector.seen, [{"authorization": None, "tenant": None}])


class SecretPathTests(unittest.TestCase):
    def test_n0080_dot_segments_are_refused(self) -> None:
        from trstctl_sdk.client import _secret_path

        for bad in ("../../identities/x", "a/../b", "a/./b", "a//b", "/a", "a/", "a\\b", "a/b\x00", "."):
            with self.assertRaises(ValueError, msg=bad):
                _secret_path(bad)
        self.assertEqual(_secret_path("app/db password"), "app/db%20password")

    def test_n0013_single_id_segments_are_refused(self) -> None:
        from trstctl_sdk.client import _id_segment

        for bad in ("", ".", "..", "../x", "a/b", "a\\b", "a\x00"):
            with self.assertRaises(ValueError, msg=bad):
                _id_segment(bad)
        self.assertEqual(_id_segment("id 1"), "id%201")
