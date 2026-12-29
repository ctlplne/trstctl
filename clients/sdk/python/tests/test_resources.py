from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlsplit

from trstctl_sdk import TrstctlClient


class Recorder(BaseHTTPRequestHandler):
    calls: list[dict[str, Any]] = []
    # Number of pending-list answers that still contain request "ap-1".
    pending_answers = 0

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _handle(self) -> None:
        size = int(self.headers.get("Content-Length") or "0")
        body = json.loads(self.rfile.read(size).decode("utf-8")) if size else None
        url = urlsplit(self.path)
        Recorder.calls.append(
            {
                "method": self.command,
                "path": url.path,
                "query": parse_qs(url.query),
                "body": body,
                "idempotency": self.headers.get("Idempotency-Key"),
            }
        )
        status, reply = 200, {}
        if url.path == "/api/v1/approval-requests":
            items = [{"id": "ap-1"}] if Recorder.pending_answers > 0 else []
            Recorder.pending_answers -= 1
            reply = {"items": items}
        elif self.command == "DELETE":
            status = 204
        elif self.command == "POST":
            status = 201
        raw = json.dumps(reply).encode("utf-8") if status != 204 else b""
        self.send_response(status)
        if raw:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    do_GET = do_POST = do_PUT = do_DELETE = _handle


class ResourceHelperTests(unittest.TestCase):
    def setUp(self) -> None:
        Recorder.calls = []
        Recorder.pending_answers = 0
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.client = TrstctlClient(
            base_url=f"http://127.0.0.1:{self.server.server_port}", token="t", retry={"max_attempts": 1}
        )

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def last(self) -> dict[str, Any]:
        return Recorder.calls[-1]

    def test_owner_helpers_use_the_owner_routes(self) -> None:
        self.client.create_owner({"kind": "team", "name": "sre"}, idempotency_key="k1")
        self.assertEqual((self.last()["method"], self.last()["path"], self.last()["idempotency"]), ("POST", "/api/v1/owners", "k1"))
        self.assertEqual(self.last()["body"], {"kind": "team", "name": "sre"})
        self.client.get_owner("o-1")
        self.assertEqual((self.last()["method"], self.last()["path"]), ("GET", "/api/v1/owners/o-1"))
        self.client.update_owner("o-1", {"kind": "team", "name": "sre"}, idempotency_key="k2")
        self.assertEqual((self.last()["method"], self.last()["path"], self.last()["idempotency"]), ("PUT", "/api/v1/owners/o-1", "k2"))
        self.client.delete_owner("o-1", idempotency_key="k3")
        self.assertEqual((self.last()["method"], self.last()["path"]), ("DELETE", "/api/v1/owners/o-1"))
        self.client.list_owners(limit=5, cursor="c")
        self.assertEqual(self.last()["query"], {"limit": ["5"], "cursor": ["c"]})

    def test_owner_id_cannot_name_another_path(self) -> None:
        with self.assertRaises(ValueError):
            self.client.get_owner("../secrets")

    def test_profile_helpers_send_the_edit_fence_and_read_versions(self) -> None:
        self.client.create_profile("web", {"max_validity": "24h"}, expected_active_version=3)
        self.assertEqual(self.last()["body"], {"name": "web", "spec": {"max_validity": "24h"}, "expected_active_version": 3})
        self.client.create_profile("web", {"max_validity": "24h"})
        self.assertNotIn("expected_active_version", self.last()["body"])
        self.client.list_profiles()
        self.assertEqual(self.last()["path"], "/api/v1/profiles")
        self.client.get_profile_version("web", 2)
        self.assertEqual(self.last()["path"], "/api/v1/profiles/web/versions/2")

    def test_certificate_helpers(self) -> None:
        self.client.list_certificates(status="active", q="svc", limit=10)
        self.assertEqual(self.last()["path"], "/api/v1/certificates")
        self.assertEqual(self.last()["query"], {"status": ["active"], "q": ["svc"], "limit": ["10"]})
        self.client.get_certificate("c-1")
        self.assertEqual(self.last()["path"], "/api/v1/certificates/c-1")

    def test_wait_for_approval_returns_when_the_request_leaves_the_pending_list(self) -> None:
        Recorder.pending_answers = 2
        self.client.wait_for_approval("ap-1", timeout=5, interval=0.01)
        polls = [c for c in Recorder.calls if c["path"] == "/api/v1/approval-requests"]
        self.assertEqual(len(polls), 3)
        self.assertEqual(polls[0]["query"]["status"], ["pending"])

    def test_wait_for_approval_times_out(self) -> None:
        Recorder.pending_answers = 10**6
        with self.assertRaises(TimeoutError):
            self.client.wait_for_approval("ap-1", timeout=0.05, interval=0.01)


if __name__ == "__main__":
    unittest.main()
