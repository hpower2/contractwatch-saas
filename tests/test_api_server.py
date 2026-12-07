"""End-to-end live HTTP API & Dashboard tests for ContractWatch."""

import http.server
import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

from contractwatch.config import Config
from contractwatch.server import create_server


def _http_json(
    base_url: str, method: str, path: str, payload: Dict[str, Any] | None = None
) -> Tuple[int, Any]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=8.0) as resp:
            raw = resp.read().decode("utf-8")
            ctype = resp.headers.get("Content-Type", "")
            return resp.status, json.loads(raw) if "application/json" in ctype else raw
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read().decode("utf-8")
            code = exc.code
        finally:
            exc.close()
        try:
            return code, json.loads(raw)
        except Exception:
            return code, raw


class TestLiveAPIServer(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "api.db")

        # Mutable mock upstream API
        self.upstream_body = {"status": "ok", "data": {"price": 49.0, "tier": "pro"}}
        parent = self

        class Upstream(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_GET(self) -> None:
                raw = json.dumps(parent.upstream_body).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

        self.upstream = http.server.HTTPServer(("127.0.0.1", 0), Upstream)
        self.upstream_port = self.upstream.server_address[1]
        threading.Thread(target=self.upstream.serve_forever, daemon=True).start()

        # Start ContractWatch server on ephemeral port
        cfg = Config(
            host="127.0.0.1",
            port=0,
            db_path=self.db_path,
            scheduler_enabled=False,
            allow_private_targets=True,
        )
        self.server, self.app = create_server(cfg)
        self.port = self.server.server_address[1]
        self.base_url = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.app.shutdown()
        self.upstream.shutdown()
        self.upstream.server_close()
        self._tmp.cleanup()

    def test_console_status_page_and_healthz(self) -> None:
        code, html = _http_json(self.base_url, "GET", "/")
        self.assertEqual(code, 200)
        self.assertIn("ContractWatch", html)

        code_s, status_html = _http_json(self.base_url, "GET", "/status-page")
        self.assertEqual(code_s, 200)
        self.assertIn("ContractWatch Status", status_html)

        code_h, health = _http_json(self.base_url, "GET", "/healthz")
        self.assertEqual(code_h, 200)
        self.assertEqual(health["status"], "ok")

    def test_full_monitor_lifecycle_replay_and_accept_baseline(self) -> None:
        # 1. Create monitor with initial check
        code, created = _http_json(
            self.base_url,
            "POST",
            "/api/monitors",
            {
                "name": "Billing Pricing API",
                "url": f"http://127.0.0.1:{self.upstream_port}/v1/pricing",
                "method": "GET",
                "expected_status": 200,
                "sla_ms": 1500,
                "interval_sec": 300,
                "headers": {"Authorization": "Bearer secret_123"},
                "run_initial_check": True,
            },
        )
        self.assertEqual(code, 201)
        mon = created["monitor"]
        mon_id = mon["id"]
        self.assertEqual(mon["contract_version"], 1)
        self.assertEqual(mon["last_status"], "OK")
        self.assertEqual(mon["headers"]["Authorization"], "••••••••")

        # 2. Break upstream schema (price number -> string) and 1-click Replay
        self.upstream_body = {"status": "ok", "data": {"price": "49.00", "tier": "pro"}}
        code_r, replay = _http_json(self.base_url, "POST", f"/api/monitors/{mon_id}/check", {})
        self.assertEqual(code_r, 200)
        self.assertEqual(replay["check_run"]["severity"], "CRITICAL")
        self.assertEqual(replay["check_run"]["diffs"][0]["path"], "$.data.price")

        # Public status page reflects major_outage
        code_p, pub = _http_json(self.base_url, "GET", "/api/public/status")
        self.assertEqual(code_p, 200)
        self.assertEqual(pub["overall_status"], "major_outage")

        # 3. Accept New Contract via API -> v2 & operational
        code_a, acc = _http_json(
            self.base_url, "POST", f"/api/monitors/{mon_id}/accept-baseline", {}
        )
        self.assertEqual(code_a, 200)
        self.assertEqual(acc["monitor"]["contract_version"], 2)
        self.assertEqual(acc["monitor"]["last_status"], "OK")

        # 4. Activate Pro license via API
        code_l, lic = _http_json(
            self.base_url,
            "POST",
            "/api/license/activate",
            {"license_key": "CW-PRO-TEST-9999", "customer_email": "dev@example.com"},
        )
        self.assertEqual(code_l, 200)
        self.assertEqual(lic["license"]["plan"], "pro")

        # 5. Delete monitor
        code_d, deleted = _http_json(self.base_url, "DELETE", f"/api/monitors/{mon_id}")
        self.assertEqual(code_d, 200)
        self.assertTrue(deleted["deleted"])

    def test_ssrf_rejected_by_api_in_production_mode(self) -> None:
        # Temporarily disable allow_private_targets to verify live API SSRF enforcement
        self.app.config.allow_private_targets = False
        code, body = _http_json(
            self.base_url,
            "POST",
            "/api/monitors",
            {
                "name": "Evil Metadata Probe",
                "url": "http://169.254.169.254/latest/meta-data/",
                "method": "GET",
                "interval_sec": 300,
            },
        )
        self.assertEqual(code, 400)
        self.assertIn("SSRF", body["error"])


if __name__ == "__main__":
    unittest.main()
