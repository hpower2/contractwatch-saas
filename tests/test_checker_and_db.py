"""Integration tests for HTTP checker, auto-pinning, breaking-change incidents, SLA breach, and accept-baseline."""

import http.server
import json
import os
import tempfile
import threading
import time
import unittest
from typing import Any, Dict

from contractwatch.alerts import AlertDispatcher
from contractwatch.checker import accept_new_baseline, run_check
from contractwatch.config import Config
from contractwatch.db import Database


class _MockUpstreamState:
    status: int = 200
    body: bytes = b'{"data": {"price": 29.99, "currency": "USD"}}'
    delay_sec: float = 0.0


class _MockUpstreamHandler(http.server.BaseHTTPRequestHandler):
    state: _MockUpstreamState = _MockUpstreamState()

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def do_GET(self) -> None:
        if self.state.delay_sec > 0:
            time.sleep(self.state.delay_sec)
        self.send_response(self.state.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.state.body)))
        self.end_headers()
        self.wfile.write(self.state.body)


class TestCheckerAndDB(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "test.db")
        self.config = Config(
            db_path=self.db_path,
            allow_private_targets=True,
            scheduler_enabled=False,
        )
        self.db = Database(self.db_path)
        self.dispatcher = AlertDispatcher(self.db, self.config)

        # Reset mock state & start upstream server
        self.state = _MockUpstreamState()

        class BoundHandler(_MockUpstreamHandler):
            state = self.state

        self.upstream = http.server.HTTPServer(("127.0.0.1", 0), BoundHandler)
        self.port = self.upstream.server_address[1]
        self._thread = threading.Thread(target=self.upstream.serve_forever, daemon=True)
        self._thread.start()

    def tearDown(self) -> None:
        self.upstream.shutdown()
        self.upstream.server_close()
        self.db.close()
        self._tmp.cleanup()

    def _create_monitor(self, sla_ms: int = 1000) -> Dict[str, Any]:
        return self.db.create_monitor(
            {
                "name": "Pricing API",
                "url": f"http://127.0.0.1:{self.port}/v1/pricing",
                "method": "GET",
                "expected_status": 200,
                "sla_ms": sla_ms,
                "interval_sec": 60,
            }
        )

    def test_auto_pin_then_breaking_change_then_accept_baseline(self) -> None:
        mon = self._create_monitor()
        # 1. First green check auto-pins JSON Schema Contract v1
        res1 = run_check(self.db, self.config, mon, dispatcher=self.dispatcher)
        self.assertTrue(res1["auto_pinned"])
        self.assertEqual(res1["check_run"]["severity"], "OK")
        self.assertEqual(res1["contract_version"], 1)

        # 2. Upstream breaks contract: price flips number -> string, currency removed
        self.state.body = json.dumps({"data": {"price": "29.99"}}).encode("utf-8")
        mon = self.db.get_monitor(mon["id"])
        assert mon is not None
        res2 = run_check(self.db, self.config, mon, dispatcher=self.dispatcher)
        self.assertEqual(res2["check_run"]["severity"], "CRITICAL")
        self.assertFalse(res2["check_run"]["ok"])
        codes = {d["code"] for d in res2["check_run"]["diffs"]}
        self.assertIn("TYPE_CHANGED", codes)
        self.assertIn("FIELD_REMOVED", codes)
        self.assertIsNotNone(res2["incident"])
        self.assertEqual(res2["incident"]["status"], "open")

        # 3. Accept New Baseline pins v2 and resolves open incident
        updated, err = accept_new_baseline(
            self.db, self.config, mon["id"], dispatcher=self.dispatcher
        )
        self.assertEqual(err, "")
        assert updated is not None
        self.assertEqual(updated["contract_version"], 2)
        self.assertIsNone(self.db.get_open_incident(mon["id"]))

        # 4. Next replay check against new payload is OK
        res3 = run_check(self.db, self.config, updated, dispatcher=self.dispatcher)
        self.assertEqual(res3["check_run"]["severity"], "OK")
        self.assertEqual(len(res3["check_run"]["diffs"]), 0)

        # 5. Rolling metrics (2 OK + 1 CRITICAL = 66.67% uptime, p50/p95 computed)
        metrics = self.db.get_monitor_metrics(mon["id"])
        self.assertEqual(metrics["total_checks"], 3)
        self.assertAlmostEqual(metrics["uptime_pct"], 66.67, places=1)
        self.assertIsNotNone(metrics["p50_ms"])
        self.assertIsNotNone(metrics["p95_ms"])

    def test_latency_sla_breach_warning(self) -> None:
        mon = self._create_monitor(sla_ms=25)
        self.state.delay_sec = 0.06  # 60ms > 25ms SLA
        res = run_check(self.db, self.config, mon, dispatcher=self.dispatcher)
        self.assertEqual(res["check_run"]["severity"], "WARNING")
        codes = {d["code"] for d in res["check_run"]["diffs"]}
        self.assertIn("LATENCY_SLA_BREACH", codes)

    def test_http_5xx_and_json_parse_failure(self) -> None:
        mon = self._create_monitor()
        self.state.status = 503
        self.state.body = b"<html>503 Service Unavailable</html>"
        res = run_check(self.db, self.config, mon, dispatcher=self.dispatcher)
        self.assertEqual(res["check_run"]["severity"], "CRITICAL")
        codes = {d["code"] for d in res["check_run"]["diffs"]}
        self.assertIn("HTTP_5XX", codes)
        self.assertIn("JSON_PARSE_ERROR", codes)


if __name__ == "__main__":
    unittest.main()
