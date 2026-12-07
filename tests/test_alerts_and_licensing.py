"""Unit & integration tests for webhook alerting (Slack/Discord/Telegram/JSON) and Polar.sh license gating."""

import http.server
import json
import os
import tempfile
import threading
import unittest
from typing import Any, Dict, List

from contractwatch.alerts import AlertDispatcher, build_payload
from contractwatch.config import Config
from contractwatch.db import Database
from contractwatch.licensing import (
    PLAN_LIMITS,
    activate_license_key,
    check_monitor_quota,
    deactivate_license,
)


class TestAlertsAndLicensing(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.db_path = os.path.join(self._tmp.name, "alerts_lic.db")
        self.config = Config(
            db_path=self.db_path,
            allow_private_targets=True,
            scheduler_enabled=False,
        )
        self.db = Database(self.db_path)
        self.dispatcher = AlertDispatcher(self.db, self.config)

    def tearDown(self) -> None:
        self.db.close()
        self._tmp.cleanup()

    def test_build_payload_all_providers(self) -> None:
        monitor = {
            "id": "mon_1",
            "name": "Orders API",
            "method": "GET",
            "url": "https://api.example.com/v1/orders",
            "contract_version": 3,
        }
        incident = {
            "id": "inc_1",
            "severity": "CRITICAL",
            "title": "CRITICAL: $.data.price: number -> string",
            "summary": "$.data.price: number -> string",
            "status": "open",
        }
        diffs = [
            {
                "severity": "CRITICAL",
                "code": "TYPE_CHANGED",
                "path": "$.data.price",
                "expected": "number",
                "actual": "string",
                "message": "$.data.price: number -> string",
                "remediation": "Fix serializer.",
            }
        ]

        slack = build_payload(
            "slack", event="incident.opened", monitor=monitor, incident=incident, diffs=diffs, public_base_url="https://cw.example.com"
        )
        self.assertIn("blocks", slack)
        self.assertIn("$.data.price: number -> string", json.dumps(slack))

        discord = build_payload(
            "discord", event="incident.opened", monitor=monitor, incident=incident, diffs=diffs, public_base_url="https://cw.example.com"
        )
        self.assertEqual(discord["embeds"][0]["color"], 0xEF4444)

        tg = build_payload(
            "telegram", event="incident.opened", monitor=monitor, incident=incident, diffs=diffs, public_base_url="https://cw.example.com", chat_id="-100123"
        )
        self.assertEqual(tg["chat_id"], "-100123")
        self.assertIn("$.data.price: number -> string", tg["text"])

        generic = build_payload(
            "json", event="incident.opened", monitor=monitor, incident=incident, diffs=diffs, public_base_url="https://cw.example.com"
        )
        self.assertEqual(generic["event"], "incident.opened")
        self.assertEqual(generic["diffs"][0]["path"], "$.data.price")

    def test_live_webhook_delivery_with_hmac_signature(self) -> None:
        received: List[Dict[str, Any]] = []

        class Receiver(http.server.BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                pass

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(n)
                received.append(
                    {
                        "event": self.headers.get("X-ContractWatch-Event"),
                        "sig": self.headers.get("X-ContractWatch-Signature"),
                        "json": json.loads(body.decode("utf-8")),
                    }
                )
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

        srv = http.server.HTTPServer(("127.0.0.1", 0), Receiver)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            wh = self.db.create_webhook(
                {
                    "name": "Ops JSON Hook",
                    "kind": "json",
                    "url": f"http://127.0.0.1:{port}/hook",
                    "secret_or_chat_id": "whsec_test_123",
                }
            )
            res = self.dispatcher.send_test(wh)
            self.assertTrue(res["ok"])
            self.assertEqual(len(received), 1)
            self.assertEqual(received[0]["event"], "incident.opened")
            self.assertTrue(str(received[0]["sig"]).startswith("sha256="))
            self.assertEqual(received[0]["json"]["diffs"][0]["path"], "$.data.price")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_polar_license_tiers_and_quotas(self) -> None:
        # Free plan: min interval 300s, max 3 monitors
        ok, err = check_monitor_quota(self.db, interval_sec=60, is_create=True)
        self.assertFalse(ok)
        self.assertIn("300s", err)

        # Invalid key rejected
        ok_act, _, msg = activate_license_key(self.db, self.config, "INVALID-KEY")
        self.assertFalse(ok_act)
        self.assertIn("Invalid", msg)

        # Activate Pro ($15/mo) -> allows 60s interval & 25 monitors
        self.assertEqual(PLAN_LIMITS["pro"]["price_monthly"], 15)
        self.assertEqual(
            PLAN_LIMITS["pro"]["polar_checkout_url"],
            "https://buy.polar.sh/polar_cl_AiY9aqiTin03wwhYmYoUBDxIciiEyPTJCJWnt3lsgMS",
        )
        ok_pro, lic, _ = activate_license_key(
            self.db, self.config, "CW-PRO-ABCD-1234", customer_email="cto@acme.io"
        )
        self.assertTrue(ok_pro)
        self.assertEqual(lic["plan"], "pro")
        ok_q, _ = check_monitor_quota(self.db, interval_sec=60, is_create=True)
        self.assertTrue(ok_q)

        # Activate Team ($49/mo) -> allows 15s interval
        self.assertEqual(PLAN_LIMITS["team"]["price_monthly"], 49)
        self.assertEqual(
            PLAN_LIMITS["team"]["polar_checkout_url"],
            "https://buy.polar.sh/polar_cl_2c4Lzsh4t6O6ekHxIsyqOm0zPdXvfk5v7eQer1MdOiO",
        )
        ok_team, lic_t, _ = activate_license_key(
            self.db, self.config, "CW-TEAM-9999-ABCD"
        )
        self.assertTrue(ok_team)
        self.assertEqual(lic_t["plan"], "team")
        ok_15, _ = check_monitor_quota(self.db, interval_sec=15, is_create=True)
        self.assertTrue(ok_15)

        # Deactivate reverts to free
        lic_free = deactivate_license(self.db)
        self.assertEqual(lic_free["plan"], "free")


if __name__ == "__main__":
    unittest.main()
