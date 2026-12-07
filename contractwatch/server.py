"""Threaded HTTP server & REST API for ContractWatch."""

from __future__ import annotations

import http.server
import json
import os
import re
import socketserver
import urllib.parse
from typing import Any, Dict, Optional, Tuple

from . import __version__, logger
from .alerts import AlertDispatcher
from .checker import accept_new_baseline, run_check
from .config import Config
from .db import Database
from .licensing import (
    PLAN_LIMITS,
    activate_license_key,
    check_monitor_quota,
    deactivate_license,
    get_plan_limits,
)
from .schema_engine import flatten_schema_paths
from .scheduler import MonitorScheduler
from .security import SSRFError, redact_headers, validate_url

_UI_DIR = os.path.join(os.path.dirname(__file__), "ui")

_RE_MONITOR_ID = re.compile(r"^/api/monitors/([a-zA-Z0-9_-]+)$")
_RE_MONITOR_CHECK = re.compile(r"^/api/monitors/([a-zA-Z0-9_-]+)/check$")
_RE_MONITOR_ACCEPT = re.compile(r"^/api/monitors/([a-zA-Z0-9_-]+)/accept-baseline$")
_RE_WEBHOOK_ID = re.compile(r"^/api/webhooks/([a-zA-Z0-9_-]+)$")
_RE_WEBHOOK_TEST = re.compile(r"^/api/webhooks/([a-zA-Z0-9_-]+)/test$")


class ContractWatchApp:
    """Application container holding DB, Config, AlertDispatcher, and Scheduler."""

    def __init__(self, config: Optional[Config] = None) -> None:
        self.config = config or Config.from_env()
        self.db = Database(self.config.db_path)
        self.dispatcher = AlertDispatcher(self.db, self.config)
        self.scheduler = MonitorScheduler(self.db, self.config, self.dispatcher)

    def start_background(self) -> None:
        if self.config.scheduler_enabled:
            self.scheduler.start()

    def shutdown(self) -> None:
        self.scheduler.stop()
        self.db.close()


class _ThreadedHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address: Tuple[str, int], app: ContractWatchApp) -> None:
        self.app = app
        super().__init__(server_address, ContractWatchHandler)


class ContractWatchHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.info("http", f"{self.address_string()} - {format % args}")

    @property
    def app(self) -> ContractWatchApp:
        return self.server.app  # type: ignore[attr-defined]

    def _send_bytes(self, status: int, content_type: str, data: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _send_json(self, status: int, payload: Any) -> None:
        raw = json.dumps(payload, default=str).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw)

    def _send_html_file(self, filename: str) -> None:
        path = os.path.join(_UI_DIR, filename)
        if not os.path.isfile(path):
            self._send_json(404, {"error": f"UI asset '{filename}' not found."})
            return
        with open(path, "rb") as f:
            data = f.read()
        self._send_bytes(200, "text/html; charset=utf-8", data)

    def _read_json_body(self) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}, None
        if length > 1024 * 1024:
            return None, "Request body exceeds 1 MiB limit."
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            return None, f"Invalid JSON body: {exc}"
        if not isinstance(parsed, dict):
            return None, "JSON body must be an object."
        return parsed, None

    def _check_admin_auth(self) -> bool:
        required = self.app.config.admin_api_key
        if not required:
            return True
        auth = self.headers.get("Authorization", "")
        if auth == f"Bearer {required}" or self.headers.get("X-API-Key") == required:
            return True
        self._send_json(401, {"error": "Unauthorized: invalid or missing API key."})
        return False

    def _enrich_monitor(self, mon: Dict[str, Any], *, include_runs: bool = False) -> Dict[str, Any]:
        out = dict(mon)
        out["headers"] = redact_headers(mon.get("headers") or {})
        out["metrics"] = self.app.db.get_monitor_metrics(mon["id"])
        out["open_incident"] = self.app.db.get_open_incident(mon["id"])
        out["schema_paths"] = flatten_schema_paths(mon.get("contract_schema"))
        if include_runs:
            out["recent_runs"] = self.app.db.list_check_runs(mon["id"], limit=30)
            out["incidents"] = self.app.db.list_incidents(monitor_id=mon["id"], limit=20)
        return out

    # ── HTTP Verbs ────────────────────────────────────────────────────────

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        if path in ("/", "/index.html"):
            self._send_html_file("index.html")
            return
        if path in ("/status-page", "/status"):
            self._send_html_file("status.html")
            return
        if path == "/healthz":
            self._send_json(
                200,
                {
                    "status": "ok",
                    "service": "contractwatch",
                    "version": __version__,
                    "monitors": self.app.db.count_monitors(),
                },
            )
            return

        if path == "/api/overview":
            self._handle_overview()
            return
        if path == "/api/monitors":
            mons = [self._enrich_monitor(m) for m in self.app.db.list_monitors()]
            self._send_json(200, {"monitors": mons})
            return
        m = _RE_MONITOR_ID.match(path)
        if m:
            mon = self.app.db.get_monitor(m.group(1))
            if not mon:
                self._send_json(404, {"error": "Monitor not found."})
                return
            self._send_json(200, {"monitor": self._enrich_monitor(mon, include_runs=True)})
            return
        if path == "/api/incidents":
            self._send_json(200, {"incidents": self.app.db.list_incidents(limit=60)})
            return
        if path == "/api/webhooks":
            whs = []
            for w in self.app.db.list_webhooks():
                item = dict(w)
                if item.get("secret_or_chat_id"):
                    item["secret_or_chat_id"] = "••••••••"
                whs.append(item)
            self._send_json(200, {"webhooks": whs})
            return
        if path == "/api/license":
            lic = self.app.db.get_license()
            plan = lic.get("plan", "free")
            self._send_json(
                200,
                {
                    "license": lic,
                    "limits": get_plan_limits(plan),
                    "plans": PLAN_LIMITS,
                    "usage": {
                        "monitors": self.app.db.count_monitors(),
                        "webhooks": len(self.app.db.list_webhooks()),
                    },
                },
            )
            return
        if path == "/api/public/status":
            self._handle_public_status()
            return

        self._send_json(404, {"error": f"Route not found: {path}"})

    def do_POST(self) -> None:
        if not self._check_admin_auth():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        body, err = self._read_json_body()
        if err:
            self._send_json(400, {"error": err})
            return
        assert body is not None

        if path == "/api/monitors":
            self._handle_create_monitor(body)
            return

        m = _RE_MONITOR_CHECK.match(path)
        if m:
            mon = self.app.db.get_monitor(m.group(1))
            if not mon:
                self._send_json(404, {"error": "Monitor not found."})
                return
            result = run_check(
                self.app.db, self.app.config, mon, dispatcher=self.app.dispatcher
            )
            fresh = self.app.db.get_monitor(mon["id"])
            result["monitor"] = (
                self._enrich_monitor(fresh, include_runs=True) if fresh else None
            )
            self._send_json(200, result)
            return

        m = _RE_MONITOR_ACCEPT.match(path)
        if m:
            updated, err_msg = accept_new_baseline(
                self.app.db, self.app.config, m.group(1), dispatcher=self.app.dispatcher
            )
            if not updated:
                status = 404 if "not found" in err_msg.lower() else 400
                self._send_json(status, {"error": err_msg})
                return
            self._send_json(
                200,
                {
                    "message": f"Pinned new JSON Schema Contract v{updated['contract_version']}.",
                    "monitor": self._enrich_monitor(updated, include_runs=True),
                },
            )
            return

        if path == "/api/webhooks":
            self._handle_create_webhook(body)
            return

        m = _RE_WEBHOOK_TEST.match(path)
        if m:
            whs = [w for w in self.app.db.list_webhooks() if w["id"] == m.group(1)]
            if not whs:
                self._send_json(404, {"error": "Webhook not found."})
                return
            res = self.app.dispatcher.send_test(whs[0])
            self._send_json(200 if res.get("ok") else 502, {"result": res})
            return

        if path == "/api/license/activate":
            ok, lic, msg = activate_license_key(
                self.app.db,
                self.app.config,
                str(body.get("license_key", "")),
                customer_email=str(body.get("customer_email", "")),
            )
            self._send_json(
                200 if ok else 400,
                {
                    "ok": ok,
                    "message": msg,
                    "license": lic,
                    "limits": get_plan_limits(lic.get("plan", "free")),
                },
            )
            return

        if path == "/api/license/deactivate":
            lic = deactivate_license(self.app.db)
            self._send_json(
                200,
                {
                    "ok": True,
                    "message": "Reverted to Free plan.",
                    "license": lic,
                    "limits": get_plan_limits("free"),
                },
            )
            return

        self._send_json(404, {"error": f"Route not found: {path}"})

    def do_PUT(self) -> None:
        if not self._check_admin_auth():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        m = _RE_MONITOR_ID.match(path)
        if not m:
            self._send_json(404, {"error": f"Route not found: {path}"})
            return

        body, err = self._read_json_body()
        if err:
            self._send_json(400, {"error": err})
            return
        assert body is not None

        mon_id = m.group(1)
        existing = self.app.db.get_monitor(mon_id)
        if not existing:
            self._send_json(404, {"error": "Monitor not found."})
            return

        if "url" in body:
            try:
                validate_url(
                    str(body["url"]),
                    allow_private=self.app.config.allow_private_targets,
                )
            except SSRFError as exc:
                self._send_json(400, {"error": str(exc)})
                return

        if "interval_sec" in body:
            try:
                iv = int(body["interval_sec"])
            except ValueError:
                self._send_json(400, {"error": "interval_sec must be an integer."})
                return
            ok, quota_err = check_monitor_quota(self.app.db, interval_sec=iv, is_create=False)
            if not ok:
                self._send_json(402, {"error": quota_err})
                return

        # Preserve existing sensitive headers if UI sent back masked placeholder
        if isinstance(body.get("headers"), dict):
            merged_headers = dict(existing.get("headers") or {})
            new_headers: Dict[str, str] = {}
            for k, v in body["headers"].items():
                if v == "••••••••" and k in merged_headers:
                    new_headers[k] = merged_headers[k]
                else:
                    new_headers[k] = str(v)
            body["headers"] = new_headers

        updated = self.app.db.update_monitor(mon_id, body)
        self._send_json(200, {"monitor": self._enrich_monitor(updated, include_runs=True)})  # type: ignore[arg-type]

    def do_DELETE(self) -> None:
        if not self._check_admin_auth():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path

        m = _RE_MONITOR_ID.match(path)
        if m:
            deleted = self.app.db.delete_monitor(m.group(1))
            if not deleted:
                self._send_json(404, {"error": "Monitor not found."})
                return
            self._send_json(200, {"deleted": True, "id": m.group(1)})
            return

        m = _RE_WEBHOOK_ID.match(path)
        if m:
            deleted = self.app.db.delete_webhook(m.group(1))
            if not deleted:
                self._send_json(404, {"error": "Webhook not found."})
                return
            self._send_json(200, {"deleted": True, "id": m.group(1)})
            return

        self._send_json(404, {"error": f"Route not found: {path}"})

    # ── Route Handlers ────────────────────────────────────────────────────

    def _handle_overview(self) -> None:
        monitors = self.app.db.list_monitors()
        healthy = sum(1 for m in monitors if m["last_status"] == "OK")
        warning = sum(1 for m in monitors if m["last_status"] == "WARNING")
        critical = sum(1 for m in monitors if m["last_status"] == "CRITICAL")
        pending = sum(1 for m in monitors if m["last_status"] == "PENDING")

        uptimes = [self.app.db.get_monitor_metrics(m["id"])["uptime_pct"] for m in monitors]
        avg_uptime = round(sum(uptimes) / len(uptimes), 2) if uptimes else 100.0
        incidents = self.app.db.list_incidents(limit=50)
        open_incidents = sum(1 for i in incidents if i["status"] == "open")

        lic = self.app.db.get_license()
        plan = lic.get("plan", "free")
        self._send_json(
            200,
            {
                "version": __version__,
                "total_monitors": len(monitors),
                "healthy": healthy,
                "warning": warning,
                "critical": critical,
                "pending": pending,
                "open_incidents": open_incidents,
                "avg_uptime_pct": avg_uptime,
                "license": lic,
                "limits": get_plan_limits(plan),
            },
        )

    def _handle_public_status(self) -> None:
        monitors = self.app.db.list_monitors()
        services = []
        overall = "operational"
        for m in monitors:
            if not m["enabled"]:
                continue
            metrics = self.app.db.get_monitor_metrics(m["id"])
            status = m["last_status"]
            if status == "CRITICAL":
                overall = "major_outage"
            elif status == "WARNING" and overall == "operational":
                overall = "degraded"
            services.append(
                {
                    "id": m["id"],
                    "name": m["name"],
                    "method": m["method"],
                    "status": status,
                    "contract_version": m["contract_version"],
                    "last_checked_at": m["last_checked_at"],
                    "last_latency_ms": m["last_latency_ms"],
                    "last_ssl_days": m["last_ssl_days"],
                    "uptime_pct": metrics["uptime_pct"],
                    "p50_ms": metrics["p50_ms"],
                    "p95_ms": metrics["p95_ms"],
                    "sparkline": metrics["sparkline"],
                }
            )
        incidents = [
            {
                "id": i["id"],
                "monitor_name": i.get("monitor_name", ""),
                "status": i["status"],
                "severity": i["severity"],
                "title": i["title"],
                "summary": i["summary"],
                "started_at": i["started_at"],
                "resolved_at": i["resolved_at"],
            }
            for i in self.app.db.list_incidents(limit=15)
        ]
        self._send_json(
            200,
            {
                "overall_status": overall,
                "services": services,
                "recent_incidents": incidents,
            },
        )

    def _handle_create_monitor(self, body: Dict[str, Any]) -> None:
        name = str(body.get("name", "")).strip()
        url = str(body.get("url", "")).strip()
        method = str(body.get("method", "GET")).upper()
        if not name:
            self._send_json(400, {"error": "Monitor 'name' is required."})
            return
        if method not in ("GET", "POST", "PUT", "PATCH", "HEAD"):
            self._send_json(400, {"error": f"Unsupported HTTP method '{method}'."})
            return

        try:
            validate_url(url, allow_private=self.app.config.allow_private_targets)
        except SSRFError as exc:
            self._send_json(400, {"error": str(exc)})
            return

        interval_sec = int(body.get("interval_sec", 300))
        ok, quota_err = check_monitor_quota(
            self.app.db, interval_sec=interval_sec, is_create=True
        )
        if not ok:
            self._send_json(402, {"error": quota_err})
            return

        mon = self.app.db.create_monitor(
            {
                "name": name,
                "url": url,
                "method": method,
                "headers": body.get("headers") if isinstance(body.get("headers"), dict) else {},
                "body": str(body.get("body", "")),
                "expected_status": int(body.get("expected_status", 200)),
                "sla_ms": int(body.get("sla_ms", 1500)),
                "interval_sec": interval_sec,
                "enabled": bool(body.get("enabled", True)),
            }
        )

        initial_check = None
        if body.get("run_initial_check", False):
            initial_check = run_check(
                self.app.db, self.app.config, mon, dispatcher=self.app.dispatcher
            )
            mon = self.app.db.get_monitor(mon["id"]) or mon

        self._send_json(
            201,
            {
                "monitor": self._enrich_monitor(mon, include_runs=True),
                "initial_check": initial_check,
            },
        )

    def _handle_create_webhook(self, body: Dict[str, Any]) -> None:
        name = str(body.get("name", "")).strip()
        url = str(body.get("url", "")).strip()
        kind = str(body.get("kind", "json")).lower()
        if not name:
            self._send_json(400, {"error": "Webhook 'name' is required."})
            return
        if kind not in ("slack", "discord", "telegram", "json"):
            self._send_json(
                400,
                {"error": "Webhook 'kind' must be one of: slack, discord, telegram, json."},
            )
            return
        try:
            validate_url(url, allow_private=self.app.config.allow_private_targets)
        except SSRFError as exc:
            self._send_json(400, {"error": str(exc)})
            return

        lic = self.app.db.get_license()
        limits = get_plan_limits(lic.get("plan", "free"))
        if len(self.app.db.list_webhooks()) >= limits["max_webhooks"]:
            self._send_json(
                402,
                {
                    "error": f"Webhook limit reached for {limits['label']} plan ({limits['max_webhooks']}). Upgrade via Polar.sh."
                },
            )
            return

        wh = self.app.db.create_webhook(
            {
                "name": name,
                "kind": kind,
                "url": url,
                "secret_or_chat_id": str(body.get("secret_or_chat_id", "")),
                "enabled": bool(body.get("enabled", True)),
                "on_critical": bool(body.get("on_critical", True)),
                "on_warning": bool(body.get("on_warning", True)),
                "on_recovery": bool(body.get("on_recovery", True)),
            }
        )
        if wh.get("secret_or_chat_id"):
            wh["secret_or_chat_id"] = "••••••••"
        self._send_json(201, {"webhook": wh})


def create_server(
    config: Optional[Config] = None,
) -> Tuple[_ThreadedHTTPServer, ContractWatchApp]:
    app = ContractWatchApp(config)
    server = _ThreadedHTTPServer((app.config.host, app.config.port), app)
    return server, app
