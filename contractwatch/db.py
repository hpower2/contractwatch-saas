"""SQLite WAL persistence layer for ContractWatch."""

from __future__ import annotations

import datetime
import json
import math
import sqlite3
import threading
import uuid
from typing import Any, Dict, List, Optional

from . import logger


def utc_now_iso() -> str:
    return (
        datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _percentile(sorted_vals: List[float], p: float) -> Optional[float]:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 1)
    idx = (len(sorted_vals) - 1) * (p / 100.0)
    lo = math.floor(idx)
    hi = math.ceil(idx)
    if lo == hi:
        return round(sorted_vals[lo], 1)
    frac = idx - lo
    return round(sorted_vals[lo] * (1.0 - frac) + sorted_vals[hi] * frac, 1)


class Database:
    """Thread-safe SQLite WAL store for monitors, check runs, incidents, webhooks, and license."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_db()

    def _init_db(self) -> None:
        with self._lock:
            cur = self._conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL;")
            cur.execute("PRAGMA synchronous=NORMAL;")
            cur.execute("PRAGMA foreign_keys=ON;")
            cur.execute("PRAGMA busy_timeout=5000;")

            cur.executescript(
                """
                CREATE TABLE IF NOT EXISTS monitors (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    url TEXT NOT NULL,
                    method TEXT NOT NULL DEFAULT 'GET',
                    headers_json TEXT NOT NULL DEFAULT '{}',
                    body TEXT NOT NULL DEFAULT '',
                    expected_status INTEGER NOT NULL DEFAULT 200,
                    sla_ms INTEGER NOT NULL DEFAULT 1500,
                    interval_sec INTEGER NOT NULL DEFAULT 60,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    contract_schema_json TEXT,
                    contract_version INTEGER NOT NULL DEFAULT 0,
                    contract_pinned_at TEXT,
                    last_status TEXT NOT NULL DEFAULT 'PENDING',
                    last_checked_at TEXT,
                    last_latency_ms REAL,
                    last_ssl_days INTEGER,
                    last_response_sample_json TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS check_runs (
                    id TEXT PRIMARY KEY,
                    monitor_id TEXT NOT NULL,
                    checked_at TEXT NOT NULL,
                    ok INTEGER NOT NULL,
                    status_code INTEGER,
                    latency_ms REAL NOT NULL,
                    ssl_days_remaining INTEGER,
                    severity TEXT NOT NULL,
                    diffs_json TEXT NOT NULL DEFAULT '[]',
                    error_message TEXT,
                    response_sample_json TEXT,
                    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_check_runs_monitor_time
                    ON check_runs(monitor_id, checked_at DESC);

                CREATE TABLE IF NOT EXISTS incidents (
                    id TEXT PRIMARY KEY,
                    monitor_id TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    resolved_at TEXT,
                    status TEXT NOT NULL DEFAULT 'open',
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    summary TEXT NOT NULL,
                    diffs_json TEXT NOT NULL DEFAULT '[]',
                    check_run_id TEXT,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (monitor_id) REFERENCES monitors(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_incidents_monitor_status
                    ON incidents(monitor_id, status, started_at DESC);

                CREATE TABLE IF NOT EXISTS webhooks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    kind TEXT NOT NULL DEFAULT 'json',
                    url TEXT NOT NULL,
                    secret_or_chat_id TEXT NOT NULL DEFAULT '',
                    enabled INTEGER NOT NULL DEFAULT 1,
                    on_critical INTEGER NOT NULL DEFAULT 1,
                    on_warning INTEGER NOT NULL DEFAULT 1,
                    on_recovery INTEGER NOT NULL DEFAULT 1,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS license_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    license_key TEXT NOT NULL DEFAULT '',
                    plan TEXT NOT NULL DEFAULT 'free',
                    status TEXT NOT NULL DEFAULT 'active',
                    customer_email TEXT NOT NULL DEFAULT '',
                    polar_instance_id TEXT NOT NULL DEFAULT '',
                    validated_at TEXT,
                    expires_at TEXT
                );
                """
            )
            cur.execute(
                """
                INSERT OR IGNORE INTO license_state (id, license_key, plan, status, validated_at)
                VALUES (1, '', 'free', 'active', ?)
                """,
                (utc_now_iso(),),
            )
            self._conn.commit()
        logger.info("db", f"Initialized SQLite WAL database at {self.db_path}")

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # ── Monitors ──────────────────────────────────────────────────────────

    def _row_to_monitor(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["enabled"] = bool(d["enabled"])
        d["headers"] = json.loads(d.pop("headers_json") or "{}")
        raw_schema = d.pop("contract_schema_json")
        d["contract_schema"] = json.loads(raw_schema) if raw_schema else None
        raw_sample = d.pop("last_response_sample_json")
        d["last_response_sample"] = json.loads(raw_sample) if raw_sample else None
        return d

    def create_monitor(self, data: Dict[str, Any]) -> Dict[str, Any]:
        now = utc_now_iso()
        mid = f"mon_{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO monitors (
                    id, name, url, method, headers_json, body,
                    expected_status, sla_ms, interval_sec, enabled,
                    created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mid,
                    data["name"].strip(),
                    data["url"].strip(),
                    data.get("method", "GET").upper(),
                    json.dumps(data.get("headers") or {}),
                    data.get("body") or "",
                    int(data.get("expected_status", 200)),
                    int(data.get("sla_ms", 1500)),
                    int(data.get("interval_sec", 60)),
                    1 if data.get("enabled", True) else 0,
                    now,
                    now,
                ),
            )
            self._conn.commit()
        return self.get_monitor(mid)  # type: ignore[return-value]

    def update_monitor(self, monitor_id: str, data: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        existing = self.get_monitor(monitor_id)
        if not existing:
            return None
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                UPDATE monitors SET
                    name = ?, url = ?, method = ?, headers_json = ?, body = ?,
                    expected_status = ?, sla_ms = ?, interval_sec = ?, enabled = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    data.get("name", existing["name"]).strip(),
                    data.get("url", existing["url"]).strip(),
                    data.get("method", existing["method"]).upper(),
                    json.dumps(
                        data["headers"] if "headers" in data else existing["headers"]
                    ),
                    data.get("body", existing["body"]),
                    int(data.get("expected_status", existing["expected_status"])),
                    int(data.get("sla_ms", existing["sla_ms"])),
                    int(data.get("interval_sec", existing["interval_sec"])),
                    1 if data.get("enabled", existing["enabled"]) else 0,
                    now,
                    monitor_id,
                ),
            )
            self._conn.commit()
        return self.get_monitor(monitor_id)

    def delete_monitor(self, monitor_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))
            self._conn.commit()
            return cur.rowcount > 0

    def get_monitor(self, monitor_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM monitors WHERE id = ?", (monitor_id,)
            ).fetchone()
            return self._row_to_monitor(row) if row else None

    def list_monitors(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM monitors ORDER BY created_at DESC"
            ).fetchall()
            return [self._row_to_monitor(r) for r in rows]

    def count_monitors(self) -> int:
        with self._lock:
            row = self._conn.execute("SELECT COUNT(*) AS c FROM monitors").fetchone()
            return int(row["c"]) if row else 0

    def pin_contract(
        self, monitor_id: str, schema: Dict[str, Any], *, sample: Any = None
    ) -> Optional[Dict[str, Any]]:
        now = utc_now_iso()
        with self._lock:
            existing = self.get_monitor(monitor_id)
            if not existing:
                return None
            new_version = int(existing["contract_version"]) + 1
            sample_json = (
                json.dumps(sample)
                if sample is not None
                else (
                    json.dumps(existing["last_response_sample"])
                    if existing["last_response_sample"] is not None
                    else None
                )
            )
            self._conn.execute(
                """
                UPDATE monitors
                SET contract_schema_json = ?,
                    contract_version = ?,
                    contract_pinned_at = ?,
                    last_response_sample_json = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (
                    json.dumps(schema),
                    new_version,
                    now,
                    sample_json,
                    now,
                    monitor_id,
                ),
            )
            self._conn.commit()
        return self.get_monitor(monitor_id)

    def update_monitor_last_check(
        self,
        monitor_id: str,
        *,
        status: str,
        checked_at: str,
        latency_ms: float,
        ssl_days: Optional[int],
        response_sample: Any = None,
    ) -> None:
        with self._lock:
            sample_json = (
                json.dumps(response_sample) if response_sample is not None else None
            )
            if sample_json is not None:
                self._conn.execute(
                    """
                    UPDATE monitors
                    SET last_status = ?, last_checked_at = ?, last_latency_ms = ?,
                        last_ssl_days = ?, last_response_sample_json = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        status,
                        checked_at,
                        latency_ms,
                        ssl_days,
                        sample_json,
                        checked_at,
                        monitor_id,
                    ),
                )
            else:
                self._conn.execute(
                    """
                    UPDATE monitors
                    SET last_status = ?, last_checked_at = ?, last_latency_ms = ?,
                        last_ssl_days = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (status, checked_at, latency_ms, ssl_days, checked_at, monitor_id),
                )
            self._conn.commit()

    # ── Check Runs & Metrics ──────────────────────────────────────────────

    def record_check_run(
        self,
        *,
        monitor_id: str,
        checked_at: str,
        ok: bool,
        status_code: Optional[int],
        latency_ms: float,
        ssl_days_remaining: Optional[int],
        severity: str,
        diffs: List[Dict[str, Any]],
        error_message: Optional[str],
        response_sample: Any = None,
    ) -> Dict[str, Any]:
        run_id = f"chk_{uuid.uuid4().hex[:12]}"
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO check_runs (
                    id, monitor_id, checked_at, ok, status_code, latency_ms,
                    ssl_days_remaining, severity, diffs_json, error_message,
                    response_sample_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    monitor_id,
                    checked_at,
                    1 if ok else 0,
                    status_code,
                    round(latency_ms, 2),
                    ssl_days_remaining,
                    severity,
                    json.dumps(diffs),
                    error_message,
                    json.dumps(response_sample) if response_sample is not None else None,
                ),
            )
            # Prune old runs beyond 500 per monitor to keep SQLite compact
            self._conn.execute(
                """
                DELETE FROM check_runs
                WHERE monitor_id = ?
                  AND id NOT IN (
                      SELECT id FROM check_runs
                      WHERE monitor_id = ?
                      ORDER BY checked_at DESC
                      LIMIT 500
                  )
                """,
                (monitor_id, monitor_id),
            )
            self._conn.commit()
        return {
            "id": run_id,
            "monitor_id": monitor_id,
            "checked_at": checked_at,
            "ok": ok,
            "status_code": status_code,
            "latency_ms": round(latency_ms, 2),
            "ssl_days_remaining": ssl_days_remaining,
            "severity": severity,
            "diffs": diffs,
            "error_message": error_message,
        }

    def list_check_runs(self, monitor_id: str, limit: int = 30) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT id, monitor_id, checked_at, ok, status_code, latency_ms,
                       ssl_days_remaining, severity, diffs_json, error_message
                FROM check_runs
                WHERE monitor_id = ?
                ORDER BY checked_at DESC
                LIMIT ?
                """,
                (monitor_id, limit),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["ok"] = bool(d["ok"])
                d["diffs"] = json.loads(d.pop("diffs_json") or "[]")
                out.append(d)
            return out

    def get_monitor_metrics(self, monitor_id: str, window: int = 100) -> Dict[str, Any]:
        """Compute rolling uptime %, p50/p95 latency, and sparkline series."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT checked_at, ok, latency_ms, severity
                FROM check_runs
                WHERE monitor_id = ?
                ORDER BY checked_at DESC
                LIMIT ?
                """,
                (monitor_id, window),
            ).fetchall()

        if not rows:
            return {
                "total_checks": 0,
                "uptime_pct": 100.0,
                "p50_ms": None,
                "p95_ms": None,
                "sparkline": [],
            }

        total = len(rows)
        ok_count = sum(1 for r in rows if r["ok"])
        latencies = sorted(float(r["latency_ms"]) for r in rows)
        sparkline = [
            {
                "t": r["checked_at"],
                "ms": round(float(r["latency_ms"]), 1),
                "ok": bool(r["ok"]),
                "severity": r["severity"],
            }
            for r in reversed(rows[:30])
        ]
        return {
            "total_checks": total,
            "uptime_pct": round((ok_count / total) * 100.0, 2),
            "p50_ms": _percentile(latencies, 50),
            "p95_ms": _percentile(latencies, 95),
            "sparkline": sparkline,
        }

    # ── Incidents ─────────────────────────────────────────────────────────

    def _row_to_incident(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        d["diffs"] = json.loads(d.pop("diffs_json") or "[]")
        d["acknowledged"] = bool(d["acknowledged"])
        return d

    def get_open_incident(self, monitor_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            row = self._conn.execute(
                """
                SELECT * FROM incidents
                WHERE monitor_id = ? AND status = 'open'
                ORDER BY started_at DESC
                LIMIT 1
                """,
                (monitor_id,),
            ).fetchone()
            return self._row_to_incident(row) if row else None

    def open_or_update_incident(
        self,
        *,
        monitor_id: str,
        severity: str,
        title: str,
        summary: str,
        diffs: List[Dict[str, Any]],
        check_run_id: str,
    ) -> tuple[Dict[str, Any], bool]:
        """Create a new open incident or update the active one. Returns (incident, is_new)."""
        now = utc_now_iso()
        with self._lock:
            existing = self.get_open_incident(monitor_id)
            if existing:
                # Escalate severity if needed and refresh latest diffs
                new_sev = (
                    "CRITICAL"
                    if ("CRITICAL" in (existing["severity"], severity))
                    else severity
                )
                self._conn.execute(
                    """
                    UPDATE incidents
                    SET severity = ?, title = ?, summary = ?, diffs_json = ?, check_run_id = ?
                    WHERE id = ?
                    """,
                    (
                        new_sev,
                        title,
                        summary,
                        json.dumps(diffs),
                        check_run_id,
                        existing["id"],
                    ),
                )
                self._conn.commit()
                row = self._conn.execute(
                    "SELECT * FROM incidents WHERE id = ?", (existing["id"],)
                ).fetchone()
                return self._row_to_incident(row), False

            inc_id = f"inc_{uuid.uuid4().hex[:12]}"
            self._conn.execute(
                """
                INSERT INTO incidents (
                    id, monitor_id, started_at, status, severity,
                    title, summary, diffs_json, check_run_id
                ) VALUES (?, ?, ?, 'open', ?, ?, ?, ?, ?)
                """,
                (
                    inc_id,
                    monitor_id,
                    now,
                    severity,
                    title,
                    summary,
                    json.dumps(diffs),
                    check_run_id,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE id = ?", (inc_id,)
            ).fetchone()
            return self._row_to_incident(row), True

    def resolve_open_incidents(self, monitor_id: str) -> List[Dict[str, Any]]:
        now = utc_now_iso()
        resolved: List[Dict[str, Any]] = []
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM incidents WHERE monitor_id = ? AND status = 'open'",
                (monitor_id,),
            ).fetchall()
            if rows:
                self._conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'resolved', resolved_at = ?
                    WHERE monitor_id = ? AND status = 'open'
                    """,
                    (now, monitor_id),
                )
                self._conn.commit()
                for r in rows:
                    d = self._row_to_incident(r)
                    d["status"] = "resolved"
                    d["resolved_at"] = now
                    resolved.append(d)
        return resolved

    def list_incidents(
        self, *, monitor_id: Optional[str] = None, limit: int = 50
    ) -> List[Dict[str, Any]]:
        with self._lock:
            if monitor_id:
                rows = self._conn.execute(
                    """
                    SELECT i.*, m.name AS monitor_name, m.url AS monitor_url
                    FROM incidents i
                    JOIN monitors m ON m.id = i.monitor_id
                    WHERE i.monitor_id = ?
                    ORDER BY i.started_at DESC
                    LIMIT ?
                    """,
                    (monitor_id, limit),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT i.*, m.name AS monitor_name, m.url AS monitor_url
                    FROM incidents i
                    JOIN monitors m ON m.id = i.monitor_id
                    ORDER BY i.started_at DESC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
            return [self._row_to_incident(r) for r in rows]

    # ── Webhooks ──────────────────────────────────────────────────────────

    def create_webhook(self, data: Dict[str, Any]) -> Dict[str, Any]:
        wid = f"whk_{uuid.uuid4().hex[:12]}"
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO webhooks (
                    id, name, kind, url, secret_or_chat_id, enabled,
                    on_critical, on_warning, on_recovery, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    wid,
                    data["name"].strip(),
                    data.get("kind", "json").lower(),
                    data["url"].strip(),
                    data.get("secret_or_chat_id", ""),
                    1 if data.get("enabled", True) else 0,
                    1 if data.get("on_critical", True) else 0,
                    1 if data.get("on_warning", True) else 0,
                    1 if data.get("on_recovery", True) else 0,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM webhooks WHERE id = ?", (wid,)
            ).fetchone()
            return self._row_to_webhook(row)

    def _row_to_webhook(self, row: sqlite3.Row) -> Dict[str, Any]:
        d = dict(row)
        for k in ("enabled", "on_critical", "on_warning", "on_recovery"):
            d[k] = bool(d[k])
        return d

    def list_webhooks(self) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM webhooks ORDER BY created_at DESC"
            ).fetchall()
            return [self._row_to_webhook(r) for r in rows]

    def delete_webhook(self, webhook_id: str) -> bool:
        with self._lock:
            cur = self._conn.execute("DELETE FROM webhooks WHERE id = ?", (webhook_id,))
            self._conn.commit()
            return cur.rowcount > 0

    # ── License State ─────────────────────────────────────────────────────

    def get_license(self) -> Dict[str, Any]:
        with self._lock:
            row = self._conn.execute("SELECT * FROM license_state WHERE id = 1").fetchone()
            return dict(row) if row else {"plan": "free", "status": "active", "license_key": ""}

    def save_license(
        self,
        *,
        license_key: str,
        plan: str,
        status: str,
        customer_email: str = "",
        polar_instance_id: str = "",
        expires_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        now = utc_now_iso()
        with self._lock:
            self._conn.execute(
                """
                UPDATE license_state
                SET license_key = ?, plan = ?, status = ?, customer_email = ?,
                    polar_instance_id = ?, validated_at = ?, expires_at = ?
                WHERE id = 1
                """,
                (
                    license_key,
                    plan,
                    status,
                    customer_email,
                    polar_instance_id,
                    now,
                    expires_at,
                ),
            )
            self._conn.commit()
        return self.get_license()
