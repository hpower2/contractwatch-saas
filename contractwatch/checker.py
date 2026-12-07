"""HTTP probe engine, TLS expiry inspector, contract checker, and baseline manager."""

from __future__ import annotations

import datetime
import email.utils
import http.client
import json
import ssl
import time
from typing import Any, Dict, List, Optional, Tuple

from . import logger
from .alerts import AlertDispatcher
from .config import Config
from .db import Database, utc_now_iso
from .schema_engine import SchemaDiff, diff_against_contract, infer_schema
from .security import SSRFError, validate_url


def _parse_cert_days_remaining(cert: Optional[Dict[str, Any]]) -> Optional[int]:
    if not cert or "notAfter" not in cert:
        return None
    not_after = cert["notAfter"]
    try:
        # Format from Python ssl.getpeercert(): 'Jun 15 12:00:00 2027 GMT'
        dt = datetime.datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc
        )
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(not_after)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
        except Exception:
            return None
    delta = dt - datetime.datetime.now(datetime.timezone.utc)
    return int(delta.total_seconds() // 86400)


def _execute_http_request(
    *,
    url: str,
    method: str,
    headers: Dict[str, str],
    body: str,
    timeout: float,
    allow_private: bool,
) -> Tuple[int, bytes, float, Optional[int]]:
    """Perform an SSRF-validated HTTP(S) request and return (status, body, latency_ms, ssl_days)."""
    parsed, _ips = validate_url(url, allow_private=allow_private, resolve_dns=True)

    host = parsed.hostname or ""
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    req_headers = {
        "User-Agent": "ContractWatch-Monitor/1.0",
        "Accept": "application/json",
    }
    for k, v in (headers or {}).items():
        if k.strip():
            req_headers[k.strip()] = str(v)

    body_bytes: Optional[bytes] = None
    if method.upper() in ("POST", "PUT", "PATCH") and body:
        body_bytes = body.encode("utf-8")
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json"

    ssl_days: Optional[int] = None
    conn: http.client.HTTPConnection
    if parsed.scheme == "https":
        ctx = ssl.create_default_context()
        conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(host, port=port, timeout=timeout)

    t0 = time.perf_counter()
    try:
        conn.request(method.upper(), path, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        raw = resp.read(2 * 1024 * 1024)  # Cap at 2 MiB
        latency_ms = (time.perf_counter() - t0) * 1000.0
        if parsed.scheme == "https" and conn.sock is not None:
            try:
                cert = conn.sock.getpeercert()
                ssl_days = _parse_cert_days_remaining(cert)
            except Exception:
                ssl_days = None
        return resp.status, raw, latency_ms, ssl_days
    finally:
        try:
            conn.close()
        except Exception:
            pass


def run_check(
    db: Database,
    config: Config,
    monitor: Dict[str, Any],
    *,
    dispatcher: Optional[AlertDispatcher] = None,
) -> Dict[str, Any]:
    """Execute one live contract check, update SQLite state, and fire alerts on transitions."""
    monitor_id = monitor["id"]
    checked_at = utc_now_iso()
    diffs: List[SchemaDiff] = []
    status_code: Optional[int] = None
    latency_ms = 0.0
    ssl_days: Optional[int] = None
    error_message: Optional[str] = None
    parsed_json: Any = None
    auto_pinned = False

    try:
        status_code, raw_body, latency_ms, ssl_days = _execute_http_request(
            url=monitor["url"],
            method=monitor["method"],
            headers=monitor.get("headers") or {},
            body=monitor.get("body") or "",
            timeout=config.request_timeout_seconds,
            allow_private=config.allow_private_targets,
        )
    except SSRFError as exc:
        error_message = str(exc)
        diffs.append(
            SchemaDiff(
                severity="CRITICAL",
                code="SSRF_BLOCKED",
                path="$",
                expected="public HTTP(S) endpoint",
                actual="blocked",
                message=f"$: {exc}",
                remediation="Use a publicly routable HTTP(S) URL.",
            )
        )
    except Exception as exc:
        error_message = str(exc)
        diffs.append(
            SchemaDiff(
                severity="CRITICAL",
                code="REQUEST_ERROR",
                path="$",
                expected=f"HTTP {monitor['expected_status']}",
                actual="network_error",
                message=f"$: request failed ({exc})",
                remediation="Verify upstream availability, DNS, TLS certificate, and firewall rules.",
            )
        )

    # Evaluate HTTP status, SSL expiry, Latency SLA, and JSON Schema Contract
    if status_code is not None:
        expected_status = int(monitor["expected_status"])
        if status_code >= 500:
            diffs.append(
                SchemaDiff(
                    severity="CRITICAL",
                    code="HTTP_5XX",
                    path="$status",
                    expected=f"HTTP {expected_status}",
                    actual=f"HTTP {status_code}",
                    message=f"$status: expected HTTP {expected_status}, got HTTP {status_code}",
                    remediation=f"Upstream returned server error HTTP {status_code}. Inspect server logs.",
                )
            )
        elif status_code != expected_status:
            diffs.append(
                SchemaDiff(
                    severity="CRITICAL",
                    code="STATUS_MISMATCH",
                    path="$status",
                    expected=f"HTTP {expected_status}",
                    actual=f"HTTP {status_code}",
                    message=f"$status: expected HTTP {expected_status}, got HTTP {status_code}",
                    remediation=f"HTTP status flipped from {expected_status} to {status_code}.",
                )
            )

        # Latency SLA breach -> WARNING
        sla_ms = int(monitor["sla_ms"])
        if latency_ms > sla_ms:
            diffs.append(
                SchemaDiff(
                    severity="WARNING",
                    code="LATENCY_SLA_BREACH",
                    path="$latency",
                    expected=f"<= {sla_ms} ms",
                    actual=f"{round(latency_ms, 1)} ms",
                    message=f"$latency: {round(latency_ms, 1)}ms exceeded SLA ({sla_ms}ms)",
                    remediation=f"Response time exceeded {sla_ms}ms SLA. Check upstream database/cache latency.",
                )
            )

        # TLS certificate expiry warning (< 14 days)
        if ssl_days is not None and ssl_days < config.ssl_expiry_warning_days:
            diffs.append(
                SchemaDiff(
                    severity="WARNING",
                    code="TLS_EXPIRING_SOON",
                    path="$tls",
                    expected=f">= {config.ssl_expiry_warning_days} days",
                    actual=f"{ssl_days} days",
                    message=f"$tls: TLS certificate expires in {ssl_days} day(s)",
                    remediation="Renew the TLS certificate before it expires to prevent client outages.",
                )
            )

        # JSON body parsing & contract verification
        try:
            parsed_json = json.loads(raw_body.decode("utf-8"))
        except Exception as exc:
            diffs.append(
                SchemaDiff(
                    severity="CRITICAL",
                    code="JSON_PARSE_ERROR",
                    path="$",
                    expected="valid JSON",
                    actual="invalid JSON",
                    message=f"$: JSON parse failure ({exc})",
                    remediation="Endpoint returned non-JSON payload (e.g. HTML error page or truncated body).",
                )
            )

        if parsed_json is not None and status_code == expected_status:
            contract = monitor.get("contract_schema")
            if contract is None:
                inferred = infer_schema(parsed_json)
                monitor = db.pin_contract(monitor_id, inferred, sample=parsed_json) or monitor
                auto_pinned = True
                logger.info(
                    "checker",
                    f"Auto-pinned JSON Schema Contract v{monitor['contract_version']} for '{monitor['name']}'",
                )
            else:
                schema_diffs = diff_against_contract(contract, parsed_json)
                diffs.extend(schema_diffs)

    # Compute severity & ok flag
    has_critical = any(d.severity == "CRITICAL" for d in diffs)
    has_warning = any(d.severity == "WARNING" for d in diffs)
    if has_critical:
        severity = "CRITICAL"
        ok = False
    elif has_warning:
        severity = "WARNING"
        ok = True
    else:
        severity = "OK"
        ok = True

    diff_dicts = [d.to_dict() for d in diffs]
    run = db.record_check_run(
        monitor_id=monitor_id,
        checked_at=checked_at,
        ok=ok,
        status_code=status_code,
        latency_ms=latency_ms,
        ssl_days_remaining=ssl_days,
        severity=severity,
        diffs=diff_dicts,
        error_message=error_message,
        response_sample=parsed_json,
    )

    db.update_monitor_last_check(
        monitor_id,
        status=severity,
        checked_at=checked_at,
        latency_ms=round(latency_ms, 2),
        ssl_days=ssl_days,
        response_sample=parsed_json,
    )

    # Incident lifecycle + webhook alerts
    incident: Optional[Dict[str, Any]] = None
    alert_results: List[Dict[str, Any]] = []
    if severity in ("CRITICAL", "WARNING"):
        top_msg = diff_dicts[0]["message"] if diff_dicts else (error_message or "Contract regression detected")
        title = f"{severity}: {top_msg}"
        summary = "; ".join(d["message"] for d in diff_dicts[:4])
        incident, is_new = db.open_or_update_incident(
            monitor_id=monitor_id,
            severity=severity,
            title=title,
            summary=summary,
            diffs=diff_dicts,
            check_run_id=run["id"],
        )
        if dispatcher is not None and is_new:
            alert_results = dispatcher.dispatch(
                event="incident.opened",
                monitor=monitor,
                incident=incident,
                diffs=diff_dicts,
            )
    else:
        resolved = db.resolve_open_incidents(monitor_id)
        if dispatcher is not None and resolved:
            for res_inc in resolved:
                alert_results.extend(
                    dispatcher.dispatch(
                        event="incident.resolved",
                        monitor=monitor,
                        incident=res_inc,
                        diffs=[],
                    )
                )

    logger.info(
        "checker",
        f"Checked '{monitor['name']}' -> {severity} (HTTP {status_code}, {round(latency_ms, 1)}ms, diffs={len(diff_dicts)})",
    )

    return {
        "check_run": run,
        "auto_pinned": auto_pinned,
        "contract_version": monitor.get("contract_version", 0),
        "incident": incident,
        "alerts_dispatched": alert_results,
    }


def accept_new_baseline(
    db: Database,
    config: Config,
    monitor_id: str,
    *,
    dispatcher: Optional[AlertDispatcher] = None,
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Pin the latest observed JSON payload as the new ContractWatch baseline."""
    monitor = db.get_monitor(monitor_id)
    if not monitor:
        return None, "Monitor not found."

    sample = monitor.get("last_response_sample")
    if sample is None:
        # Run a live probe first to capture a sample
        res = run_check(db, config, monitor, dispatcher=None)
        monitor = db.get_monitor(monitor_id)
        if not monitor or monitor.get("last_response_sample") is None:
            return None, f"Could not capture valid JSON sample: {res['check_run'].get('error_message') or 'non-JSON response'}"
        sample = monitor["last_response_sample"]

    new_schema = infer_schema(sample)
    updated = db.pin_contract(monitor_id, new_schema, sample=sample)
    if not updated:
        return None, "Failed to pin new contract."

    # Re-evaluate status to OK and resolve open schema incidents
    resolved = db.resolve_open_incidents(monitor_id)
    db.update_monitor_last_check(
        monitor_id,
        status="OK",
        checked_at=utc_now_iso(),
        latency_ms=float(updated.get("last_latency_ms") or 0.0),
        ssl_days=updated.get("last_ssl_days"),
    )
    if dispatcher is not None and resolved:
        for res_inc in resolved:
            dispatcher.dispatch(
                event="incident.resolved",
                monitor=updated,
                incident=res_inc,
                diffs=[],
            )

    logger.info(
        "checker",
        f"Accepted new contract baseline v{updated['contract_version']} for '{updated['name']}'",
    )
    return db.get_monitor(monitor_id), ""
