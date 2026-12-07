"""Webhook incident alert dispatcher (Slack, Discord, Telegram, Generic JSON)."""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from . import logger
from .config import Config
from .db import Database
from .security import SSRFError, validate_url


def format_diff_lines(diffs: List[Dict[str, Any]], max_items: int = 8) -> List[str]:
    lines: List[str] = []
    for d in diffs[:max_items]:
        sev = d.get("severity", "INFO")
        msg = d.get("message") or f"{d.get('path', '$')}: {d.get('expected')} -> {d.get('actual')}"
        lines.append(f"[{sev}] {msg}")
    if len(diffs) > max_items:
        lines.append(f"...and {len(diffs) - max_items} more change(s)")
    return lines


def build_payload(
    kind: str,
    *,
    event: str,  # "incident.opened" | "incident.escalated" | "incident.resolved"
    monitor: Dict[str, Any],
    incident: Dict[str, Any],
    diffs: List[Dict[str, Any]],
    public_base_url: str,
    chat_id: str = "",
) -> Dict[str, Any]:
    """Build a provider-specific webhook payload with exact JSONPath diffs."""
    severity = incident.get("severity", "CRITICAL")
    is_resolved = event == "incident.resolved"
    emoji = "✅" if is_resolved else ("🚨" if severity == "CRITICAL" else "⚠️")
    headline = (
        f"{emoji} [RESOLVED] {monitor['name']}"
        if is_resolved
        else f"{emoji} [{severity}] ContractWatch: {monitor['name']}"
    )
    diff_lines = format_diff_lines(diffs)
    diff_block = "\n".join(diff_lines) if diff_lines else "All contract checks passing."
    remediation = (
        diffs[0].get("remediation", "")
        if (diffs and not is_resolved)
        else "Endpoint contract and SLA are healthy again."
    )
    console_url = f"{public_base_url}/"

    if kind == "slack":
        return {
            "text": f"{headline} — {incident.get('title', '')}",
            "blocks": [
                {
                    "type": "header",
                    "text": {"type": "plain_text", "text": headline[:150]},
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Endpoint:*\n`{monitor['method']} {monitor['url']}`"},
                        {"type": "mrkdwn", "text": f"*Contract:*\nv{monitor.get('contract_version', 0)}"},
                    ],
                },
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"*Contract Diff:*\n```{diff_block}```\n*Remediation:* {remediation}",
                    },
                },
                {
                    "type": "context",
                    "elements": [
                        {"type": "mrkdwn", "text": f"Inspect & Replay: {console_url}"}
                    ],
                },
            ],
        }

    if kind == "discord":
        color = 0x22C55E if is_resolved else (0xEF4444 if severity == "CRITICAL" else 0xF59E0B)
        return {
            "username": "ContractWatch",
            "embeds": [
                {
                    "title": headline,
                    "description": f"**{monitor['method']}** `{monitor['url']}`\n```\n{diff_block}\n```",
                    "color": color,
                    "fields": [
                        {"name": "Contract Version", "value": f"v{monitor.get('contract_version', 0)}", "inline": True},
                        {"name": "Incident ID", "value": incident.get("id", "n/a"), "inline": True},
                        {"name": "Remediation", "value": remediation[:1024] or "N/A", "inline": False},
                    ],
                    "url": console_url,
                }
            ],
        }

    if kind == "telegram":
        text = (
            f"*{headline}*\n"
            f"`{monitor['method']} {monitor['url']}`\n\n"
            f"```\n{diff_block}\n```\n"
            f"{remediation}\n"
            f"{console_url}"
        )
        payload: Dict[str, Any] = {
            "text": text,
            "parse_mode": "Markdown",
            "disable_web_page_preview": True,
        }
        if chat_id:
            payload["chat_id"] = chat_id
        return payload

    # Generic JSON webhook
    return {
        "event": event,
        "severity": "OK" if is_resolved else severity,
        "monitor": {
            "id": monitor["id"],
            "name": monitor["name"],
            "method": monitor["method"],
            "url": monitor["url"],
            "contract_version": monitor.get("contract_version", 0),
        },
        "incident": {
            "id": incident.get("id"),
            "title": incident.get("title"),
            "summary": incident.get("summary"),
            "status": incident.get("status"),
            "started_at": incident.get("started_at"),
            "resolved_at": incident.get("resolved_at"),
        },
        "diffs": diffs,
        "remediation": remediation,
        "console_url": console_url,
    }


class AlertDispatcher:
    """Delivers incident & recovery notifications to configured webhooks."""

    def __init__(self, db: Database, config: Config) -> None:
        self.db = db
        self.config = config

    def dispatch(
        self,
        *,
        event: str,
        monitor: Dict[str, Any],
        incident: Dict[str, Any],
        diffs: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        webhooks = self.db.list_webhooks()
        results: List[Dict[str, Any]] = []
        severity = incident.get("severity", "CRITICAL")

        for wh in webhooks:
            if not wh.get("enabled"):
                continue
            if event == "incident.resolved" and not wh.get("on_recovery"):
                continue
            if event != "incident.resolved":
                if severity == "CRITICAL" and not wh.get("on_critical"):
                    continue
                if severity == "WARNING" and not wh.get("on_warning"):
                    continue

            result = self._send_one(
                wh, event=event, monitor=monitor, incident=incident, diffs=diffs
            )
            results.append(result)
        return results

    def send_test(self, webhook: Dict[str, Any]) -> Dict[str, Any]:
        sample_monitor = {
            "id": "mon_test",
            "name": "Payments API (Test Alert)",
            "method": "GET",
            "url": "https://api.example.com/v1/prices",
            "contract_version": 1,
        }
        sample_incident = {
            "id": "inc_test",
            "severity": "CRITICAL",
            "title": "Test breaking-change alert",
            "summary": "$.data.price: number -> string",
            "status": "open",
        }
        sample_diffs = [
            {
                "severity": "CRITICAL",
                "code": "TYPE_CHANGED",
                "path": "$.data.price",
                "expected": "number",
                "actual": "string",
                "message": "$.data.price: number -> string",
                "remediation": "Verify upstream serializer or click 'Accept New Contract'.",
            }
        ]
        return self._send_one(
            webhook,
            event="incident.opened",
            monitor=sample_monitor,
            incident=sample_incident,
            diffs=sample_diffs,
        )

    def _send_one(
        self,
        wh: Dict[str, Any],
        *,
        event: str,
        monitor: Dict[str, Any],
        incident: Dict[str, Any],
        diffs: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        url = wh["url"]
        kind = wh.get("kind", "json")
        try:
            validate_url(url, allow_private=self.config.allow_private_targets)
        except SSRFError as exc:
            logger.warn("alerts", f"Blocked webhook '{wh['name']}': {exc}")
            return {"webhook_id": wh["id"], "ok": False, "error": str(exc)}

        payload = build_payload(
            kind,
            event=event,
            monitor=monitor,
            incident=incident,
            diffs=diffs,
            public_base_url=self.config.public_base_url,
            chat_id=wh.get("secret_or_chat_id", "") if kind == "telegram" else "",
        )
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "ContractWatch-Alerts/1.0",
            "X-ContractWatch-Event": event,
        }
        if kind == "json" and wh.get("secret_or_chat_id"):
            sig = hmac.new(
                wh["secret_or_chat_id"].encode("utf-8"),
                body_bytes,
                hashlib.sha256,
            ).hexdigest()
            headers["X-ContractWatch-Signature"] = f"sha256={sig}"

        req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=8.0) as resp:
                code = resp.getcode()
                logger.info(
                    "alerts",
                    f"Delivered {event} to webhook '{wh['name']}' ({kind}) -> HTTP {code}",
                )
                return {"webhook_id": wh["id"], "ok": 200 <= code < 300, "status_code": code}
        except urllib.error.HTTPError as exc:
            logger.warn(
                "alerts",
                f"Webhook '{wh['name']}' returned HTTP {exc.code}: {exc.reason}",
            )
            return {"webhook_id": wh["id"], "ok": False, "status_code": exc.code, "error": str(exc)}
        except Exception as exc:
            logger.warn("alerts", f"Webhook '{wh['name']}' delivery error: {exc}")
            return {"webhook_id": wh["id"], "ok": False, "error": str(exc)}
