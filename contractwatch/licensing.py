"""Polar.sh License-Key validation and SaaS plan-tier gating."""

from __future__ import annotations

import json
import os
import re
import socket
import urllib.error
import urllib.request
from typing import Any, Dict, Tuple

from . import logger
from .config import Config
from .db import Database

PLAN_LIMITS: Dict[str, Dict[str, Any]] = {
    "free": {
        "label": "Free",
        "price_monthly": 0,
        "max_monitors": 3,
        "min_interval_sec": 300,
        "max_webhooks": 1,
        "public_status_page": True,
    },
    "pro": {
        "label": "Pro",
        "price_monthly": 15,
        "max_monitors": 25,
        "min_interval_sec": 60,
        "max_webhooks": 10,
        "public_status_page": True,
        "polar_checkout_url": os.environ.get(
            "POLAR_PRO_CHECKOUT_URL",
            "https://buy.polar.sh/polar_cl_AiY9aqiTin03wwhYmYoUBDxIciiEyPTJCJWnt3lsgMS",
        ),
    },
    "team": {
        "label": "Team",
        "price_monthly": 49,
        "max_monitors": 250,
        "min_interval_sec": 15,
        "max_webhooks": 100,
        "public_status_page": True,
        "polar_checkout_url": os.environ.get(
            "POLAR_TEAM_CHECKOUT_URL",
            "https://buy.polar.sh/polar_cl_2c4Lzsh4t6O6ekHxIsyqOm0zPdXvfk5v7eQer1MdOiO",
        ),
    },
}

_OFFLINE_KEY_RE = re.compile(r"^CW-(PRO|TEAM)-[A-Z0-9]{4}(?:-[A-Z0-9]{4}){1,3}$")


def get_plan_limits(plan: str) -> Dict[str, Any]:
    return PLAN_LIMITS.get(plan.lower(), PLAN_LIMITS["free"])


def check_monitor_quota(
    db: Database, *, interval_sec: int, is_create: bool = True
) -> Tuple[bool, str]:
    """Verify whether the current license tier allows creating/updating this monitor."""
    lic = db.get_license()
    plan = lic.get("plan", "free") if lic.get("status") == "active" else "free"
    limits = get_plan_limits(plan)

    if is_create:
        current_count = db.count_monitors()
        if current_count >= limits["max_monitors"]:
            return (
                False,
                f"Plan limit reached ({limits['label']} allows up to {limits['max_monitors']} monitors). "
                f"Upgrade to Pro ($15/mo) or Team ($49/mo) via Polar.sh license key.",
            )

    if interval_sec < limits["min_interval_sec"]:
        return (
            False,
            f"Check interval {interval_sec}s is below the {limits['label']} minimum of "
            f"{limits['min_interval_sec']}s. Upgrade your Polar.sh plan for faster intervals.",
        )

    return True, ""


def activate_license_key(
    db: Database, config: Config, license_key: str, *, customer_email: str = ""
) -> Tuple[bool, Dict[str, Any], str]:
    """Validate and activate a Polar.sh license key (live Polar API + self-hosted key format)."""
    key = (license_key or "").strip().upper()
    if not key:
        return False, db.get_license(), "License key cannot be empty."

    # 1. Live Polar.sh Customer Portal validation when POLAR_ORGANIZATION_ID is configured
    if config.polar_organization_id:
        ok, payload, err = _validate_with_polar_api(config, key)
        if not ok:
            return False, db.get_license(), err
        benefit_name = str(
            payload.get("benefit", {}).get("description", "")
            or payload.get("plan", "")
            or ""
        ).lower()
        plan = "team" if ("team" in benefit_name or key.startswith("CW-TEAM-")) else "pro"
        saved = db.save_license(
            license_key=key,
            plan=plan,
            status="active",
            customer_email=payload.get("customer", {}).get("email", customer_email),
            polar_instance_id=str(payload.get("id", "")),
            expires_at=payload.get("expires_at"),
        )
        logger.info("licensing", f"Activated Polar.sh license ({plan}) for {saved['customer_email'] or 'customer'}")
        return True, saved, f"Activated {PLAN_LIMITS[plan]['label']} plan via Polar.sh."

    # 2. Local / self-hosted license format validation (CW-PRO-XXXX-XXXX / CW-TEAM-XXXX-XXXX)
    m = _OFFLINE_KEY_RE.match(key)
    if not m:
        return (
            False,
            db.get_license(),
            "Invalid license key format. Expected a Polar.sh license key (e.g. CW-PRO-XXXX-XXXX or CW-TEAM-XXXX-XXXX).",
        )

    plan = m.group(1).lower()
    saved = db.save_license(
        license_key=key,
        plan=plan,
        status="active",
        customer_email=customer_email.strip(),
        polar_instance_id=f"local-{socket.gethostname()}",
        expires_at=None,
    )
    logger.info("licensing", f"Activated {plan.upper()} license key {key[:11]}***")
    return True, saved, f"Activated {PLAN_LIMITS[plan]['label']} plan successfully."


def deactivate_license(db: Database) -> Dict[str, Any]:
    return db.save_license(
        license_key="",
        plan="free",
        status="active",
        customer_email="",
        polar_instance_id="",
        expires_at=None,
    )


def _validate_with_polar_api(
    config: Config, license_key: str
) -> Tuple[bool, Dict[str, Any], str]:
    url = f"{config.polar_api_base}/v1/customer-portal/license-keys/validate"
    body = json.dumps(
        {
            "key": license_key,
            "organization_id": config.polar_organization_id,
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "ContractWatch/1.0",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            if data.get("status") not in ("granted", "active"):
                return False, data, f"Polar.sh license status is '{data.get('status')}'."
            return True, data, ""
    except urllib.error.HTTPError as exc:
        try:
            detail = json.loads(exc.read().decode("utf-8")).get("detail", str(exc))
        except Exception:
            detail = str(exc)
        return False, {}, f"Polar.sh rejected license key (HTTP {exc.code}): {detail}"
    except Exception as exc:
        return False, {}, f"Could not reach Polar.sh validation API: {exc}"
