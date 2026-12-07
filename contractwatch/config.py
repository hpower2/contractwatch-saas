"""Environment-driven configuration for ContractWatch."""

from __future__ import annotations

import dataclasses
import os


@dataclasses.dataclass
class Config:
    host: str = "0.0.0.0"
    port: int = 8080
    db_path: str = "contractwatch.db"
    scheduler_enabled: bool = True
    scheduler_tick_seconds: float = 2.0
    max_workers: int = 8
    request_timeout_seconds: float = 15.0
    ssl_expiry_warning_days: int = 14
    allow_private_targets: bool = False  # Set true ONLY in controlled local tests
    polar_api_base: str = "https://api.polar.sh"
    polar_organization_id: str = ""
    public_base_url: str = "http://localhost:8080"
    admin_api_key: str = ""  # Optional bearer token for mutating API endpoints

    @classmethod
    def from_env(cls) -> "Config":
        return cls(
            host=os.environ.get("CW_HOST", "0.0.0.0"),
            port=int(os.environ.get("CW_PORT", "8080")),
            db_path=os.environ.get("CW_DB_PATH", "contractwatch.db"),
            scheduler_enabled=os.environ.get("CW_SCHEDULER_ENABLED", "true").lower()
            not in ("0", "false", "no"),
            scheduler_tick_seconds=float(
                os.environ.get("CW_SCHEDULER_TICK_SECONDS", "2.0")
            ),
            max_workers=int(os.environ.get("CW_MAX_WORKERS", "8")),
            request_timeout_seconds=float(
                os.environ.get("CW_REQUEST_TIMEOUT_SECONDS", "15.0")
            ),
            ssl_expiry_warning_days=int(
                os.environ.get("CW_SSL_EXPIRY_WARNING_DAYS", "14")
            ),
            allow_private_targets=os.environ.get(
                "CW_ALLOW_PRIVATE_TARGETS", "false"
            ).lower()
            in ("1", "true", "yes"),
            polar_api_base=os.environ.get(
                "POLAR_API_BASE", "https://api.polar.sh"
            ).rstrip("/"),
            polar_organization_id=os.environ.get("POLAR_ORGANIZATION_ID", ""),
            public_base_url=os.environ.get(
                "CW_PUBLIC_BASE_URL", "http://localhost:8080"
            ).rstrip("/"),
            admin_api_key=os.environ.get("CW_ADMIN_API_KEY", ""),
        )
