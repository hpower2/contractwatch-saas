"""SSRF-safe URL validator and sensitive header utilities."""

from __future__ import annotations

import ipaddress
import socket
import urllib.parse
from typing import Dict, List, Tuple


class SSRFError(ValueError):
    """Raised when a URL fails SSRF validation."""


_BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "instance-data",
}

_SENSITIVE_HEADER_SUBSTRINGS = (
    "authorization",
    "api-key",
    "apikey",
    "token",
    "secret",
    "cookie",
    "password",
    "x-auth",
)


def _is_forbidden_ip(ip_str: str) -> bool:
    """Return True if the IP address is non-public (private, loopback, link-local, etc.)."""
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped

    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    )


def validate_url(
    url: str,
    *,
    allow_private: bool = False,
    resolve_dns: bool = True,
) -> Tuple[urllib.parse.ParseResult, List[str]]:
    """Validate an outbound HTTP(S) URL against SSRF attacks.

    Returns (parsed_url, resolved_ips).
    Raises SSRFError if the scheme, host, port, or resolved IP is unsafe.
    """
    if not isinstance(url, str) or not url.strip():
        raise SSRFError("URL must be a non-empty string.")

    url = url.strip()
    if len(url) > 2048:
        raise SSRFError("URL exceeds maximum length of 2048 characters.")

    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise SSRFError(
            f"Unsupported URL scheme '{parsed.scheme}'. Only http and https are allowed."
        )

    if parsed.username or parsed.password:
        raise SSRFError("Embedded credentials in URLs are not allowed.")

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise SSRFError("URL must include a valid hostname.")

    if not allow_private:
        if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".local") or hostname.endswith(".internal"):
            raise SSRFError(f"Blocked internal/metadata hostname: '{hostname}'.")

    # Validate explicit port if provided
    try:
        port = parsed.port
    except ValueError as exc:
        raise SSRFError(f"Invalid port in URL: {exc}") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SSRFError(f"Port out of valid range: {port}")

    # Direct IP literal check
    resolved_ips: List[str] = []
    ip_obj = None
    try:
        ip_obj = ipaddress.ip_address(hostname)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        ip_str = str(ip_obj)
        if not allow_private and _is_forbidden_ip(ip_str):
            raise SSRFError(
                f"Blocked non-public IP address '{ip_str}' (SSRF protection)."
            )
        resolved_ips.append(ip_str)
        return parsed, resolved_ips

    if not resolve_dns:
        return parsed, resolved_ips

    target_port = port or (443 if parsed.scheme == "https" else 80)
    try:
        addr_infos = socket.getaddrinfo(
            hostname, target_port, type=socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise SSRFError(f"DNS resolution failed for '{hostname}': {exc}") from exc

    seen = set()
    for info in addr_infos:
        ip_str = info[4][0]
        if ip_str in seen:
            continue
        seen.add(ip_str)
        if not allow_private and _is_forbidden_ip(ip_str):
            raise SSRFError(
                f"Hostname '{hostname}' resolved to blocked non-public IP '{ip_str}' (SSRF protection)."
            )
        resolved_ips.append(ip_str)

    if not resolved_ips:
        raise SSRFError(f"No valid IP addresses resolved for '{hostname}'.")

    return parsed, resolved_ips


def redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
    """Return a copy of headers with sensitive values masked for safe UI/API display."""
    redacted: Dict[str, str] = {}
    for k, v in (headers or {}).items():
        lk = k.lower()
        if any(sub in lk for sub in _SENSITIVE_HEADER_SUBSTRINGS):
            redacted[k] = "••••••••" if v else ""
        else:
            redacted[k] = v
    return redacted
