"""Deterministic policy gate for the isolated AegisRadar research range."""
from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class Policy:
    allowed_hosts: tuple[str, ...] = ("juice-shop", "127.0.0.1", "localhost")
    allowed_ports: tuple[int, ...] = (3000, 8080)
    max_actions_per_run: int = 20
    max_requests_per_minute: int = 30


ALLOWED_ACTIONS = frozenset({
    "health_check",
    "read_only_probe",
    "record_observation",
})


def _parse_target(target: str) -> tuple[str | None, int | None, bool]:
    """Return host, optional port, and whether the URL scheme is allowed."""
    raw = target.strip()
    if not raw:
        return None, None, False
    candidate = raw if "://" in raw else f"//{raw}"
    try:
        parsed = urlsplit(candidate)
        if parsed.scheme and parsed.scheme.lower() not in {"http", "https"}:
            return None, None, False
        if parsed.username is not None or parsed.password is not None:
            return None, None, False
        host = parsed.hostname.lower().rstrip(".") if parsed.hostname else None
        port = parsed.port
    except ValueError:
        return None, None, False
    return host, port, True


def authorize_target(target: str, policy: Policy = Policy()) -> bool:
    host, port, valid_scheme = _parse_target(target)
    if not valid_scheme or host not in policy.allowed_hosts:
        return False
    return port is None or port in policy.allowed_ports


def authorize_action(
    target: str,
    action: str,
    count: int,
    policy: Policy = Policy(),
    requests_last_minute: int = 0,
) -> tuple[bool, str]:
    if not authorize_target(target, policy):
        return False, "target_not_allowlisted"
    if action not in ALLOWED_ACTIONS:
        return False, "action_not_permitted"
    if count < 0 or requests_last_minute < 0:
        return False, "invalid_budget_state"
    if count >= policy.max_actions_per_run:
        return False, "run_budget_exceeded"
    if requests_last_minute >= policy.max_requests_per_minute:
        return False, "request_rate_budget_exceeded"
    return True, "allowed"
