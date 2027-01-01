"""Replay JSONL proxy events into a localhost AegisRadar API.

This tool is intentionally loopback-only: it cannot send fixture evidence to a
remote host. Fixtures are synthetic and must not be described as real traffic.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REQUIRED_FIELDS = {
    "trace_id", "time", "client_ip", "method", "path", "status",
    "bytes_sent", "request_time_seconds",
}


def validate_event(event: Any, line_number: int) -> dict[str, Any]:
    if not isinstance(event, dict):
        raise ValueError(f"line {line_number}: event must be a JSON object")
    missing = REQUIRED_FIELDS - event.keys()
    if missing:
        raise ValueError(f"line {line_number}: missing fields: {', '.join(sorted(missing))}")
    if not isinstance(event["trace_id"], str) or len(event["trace_id"]) != 32:
        raise ValueError(f"line {line_number}: trace_id must be 32 characters")
    if any(ch not in "0123456789abcdef" for ch in event["trace_id"]):
        raise ValueError(f"line {line_number}: trace_id must be lowercase hexadecimal")
    if event["method"] not in {"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"}:
        raise ValueError(f"line {line_number}: unsupported HTTP method")
    if not isinstance(event["path"], str) or not event["path"].startswith("/"):
        raise ValueError(f"line {line_number}: path must begin with '/'")
    if not isinstance(event["status"], int) or not 100 <= event["status"] <= 599:
        raise ValueError(f"line {line_number}: status must be an HTTP status integer")
    if not isinstance(event["bytes_sent"], int) or event["bytes_sent"] < 0:
        raise ValueError(f"line {line_number}: bytes_sent must be a non-negative integer")
    if not isinstance(event["request_time_seconds"], (float, int)) or event["request_time_seconds"] < 0:
        raise ValueError(f"line {line_number}: request_time_seconds must be non-negative")
    if not isinstance(event["time"], str) or not isinstance(event["client_ip"], str):
        raise ValueError(f"line {line_number}: time and client_ip must be strings")
    try:
        ipaddress.ip_address(event["client_ip"])
    except ValueError as exc:
        raise ValueError(f"line {line_number}: invalid client_ip") from exc
    return event


def validate_base_url(value: str) -> str:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme != "http" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("API URL must be an http:// loopback URL without credentials")
    host = parsed.hostname.lower()
    try:
        is_loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loopback = host == "localhost"
    if not is_loopback:
        raise ValueError("remote API targets are blocked; use localhost or 127.0.0.1")
    if parsed.query or parsed.fragment:
        raise ValueError("API base URL must not contain a query or fragment")
    return value.rstrip("/")


def load_events(path: Path) -> list[dict[str, Any]]:
    events = []
    for line_number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not raw.strip() or raw.lstrip().startswith("#"):
            continue
        try:
            event = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise ValueError(f"line {line_number}: invalid JSON: {exc.msg}") from exc
        events.append(validate_event(event, line_number))
    return events


def send_event(base_url: str, token: str, event: dict[str, Any]) -> dict[str, Any]:
    request = urllib.request.Request(
        f"{base_url}/api/v1/proxy-events",
        data=json.dumps(event, separators=(",", ":")).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-Aegis-API-Key": token},
        method="POST",
    )
    with urllib.request.urlopen(request, timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path, help="Synthetic JSONL fixture file")
    parser.add_argument("--api-url", default=os.getenv("AEGIS_API_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--dry-run", action="store_true", help="Validate without sending")
    args = parser.parse_args()
    try:
        base_url = validate_base_url(args.api_url)
        events = load_events(args.fixture)
        if not events:
            raise ValueError("fixture contains no events")
        if args.dry_run:
            print(f"Validated {len(events)} synthetic events; no network requests made.")
            return 0
        token = os.getenv("AEGIS_API_TOKEN", "")
        if len(token) < 32:
            raise ValueError("Set AEGIS_API_TOKEN to the local API token (at least 32 characters)")
        for event in events:
            result = send_event(base_url, token, event)
            state = "duplicate" if result.get("duplicate") else "inserted"
            print(f"{event['trace_id']}: {state}")
        print(f"Replayed {len(events)} synthetic events to {base_url}")
        return 0
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f"Replay failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
