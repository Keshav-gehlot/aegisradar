"""Upload offline extracted flow JSON to the localhost AegisRadar API only."""
from __future__ import annotations
import argparse, ipaddress, json, os, sys, urllib.error, urllib.parse, urllib.request
from pathlib import Path

def validate_api_url(value: str) -> str:
    parsed = urllib.parse.urlparse(value)
    if parsed.scheme != "http" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("API URL must be an http:// loopback URL without credentials")
    try:
        loopback = ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError:
        loopback = parsed.hostname.lower() == "localhost"
    if not loopback or parsed.query or parsed.fragment:
        raise ValueError("remote API targets are blocked; use localhost or 127.0.0.1")
    return value.rstrip("/")

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("flows", type=Path, help="JSON array emitted by the offline flow extractor")
    parser.add_argument("--api-url", default=os.getenv("AEGIS_API_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    try:
        base_url = validate_api_url(args.api_url)
        flows = json.loads(args.flows.read_text(encoding="utf-8"))
        if not isinstance(flows, list) or not flows:
            raise ValueError("flow file must contain a non-empty JSON array")
        if args.dry_run:
            print(f"Validated {len(flows)} flow records; no requests sent.")
            return 0
        token = os.getenv("AEGIS_API_TOKEN", "")
        if len(token) < 32:
            raise ValueError("Set AEGIS_API_TOKEN to the local API token (at least 32 characters)")
        for flow in flows:
            request = urllib.request.Request(
                f"{base_url}/api/v1/flows",
                data=json.dumps(flow, separators=(",", ":")).encode("utf-8"),
                headers={"Content-Type": "application/json", "X-Aegis-API-Key": token},
                method="POST",
            )
            with urllib.request.urlopen(request, timeout=10) as response:
                result = json.loads(response.read().decode("utf-8"))
            print(f"{result['flow_id']}: {'duplicate' if result['duplicate'] else 'inserted'}")
        print(f"Uploaded {len(flows)} flows to {base_url}")
        return 0
    except (OSError, ValueError, urllib.error.URLError) as exc:
        print(f"Flow upload failed: {exc}", file=sys.stderr)
        return 1

if __name__ == "__main__":
    raise SystemExit(main())
