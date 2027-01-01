"""Offline, provenance-preserving IOC validation and flow enrichment."""
from __future__ import annotations
import ipaddress, json, re
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

@dataclass(frozen=True)
class Indicator:
    indicator_type: str
    value: str
    source: str
    confidence: int
    first_seen: datetime
    expires_at: datetime
    reference: str = ""

def _timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise ValueError(f"{field} must be an ISO-8601 string")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"{field} must be a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None:
        raise ValueError(f"{field} must include a timezone")
    return parsed.astimezone(timezone.utc)

def normalize_indicator(indicator_type: str, value: str) -> str:
    raw = value.strip()
    if indicator_type in {"ipv4", "ipv6"}:
        parsed = ipaddress.ip_address(raw)
        if (indicator_type == "ipv4") != (parsed.version == 4):
            raise ValueError(f"{indicator_type} indicator has the wrong IP version")
        return str(parsed)
    if indicator_type == "domain":
        if "://" in raw or "/" in raw or ":" in raw:
            raise ValueError("domain indicator must be a hostname, not a URL")
        try:
            domain = raw.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as exc:
            raise ValueError("domain indicator is not valid IDNA") from exc
        if len(domain) > 253 or not domain:
            raise ValueError("domain indicator length is invalid")
        labels = domain.split(".")
        if any(not label or len(label) > 63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label) for label in labels):
            raise ValueError("domain indicator contains an invalid label")
        return domain
    if indicator_type == "sha256":
        digest = raw.lower()
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError("sha256 indicator must be exactly 64 hexadecimal characters")
        return digest
    raise ValueError("indicator type must be ipv4, ipv6, domain, or sha256")

def parse_indicator(record: Any) -> Indicator:
    if not isinstance(record, dict):
        raise ValueError("indicator record must be a JSON object")
    required = {"type", "value", "source", "confidence", "first_seen", "expires_at"}
    missing = required - record.keys()
    if missing:
        raise ValueError(f"indicator is missing fields: {', '.join(sorted(missing))}")
    source = record["source"]
    if not isinstance(source, str) or not source.strip() or len(source) > 256:
        raise ValueError("source must be a non-empty string of at most 256 characters")
    confidence = record["confidence"]
    if isinstance(confidence, bool) or not isinstance(confidence, int) or not 0 <= confidence <= 100:
        raise ValueError("confidence must be an integer from 0 to 100")
    first_seen = _timestamp(record["first_seen"], "first_seen")
    expires_at = _timestamp(record["expires_at"], "expires_at")
    if expires_at <= first_seen:
        raise ValueError("expires_at must be later than first_seen")
    reference = record.get("reference", "")
    if not isinstance(reference, str) or len(reference) > 2048:
        raise ValueError("reference must be a string of at most 2048 characters")
    if not isinstance(record["type"], str) or not isinstance(record["value"], str):
        raise ValueError("indicator type and value must be strings")
    return Indicator(
        indicator_type=record["type"],
        value=normalize_indicator(record["type"], record["value"]),
        source=source.strip(), confidence=confidence,
        first_seen=first_seen, expires_at=expires_at, reference=reference,
    )

def load_feed(path: Path) -> list[Indicator]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read IOC feed: {exc}") from exc
    if not isinstance(data, list):
        raise ValueError("IOC feed must be a JSON array")
    return [parse_indicator(record) for record in data]

def enrich_flow(flow: dict[str, Any], indicators: list[Indicator], as_of: datetime | None = None) -> list[dict[str, Any]]:
    """Return IP matches only; indicator source provenance remains unverified."""
    now = as_of or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError("as_of must include a timezone")
    now = now.astimezone(timezone.utc)
    ip_fields = {}
    for field in ("src_ip", "dst_ip"):
        value = flow.get(field)
        if isinstance(value, str):
            try:
                ip_fields[field] = str(ipaddress.ip_address(value))
            except ValueError:
                pass
    results = []
    for indicator in indicators:
        if indicator.indicator_type not in {"ipv4", "ipv6"}:
            continue
        if not (indicator.first_seen <= now < indicator.expires_at):
            continue
        for field, address in ip_fields.items():
            if address == indicator.value:
                results.append({
                    "indicator_type": indicator.indicator_type,
                    "indicator": indicator.value,
                    "matched_field": field,
                    "source": indicator.source,
                    "reference": indicator.reference,
                    "confidence": indicator.confidence,
                    "provenance_status": "unverified",
                    "expires_at": indicator.expires_at.isoformat(),
                })
    return results

def main() -> int:
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("feed", type=Path, help="Local JSON IOC feed")
    parser.add_argument("--flow", type=Path, help="Optional JSON flow or array of flows")
    parser.add_argument("--out", type=Path, default=Path("artifacts/ioc-enrichment.json"))
    args = parser.parse_args()
    indicators = load_feed(args.feed)
    if args.flow is None:
        print(f"Validated {len(indicators)} indicators. No external requests were made.")
        return 0
    data = json.loads(args.flow.read_text(encoding="utf-8"))
    flows = data if isinstance(data, list) else [data]
    output = [{"flow_id": flow.get("flow_id"), "matches": enrich_flow(flow, indicators)} for flow in flows]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(output, indent=2), encoding="utf-8")
    print(f"Enriched {len(flows)} local flows using {len(indicators)} local indicators.")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
