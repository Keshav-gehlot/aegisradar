"""Offline PCAP/PCAPNG to bidirectional IP flow feature extraction."""
from __future__ import annotations

import argparse
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader


@dataclass
class Flow:
    flow_id: str
    protocol: int
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    start_time: float
    last_seen: float
    packets: int = 0
    total_bytes: int = 0

    def add(self, timestamp: float, packet_bytes: int) -> None:
        self.packets += 1
        self.total_bytes += packet_bytes
        self.last_seen = max(self.last_seen, timestamp)

    def as_dict(self) -> dict[str, Any]:
        duration_seconds = max(0.0, self.last_seen - self.start_time)
        return {
            "flow_id": self.flow_id,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "protocol": self.protocol,
            "start_time": datetime.fromtimestamp(
                self.start_time, tz=timezone.utc
            ).isoformat(),
            "end_time": datetime.fromtimestamp(
                self.last_seen, tz=timezone.utc
            ).isoformat(),
            "duration_ms": duration_seconds * 1000.0,
            "packets": self.packets,
            "bytes": self.total_bytes,
            "mean_packet_size": self.total_bytes / self.packets if self.packets else 0.0,
            "bytes_per_second": self.total_bytes / duration_seconds if duration_seconds else 0.0,
        }


def _packet_fields(packet: Any) -> tuple[str, int, str, int, int, int] | None:
    if IP in packet:
        network = packet[IP]
        src_ip, dst_ip, protocol, packet_bytes = (
            network.src, network.dst, int(network.proto), len(network)
        )
    elif IPv6 in packet:
        network = packet[IPv6]
        src_ip, dst_ip, protocol, packet_bytes = (
            network.src, network.dst, int(network.nh), len(network)
        )
    else:
        return None

    src_port = int(packet[TCP].sport) if TCP in packet else (
        int(packet[UDP].sport) if UDP in packet else 0
    )
    dst_port = int(packet[TCP].dport) if TCP in packet else (
        int(packet[UDP].dport) if UDP in packet else 0
    )
    return src_ip, src_port, dst_ip, dst_port, protocol, packet_bytes


def _base_key(fields: tuple[str, int, str, int, int, int]) -> tuple[Any, ...]:
    src_ip, src_port, dst_ip, dst_port, protocol, _ = fields
    endpoints = tuple(sorted(((src_ip, src_port), (dst_ip, dst_port))))
    return protocol, endpoints


def _new_flow(
    fields: tuple[str, int, str, int, int, int],
    timestamp: float,
    key: tuple[Any, ...],
) -> Flow:
    src_ip, src_port, dst_ip, dst_port, protocol, _ = fields
    flow_id_material = json.dumps(
        [key, timestamp], separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    flow_id = hashlib.sha256(flow_id_material).hexdigest()[:24]
    return Flow(
        flow_id=flow_id,
        protocol=protocol,
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        start_time=timestamp,
        last_seen=timestamp,
    )


def extract_pcap(
    path: Path,
    idle_timeout_seconds: float = 60.0,
) -> list[dict[str, Any]]:
    """Extract flows from a capture file; no live-interface capture is performed."""
    if idle_timeout_seconds <= 0:
        raise ValueError("idle_timeout_seconds must be positive")
    active: dict[tuple[Any, ...], Flow] = {}
    completed: list[Flow] = []

    with PcapReader(str(path)) as reader:
        for packet in reader:
            fields = _packet_fields(packet)
            if fields is None:
                continue
            timestamp = float(packet.time)
            key = _base_key(fields)
            current = active.get(key)
            if current is None or timestamp - current.last_seen > idle_timeout_seconds:
                if current is not None:
                    completed.append(current)
                current = _new_flow(fields, timestamp, key)
                active[key] = current
            current.add(timestamp, fields[5])

    completed.extend(active.values())
    completed.sort(key=lambda item: (item.start_time, item.flow_id))
    return [flow.as_dict() for flow in completed]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Input PCAP or PCAPNG file")
    parser.add_argument("--out", type=Path, default=Path("artifacts/flows.json"))
    parser.add_argument("--idle-timeout", type=float, default=60.0)
    args = parser.parse_args()
    flows = extract_pcap(args.capture, args.idle_timeout)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(flows, indent=2, allow_nan=False), encoding="utf-8")
    print(f"Extracted {len(flows)} flows from {args.capture.name} -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
