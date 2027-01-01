from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

LOG_PATH = Path(os.getenv("AEGIS_LOG_PATH", "/var/log/aegis/access.jsonl"))
OFFSET_PATH = Path(os.getenv("AEGIS_OFFSET_PATH", "/state/collector.offset"))
API_URL = os.getenv("AEGIS_API_URL", "http://api:8000").rstrip("/")
API_TOKEN = os.getenv("AEGIS_API_TOKEN", "")
POLL_SECONDS = float(os.getenv("AEGIS_POLL_SECONDS", "0.5"))


def read_state() -> dict[str, int]:
    try:
        state = json.loads(OFFSET_PATH.read_text(encoding="utf-8"))
        return {"inode": int(state["inode"]), "offset": max(0, int(state["offset"]))}
    except (FileNotFoundError, ValueError, KeyError, TypeError, json.JSONDecodeError):
        return {"inode": -1, "offset": 0}


def save_state(inode: int, offset: int) -> None:
    OFFSET_PATH.parent.mkdir(parents=True, exist_ok=True)
    temporary = OFFSET_PATH.with_suffix(".tmp")
    temporary.write_text(json.dumps({"inode": inode, "offset": offset}), encoding="utf-8")
    temporary.replace(OFFSET_PATH)


def send_event(event: dict[str, object]) -> bool:
    payload = json.dumps(event, separators=(",", ":")).encode("utf-8")
    request = urllib.request.Request(
        f"{API_URL}/api/v1/proxy-events",
        data=payload,
        headers={"Content-Type": "application/json", "X-Aegis-API-Key": API_TOKEN},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return 200 <= response.status < 300
    except (urllib.error.URLError, TimeoutError) as exc:
        print(f"API delivery failed; event will be retried: {exc}", flush=True)
        return False


def main() -> None:
    if not API_TOKEN:
        raise SystemExit("AEGIS_API_TOKEN is required")
    state = read_state()
    offset, saved_inode = state["offset"], state["inode"]
    inode = None
    handle = None
    while True:
        try:
            stat = LOG_PATH.stat()
            if handle is None or inode != stat.st_ino or stat.st_size < offset:
                if handle is not None:
                    handle.close()
                handle = LOG_PATH.open("r", encoding="utf-8")
                inode = stat.st_ino
                offset = offset if saved_inode == inode and offset <= stat.st_size else 0
                handle.seek(offset)
                save_state(inode, offset)
                saved_inode = inode
            line = handle.readline()
            if not line:
                time.sleep(POLL_SECONDS)
                continue
            try:
                raw = json.loads(line)
                event = {
                    "trace_id": raw["trace_id"], "time": raw["time"],
                    "client_ip": raw["client_ip"], "method": raw["method"],
                    "path": raw["path"], "status": int(raw["status"]),
                    "bytes_sent": int(raw["bytes_sent"]),
                    "request_time_seconds": float(raw["request_time_seconds"]),
                    "user_agent": str(raw.get("user_agent", ""))[:512],
                }
            except (ValueError, KeyError, TypeError) as exc:
                print(f"Malformed access-log row skipped: {exc}", flush=True)
                offset = handle.tell()
                save_state(inode, offset)
                continue
            if send_event(event):
                offset = handle.tell()
                save_state(inode, offset)
            else:
                time.sleep(1.0)
                handle.seek(offset)
        except FileNotFoundError:
            time.sleep(1.0)
        except OSError as exc:
            print(f"Collector I/O error: {exc}", flush=True)
            time.sleep(1.0)


if __name__ == "__main__":
    main()
