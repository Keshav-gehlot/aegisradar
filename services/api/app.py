from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
from contextlib import closing, asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from ioc_api import initialize_ioc_table, router as ioc_router
from agent_api import initialize_agent_tables, router as agent_router
from detection_api import initialize_detection_table, router as detection_router

DB_PATH = Path(os.getenv("AEGIS_DB_PATH", "./aegis.db"))
API_TOKEN = os.getenv("AEGIS_API_TOKEN", "")
TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
FLOW_ID_RE = re.compile(r"^[0-9a-f]{24}$")
GENESIS_HASH = "0" * 64


class ProxyEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    trace_id: str = Field(min_length=32, max_length=32)
    time: datetime
    client_ip: str = Field(min_length=2, max_length=64)
    method: Literal["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"]
    path: str = Field(min_length=1, max_length=2048)
    status: int = Field(ge=100, le=599)
    bytes_sent: int = Field(ge=0)
    request_time_seconds: float = Field(ge=0, le=3600)
    user_agent: str = Field(default="", max_length=512)

    @field_validator("trace_id")
    @classmethod
    def validate_trace_id(cls, value: str) -> str:
        if not TRACE_ID_RE.fullmatch(value):
            raise ValueError("trace_id must be a 32-character lowercase hexadecimal ID")
        return value

    @field_validator("client_ip")
    @classmethod
    def validate_client_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("client_ip must be a valid IP address") from exc

    @field_validator("time")
    @classmethod
    def normalize_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("time must include a timezone")
        return value.astimezone(timezone.utc)


class FlowEvent(BaseModel):
    model_config = ConfigDict(extra="forbid")
    flow_id: str = Field(min_length=24, max_length=24)
    src_ip: str = Field(min_length=2, max_length=64)
    src_port: int = Field(ge=0, le=65535)
    dst_ip: str = Field(min_length=2, max_length=64)
    dst_port: int = Field(ge=0, le=65535)
    protocol: int = Field(ge=0, le=255)
    start_time: datetime
    end_time: datetime
    duration_ms: float = Field(ge=0, le=31_536_000_000)
    packets: int = Field(ge=1)
    bytes: int = Field(ge=0)
    mean_packet_size: float = Field(ge=0)
    bytes_per_second: float = Field(ge=0)

    @field_validator("flow_id")
    @classmethod
    def validate_flow_id(cls, value: str) -> str:
        if not FLOW_ID_RE.fullmatch(value):
            raise ValueError("flow_id must be 24 lowercase hexadecimal characters")
        return value

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip(cls, value: str) -> str:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("flow IP fields must be valid IP addresses") from exc

    @field_validator("start_time", "end_time")
    @classmethod
    def normalize_flow_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("flow timestamps must include a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_time_order(self):
        if self.end_time < self.start_time:
            raise ValueError("end_time must not precede start_time")
        return self


class IngestResponse(BaseModel):
    accepted: bool
    duplicate: bool
    trace_id: str
    payload_sha256: str


class FlowIngestResponse(BaseModel):
    accepted: bool
    duplicate: bool
    flow_id: str
    payload_sha256: str


def canonical_digest(payload: dict[str, object]) -> str:
    encoded = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def record_digest(
    previous_hash: str,
    event_id: str,
    observed_at: str,
    payload_sha256: str,
    ingested_at: str,
) -> str:
    return canonical_digest({
        "previous_hash": previous_hash,
        "event_id": event_id,
        "observed_at": observed_at,
        "payload_sha256": payload_sha256,
        "ingested_at": ingested_at,
    })


def canonical_event_payload(
    trace_id: str, observed_at: str, client_ip: str, method: str,
    path: str, event_status: int, bytes_sent: int,
    request_time_seconds: float, user_agent: str,
) -> dict[str, object]:
    return {
        "trace_id": trace_id, "time": observed_at, "client_ip": client_ip,
        "method": method, "path": path, "status": event_status,
        "bytes_sent": bytes_sent, "request_time_seconds": request_time_seconds,
        "user_agent": user_agent,
    }


def canonical_flow_payload(event: FlowEvent) -> dict[str, object]:
    return {
        "flow_id": event.flow_id,
        "src_ip": event.src_ip, "src_port": event.src_port,
        "dst_ip": event.dst_ip, "dst_port": event.dst_port,
        "protocol": event.protocol,
        "start_time": event.start_time.isoformat(),
        "end_time": event.end_time.isoformat(),
        "duration_ms": event.duration_ms, "packets": event.packets,
        "bytes": event.bytes, "mean_packet_size": event.mean_packet_size,
        "bytes_per_second": event.bytes_per_second,
    }


def canonical_flow_row(row: sqlite3.Row) -> dict[str, object]:
    return {
        "flow_id": row["flow_id"],
        "src_ip": row["src_ip"], "src_port": row["src_port"],
        "dst_ip": row["dst_ip"], "dst_port": row["dst_port"],
        "protocol": row["protocol"],
        "start_time": row["start_time"], "end_time": row["end_time"],
        "duration_ms": row["duration_ms"], "packets": row["packets"],
        "bytes": row["bytes"], "mean_packet_size": row["mean_packet_size"],
        "bytes_per_second": row["bytes_per_second"],
    }


def get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def initialize_database() -> None:
    with closing(get_connection()) as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS proxy_events (
                trace_id TEXT PRIMARY KEY, observed_at TEXT NOT NULL,
                client_ip TEXT NOT NULL, method TEXT NOT NULL, path TEXT NOT NULL,
                status INTEGER NOT NULL, bytes_sent INTEGER NOT NULL,
                request_time_seconds REAL NOT NULL, user_agent TEXT NOT NULL,
                ingested_at TEXT NOT NULL, payload_sha256 TEXT NOT NULL DEFAULT '',
                prev_hash TEXT NOT NULL DEFAULT '', record_hash TEXT NOT NULL DEFAULT ''
            )
        """)
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(proxy_events)")}
        migrations = {
            "payload_sha256": "TEXT NOT NULL DEFAULT ''",
            "prev_hash": "TEXT NOT NULL DEFAULT ''",
            "record_hash": "TEXT NOT NULL DEFAULT ''",
        }
        changed = False
        for name, definition in migrations.items():
            if name not in columns:
                conn.execute(f"ALTER TABLE proxy_events ADD COLUMN {name} {definition}")
                changed = True
        if changed:
            previous = GENESIS_HASH
            rows = conn.execute("SELECT rowid, * FROM proxy_events ORDER BY rowid").fetchall()
            for row in rows:
                payload_hash = canonical_digest(canonical_event_payload(
                    row["trace_id"], row["observed_at"], row["client_ip"],
                    row["method"], row["path"], row["status"], row["bytes_sent"],
                    row["request_time_seconds"], row["user_agent"],
                ))
                chained = record_digest(previous, row["trace_id"], row["observed_at"],
                                        payload_hash, row["ingested_at"])
                conn.execute(
                    "UPDATE proxy_events SET payload_sha256=?, prev_hash=?, record_hash=? WHERE rowid=?",
                    (payload_hash, previous, chained, row["rowid"]),
                )
                previous = chained
        conn.execute("""
            CREATE TABLE IF NOT EXISTS flow_events (
                flow_id TEXT PRIMARY KEY, src_ip TEXT NOT NULL, src_port INTEGER NOT NULL,
                dst_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, protocol INTEGER NOT NULL,
                start_time TEXT NOT NULL, end_time TEXT NOT NULL, duration_ms REAL NOT NULL,
                packets INTEGER NOT NULL, bytes INTEGER NOT NULL, mean_packet_size REAL NOT NULL,
                bytes_per_second REAL NOT NULL, ingested_at TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL, prev_hash TEXT NOT NULL, record_hash TEXT NOT NULL
            )
        """)
        conn.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    initialize_database()
    initialize_ioc_table()
    initialize_agent_tables()
    initialize_detection_table()
    yield


app = FastAPI(
    title="AegisRadar API", version="0.3.0",
    description="Local-only evidence and offline flow intake API for the AegisRadar cyber range.",
    lifespan=lifespan,
)

app.include_router(ioc_router)
app.include_router(agent_router)
app.include_router(detection_router)


@app.middleware("http")
async def api_hardening(request, call_next):
    content_length = request.headers.get("content-length")
    if content_length:
        try:
            oversized = int(content_length) > 1_048_576
        except ValueError:
            oversized = True
        if oversized:
            response = JSONResponse(
                {"detail": "Declared Content-Length exceeds the 1 MiB local API limit."},
                status_code=413,
            )
        else:
            response = await call_next(request)
    else:
        response = await call_next(request)

    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    return response


def require_api_key(
    supplied_key: Annotated[str | None, Header(alias="X-Aegis-API-Key")] = None,
) -> None:
    if not API_TOKEN or API_TOKEN == "replace-this-with-a-random-secret":
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="API token is not configured.")
    if supplied_key is None or not hmac.compare_digest(supplied_key, API_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(Path(__file__).with_name("dashboard.html"))


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "aegisradar-api"}


@app.get("/readyz")
def readyz() -> dict[str, str]:
    try:
        with closing(get_connection()) as conn:
            # Verify every table required by the current service modules exists.
            conn.execute("SELECT 1")
            for table in (
                "proxy_events", "flow_events", "ioc_indicators",
                "agent_plans", "agent_plan_events", "model_detections",
            ):
                conn.execute(f"SELECT 1 FROM {table} LIMIT 1")
    except sqlite3.Error as exc:
        raise HTTPException(status_code=503, detail="Evidence database is not ready") from exc
    return {"status": "ready", "database": "ok"}


@app.post("/api/v1/proxy-events", response_model=IngestResponse,
          dependencies=[Depends(require_api_key)])
def ingest_proxy_event(event: ProxyEvent) -> IngestResponse:
    observed_at = event.time.isoformat()
    payload = canonical_event_payload(
        event.trace_id, observed_at, event.client_ip, event.method, event.path,
        event.status, event.bytes_sent, event.request_time_seconds, event.user_agent,
    )
    payload_sha256 = canonical_digest(payload)
    ingested_at = datetime.now(timezone.utc).isoformat()
    with closing(get_connection()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        latest = conn.execute(
            "SELECT record_hash FROM proxy_events ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        previous_hash = latest["record_hash"] if latest else GENESIS_HASH
        chained_hash = record_digest(previous_hash, event.trace_id, observed_at,
                                     payload_sha256, ingested_at)
        inserted = conn.execute("""
            INSERT OR IGNORE INTO proxy_events (
                trace_id, observed_at, client_ip, method, path, status, bytes_sent,
                request_time_seconds, user_agent, ingested_at, payload_sha256,
                prev_hash, record_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event.trace_id, observed_at, event.client_ip, event.method, event.path,
            event.status, event.bytes_sent, event.request_time_seconds, event.user_agent,
            ingested_at, payload_sha256, previous_hash, chained_hash,
        ))
        if inserted.rowcount == 0:
            existing = conn.execute(
                "SELECT payload_sha256 FROM proxy_events WHERE trace_id=?",
                (event.trace_id,),
            ).fetchone()
            conn.commit()
            if existing is None or not hmac.compare_digest(existing["payload_sha256"], payload_sha256):
                raise HTTPException(status_code=409, detail="Trace ID already exists with a different event payload.")
            return IngestResponse(accepted=True, duplicate=True, trace_id=event.trace_id,
                                  payload_sha256=payload_sha256)
        conn.commit()
    return IngestResponse(accepted=True, duplicate=False, trace_id=event.trace_id,
                          payload_sha256=payload_sha256)


@app.get("/api/v1/proxy-events", dependencies=[Depends(require_api_key)])
def list_proxy_events(limit: int = Query(default=100, ge=1, le=1000)) -> dict[str, object]:
    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT trace_id, observed_at, client_ip, method, path, status, bytes_sent,
                   request_time_seconds, user_agent, payload_sha256, record_hash
            FROM proxy_events ORDER BY observed_at DESC, rowid DESC LIMIT ?
        """, (limit,)).fetchall()
    return {"count": len(rows), "items": [dict(row) for row in rows]}


@app.post("/api/v1/flows", response_model=FlowIngestResponse,
          dependencies=[Depends(require_api_key)])
def ingest_flow(event: FlowEvent) -> FlowIngestResponse:
    payload = canonical_flow_payload(event)
    payload_sha256 = canonical_digest(payload)
    start_at = event.start_time.isoformat()
    ingested_at = datetime.now(timezone.utc).isoformat()
    with closing(get_connection()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        latest = conn.execute(
            "SELECT record_hash FROM flow_events ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        previous_hash = latest["record_hash"] if latest else GENESIS_HASH
        chained_hash = record_digest(previous_hash, event.flow_id, start_at,
                                     payload_sha256, ingested_at)
        inserted = conn.execute("""
            INSERT OR IGNORE INTO flow_events (
                flow_id, src_ip, src_port, dst_ip, dst_port, protocol,
                start_time, end_time, duration_ms, packets, bytes, mean_packet_size,
                bytes_per_second, ingested_at, payload_sha256, prev_hash, record_hash
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event.flow_id, event.src_ip, event.src_port, event.dst_ip, event.dst_port,
            event.protocol, start_at, event.end_time.isoformat(), event.duration_ms,
            event.packets, event.bytes, event.mean_packet_size, event.bytes_per_second,
            ingested_at, payload_sha256, previous_hash, chained_hash,
        ))
        if inserted.rowcount == 0:
            existing = conn.execute(
                "SELECT payload_sha256 FROM flow_events WHERE flow_id=?",
                (event.flow_id,),
            ).fetchone()
            conn.commit()
            if existing is None or not hmac.compare_digest(existing["payload_sha256"], payload_sha256):
                raise HTTPException(status_code=409, detail="Flow ID already exists with a different payload.")
            return FlowIngestResponse(accepted=True, duplicate=True, flow_id=event.flow_id,
                                      payload_sha256=payload_sha256)
        conn.commit()
    return FlowIngestResponse(accepted=True, duplicate=False, flow_id=event.flow_id,
                              payload_sha256=payload_sha256)


@app.get("/api/v1/flows", dependencies=[Depends(require_api_key)])
def list_flows(limit: int = Query(default=100, ge=1, le=1000)) -> dict[str, object]:
    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT flow_id, src_ip, src_port, dst_ip, dst_port, protocol,
                   start_time, end_time, duration_ms, packets, bytes,
                   mean_packet_size, bytes_per_second, payload_sha256, record_hash
            FROM flow_events ORDER BY start_time DESC, rowid DESC LIMIT ?
        """, (limit,)).fetchall()
    return {"count": len(rows), "items": [dict(row) for row in rows]}


@app.get("/api/v1/summary", dependencies=[Depends(require_api_key)])
def summary() -> dict[str, int]:
    with closing(get_connection()) as conn:
        proxy_total = conn.execute("SELECT COUNT(*) AS total FROM proxy_events").fetchone()["total"]
        flow_total = conn.execute("SELECT COUNT(*) AS total FROM flow_events").fetchone()["total"]
    return {"proxy_events_total": int(proxy_total), "flow_events_total": int(flow_total)}


def _verify_chain(rows, identifier_key: str, timestamp_key: str, payload_builder):
    previous = GENESIS_HASH
    checked = 0
    for row in rows:
        checked += 1
        payload_hash = canonical_digest(payload_builder(row))
        expected_record = record_digest(
            previous, row[identifier_key], row[timestamp_key], payload_hash, row["ingested_at"]
        )
        valid = (
            hmac.compare_digest(row["payload_sha256"], payload_hash)
            and hmac.compare_digest(row["prev_hash"], previous)
            and hmac.compare_digest(row["record_hash"], expected_record)
        )
        if not valid:
            return {"valid": False, "records_checked": checked,
                    "first_invalid_id": row[identifier_key], "chain_head": previous}
        previous = row["record_hash"]
    return {"valid": True, "records_checked": checked,
            "first_invalid_id": None, "chain_head": previous}


def _proxy_payload_from_row(row: sqlite3.Row) -> dict[str, object]:
    return canonical_event_payload(
        row["trace_id"], row["observed_at"], row["client_ip"], row["method"],
        row["path"], row["status"], row["bytes_sent"],
        row["request_time_seconds"], row["user_agent"],
    )


@app.get("/api/v1/integrity", dependencies=[Depends(require_api_key)])
def verify_integrity() -> dict[str, object]:
    with closing(get_connection()) as conn:
        proxy_rows = conn.execute("""
            SELECT trace_id, observed_at, client_ip, method, path, status, bytes_sent,
                   request_time_seconds, user_agent, ingested_at, payload_sha256,
                   prev_hash, record_hash
            FROM proxy_events ORDER BY rowid
        """).fetchall()
        flow_rows = conn.execute("""
            SELECT flow_id, src_ip, src_port, dst_ip, dst_port, protocol,
                   start_time, end_time, duration_ms, packets, bytes,
                   mean_packet_size, bytes_per_second, ingested_at,
                   payload_sha256, prev_hash, record_hash
            FROM flow_events ORDER BY rowid
        """).fetchall()
    proxy_check = _verify_chain(proxy_rows, "trace_id", "observed_at", _proxy_payload_from_row)
    flow_check = _verify_chain(flow_rows, "flow_id", "start_time", canonical_flow_row)
    valid = bool(proxy_check["valid"] and flow_check["valid"])
    return {
        "valid": valid,
        "records_checked": proxy_check["records_checked"] + flow_check["records_checked"],
        "first_invalid_trace_id": proxy_check["first_invalid_id"],
        "first_invalid_flow_id": flow_check["first_invalid_id"],
        "chain_head": proxy_check["chain_head"],
        "flow_chain_head": flow_check["chain_head"],
        "chains": {"proxy": proxy_check, "flows": flow_check},
    }
