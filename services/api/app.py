from __future__ import annotations

import hmac
import ipaddress
import os
import re
import sqlite3
from contextlib import closing, asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator

DB_PATH = Path(os.getenv("AEGIS_DB_PATH", "./aegis.db"))
API_TOKEN = os.getenv("AEGIS_API_TOKEN", "")
TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")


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


class IngestResponse(BaseModel):
    accepted: bool
    duplicate: bool
    trace_id: str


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
                trace_id TEXT PRIMARY KEY,
                observed_at TEXT NOT NULL,
                client_ip TEXT NOT NULL,
                method TEXT NOT NULL,
                path TEXT NOT NULL,
                status INTEGER NOT NULL,
                bytes_sent INTEGER NOT NULL,
                request_time_seconds REAL NOT NULL,
                user_agent TEXT NOT NULL,
                ingested_at TEXT NOT NULL
            )
        """)
        conn.commit()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="AegisRadar API",
    version="0.1.0",
    description="Local-only evidence intake API for the AegisRadar cyber range.",
    lifespan=lifespan,
)


def require_api_key(
    supplied_key: Annotated[str | None, Header(alias="X-Aegis-API-Key")] = None,
) -> None:
    if not API_TOKEN or API_TOKEN == "replace-this-with-a-random-secret":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API token is not configured.",
        )
    if supplied_key is None or not hmac.compare_digest(supplied_key, API_TOKEN):
        raise HTTPException(status_code=401, detail="Invalid or missing API key")


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(Path(__file__).with_name("dashboard.html"))


@app.get("/healthz")
def healthz() -> dict[str, str]:
    return {"status": "ok", "service": "aegisradar-api"}


@app.post("/api/v1/proxy-events", response_model=IngestResponse,
          dependencies=[Depends(require_api_key)])
def ingest_proxy_event(event: ProxyEvent) -> IngestResponse:
    observed_at = event.time.isoformat()
    ingested_at = datetime.now(timezone.utc).isoformat()
    values = (
        event.trace_id, observed_at, event.client_ip, event.method, event.path,
        event.status, event.bytes_sent, event.request_time_seconds,
        event.user_agent, ingested_at,
    )
    with closing(get_connection()) as conn:
        cursor = conn.execute("""
            INSERT OR IGNORE INTO proxy_events (
                trace_id, observed_at, client_ip, method, path, status,
                bytes_sent, request_time_seconds, user_agent, ingested_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, values)
        conn.commit()
        inserted = cursor.rowcount == 1
    return IngestResponse(accepted=True, duplicate=not inserted, trace_id=event.trace_id)


@app.get("/api/v1/proxy-events", dependencies=[Depends(require_api_key)])
def list_proxy_events(limit: int = Query(default=100, ge=1, le=1000)) -> dict[str, object]:
    with closing(get_connection()) as conn:
        rows = conn.execute("""
            SELECT trace_id, observed_at, client_ip, method, path, status,
                   bytes_sent, request_time_seconds, user_agent
            FROM proxy_events ORDER BY observed_at DESC LIMIT ?
        """, (limit,)).fetchall()
    return {"count": len(rows), "items": [dict(row) for row in rows]}


@app.get("/api/v1/summary", dependencies=[Depends(require_api_key)])
def summary() -> dict[str, int]:
    with closing(get_connection()) as conn:
        row = conn.execute("SELECT COUNT(*) AS total FROM proxy_events").fetchone()
    return {"proxy_events_total": int(row["total"])}
