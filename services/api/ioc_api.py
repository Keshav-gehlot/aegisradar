"""Authenticated local IOC registry. No network enrichment or feed downloads."""
from __future__ import annotations
import hashlib, hmac, ipaddress, json, os, re, sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal
from fastapi import APIRouter, Depends, Header, HTTPException, Query, status
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

DB_PATH=Path(os.getenv("AEGIS_DB_PATH","./aegis.db"))
API_TOKEN=os.getenv("AEGIS_API_TOKEN","")
GENESIS="0"*64
router=APIRouter()

def connection():
    DB_PATH.parent.mkdir(parents=True,exist_ok=True)
    conn=sqlite3.connect(DB_PATH,timeout=10)
    conn.row_factory=sqlite3.Row
    return conn

def initialize_ioc_table():
    with closing(connection()) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS ioc_indicators (
            indicator_id TEXT PRIMARY KEY, indicator_type TEXT NOT NULL,
            value TEXT NOT NULL, source TEXT NOT NULL, confidence INTEGER NOT NULL,
            first_seen TEXT NOT NULL, expires_at TEXT NOT NULL, reference TEXT NOT NULL,
            ingested_at TEXT NOT NULL, payload_sha256 TEXT NOT NULL,
            prev_hash TEXT NOT NULL, record_hash TEXT NOT NULL
        )""")
        conn.commit()

def canonical_digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()).hexdigest()

def require_key(key: Annotated[str|None,Header(alias="X-Aegis-API-Key")]=None):
    if not API_TOKEN or API_TOKEN=="replace-this-with-a-random-secret":
        raise HTTPException(status_code=503,detail="API token is not configured")
    if key is None or not hmac.compare_digest(key,API_TOKEN):
        raise HTTPException(status_code=401,detail="Invalid or missing API key")

def normalize_value(kind,value):
    raw=value.strip()
    if kind in ("ipv4","ipv6"):
        parsed=ipaddress.ip_address(raw)
        if (kind=="ipv4") != (parsed.version==4):
            raise ValueError(f"{kind} indicator has the wrong IP version")
        return str(parsed)
    if kind=="domain":
        if "://" in raw or "/" in raw or ":" in raw:
            raise ValueError("domain must be a hostname, not a URL")
        domain=raw.rstrip(".").encode("idna").decode("ascii").lower()
        if len(domain)>253 or not domain:
            raise ValueError("domain length is invalid")
        for label in domain.split("."):
            if not label or len(label)>63 or not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",label):
                raise ValueError("domain contains an invalid label")
        return domain
    if kind=="sha256":
        digest=raw.lower()
        if not re.fullmatch(r"[0-9a-f]{64}",digest):
            raise ValueError("sha256 must be 64 hexadecimal characters")
        return digest
    raise ValueError("unsupported indicator type")

class IOCRecord(BaseModel):
    model_config=ConfigDict(extra="forbid")
    indicator_type: Literal["ipv4","ipv6","domain","sha256"]
    value: str=Field(min_length=1,max_length=2048)
    source: str=Field(min_length=1,max_length=256)
    confidence: int=Field(ge=0,le=100)
    first_seen: datetime
    expires_at: datetime
    reference: str=Field(default="",max_length=2048)

    @field_validator("source")
    @classmethod
    def clean_source(cls,value):
        result=value.strip()
        if not result: raise ValueError("source must not be blank")
        return result

    @field_validator("first_seen","expires_at")
    @classmethod
    def utc_time(cls,value):
        if value.tzinfo is None: raise ValueError("timestamps must include a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_record(self):
        self.value=normalize_value(self.indicator_type,self.value)
        if self.expires_at<=self.first_seen:
            raise ValueError("expires_at must be later than first_seen")
        return self

def payload_for(record):
    return {
        "indicator_type":record.indicator_type,"value":record.value,"source":record.source,
        "confidence":record.confidence,"first_seen":record.first_seen.isoformat(),
        "expires_at":record.expires_at.isoformat(),"reference":record.reference,
    }

def payload_from_row(row):
    return {
        "indicator_type":row["indicator_type"],"value":row["value"],"source":row["source"],
        "confidence":row["confidence"],"first_seen":row["first_seen"],
        "expires_at":row["expires_at"],"reference":row["reference"],
    }

def record_hash(previous,indicator_id,first_seen,payload_hash,ingested):
    return canonical_digest({"previous_hash":previous,"event_id":indicator_id,
        "observed_at":first_seen,"payload_sha256":payload_hash,"ingested_at":ingested})

@router.post("/api/v1/iocs",dependencies=[Depends(require_key)])
def ingest_ioc(record:IOCRecord):
    identity="\0".join((record.indicator_type,record.value,record.source)).encode()
    indicator_id=hashlib.sha256(identity).hexdigest()
    payload=payload_for(record)
    digest=canonical_digest(payload)
    first_seen=record.first_seen.isoformat()
    expires=record.expires_at.isoformat()
    ingested=datetime.now(timezone.utc).isoformat()
    with closing(connection()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        latest=conn.execute("SELECT record_hash FROM ioc_indicators ORDER BY rowid DESC LIMIT 1").fetchone()
        previous=latest["record_hash"] if latest else GENESIS
        chain=record_hash(previous,indicator_id,first_seen,digest,ingested)
        inserted=conn.execute("""INSERT OR IGNORE INTO ioc_indicators
            (indicator_id,indicator_type,value,source,confidence,first_seen,expires_at,
             reference,ingested_at,payload_sha256,prev_hash,record_hash)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (indicator_id,record.indicator_type,record.value,record.source,record.confidence,
             first_seen,expires,record.reference,ingested,digest,previous,chain))
        if inserted.rowcount==0:
            old=conn.execute("SELECT payload_sha256 FROM ioc_indicators WHERE indicator_id=?",(indicator_id,)).fetchone()
            conn.commit()
            if old is None or not hmac.compare_digest(old["payload_sha256"],digest):
                raise HTTPException(status_code=409,detail="Indicator identity exists with different metadata")
            return {"accepted":True,"duplicate":True,"indicator_id":indicator_id,"payload_sha256":digest}
        conn.commit()
    return {"accepted":True,"duplicate":False,"indicator_id":indicator_id,"payload_sha256":digest}

@router.get("/api/v1/iocs",dependencies=[Depends(require_key)])
def list_iocs(limit:int=Query(default=200,ge=1,le=1000),active_only:bool=True):
    now=datetime.now(timezone.utc).isoformat()
    where="WHERE first_seen<=? AND expires_at>?" if active_only else ""
    args=(now,now,limit) if active_only else (limit,)
    with closing(connection()) as conn:
        rows=conn.execute(f"""SELECT indicator_id,indicator_type,value,source,confidence,
            first_seen,expires_at,reference,ingested_at FROM ioc_indicators
            {where} ORDER BY expires_at ASC,rowid DESC LIMIT ?""",args).fetchall()
    return {"count":len(rows),"items":[{**dict(row),"provenance_status":"unverified"} for row in rows]}

@router.get("/api/v1/ioc-matches",dependencies=[Depends(require_key)])
def list_ioc_matches(limit:int=Query(default=200,ge=1,le=1000)):
    now=datetime.now(timezone.utc).isoformat()
    with closing(connection()) as conn:
        flows=conn.execute("SELECT flow_id,src_ip,dst_ip,start_time FROM flow_events ORDER BY start_time DESC,rowid DESC LIMIT ?",(limit,)).fetchall()
        iocs=conn.execute("""SELECT indicator_id,indicator_type,value,source,confidence,reference,expires_at
            FROM ioc_indicators WHERE first_seen<=? AND expires_at>?""",(now,now)).fetchall()
    matches=[]
    for flow in flows:
        for ioc in iocs:
            if ioc["indicator_type"] not in ("ipv4","ipv6"): continue
            for field in ("src_ip","dst_ip"):
                if flow[field]==ioc["value"]:
                    matches.append({"flow_id":flow["flow_id"],"flow_timestamp":flow["start_time"],
                        "indicator_id":ioc["indicator_id"],"indicator_type":ioc["indicator_type"],
                        "indicator":ioc["value"],"matched_field":field,"source":ioc["source"],
                        "reference":ioc["reference"],"confidence":ioc["confidence"],
                        "provenance_status":"unverified","verdict":"unverified_match",
                        "expires_at":ioc["expires_at"]})
    return {"count":len(matches),"items":matches}

@router.get("/api/v1/iocs/integrity",dependencies=[Depends(require_key)])
def verify_ioc_integrity():
    with closing(connection()) as conn:
        rows=conn.execute("SELECT * FROM ioc_indicators ORDER BY rowid").fetchall()
    previous=GENESIS
    for n,row in enumerate(rows,1):
        digest=canonical_digest(payload_from_row(row))
        expected=record_hash(previous,row["indicator_id"],row["first_seen"],digest,row["ingested_at"])
        ok=(hmac.compare_digest(row["payload_sha256"],digest)
            and hmac.compare_digest(row["prev_hash"],previous)
            and hmac.compare_digest(row["record_hash"],expected))
        if not ok:
            return {"valid":False,"records_checked":n,"first_invalid_indicator_id":row["indicator_id"]}
        previous=row["record_hash"]
    return {"valid":True,"records_checked":len(rows),"first_invalid_indicator_id":None,"chain_head":previous}
