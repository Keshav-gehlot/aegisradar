"""Plan-only agent governance API. Approval is recorded but never executes actions."""
from __future__ import annotations
import hashlib,hmac,json,os,re,sqlite3,uuid
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit
from fastapi import APIRouter,Depends,Header,HTTPException,Query
from pydantic import BaseModel,ConfigDict,Field,field_validator

DB_PATH=Path(os.getenv("AEGIS_DB_PATH","./aegis.db"))
API_TOKEN=os.getenv("AEGIS_API_TOKEN","")
GENESIS="0"*64
ALLOWED_ACTIONS=frozenset({"health_check","read_only_probe","record_observation"})
ALLOWED_TARGETS={"juice-shop":3000,"localhost":8080,"127.0.0.1":8080}
router=APIRouter()

def connection():
    DB_PATH.parent.mkdir(parents=True,exist_ok=True)
    conn=sqlite3.connect(DB_PATH,timeout=10)
    conn.row_factory=sqlite3.Row
    return conn

def initialize_agent_tables():
    with closing(connection()) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS agent_plans (
            plan_id TEXT PRIMARY KEY,target TEXT NOT NULL,action TEXT NOT NULL,
            purpose TEXT NOT NULL,requested_by TEXT NOT NULL,policy_allowed INTEGER NOT NULL,
            policy_reason TEXT NOT NULL,state TEXT NOT NULL,created_at TEXT NOT NULL,
            approved_by TEXT,approved_at TEXT
        )""")
        conn.execute("""CREATE TABLE IF NOT EXISTS agent_plan_events (
            event_id TEXT PRIMARY KEY,plan_id TEXT NOT NULL,event_type TEXT NOT NULL,
            occurred_at TEXT NOT NULL,event_data TEXT NOT NULL,payload_sha256 TEXT NOT NULL,
            prev_hash TEXT NOT NULL,record_hash TEXT NOT NULL
        )""")
        conn.commit()

def digest(payload):
    raw=json.dumps(payload,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()

def require_key(key:Annotated[str|None,Header(alias="X-Aegis-API-Key")]=None):
    if not API_TOKEN or API_TOKEN=="replace-this-with-a-random-secret":
        raise HTTPException(status_code=503,detail="API token is not configured")
    if key is None or not hmac.compare_digest(key,API_TOKEN):
        raise HTTPException(status_code=401,detail="Invalid or missing API key")

def evaluate_target(value:str):
    raw=value.strip()
    candidate=raw if "://" in raw else "http://"+raw
    try:
        parsed=urlsplit(candidate)
        if parsed.scheme.lower()!="http" or parsed.username is not None or parsed.password is not None:
            return None,False
        if parsed.query or parsed.fragment or parsed.path not in ("","/"):
            return None,False
        host=(parsed.hostname or "").lower().rstrip(".")
        expected=ALLOWED_TARGETS.get(host)
        if expected is None:
            return None,False
        port=parsed.port if parsed.port is not None else expected
        if port!=expected:
            return None,False
        return f"http://{host}:{port}",True
    except ValueError:
        return None,False

class PlanRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    target:str=Field(min_length=1,max_length=512)
    action:str=Field(min_length=1,max_length=64)
    purpose:str=Field(min_length=5,max_length=500)
    requested_by:str=Field(min_length=1,max_length=80)

    @field_validator("target","purpose","requested_by","action")
    @classmethod
    def strip_text(cls,value):
        result=value.strip()
        if not result: raise ValueError("field must not be blank")
        return result

class ApprovalRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    approved_by:str=Field(min_length=1,max_length=80)

    @field_validator("approved_by")
    @classmethod
    def strip_approver(cls,value):
        result=value.strip()
        if not result: raise ValueError("approved_by must not be blank")
        return result

class RejectionRequest(BaseModel):
    model_config=ConfigDict(extra="forbid")
    rejected_by:str=Field(min_length=1,max_length=80)
    reason:str=Field(min_length=3,max_length=500)

def append_event(conn,plan_id,event_type,event_data,occurred_at):
    event_id=uuid.uuid4().hex
    data_text=json.dumps(event_data,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)
    payload={"event_id":event_id,"plan_id":plan_id,"event_type":event_type,
             "occurred_at":occurred_at,"event_data":json.loads(data_text)}
    payload_sha=digest(payload)
    latest=conn.execute("SELECT record_hash FROM agent_plan_events ORDER BY rowid DESC LIMIT 1").fetchone()
    previous=latest["record_hash"] if latest else GENESIS
    record=digest({"previous_hash":previous,"event_id":event_id,
                   "occurred_at":occurred_at,"payload_sha256":payload_sha})
    conn.execute("""INSERT INTO agent_plan_events
        (event_id,plan_id,event_type,occurred_at,event_data,payload_sha256,prev_hash,record_hash)
        VALUES (?,?,?,?,?,?,?,?)""",
        (event_id,plan_id,event_type,occurred_at,data_text,payload_sha,previous,record))

@router.post("/api/v1/agent/plans",dependencies=[Depends(require_key)])
def create_plan(request:PlanRequest):
    normalized_target,target_ok=evaluate_target(request.target)
    action_ok=request.action in ALLOWED_ACTIONS
    allowed=target_ok and action_ok
    reason="allowed" if allowed else ("target_not_allowlisted" if not target_ok else "action_not_permitted")
    plan_id=uuid.uuid4().hex
    created=datetime.now(timezone.utc).isoformat()
    state="awaiting_approval" if allowed else "rejected_by_policy"
    target=normalized_target or request.target
    with closing(connection()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("""INSERT INTO agent_plans
            (plan_id,target,action,purpose,requested_by,policy_allowed,policy_reason,state,created_at)
            VALUES (?,?,?,?,?,?,?,?,?)""",
            (plan_id,target,request.action,request.purpose,request.requested_by,
             int(allowed),reason,state,created))
        event_type="plan_proposed" if allowed else "policy_denied"
        append_event(conn,plan_id,event_type,{"target":target,"action":request.action,
            "purpose":request.purpose,"requested_by":request.requested_by,
            "policy_allowed":allowed,"policy_reason":reason,"state":state},created)
        conn.commit()
    return {"plan_id":plan_id,"allowed":allowed,"policy_reason":reason,
            "state":state,"execution_enabled":False}

@router.get("/api/v1/agent/plans",dependencies=[Depends(require_key)])
def list_plans(limit:int=Query(default=100,ge=1,le=500)):
    with closing(connection()) as conn:
        rows=conn.execute("""SELECT plan_id,target,action,purpose,requested_by,policy_allowed,
            policy_reason,state,created_at,approved_by,approved_at
            FROM agent_plans ORDER BY created_at DESC,rowid DESC LIMIT ?""",(limit,)).fetchall()
    return {"count":len(rows),"items":[dict(row) for row in rows],"execution_enabled":False}

@router.post("/api/v1/agent/plans/{plan_id}/approve",dependencies=[Depends(require_key)])
def approve_plan(plan_id:str,request:ApprovalRequest):
    now=datetime.now(timezone.utc).isoformat()
    with closing(connection()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        plan=conn.execute("SELECT * FROM agent_plans WHERE plan_id=?",(plan_id,)).fetchone()
        if plan is None:
            conn.rollback(); raise HTTPException(status_code=404,detail="Plan not found")
        if plan["state"]!="awaiting_approval" or not plan["policy_allowed"]:
            conn.rollback(); raise HTTPException(status_code=409,detail="Plan is not awaiting approval")
        conn.execute("UPDATE agent_plans SET state='approved_no_execution',approved_by=?,approved_at=? WHERE plan_id=?",
                     (request.approved_by,now,plan_id))
        append_event(conn,plan_id,"human_approved_execution_disabled",
            {"approved_by":request.approved_by,"state":"approved_no_execution",
             "execution_enabled":False},now)
        conn.commit()
    return {"plan_id":plan_id,"state":"approved_no_execution",
            "approved_by":request.approved_by,"execution_enabled":False}

@router.post("/api/v1/agent/plans/{plan_id}/reject",dependencies=[Depends(require_key)])
def reject_plan(plan_id:str,request:RejectionRequest):
    now=datetime.now(timezone.utc).isoformat()
    with closing(connection()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        plan=conn.execute("SELECT * FROM agent_plans WHERE plan_id=?",(plan_id,)).fetchone()
        if plan is None:
            conn.rollback(); raise HTTPException(status_code=404,detail="Plan not found")
        if plan["state"]!="awaiting_approval":
            conn.rollback(); raise HTTPException(status_code=409,detail="Plan is not awaiting a decision")
        conn.execute("UPDATE agent_plans SET state='rejected_by_operator' WHERE plan_id=?",(plan_id,))
        append_event(conn,plan_id,"human_rejected_plan",
            {"rejected_by":request.rejected_by,"reason":request.reason,
             "state":"rejected_by_operator"},now)
        conn.commit()
    return {"plan_id":plan_id,"state":"rejected_by_operator","execution_enabled":False}

@router.get("/api/v1/agent/plans/integrity",dependencies=[Depends(require_key)])
def verify_plan_integrity():
    with closing(connection()) as conn:
        rows=conn.execute("SELECT * FROM agent_plan_events ORDER BY rowid").fetchall()
    previous=GENESIS
    for n,row in enumerate(rows,1):
        try: event_data=json.loads(row["event_data"])
        except json.JSONDecodeError: return {"valid":False,"records_checked":n,"first_invalid_event_id":row["event_id"]}
        payload={"event_id":row["event_id"],"plan_id":row["plan_id"],
                 "event_type":row["event_type"],"occurred_at":row["occurred_at"],
                 "event_data":event_data}
        payload_sha=digest(payload)
        record=digest({"previous_hash":previous,"event_id":row["event_id"],
                       "occurred_at":row["occurred_at"],"payload_sha256":payload_sha})
        valid=(hmac.compare_digest(row["payload_sha256"],payload_sha)
               and hmac.compare_digest(row["prev_hash"],previous)
               and hmac.compare_digest(row["record_hash"],record))
        if not valid:
            return {"valid":False,"records_checked":n,"first_invalid_event_id":row["event_id"]}
        previous=row["record_hash"]
    return {"valid":True,"records_checked":len(rows),"chain_head":previous}
