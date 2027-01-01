"""Authenticated store for offline model outputs; no inference occurs in this API."""
from __future__ import annotations
import hashlib,hmac,json,os,re,sqlite3
from contextlib import closing
from datetime import datetime,timezone
from pathlib import Path
from typing import Annotated,Literal
from fastapi import APIRouter,Depends,Header,HTTPException,Query
from pydantic import BaseModel,ConfigDict,Field,field_validator,model_validator

DB_PATH=Path(os.getenv("AEGIS_DB_PATH","./aegis.db"))
API_TOKEN=os.getenv("AEGIS_API_TOKEN","")
GENESIS="0"*64
router=APIRouter()

def connection():
    DB_PATH.parent.mkdir(parents=True,exist_ok=True)
    conn=sqlite3.connect(DB_PATH,timeout=10)
    conn.row_factory=sqlite3.Row
    return conn

def initialize_detection_table():
    with closing(connection()) as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS model_detections (
            detection_id TEXT PRIMARY KEY,flow_id TEXT NOT NULL,model_artifact_sha256 TEXT NOT NULL,
            predicted_label TEXT NOT NULL,class_scores TEXT NOT NULL,score_semantics TEXT NOT NULL,
            review_status TEXT NOT NULL,scored_at TEXT NOT NULL,ingested_at TEXT NOT NULL,
            payload_sha256 TEXT NOT NULL,prev_hash TEXT NOT NULL,record_hash TEXT NOT NULL
        )""")
        conn.commit()

def canonical_digest(value):
    raw=json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False).encode()
    return hashlib.sha256(raw).hexdigest()

def require_key(key:Annotated[str|None,Header(alias="X-Aegis-API-Key")]=None):
    if not API_TOKEN or API_TOKEN=="replace-this-with-a-random-secret":
        raise HTTPException(status_code=503,detail="API token is not configured")
    if key is None or not hmac.compare_digest(key,API_TOKEN):
        raise HTTPException(status_code=401,detail="Invalid or missing API key")

class ModelDetection(BaseModel):
    model_config=ConfigDict(extra="forbid")
    flow_id:str=Field(min_length=24,max_length=24)
    model_artifact_sha256:str=Field(min_length=64,max_length=64)
    predicted_label:str=Field(min_length=1,max_length=64)
    class_scores:dict[str,float]=Field(min_length=2,max_length=20)
    score_semantics:Literal["uncalibrated_random_forest_probability","uncalibrated_pytorch_mlp_probability"]
    review_status:Literal["model_output_requires_analyst_review"]
    scored_at:datetime

    @field_validator("flow_id")
    @classmethod
    def valid_flow_id(cls,value):
        if not re.fullmatch(r"[0-9a-f]{24}",value): raise ValueError("flow_id must be 24 lowercase hexadecimal characters")
        return value

    @field_validator("model_artifact_sha256")
    @classmethod
    def valid_hash(cls,value):
        if not re.fullmatch(r"[0-9a-f]{64}",value): raise ValueError("model artifact hash must be 64 lowercase hexadecimal characters")
        return value

    @field_validator("scored_at")
    @classmethod
    def utc_time(cls,value):
        if value.tzinfo is None: raise ValueError("scored_at must include a timezone")
        return value.astimezone(timezone.utc)

    @field_validator("predicted_label")
    @classmethod
    def clean_label(cls,value):
        result=value.strip()
        if not result: raise ValueError("predicted_label must not be blank")
        return result

    @field_validator("class_scores")
    @classmethod
    def validate_scores(cls,value):
        if any(not key.strip() for key in value): raise ValueError("class score keys must not be blank")
        if any(not isinstance(score,(int,float)) or isinstance(score,bool) or not 0<=score<=1 for score in value.values()):
            raise ValueError("class scores must be numeric values between 0 and 1")
        total=sum(value.values())
        if abs(total-1.0)>0.02: raise ValueError("class scores must sum to approximately 1.0")
        return value

    @model_validator(mode="after")
    def predicted_class_matches_scores(self):
        if self.predicted_label not in self.class_scores:
            raise ValueError("predicted_label must be present in class_scores")
        top_label=max(self.class_scores, key=self.class_scores.get)
        if self.predicted_label != top_label:
            raise ValueError("predicted_label must be the highest-scoring class")
        return self

def payload_for(record,scored_at):
    return {"flow_id":record.flow_id,"model_artifact_sha256":record.model_artifact_sha256,
        "predicted_label":record.predicted_label,"class_scores":record.class_scores,
        "score_semantics":record.score_semantics,"review_status":record.review_status,
        "scored_at":scored_at}

def record_hash(previous,detection_id,scored_at,payload_sha,ingested_at):
    return canonical_digest({"previous_hash":previous,"event_id":detection_id,
        "observed_at":scored_at,"payload_sha256":payload_sha,"ingested_at":ingested_at})

@router.post("/api/v1/detections",dependencies=[Depends(require_key)])
def ingest_detection(record:ModelDetection):
    scored_at=record.scored_at.isoformat()
    payload=payload_for(record,scored_at)
    payload_sha=canonical_digest(payload)
    identity=canonical_digest({"flow_id":record.flow_id,"model_artifact_sha256":record.model_artifact_sha256,"scored_at":scored_at})
    ingested=datetime.now(timezone.utc).isoformat()
    with closing(connection()) as conn:
        conn.execute("BEGIN IMMEDIATE")
        flow=conn.execute("SELECT flow_id FROM flow_events WHERE flow_id=?",(record.flow_id,)).fetchone()
        if flow is None:
            conn.rollback()
            raise HTTPException(status_code=404,detail="Unknown flow_id; ingest the flow before its model output")
        latest=conn.execute("SELECT record_hash FROM model_detections ORDER BY rowid DESC LIMIT 1").fetchone()
        previous=latest["record_hash"] if latest else GENESIS
        chain=record_hash(previous,identity,scored_at,payload_sha,ingested)
        inserted=conn.execute("""INSERT OR IGNORE INTO model_detections
            (detection_id,flow_id,model_artifact_sha256,predicted_label,class_scores,
             score_semantics,review_status,scored_at,ingested_at,payload_sha256,prev_hash,record_hash)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (identity,record.flow_id,record.model_artifact_sha256,record.predicted_label,
             json.dumps(record.class_scores,sort_keys=True,separators=(",",":")),
             record.score_semantics,record.review_status,scored_at,ingested,payload_sha,previous,chain))
        if inserted.rowcount==0:
            existing=conn.execute("SELECT payload_sha256 FROM model_detections WHERE detection_id=?",(identity,)).fetchone()
            conn.commit()
            if existing is None or not hmac.compare_digest(existing["payload_sha256"],payload_sha):
                raise HTTPException(status_code=409,detail="Detection identity already exists with a different payload")
            return {"accepted":True,"duplicate":True,"detection_id":identity,"payload_sha256":payload_sha}
        conn.commit()
    return {"accepted":True,"duplicate":False,"detection_id":identity,"payload_sha256":payload_sha}

@router.get("/api/v1/detections",dependencies=[Depends(require_key)])
def list_detections(limit:int=Query(default=100,ge=1,le=1000)):
    with closing(connection()) as conn:
        rows=conn.execute("""SELECT detection_id,flow_id,model_artifact_sha256,predicted_label,
            class_scores,score_semantics,review_status,scored_at,ingested_at
            FROM model_detections ORDER BY scored_at DESC,rowid DESC LIMIT ?""",(limit,)).fetchall()
    items=[]
    for row in rows:
        item=dict(row)
        item["class_scores"]=json.loads(item["class_scores"])
        item["model_provenance"]="unverified_artifact_hash"
        items.append(item)
    return {"count":len(items),"items":items}

@router.get("/api/v1/detections/integrity",dependencies=[Depends(require_key)])
def verify_detection_integrity():
    with closing(connection()) as conn:
        rows=conn.execute("SELECT * FROM model_detections ORDER BY rowid").fetchall()
    previous=GENESIS
    for n,row in enumerate(rows,1):
        payload={"flow_id":row["flow_id"],"model_artifact_sha256":row["model_artifact_sha256"],
            "predicted_label":row["predicted_label"],"class_scores":json.loads(row["class_scores"]),
            "score_semantics":row["score_semantics"],"review_status":row["review_status"],
            "scored_at":row["scored_at"]}
        payload_sha=canonical_digest(payload)
        expected=record_hash(previous,row["detection_id"],row["scored_at"],payload_sha,row["ingested_at"])
        valid=(hmac.compare_digest(row["payload_sha256"],payload_sha)
            and hmac.compare_digest(row["prev_hash"],previous)
            and hmac.compare_digest(row["record_hash"],expected))
        if not valid: return {"valid":False,"records_checked":n,"first_invalid_detection_id":row["detection_id"]}
        previous=row["record_hash"]
    return {"valid":True,"records_checked":len(rows),"chain_head":previous}
