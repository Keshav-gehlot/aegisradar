"""Import offline NIDS prediction JSON to the local API only."""
from __future__ import annotations
import argparse, ipaddress, json, os, sys, urllib.error, urllib.parse, urllib.request
from pathlib import Path
from datetime import datetime

def validate_api_url(value:str)->str:
    parsed=urllib.parse.urlparse(value)
    if parsed.scheme!="http" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("API URL must be http:// loopback without credentials")
    try: loopback=ipaddress.ip_address(parsed.hostname).is_loopback
    except ValueError: loopback=parsed.hostname.lower()=="localhost"
    if not loopback or parsed.query or parsed.fragment:
        raise ValueError("remote API targets are blocked; use localhost or 127.0.0.1")
    return value.rstrip("/")

def load_prediction_file(path:Path):
    try: payload=json.loads(path.read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError) as exc: raise ValueError(f"Unable to read predictions: {exc}") from exc
    if not isinstance(payload,dict) or not isinstance(payload.get("predictions"),list) or not payload["predictions"]:
        raise ValueError("prediction file must contain a non-empty predictions array")
    root_hash=payload.get("model_artifact_sha256")
    if not isinstance(root_hash,str) or len(root_hash)!=64 or any(c not in "0123456789abcdef" for c in root_hash):
        raise ValueError("top-level model_artifact_sha256 must be 64 lowercase hexadecimal characters")
    results=[]
    for n,item in enumerate(payload["predictions"],1):
        if not isinstance(item,dict): raise ValueError(f"prediction {n} must be an object")
        record={key:item.get(key) for key in (
            "flow_id","model_artifact_sha256","predicted_label","class_scores",
            "score_semantics","review_status","scored_at"
        )}
        if record["model_artifact_sha256"]!=root_hash:
            raise ValueError(f"prediction {n} model hash does not match top-level artifact hash")
        flow_id=record["flow_id"]
        if not isinstance(flow_id,str) or len(flow_id)!=24 or any(c not in "0123456789abcdef" for c in flow_id):
            raise ValueError(f"prediction {n} has an invalid flow_id")
        if not isinstance(record["predicted_label"],(str,int)) or isinstance(record["predicted_label"],bool):
            raise ValueError(f"prediction {n} has an invalid predicted_label")
        record["predicted_label"] = str(record["predicted_label"])
        if record["predicted_label"] not in record["class_scores"]:
            raise ValueError(f"prediction {n} predicted_label is absent from class_scores")
        if record["predicted_label"] != max(record["class_scores"], key=record["class_scores"].get):
            raise ValueError(f"prediction {n} predicted_label is not the highest-scoring class")
        if record["score_semantics"] not in {"uncalibrated_random_forest_probability","uncalibrated_pytorch_mlp_probability"}:
            raise ValueError(f"prediction {n} has unsupported score semantics")
        if record["review_status"]!="model_output_requires_analyst_review":
            raise ValueError(f"prediction {n} must require analyst review")
        scores=record["class_scores"]
        if not isinstance(scores,dict) or len(scores)<2:
            raise ValueError(f"prediction {n} must have at least two class scores")
        if any(not isinstance(k,str) or not k.strip() for k in scores):
            raise ValueError(f"prediction {n} contains invalid score labels")
        if any(isinstance(v,bool) or not isinstance(v,(int,float)) or not 0<=v<=1 for v in scores.values()):
            raise ValueError(f"prediction {n} scores must be between zero and one")
        if abs(sum(scores.values())-1.0)>0.02:
            raise ValueError(f"prediction {n} class scores must sum to approximately one")
        scored_at=record["scored_at"]
        if not isinstance(scored_at,str): raise ValueError(f"prediction {n} scored_at must be ISO-8601")
        try: dt=datetime.fromisoformat(scored_at.replace("Z","+00:00"))
        except ValueError as exc: raise ValueError(f"prediction {n} has invalid scored_at") from exc
        if dt.tzinfo is None: raise ValueError(f"prediction {n} scored_at requires timezone")
        results.append(record)
    return results,root_hash

def submit(base_url,token,record):
    request=urllib.request.Request(base_url+"/api/v1/detections",
        data=json.dumps(record,separators=(",",":")).encode(),
        headers={"Content-Type":"application/json","X-Aegis-API-Key":token},method="POST")
    with urllib.request.urlopen(request,timeout=10) as response:
        return json.loads(response.read().decode("utf-8"))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("predictions",type=Path)
    parser.add_argument("--api-url",default=os.getenv("AEGIS_API_URL","http://127.0.0.1:8000"))
    parser.add_argument("--dry-run",action="store_true")
    args=parser.parse_args()
    try:
        base=validate_api_url(args.api_url)
        records,model_hash=load_prediction_file(args.predictions)
        if args.dry_run:
            print(f"Validated {len(records)} predictions for model {model_hash[:12]}; no requests sent.")
            return 0
        token=os.getenv("AEGIS_API_TOKEN","")
        if len(token)<32: raise ValueError("Set AEGIS_API_TOKEN to the local API token (at least 32 characters)")
        inserted=duplicates=0
        for record in records:
            result=submit(base,token,record)
            if result.get("duplicate"): duplicates+=1
            else: inserted+=1
        print(f"Prediction import complete: {inserted} inserted, {duplicates} duplicates; scores remain analyst-review-only.")
        return 0
    except (OSError,ValueError,urllib.error.URLError) as exc:
        print(f"Prediction import failed: {exc}",file=sys.stderr)
        return 1

if __name__=="__main__": raise SystemExit(main())
