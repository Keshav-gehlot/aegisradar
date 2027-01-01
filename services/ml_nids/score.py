"""Offline scoring for flow JSON using a previously trained AegisRadar model."""
from __future__ import annotations
import argparse, hashlib, json, math, re
from datetime import datetime, timezone
from pathlib import Path
import joblib
import numpy as np
from ml_nids.baseline import FEATURES

FLOW_ID_RE=re.compile(r"^[0-9a-f]{24}$")

def load_flows(path:Path):
    try: rows=json.loads(path.read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError) as exc: raise ValueError(f"Unable to read flow JSON: {exc}") from exc
    if not isinstance(rows,list) or not rows: raise ValueError("Flow input must be a non-empty JSON array")
    ids=[]; values=[]
    for n,row in enumerate(rows,1):
        if not isinstance(row,dict): raise ValueError(f"Flow row {n} must be an object")
        flow_id=row.get("flow_id")
        if not isinstance(flow_id,str) or not FLOW_ID_RE.fullmatch(flow_id):
            raise ValueError(f"Flow row {n} has an invalid flow_id")
        missing=[key for key in FEATURES if key not in row]
        if missing: raise ValueError(f"Flow row {n} is missing: {', '.join(missing)}")
        try: vector=[float(row[key]) for key in FEATURES]
        except (TypeError,ValueError) as exc: raise ValueError(f"Flow row {n} contains non-numeric features") from exc
        if not all(math.isfinite(value) for value in vector): raise ValueError(f"Flow row {n} contains non-finite features")
        ids.append(flow_id); values.append(vector)
    return ids,np.asarray(values,dtype=np.float64)

def score_flows(model_path:Path,flows_path:Path):
    try: artifact=joblib.load(model_path)
    except Exception as exc: raise ValueError(f"Unable to load model artifact: {exc}") from exc
    if not isinstance(artifact,dict) or artifact.get("schema_version")!=1:
        raise ValueError("Unsupported model artifact schema")
    if artifact.get("features")!=FEATURES or "model" not in artifact:
        raise ValueError("Model feature schema does not match this scorer")
    model=artifact["model"]
    if not hasattr(model,"predict_proba") or not hasattr(model,"predict"):
        raise ValueError("Model artifact must support predict and predict_proba")
    ids,x=load_flows(flows_path)
    predictions=model.predict(x)
    probabilities=model.predict_proba(x)
    classes=list(model.named_steps["randomforestclassifier"].classes_) if hasattr(model,"named_steps") else list(artifact.get("classes",[]))
    if len(classes)!=probabilities.shape[1]: raise ValueError("Model classes do not match probability columns")
    model_sha=hashlib.sha256(model_path.read_bytes()).hexdigest()
    scored_at=datetime.now(timezone.utc).isoformat()
    result=[]
    for i,flow_id in enumerate(ids):
        scores={str(classes[j]):float(probabilities[i,j]) for j in range(len(classes))}
        result.append({
            "flow_id":flow_id,
            "predicted_label":int(predictions[i]) if isinstance(predictions[i],(np.integer,int)) else str(predictions[i]),
            "class_scores":scores,
            "score_semantics":"uncalibrated_random_forest_probability",
            "model_artifact_sha256":model_sha,
            "scored_at":scored_at,
            "review_status":"model_output_requires_analyst_review",
        })
    return result,model_sha

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model",type=Path,help="Trained flow-classifier.joblib")
    parser.add_argument("flows",type=Path,help="JSON array emitted by the PCAP flow extractor")
    parser.add_argument("--out",type=Path,default=Path("artifacts/predictions.json"))
    args=parser.parse_args()
    scores,model_sha=score_flows(args.model,args.flows)
    args.out.parent.mkdir(parents=True,exist_ok=True)
    args.out.write_text(json.dumps({"model_artifact_sha256":model_sha,"predictions":scores},indent=2,allow_nan=False),encoding="utf-8")
    print(f"Scored {len(scores)} flows using model {model_sha[:12]}; scores are uncalibrated.")
    return 0

if __name__=="__main__": raise SystemExit(main())
