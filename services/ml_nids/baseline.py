"""CPU Random Forest baseline with optional capture/session-grouped holdout."""
from __future__ import annotations
import argparse, hashlib, json, math
from pathlib import Path
import joblib, numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import accuracy_score, average_precision_score, classification_report, confusion_matrix, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

FEATURES=["duration_ms","packets","bytes","mean_packet_size","bytes_per_second"]

def load_dataset(path:Path, group_field:str|None=None):
    try: rows=json.loads(path.read_text(encoding="utf-8"))
    except (OSError,json.JSONDecodeError) as exc: raise ValueError(f"Unable to read dataset JSON: {exc}") from exc
    if not isinstance(rows,list) or not rows: raise ValueError("Dataset must be a non-empty JSON array")
    xs,ys,groups=[],[],[]
    for n,row in enumerate(rows,1):
        if not isinstance(row,dict): raise ValueError(f"Row {n} must be a JSON object")
        required=FEATURES+["label"]+([group_field] if group_field else [])
        missing=[k for k in required if k not in row]
        if missing: raise ValueError(f"Row {n} is missing: {', '.join(missing)}")
        try: values=[float(row[k]) for k in FEATURES]; label=int(row["label"])
        except (TypeError,ValueError) as exc: raise ValueError(f"Row {n} has non-numeric values") from exc
        if not all(math.isfinite(v) for v in values): raise ValueError(f"Row {n} contains a non-finite feature")
        if isinstance(row["label"],bool) or label!=row["label"]: raise ValueError(f"Row {n} label must be an integer")
        xs.append(values); ys.append(label)
        if group_field:
            group=row[group_field]
            if not isinstance(group,(str,int)) or not str(group).strip(): raise ValueError(f"Row {n} has invalid group")
            groups.append(str(group))
    x=np.asarray(xs,dtype=np.float64); y=np.asarray(ys,dtype=np.int64)
    classes,counts=np.unique(y,return_counts=True)
    if len(classes)<2: raise ValueError("Dataset must contain at least two classes")
    if np.any(counts<2): raise ValueError("Each class must contain at least two examples")
    return (x,y,np.asarray(groups,dtype=str)) if group_field else (x,y)

def _group_split(x,y,groups,classes,seed):
    if len(groups)!=len(y): raise ValueError("groups length must equal sample count")
    unique=np.unique(groups)
    if len(unique)<4: raise ValueError("Grouped holdout needs at least four distinct groups")
    splitter=GroupShuffleSplit(n_splits=min(200,max(40,len(unique)*4)),test_size=.25,random_state=seed)
    candidates=[]
    for train_idx,test_idx in splitter.split(x,y,groups):
        if not np.array_equal(np.unique(y[train_idx]),classes): continue
        if not np.array_equal(np.unique(y[test_idx]),classes): continue
        train_g=set(groups[train_idx]); test_g=set(groups[test_idx])
        if train_g.intersection(test_g): continue
        candidates.append((abs(len(test_idx)/len(y)-.25),train_idx,test_idx,train_g,test_g))
    if not candidates: raise ValueError("No grouped split contains all classes in both partitions; add more labelled groups")
    _,tr,te,tg,vg=min(candidates,key=lambda v:v[0])
    return tr,te,{"split_strategy":"grouped_holdout","group_count":int(len(unique)),
        "train_group_count":len(tg),"test_group_count":len(vg),"group_overlap_count":len(tg.intersection(vg))}

def train_and_evaluate(x,y,random_state=42,n_estimators=250,groups=None):
    classes,counts=np.unique(y,return_counts=True)
    if len(classes)<2 or np.any(counts<2): raise ValueError("Training needs at least two examples per class")
    if groups is not None:
        tr,te,meta=_group_split(x,y,np.asarray(groups,dtype=str),classes,random_state)
        x_train,x_test,y_train,y_test=x[tr],x[te],y[tr],y[te]
    else:
        test_count=max(math.ceil(.25*len(y)),len(classes))
        if len(y)-test_count<len(classes): raise ValueError("Dataset too small for stratified split")
        x_train,x_test,y_train,y_test=train_test_split(x,y,test_size=test_count,random_state=random_state,stratify=y)
        meta={"split_strategy":"stratified_random","group_count":None,"train_group_count":None,"test_group_count":None,"group_overlap_count":None}
    model=make_pipeline(SimpleImputer(strategy="median"),StandardScaler(),
        RandomForestClassifier(n_estimators=n_estimators,class_weight="balanced",random_state=random_state,n_jobs=-1))
    model.fit(x_train,y_train); pred=model.predict(x_test)
    metrics={"accuracy":float(accuracy_score(y_test,pred)),
        "classification_report":classification_report(y_test,pred,output_dict=True,zero_division=0),
        "confusion_matrix":confusion_matrix(y_test,pred).tolist(),
        "test_samples":int(len(y_test)),"train_samples":int(len(y_train)),
        "classes":[int(v) for v in classes],**meta}
    if len(classes)==2:
        pos=classes[-1]; idx=list(model.named_steps["randomforestclassifier"].classes_).index(pos)
        prob=model.predict_proba(x_test)[:,idx]
        metrics["roc_auc"]=float(roc_auc_score(y_test==pos,prob))
        metrics["average_precision"]=float(average_precision_score(y_test==pos,prob))
    else: metrics["roc_auc"]=metrics["average_precision"]=None
    return model,metrics

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("dataset",type=Path); p.add_argument("--out",type=Path,default=Path("artifacts"))
    p.add_argument("--trees",type=int,default=250); p.add_argument("--group-field",help="capture/session grouping field (recommended)")
    a=p.parse_args()
    if not 10<=a.trees<=2000: p.error("--trees must be between 10 and 2000")
    loaded=load_dataset(a.dataset,a.group_field)
    if a.group_field: x,y,groups=loaded
    else: x,y=loaded; groups=None
    model,metrics=train_and_evaluate(x,y,groups=groups,n_estimators=a.trees)
    digest=hashlib.sha256(a.dataset.read_bytes()).hexdigest()
    a.out.mkdir(parents=True,exist_ok=True)
    joblib.dump({"schema_version":1,"model":model,"features":FEATURES,"classes":[int(v) for v in np.unique(y)],
                 "dataset_sha256":digest,"group_field":a.group_field},a.out/"flow-classifier.joblib")
    report={"dataset":a.dataset.name,"dataset_sha256":digest,"model":"RandomForestClassifier","seed":42,
        "features":FEATURES,"group_field":a.group_field,"metrics":metrics,
        "limitations":["Metrics apply only to the supplied dataset and split.",
        "Use --group-field capture_id or session_id to reduce session leakage.",
        "Random stratified splits do not establish cross-campaign generalization.",
        "Synthetic results are not real-world detection validation.",
        "False positives/hour and inference latency require timestamped replay evaluation."]}
    (a.out/"evaluation.json").write_text(json.dumps(report,indent=2,allow_nan=False),encoding="utf-8")
    print(json.dumps(report,indent=2,allow_nan=False)); return 0

if __name__=="__main__": raise SystemExit(main())
