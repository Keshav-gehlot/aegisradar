"""Reproducible CPU baseline for AegisRadar flow classification."""
from __future__ import annotations
import argparse, json
from pathlib import Path
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.impute import SimpleImputer
from sklearn.preprocessing import StandardScaler

FEATURES = ["duration_ms", "packets", "bytes", "mean_packet_size", "bytes_per_second"]

def load_dataset(path: Path):
    rows = json.loads(path.read_text(encoding="utf-8"))
    x = np.asarray([[float(r.get(k, 0)) for k in FEATURES] for r in rows], dtype=float)
    y = np.asarray([int(r["label"]) for r in rows], dtype=int)
    if len(set(y.tolist())) < 2: raise ValueError("Dataset must contain at least two classes")
    return x, y

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--out", type=Path, default=Path("artifacts"))
    args = parser.parse_args()
    x, y = load_dataset(args.dataset)
    x_train, x_test, y_train, y_test = train_test_split(x, y, test_size=.25, random_state=42, stratify=y)
    model = make_pipeline(SimpleImputer(strategy="median"), StandardScaler(), RandomForestClassifier(n_estimators=250, class_weight="balanced", random_state=42, n_jobs=-1))
    model.fit(x_train, y_train)
    pred = model.predict(x_test)
    args.out.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "features": FEATURES}, args.out / "flow-classifier.joblib")
    report = classification_report(y_test, pred, output_dict=True, zero_division=0)
    (args.out / "evaluation.json").write_text(json.dumps({"report": report, "confusion_matrix": confusion_matrix(y_test, pred).tolist(), "features": FEATURES, "seed": 42}, indent=2))
    print(json.dumps(report, indent=2))

if __name__ == "__main__": main()
