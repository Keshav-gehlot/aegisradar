"""Reproducible CPU baseline for AegisRadar flow classification.

Input format: a JSON array of labelled flow records with all FEATURES present.
This module deliberately avoids GPU-specific dependencies so CI can validate
the pipeline independently of a workstation GPU.
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.impute import SimpleImputer
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

FEATURES = [
    "duration_ms",
    "packets",
    "bytes",
    "mean_packet_size",
    "bytes_per_second",
]


def load_dataset(path: Path) -> tuple[np.ndarray, np.ndarray]:
    try:
        rows: Any = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Unable to read dataset JSON: {exc}") from exc
    if not isinstance(rows, list) or not rows:
        raise ValueError("Dataset must be a non-empty JSON array")

    features: list[list[float]] = []
    labels: list[int] = []
    for row_number, row in enumerate(rows, 1):
        if not isinstance(row, dict):
            raise ValueError(f"Row {row_number} must be a JSON object")
        missing = [name for name in FEATURES + ["label"] if name not in row]
        if missing:
            raise ValueError(f"Row {row_number} is missing: {', '.join(missing)}")
        try:
            values = [float(row[name]) for name in FEATURES]
            label = int(row["label"])
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Row {row_number} has a non-numeric feature or label") from exc
        if not all(math.isfinite(value) for value in values):
            raise ValueError(f"Row {row_number} contains a non-finite feature")
        if isinstance(row["label"], bool) or label != row["label"]:
            raise ValueError(f"Row {row_number} label must be an integer")
        features.append(values)
        labels.append(label)

    x = np.asarray(features, dtype=np.float64)
    y = np.asarray(labels, dtype=np.int64)
    classes, counts = np.unique(y, return_counts=True)
    if len(classes) < 2:
        raise ValueError("Dataset must contain at least two classes")
    if np.any(counts < 2):
        raise ValueError("Each class must contain at least two examples")
    return x, y


def train_and_evaluate(
    x: np.ndarray,
    y: np.ndarray,
    random_state: int = 42,
    n_estimators: int = 250,
) -> tuple[Any, dict[str, Any]]:
    classes = np.unique(y)
    if len(classes) < 2:
        raise ValueError("Training requires at least two classes")
    _, counts = np.unique(y, return_counts=True)
    if np.any(counts < 2):
        raise ValueError("Each class needs at least two examples for a stratified split")
    test_count = max(int(math.ceil(0.25 * len(y))), len(classes))
    if len(y) - test_count < len(classes):
        raise ValueError("Dataset is too small for a stratified train/test split")

    x_train, x_test, y_train, y_test = train_test_split(
        x,
        y,
        test_size=test_count,
        random_state=random_state,
        stratify=y,
    )
    model = make_pipeline(
        SimpleImputer(strategy="median"),
        StandardScaler(),
        RandomForestClassifier(
            n_estimators=n_estimators,
            class_weight="balanced",
            random_state=random_state,
            n_jobs=-1,
        ),
    )
    model.fit(x_train, y_train)
    predictions = model.predict(x_test)
    metrics: dict[str, Any] = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "classification_report": classification_report(
            y_test, predictions, output_dict=True, zero_division=0
        ),
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "test_samples": int(len(y_test)),
        "train_samples": int(len(y_train)),
        "classes": [int(value) for value in classes],
    }
    if len(classes) == 2:
        positive_class = classes[-1]
        positive_index = list(model.named_steps["randomforestclassifier"].classes_).index(
            positive_class
        )
        probabilities = model.predict_proba(x_test)[:, positive_index]
        metrics["roc_auc"] = float(roc_auc_score(y_test == positive_class, probabilities))
        metrics["average_precision"] = float(
            average_precision_score(y_test == positive_class, probabilities)
        )
    else:
        metrics["roc_auc"] = None
        metrics["average_precision"] = None
    return model, metrics


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--out", type=Path, default=Path("artifacts"))
    parser.add_argument("--trees", type=int, default=250)
    args = parser.parse_args()
    if args.trees < 10 or args.trees > 2000:
        parser.error("--trees must be between 10 and 2000")

    x, y = load_dataset(args.dataset)
    model, metrics = train_and_evaluate(x, y, n_estimators=args.trees)
    args.out.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "schema_version": 1,
            "model": model,
            "features": FEATURES,
            "classes": [int(value) for value in np.unique(y)],
        },
        args.out / "flow-classifier.joblib",
    )
    report = {
        "dataset": args.dataset.name,
        "dataset_kind": "caller-supplied; provenance must be recorded by the dataset owner",
        "model": "RandomForestClassifier",
        "seed": 42,
        "features": FEATURES,
        "metrics": metrics,
        "limitations": [
            "Metrics describe only the supplied dataset and split.",
            "Synthetic fixture results are not real-world detection validation.",
            "False positives per hour and inference latency require timestamped replay evaluation.",
        ],
    }
    (args.out / "evaluation.json").write_text(
        json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
    )
    print(json.dumps(metrics, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
