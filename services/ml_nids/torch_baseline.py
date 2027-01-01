"""Train a PyTorch flow MLP on CPU or CUDA with capture/session holdout."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Any

import numpy as np
import torch
from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from ml_nids.baseline import FEATURES, _group_split, load_dataset
from ml_nids.torch_model import DEFAULT_HIDDEN_DIMS, FlowMLP


def choose_device(requested: str) -> torch.device:
    if requested == "auto":
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    if requested == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA was requested but torch.cuda.is_available() is false.")
    if requested not in {"cpu", "cuda"}:
        raise ValueError("device must be auto, cpu, or cuda")
    return torch.device(requested)


def split_dataset(x, y, groups, seed: int):
    classes = np.unique(y)
    if groups is not None:
        train_idx, test_idx, metadata = _group_split(
            x, y, np.asarray(groups, dtype=str), classes, seed
        )
        return x[train_idx], x[test_idx], y[train_idx], y[test_idx], metadata

    _, counts = np.unique(y, return_counts=True)
    if len(classes) < 2 or np.any(counts < 2):
        raise ValueError("Training requires at least two examples per class.")
    test_count = max(int(np.ceil(0.25 * len(y))), len(classes))
    if len(y) - test_count < len(classes):
        raise ValueError("Dataset is too small for a stratified train/test split.")
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=test_count, random_state=seed, stratify=y
    )
    return x_train, x_test, y_train, y_test, {
        "split_strategy": "stratified_random",
        "group_count": None,
        "train_group_count": None,
        "test_group_count": None,
        "group_overlap_count": None,
    }


def train_and_save(
    dataset_path: Path,
    output_dir: Path,
    *,
    group_field: str | None = None,
    device_name: str = "auto",
    epochs: int = 50,
    batch_size: int = 256,
    learning_rate: float = 1e-3,
    seed: int = 42,
) -> dict[str, Any]:
    if epochs < 1 or epochs > 1000:
        raise ValueError("epochs must be between 1 and 1000")
    if batch_size < 1 or batch_size > 8192:
        raise ValueError("batch_size must be between 1 and 8192")
    if not 1e-6 <= learning_rate <= 1.0:
        raise ValueError("learning_rate must be between 1e-6 and 1.0")

    loaded = load_dataset(dataset_path, group_field=group_field)
    if group_field:
        x, y, groups = loaded
    else:
        x, y = loaded
        groups = None

    x_train, x_test, y_train, y_test, split_metadata = split_dataset(
        x, y, groups, seed
    )
    classes = np.unique(y)
    y_train_encoded = np.searchsorted(classes, y_train)
    y_test_encoded = np.searchsorted(classes, y_test)

    # Fit preprocessing on training data only. The test set remains unseen.
    scaler = StandardScaler()
    x_train_scaled = scaler.fit_transform(x_train).astype(np.float32)
    x_test_scaled = scaler.transform(x_test).astype(np.float32)

    device = choose_device(device_name)
    torch.manual_seed(seed)
    if device.type == "cuda":
        torch.cuda.manual_seed_all(seed)

    model = FlowMLP(len(FEATURES), len(classes)).to(device)
    class_counts = np.bincount(y_train_encoded, minlength=len(classes))
    class_weights = len(y_train_encoded) / (
        len(classes) * np.maximum(class_counts, 1)
    )
    loss_weights = torch.tensor(class_weights, dtype=torch.float32, device=device)
    criterion = nn.CrossEntropyLoss(weight=loss_weights)
    optimizer = torch.optim.AdamW(
        model.parameters(), lr=learning_rate, weight_decay=1e-4
    )

    train_dataset = TensorDataset(
        torch.from_numpy(x_train_scaled),
        torch.from_numpy(y_train_encoded.astype(np.int64)),
    )
    generator = torch.Generator()
    generator.manual_seed(seed)
    loader = DataLoader(
        train_dataset,
        batch_size=min(batch_size, len(train_dataset)),
        shuffle=True,
        num_workers=0,
        generator=generator,
        pin_memory=(device.type == "cuda"),
    )

    model.train()
    for _epoch in range(epochs):
        for batch_x, batch_y in loader:
            batch_x = batch_x.to(device, non_blocking=(device.type == "cuda"))
            batch_y = batch_y.to(device, non_blocking=(device.type == "cuda"))
            optimizer.zero_grad(set_to_none=True)
            logits = model(batch_x)
            loss = criterion(logits, batch_y)
            loss.backward()
            optimizer.step()

    model.eval()
    with torch.no_grad():
        test_tensor = torch.from_numpy(x_test_scaled).to(device)
        logits = model(test_tensor)
        probabilities = torch.softmax(logits, dim=1).cpu().numpy()
    encoded_predictions = probabilities.argmax(axis=1)
    predictions = classes[encoded_predictions]

    metrics: dict[str, Any] = {
        "accuracy": float(accuracy_score(y_test, predictions)),
        "classification_report": classification_report(
            y_test, predictions, output_dict=True, zero_division=0
        ),
        "confusion_matrix": confusion_matrix(y_test, predictions).tolist(),
        "train_samples": int(len(y_train)),
        "test_samples": int(len(y_test)),
        "classes": [int(value) for value in classes],
        **split_metadata,
    }
    if len(classes) == 2:
        positive_class = classes[-1]
        metrics["roc_auc"] = float(
            roc_auc_score(y_test == positive_class, probabilities[:, -1])
        )
        metrics["average_precision"] = float(
            average_precision_score(y_test == positive_class, probabilities[:, -1])
        )
    else:
        metrics["roc_auc"] = None
        metrics["average_precision"] = None

    dataset_sha256 = hashlib.sha256(dataset_path.read_bytes()).hexdigest()
    output_dir.mkdir(parents=True, exist_ok=True)
    model_path = output_dir / "flow-mlp.pt"
    artifact = {
        "schema_version": 1,
        "model_type": "flow_mlp",
        "features": FEATURES,
        "classes": [int(value) for value in classes],
        "hidden_dims": list(DEFAULT_HIDDEN_DIMS),
        "input_mean": scaler.mean_.astype(float).tolist(),
        "input_scale": scaler.scale_.astype(float).tolist(),
        "state_dict": {
            key: value.detach().cpu()
            for key, value in model.state_dict().items()
        },
        "dataset_sha256": dataset_sha256,
        "seed": seed,
    }
    torch.save(artifact, model_path)
    model_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()

    device_metadata: dict[str, Any] = {
        "torch_version": str(torch.__version__),
        "cuda_runtime": torch.version.cuda,
        "device": str(device),
        "device_name": (
            torch.cuda.get_device_name(device)
            if device.type == "cuda" else "CPU"
        ),
    }
    if device.type == "cuda":
        properties = torch.cuda.get_device_properties(device)
        device_metadata.update({
            "gpu_compute_capability": ".".join(
                str(part) for part in torch.cuda.get_device_capability(device)
            ),
            "gpu_total_memory_bytes": int(properties.total_memory),
        })

    report = {
        "dataset": dataset_path.name,
        "dataset_sha256": dataset_sha256,
        "model": "PyTorch FlowMLP",
        "model_artifact": model_path.name,
        "model_artifact_sha256": model_sha256,
        **device_metadata,
        "epochs": epochs,
        "batch_size": batch_size,
        "learning_rate": learning_rate,
        "seed": seed,
        "group_field": group_field,
        "features": FEATURES,
        "metrics": metrics,
        "limitations": [
            "Metrics apply only to the supplied dataset and holdout split.",
            "Class scores from this model are not probability-calibrated.",
            "Synthetic results are a mechanics smoke test, not real-world validation.",
            "False positives/hour and inference latency require timestamped replay.",
        ],
    }
    (output_dir / "flow-mlp-evaluation.json").write_text(
        json.dumps(report, indent=2, allow_nan=False), encoding="utf-8"
    )
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("--out", type=Path, default=Path("artifacts"))
    parser.add_argument("--group-field")
    parser.add_argument("--device", choices=("auto", "cpu", "cuda"), default="auto")
    parser.add_argument("--epochs", type=int, default=50)
    parser.add_argument("--batch-size", type=int, default=256)
    parser.add_argument("--learning-rate", type=float, default=1e-3)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    try:
        report = train_and_save(
            args.dataset, args.out, group_field=args.group_field,
            device_name=args.device, epochs=args.epochs,
            batch_size=args.batch_size, learning_rate=args.learning_rate,
            seed=args.seed,
        )
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    print(json.dumps(report, indent=2, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
