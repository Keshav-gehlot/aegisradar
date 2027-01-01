"""Score flow JSON with a saved PyTorch FlowMLP artifact."""
from __future__ import annotations
import argparse
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
import numpy as np
import torch

from ml_nids.baseline import FEATURES
from ml_nids.score import load_flows
from ml_nids.torch_model import FlowMLP


def score_flows(model_path: Path, flows_path: Path, device_name: str = "auto"):
    try:
        artifact = torch.load(model_path, map_location="cpu", weights_only=True)
    except Exception as exc:
        raise ValueError(f"Unable to load PyTorch model artifact: {exc}") from exc
    if not isinstance(artifact, dict) or artifact.get("schema_version") != 1:
        raise ValueError("Unsupported PyTorch model artifact schema.")
    if artifact.get("model_type") != "flow_mlp" or artifact.get("features") != FEATURES:
        raise ValueError("Model type or feature schema does not match this scorer.")
    classes = artifact.get("classes")
    hidden_dims = artifact.get("hidden_dims")
    if not isinstance(classes, list) or len(classes) < 2:
        raise ValueError("Model artifact has an invalid class list.")
    if not isinstance(hidden_dims, list) or not all(isinstance(v, int) and v > 0 for v in hidden_dims):
        raise ValueError("Model artifact has invalid hidden dimensions.")
    mean = np.asarray(artifact.get("input_mean"), dtype=np.float32)
    scale = np.asarray(artifact.get("input_scale"), dtype=np.float32)
    if mean.shape != (len(FEATURES),) or scale.shape != (len(FEATURES),):
        raise ValueError("Model artifact has invalid preprocessing parameters.")
    scale = np.where(scale == 0, 1.0, scale)

    device = torch.device(
        "cuda" if device_name == "auto" and torch.cuda.is_available()
        else "cpu" if device_name == "auto" else device_name
    )
    if device.type == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA was requested but is not available.")

    flow_ids, features = load_flows(flows_path)
    normalized = ((features - mean) / scale).astype(np.float32)
    model = FlowMLP(len(FEATURES), len(classes), tuple(hidden_dims))
    model.load_state_dict(artifact["state_dict"])
    model.to(device)
    model.eval()
    with torch.no_grad():
        logits = model(torch.from_numpy(normalized).to(device))
        probabilities = torch.softmax(logits, dim=1).cpu().numpy()

    model_sha256 = hashlib.sha256(model_path.read_bytes()).hexdigest()
    scored_at = datetime.now(timezone.utc).isoformat()
    predictions = []
    for row_index, flow_id in enumerate(flow_ids):
        class_scores = {
            str(classes[column]): float(probabilities[row_index, column])
            for column in range(len(classes))
        }
        label = classes[int(probabilities[row_index].argmax())]
        predictions.append({
            "flow_id": flow_id,
            "predicted_label": str(label),
            "class_scores": class_scores,
            "score_semantics": "uncalibrated_random_forest_probability",
            "model_artifact_sha256": model_sha256,
            "scored_at": scored_at,
            "review_status": "model_output_requires_analyst_review",
        })
    return predictions, model_sha256, str(device)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("flows", type=Path)
    parser.add_argument("--out", type=Path, default=Path("artifacts/torch-predictions.json"))
    parser.add_argument("--device", choices=("auto", "cpu", "cuda"), default="auto")
    args = parser.parse_args()
    try:
        predictions, model_sha256, device = score_flows(
            args.model, args.flows, args.device
        )
    except (OSError, ValueError, RuntimeError) as exc:
        parser.error(str(exc))
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps({
            "model_artifact_sha256": model_sha256,
            "device": device,
            "predictions": predictions,
        }, indent=2, allow_nan=False),
        encoding="utf-8",
    )
    print(
        f"Scored {len(predictions)} flows on {device}; "
        f"scores are uncalibrated and require analyst review."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
