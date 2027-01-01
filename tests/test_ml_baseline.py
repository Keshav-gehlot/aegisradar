import json
import tempfile
import unittest
from pathlib import Path

import numpy as np

from ml_nids.baseline import FEATURES, load_dataset, train_and_evaluate


class BaselineTests(unittest.TestCase):
    def _dataset(self, directory):
        rows = []
        for label in (0, 1):
            for i in range(8):
                scale = 1 if label == 0 else 8
                rows.append({
                    "duration_ms": float(i + 1) * scale,
                    "packets": (i + 2) * scale,
                    "bytes": (i + 10) * scale * 100,
                    "mean_packet_size": (i + 32) * scale,
                    "bytes_per_second": (i + 50) * scale * 10,
                    "label": label,
                })
        path = Path(directory) / "flows.json"
        path.write_text(json.dumps(rows), encoding="utf-8")
        return path

    def test_load_and_train_synthetic_smoke_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            x, y = load_dataset(self._dataset(tmp))
            self.assertEqual(x.shape, (16, len(FEATURES)))
            self.assertEqual(set(y.tolist()), {0, 1})
            model, metrics = train_and_evaluate(x, y, n_estimators=20)
            self.assertEqual(metrics["train_samples"] + metrics["test_samples"], 16)
            self.assertIn("roc_auc", metrics)
            self.assertTrue(hasattr(model, "predict"))

    def test_missing_feature_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps([{"label": 0}]), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_dataset(path)

    def test_non_finite_feature_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = []
            for label in (0, 1):
                for _ in range(2):
                    row = {key: 1 for key in FEATURES}
                    row["label"] = label
                    rows.append(row)
            rows[0]["bytes"] = float("nan")
            path = Path(tmp) / "bad.json"
            path.write_text(json.dumps(rows), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_dataset(path)

    def test_single_class_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            rows = []
            for _ in range(4):
                row = {key: 1 for key in FEATURES}
                row["label"] = 0
                rows.append(row)
            path = Path(tmp) / "single.json"
            path.write_text(json.dumps(rows), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_dataset(path)


if __name__ == "__main__":
    unittest.main()
