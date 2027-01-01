import json
import tempfile
import unittest
from pathlib import Path
import numpy as np

from ml_nids.torch_baseline import train_and_save
from ml_nids.torch_score import score_flows


class TorchBaselineTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        rows = []
        for group in range(8):
            for label in (0, 1):
                scale = 1 if label == 0 else 7
                index = group + 1
                rows.append({
                    "duration_ms": float(index) * scale,
                    "packets": (index + 2) * scale,
                    "bytes": (index + 10) * scale * 100,
                    "mean_packet_size": (index + 32) * scale,
                    "bytes_per_second": (index + 50) * scale * 10,
                    "label": label,
                    "capture_id": f"capture-{group}",
                })
        self.dataset = self.root / "labelled-flows.json"
        self.dataset.write_text(json.dumps(rows), encoding="utf-8")
        self.flows = self.root / "flows.json"
        self.flows.write_text(json.dumps([{
            "flow_id": "1" * 24,
            "duration_ms": 3.0,
            "packets": 4,
            "bytes": 500,
            "mean_packet_size": 125,
            "bytes_per_second": 200,
        }]), encoding="utf-8")
        self.out = self.root / "artifacts"

    def tearDown(self):
        self.tmp.cleanup()

    def test_cpu_train_and_grouped_holdout(self):
        report = train_and_save(
            self.dataset, self.out, group_field="capture_id",
            device_name="cpu", epochs=3, batch_size=8, seed=7,
        )
        self.assertEqual(report["device"], "cpu")
        self.assertEqual(report["device_name"], "CPU")
        self.assertTrue(report["torch_version"])
        self.assertIn("cuda_runtime", report)
        self.assertEqual(report["metrics"]["split_strategy"], "grouped_holdout")
        self.assertEqual(report["metrics"]["group_overlap_count"], 0)
        self.assertTrue((self.out / "flow-mlp.pt").exists())
        self.assertTrue((self.out / "flow-mlp-evaluation.json").exists())

    def test_saved_model_scores_flow_in_cpu_mode(self):
        train_and_save(
            self.dataset, self.out, group_field="capture_id",
            device_name="cpu", epochs=2, batch_size=8, seed=7,
        )
        results, digest, device = score_flows(
            self.out / "flow-mlp.pt", self.flows, "cpu"
        )
        self.assertEqual(device, "cpu")
        self.assertEqual(len(digest), 64)
        self.assertEqual(results[0]["flow_id"], "1" * 24)
        self.assertAlmostEqual(sum(results[0]["class_scores"].values()), 1.0, places=5)
        self.assertEqual(
            results[0]["score_semantics"],
            "uncalibrated_pytorch_mlp_probability",
        )
        self.assertEqual(
            results[0]["review_status"],
            "model_output_requires_analyst_review",
        )

    def test_cuda_mode_fails_clearly_when_unavailable(self):
        import torch
        if torch.cuda.is_available():
            self.skipTest("CUDA is available on this runner.")
        with self.assertRaises(RuntimeError):
            train_and_save(
                self.dataset, self.out, group_field="capture_id",
                device_name="cuda", epochs=1,
            )


if __name__ == "__main__":
    unittest.main()
