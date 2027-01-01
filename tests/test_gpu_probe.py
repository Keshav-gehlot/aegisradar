import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "services" / "ml_nids" / "gpu_probe.py"
SPEC = importlib.util.spec_from_file_location("gpu_probe", SCRIPT)
gpu_probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(gpu_probe)

class GpuProbeTests(unittest.TestCase):
    def test_missing_torch_is_reported_without_import_crash(self):
        with patch.dict(sys.modules, {"torch": None}):
            report = gpu_probe.probe_cuda()
        self.assertFalse(report["available"])
        self.assertFalse(report["torch_installed"])

    def test_cuda_disabled_torch_build_reports_reason(self):
        class FakeCuda:
            @staticmethod
            def is_available():
                return False
        class FakeTorch:
            __version__ = "test"
            cuda = FakeCuda()
            class version:
                cuda = None
        report = gpu_probe.probe_cuda(FakeTorch)
        self.assertFalse(report["available"])
        self.assertTrue(report["torch_installed"])
        self.assertIn("CUDA", report["reason"])

if __name__ == "__main__":
    unittest.main()
