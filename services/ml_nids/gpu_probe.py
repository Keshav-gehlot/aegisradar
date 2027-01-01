"""Inspect PyTorch CUDA visibility and run a small GPU matrix-multiply smoke test."""
from __future__ import annotations
import argparse
import json
import sys
from typing import Any

def probe_cuda(torch_module: Any | None = None) -> dict[str, Any]:
    if torch_module is None:
        try:
            import torch as torch_module
        except ImportError:
            return {
                "available": False,
                "torch_installed": False,
                "reason": "PyTorch is not installed in this Python environment.",
            }

    report: dict[str, Any] = {
        "available": False,
        "torch_installed": True,
        "torch_version": str(getattr(torch_module, "__version__", "unknown")),
        "cuda_build": getattr(getattr(torch_module, "version", None), "cuda", None),
    }
    cuda = getattr(torch_module, "cuda", None)
    if cuda is None or not cuda.is_available():
        report["reason"] = (
            "CUDA is not available. Check that this is a CUDA-enabled PyTorch build, "
            "the NVIDIA driver is installed, and the driver supports the selected runtime."
        )
        return report

    device_index = int(cuda.current_device())
    properties = cuda.get_device_properties(device_index)
    capability = tuple(int(part) for part in cuda.get_device_capability(device_index))
    report.update({
        "available": True,
        "device_index": device_index,
        "device_name": str(cuda.get_device_name(device_index)),
        "compute_capability": ".".join(str(part) for part in capability),
        "total_memory_bytes": int(properties.total_memory),
    })

    # Perform a tiny real operation so this is more than a driver visibility check.
    device = f"cuda:{device_index}"
    left = torch_module.ones((512, 512), device=device)
    right = torch_module.ones((512, 512), device=device)
    result = torch_module.mm(left, right)
    cuda.synchronize(device_index)
    checksum = float(result[0, 0].item())
    if checksum != 512.0:
        raise RuntimeError(f"CUDA smoke test returned unexpected checksum: {checksum}")
    report["matrix_multiply_smoke_test"] = "passed"
    report["matrix_multiply_checksum"] = checksum
    report["reason"] = "PyTorch completed a CUDA matrix multiplication successfully."
    return report

def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--require-cuda", action="store_true",
                        help="Return exit code 1 if CUDA is not available.")
    args = parser.parse_args()
    try:
        report = probe_cuda()
    except Exception as exc:
        print(json.dumps({"available": False, "reason": str(exc)}, indent=2))
        return 1
    print(json.dumps(report, indent=2))
    if args.require_cuda and not report.get("available"):
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
