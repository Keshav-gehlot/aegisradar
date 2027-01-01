# RTX 2060 / PyTorch CUDA readiness

The GeForce RTX 2060 is listed by NVIDIA at compute capability **7.5 (Turing)**. Current PyTorch release guidance includes Turing (SM 7.5) in its CUDA-enabled Windows wheel support matrix. Use the official selector each time you install: the available CUDA wheel versions and supported Python builds change over time.

- NVIDIA GPU compute-capability table: https://developer.nvidia.com/cuda/gpus
- PyTorch release CUDA support matrix: https://github.com/pytorch/pytorch/blob/main/RELEASE.md
- PyTorch Windows install selector: https://pytorch.org/get-started/locally/

## Install and verify

Use the PyTorch selector for Windows + Pip + Python and select a CUDA build that lists Turing / compute capability 7.5 support. Install the project ML dependencies in the same Python environment:

```powershell
python -m pip install -r services/ml_nids/requirements.txt
```

Then run the local probe:

```powershell
.\scripts\verify-gpu.ps1 -RequireCuda
```

The probe reports the PyTorch version, bundled CUDA runtime, GPU name, compute capability and device memory. It then runs and synchronizes a real 512×512 CUDA matrix multiplication. This confirms basic CUDA runtime access, not model performance or that every training dataset fits within the RTX 2060's 6 GB VRAM.

## Train and score the MLP on the RTX 2060

```powershell
$env:PYTHONPATH = "services"
python services/ml_nids/torch_baseline.py datasets/fixtures/flows.synthetic.labelled.json --group-field capture_id --device cuda --epochs 50 --out artifacts\mlp-demo
python services/ml_nids/torch_score.py artifacts\mlp-demo\flow-mlp.pt artifacts\flows.json --device cuda --out artifacts\mlp-demo\predictions.json
python scripts/import-detections.py artifacts\mlp-demo\predictions.json --dry-run
```

The trainer records the PyTorch version, CUDA runtime, device name, compute capability and total GPU memory in its evaluation JSON. For research claims, replace the synthetic demonstration fixture with independently labelled authorized capture data and retain capture/session identifiers. The MLP emits uncalibrated scores that require analyst review.

The scikit-learn Random Forest remains the CPU benchmark. The PyTorch MLP runs in host Python on Windows, not inside Docker GPU passthrough. The Day 1 Compose stack does not require CUDA.
