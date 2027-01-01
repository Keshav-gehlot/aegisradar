# RTX 2060 / PyTorch CUDA readiness

The RTX 2060 is a Turing GPU (compute capability 7.5). NVIDIA's CUDA 13.0 documentation lists Turing as supported, and PyTorch release guidance says CUDA 13.x builds retain Turing (SM 7.5) support. Use the current official PyTorch Windows installer selector rather than copying an old wheel command; the supported wheel matrix can change between releases.

- PyTorch Windows install selector: https://pytorch.org/get-started/locally/
- NVIDIA CUDA 13.0 release notes: https://docs.nvidia.com/cuda/archive/13.0.0/cuda-toolkit-release-notes/
- PyTorch release/packaging guidance: https://dev-discuss.pytorch.org/t/notice-cuda-12-6-wheels-will-no-longer-be-published-from-pytorch-2-15-drops-maxwell-pascal-volta/3432

## Install and verify

Use the PyTorch selector for Windows + Pip + Python and choose its current CUDA build. Install the project ML requirements in the same Python environment:

```powershell
python -m pip install -r services/ml_nids/requirements.txt
```

Then run the local probe:

```powershell
.\scripts\verify-gpu.ps1 -RequireCuda
```

The probe reports the PyTorch version, CUDA runtime bundled with the wheel, GPU name, compute capability and device memory. It then runs a real 512×512 CUDA matrix multiplication and synchronizes the device. This verifies basic runtime access; it does not benchmark model training or prove that every model/dataset fits the 6 GB VRAM budget.

## Train and score the MLP on the RTX 2060

```powershell
$env:PYTHONPATH = "services"
python services/ml_nids/torch_baseline.py .\datasets\labelled-flows.json --group-field capture_id --device cuda --epochs 50
python services/ml_nids/torch_score.py artifacts\flow-mlp.pt artifacts\flows.json --device cuda --out artifacts\torch-predictions.json
python scripts/import-detections.py artifacts\torch-predictions.json --dry-run
```

After validating the import output, omit `--dry-run` to send the scores to the local API. Score records are tagged as uncalibrated PyTorch MLP probabilities and require analyst review.

The original scikit-learn Random Forest remains a CPU baseline. The PyTorch MLP uses host Python on Windows, not Docker GPU passthrough. Day 1's Compose stack does not require CUDA.
