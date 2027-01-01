# RTX 2060 / PyTorch CUDA readiness

The RTX 2060 is a Turing GPU (compute capability 7.5). NVIDIA's CUDA 13.0 documentation lists Turing as supported, and PyTorch's release guidance says CUDA 13.x builds retain Turing (SM 7.5) support. Use the current official PyTorch Windows installer selector rather than copying an old CUDA wheel command; PyTorch's supported wheel matrix can change between releases.

- PyTorch Windows install selector: https://pytorch.org/get-started/locally/
- NVIDIA CUDA 13.0 release notes: https://docs.nvidia.com/cuda/archive/13.0.0/cuda-toolkit-release-notes/
- PyTorch release/packaging guidance: https://dev-discuss.pytorch.org/t/notice-cuda-12-6-wheels-will-no-longer-be-published-from-pytorch-2-15-drops-maxwell-pascal-volta/3432

## Probe the workstation

After installing a CUDA-enabled PyTorch build into the same Python environment used for AegisRadar:

```powershell
.\scripts\verify-gpu.ps1 -RequireCuda
```

The probe reports the PyTorch version, CUDA runtime bundled with the wheel, GPU name, compute capability and device memory. It then runs a real 512×512 CUDA matrix multiplication and synchronizes the device. This verifies basic runtime access; it does not benchmark model training or prove that the 6 GB VRAM budget is sufficient for every dataset/model.

Do not install the full CUDA Toolkit solely because a PyTorch wheel includes CUDA runtime libraries; follow the current PyTorch installation selector and install a compatible NVIDIA display driver. The Day 1 Compose stack continues to run without GPU passthrough. GPU model work is performed by host Python on Windows, not inside Docker.
