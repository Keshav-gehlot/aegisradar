# Research evaluation protocol

## Dataset integrity and splits
- Freeze dataset versions and record SHA-256 checksums.
- Preserve capture, session and campaign identifiers through flow extraction and labelling.
- Prefer `--group-field capture_id` or `--group-field session_id` so related samples do not cross train/test partitions.
- The trainer reports its split strategy and verifies zero group overlap for grouped holdout.
- Use stratified-random splits only for smoke tests or when group metadata is unavailable; label this limitation.
- Keep a final campaign/time-based holdout untouched until the model and thresholds are frozen.

## Model comparison and metrics
- Compare a simple statistical baseline, Random Forest, PyTorch MLP and Isolation Forest.
- Report class balance, confusion matrix, precision, recall, F1, PR-AUC, ROC-AUC, false positives/hour and p50/p95 inference latency.
- Run ablations for flow features, trace correlation and ground-truth labels.
- Use repeated seeds and confidence intervals where sample size permits.
- Keep the CPU Random Forest as the benchmark; report PyTorch MLP device, CUDA/PyTorch version, GPU memory, epochs and batch size.
- Treat softmax/Random Forest outputs as uncalibrated scores until a separate calibration protocol is evaluated.

## Evidence quality
- Label synthetic and replay-generated results clearly; do not present them as real-world validation.
- Keep UMAP visualization exploratory; do not use its coordinates as detection ground truth.
- Do not claim novelty or superiority until compared against relevant published baselines.
- Report capture provenance, label source, timestamp coverage, class imbalance and known data gaps.
