# Research evaluation protocol

- Freeze dataset versions and record SHA-256 checksums.
- Split by capture/session/time; do not randomly mix packets from the same session across train and test.
- Compare a simple statistical baseline, Random Forest and Isolation Forest.
- Report class balance, confusion matrix, precision, recall, F1, PR-AUC, ROC-AUC, false positives/hour and p50/p95 inference latency.
- Run ablations for flow features, trace correlation and ground-truth labels.
- Use repeated seeds and confidence intervals where sample size permits.
- Label synthetic and replay-generated results clearly; do not present them as real-world validation.
- Keep UMAP visualization exploratory; do not use its coordinates as a detection ground truth.
- Do not claim novelty or superiority until compared against relevant published baselines.
