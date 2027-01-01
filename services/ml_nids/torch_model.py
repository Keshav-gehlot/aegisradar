"""Small flow MLP shared by the trainer and offline scorer."""
from __future__ import annotations

import torch
from torch import nn

DEFAULT_HIDDEN_DIMS = (64, 32)


class FlowMLP(nn.Module):
    def __init__(self, input_features: int, classes: int,
                 hidden_dims: tuple[int, ...] = DEFAULT_HIDDEN_DIMS) -> None:
        super().__init__()
        layers: list[nn.Module] = []
        previous = input_features
        for width in hidden_dims:
            layers.extend((nn.Linear(previous, width), nn.ReLU(), nn.Dropout(p=0.15)))
            previous = width
        layers.append(nn.Linear(previous, classes))
        self.network = nn.Sequential(*layers)

    def forward(self, features: torch.Tensor) -> torch.Tensor:
        return self.network(features)
