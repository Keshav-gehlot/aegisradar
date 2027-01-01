"""Conservative request-to-ground-truth correlation primitives.

Only a trace ID from a separately verified instrumentation source can produce
a confirmed correlation. This module does not infer identity from timestamps,
IP addresses, or approximate flow overlap.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable, Literal

TRACE_ID_RE = re.compile(r"^[0-9a-f]{32}$")
Verdict = Literal["confirmed", "unverified", "no_match"]


@dataclass(frozen=True)
class GroundTruthObservation:
    event_id: str
    trace_id: str
    source: str


@dataclass(frozen=True)
class CorrelationResult:
    verdict: Verdict
    trace_id: str
    matched_event_ids: tuple[str, ...]
    matched_sources: tuple[str, ...]
    reason: str


def correlate_trace(
    proxy_trace_id: str,
    observations: Iterable[GroundTruthObservation],
    trusted_sources: frozenset[str],
) -> CorrelationResult:
    """Correlate by exact trace ID and an externally managed source trust set."""
    if not TRACE_ID_RE.fullmatch(proxy_trace_id):
        raise ValueError("proxy_trace_id must be 32 lowercase hexadecimal characters")

    matches = tuple(
        item for item in observations
        if item.trace_id == proxy_trace_id
    )
    trusted = tuple(item for item in matches if item.source in trusted_sources)
    if trusted:
        return CorrelationResult(
            verdict="confirmed",
            trace_id=proxy_trace_id,
            matched_event_ids=tuple(item.event_id for item in trusted),
            matched_sources=tuple(sorted({item.source for item in trusted})),
            reason="exact trace ID matched server-verified instrumentation",
        )
    if matches:
        return CorrelationResult(
            verdict="unverified",
            trace_id=proxy_trace_id,
            matched_event_ids=tuple(item.event_id for item in matches),
            matched_sources=tuple(sorted({item.source for item in matches})),
            reason="trace ID matched, but no matching source is in the trusted registry",
        )
    return CorrelationResult(
        verdict="no_match",
        trace_id=proxy_trace_id,
        matched_event_ids=(),
        matched_sources=(),
        reason="no ground-truth observation contains this trace ID",
    )
