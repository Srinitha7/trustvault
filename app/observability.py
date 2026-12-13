"""Request latency metrics, structured request IDs, and live SLO tracking."""

from __future__ import annotations

import threading
import time
from collections import deque
from typing import Any


class SLOMetrics:
    """Rolling-window latency and availability tracker for TrustVault SLOs."""

    AVAILABILITY_TARGET_PCT = 99.9
    P95_LATENCY_TARGET_MS = 300.0

    def __init__(self, max_samples: int = 2000) -> None:
        self._lock = threading.Lock()
        self._started_at = time.monotonic()
        self._total_requests = 0
        self._server_errors = 0
        self._client_errors = 0
        self._latencies_ms: deque[float] = deque(maxlen=max_samples)

    def reset(self) -> None:
        with self._lock:
            self._started_at = time.monotonic()
            self._total_requests = 0
            self._server_errors = 0
            self._client_errors = 0
            self._latencies_ms.clear()

    def record(self, status_code: int, duration_ms: float) -> None:
        with self._lock:
            self._total_requests += 1
            if status_code >= 500:
                self._server_errors += 1
            elif status_code >= 400:
                self._client_errors += 1
            self._latencies_ms.append(round(duration_ms, 2))

    @staticmethod
    def _percentile(sorted_vals: list[float], pct: float) -> float:
        if not sorted_vals:
            return 0.0
        idx = min(len(sorted_vals) - 1, max(0, int((pct / 100.0) * (len(sorted_vals) - 1))))
        return round(sorted_vals[idx], 2)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            total = self._total_requests
            errors_5xx = self._server_errors
            errors_4xx = self._client_errors
            samples = sorted(self._latencies_ms)
            uptime_s = round(time.monotonic() - self._started_at, 1)

        availability = 100.0 if total == 0 else round(((total - errors_5xx) / total) * 100.0, 3)
        p50 = self._percentile(samples, 50)
        p95 = self._percentile(samples, 95)
        p99 = self._percentile(samples, 99)

        return {
            "uptime_seconds": uptime_s,
            "requests": {
                "total": total,
                "errors_5xx": errors_5xx,
                "errors_4xx": errors_4xx,
            },
            "latency_ms": {
                "p50": p50,
                "p95": p95,
                "p99": p99,
            },
            "slos": {
                "availability_target_pct": self.AVAILABILITY_TARGET_PCT,
                "availability_observed_pct": availability,
                "availability_healthy": availability >= self.AVAILABILITY_TARGET_PCT,
                "p95_latency_target_ms": self.P95_LATENCY_TARGET_MS,
                "p95_latency_observed_ms": p95,
                "p95_latency_healthy": p95 <= self.P95_LATENCY_TARGET_MS,
            },
        }


slo_metrics = SLOMetrics()
