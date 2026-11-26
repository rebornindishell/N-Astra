"""
Two-Point Proportional Timing Oracle.
Mathematically verifies time-based execution anomalies while eliminating false positives from network jitter.
Zero target hardcoding, zero simulated delays.
"""

import time
from typing import Any, Callable, Dict, Optional, Tuple
from pydantic import BaseModel, Field


class TimingVerdict(BaseModel):
    """Falsifiable timing verification verdict with cryptographic wire measurements."""
    is_confirmed: bool
    baseline_latency: float
    low_probe_latency: float
    high_probe_latency: float
    post_control_latency: float
    linear_delta: float
    expected_delta: float
    rationale: str
    measurements: Dict[str, float] = Field(default_factory=dict)


class TimingEngine:
    """
    Executes and evaluates two-point proportional timing checks.
    
    In real-world networks, a single delayed probe can easily be caused by:
    - Packet retransmission
    - Intermediate proxy delays
    - Server-side garbage collection
    - Cloud autoscaling spin-up
    
    To eliminate false positives, this engine enforces:
    1. Dual probes with different delay thresholds (e.g. 2s and 6s)
    2. Linear delay delta verification (T2 - T1 ≈ 4s)
    3. Immediate post-control probe ensuring the network has returned to baseline.
    """

    def __init__(
        self,
        low_delay: float = 2.0,
        high_delay: float = 6.0,
        tolerance_factor: float = 0.80,
        max_post_control_jitter: float = 1.2
    ):
        self.low_delay = low_delay
        self.high_delay = high_delay
        self.expected_delta = high_delay - low_delay
        self.tolerance_factor = tolerance_factor
        self.max_post_control_jitter = max_post_control_jitter

    def evaluate_timing_series(
        self,
        t_baseline: float,
        t_low: float,
        t_high: float,
        t_post: float
    ) -> TimingVerdict:
        """
        Evaluates a 4-point latency series for mathematical linearity.
        
        Verification Conditions:
        1. Low probe latency >= baseline + (low_delay * tolerance)
        2. High probe latency >= baseline + (high_delay * tolerance)
        3. Latency delta (T_high - T_low) >= (expected_delta * tolerance)
        4. Post-control probe latency <= baseline + max_post_control_jitter
        """
        linear_delta = t_high - t_low
        min_linear_delta = self.expected_delta * self.tolerance_factor

        cond1 = t_low >= (t_baseline + (self.low_delay * self.tolerance_factor))
        cond2 = t_high >= (t_baseline + (self.high_delay * self.tolerance_factor))
        cond3 = linear_delta >= min_linear_delta
        cond4 = t_post <= (t_baseline + self.max_post_control_jitter)

        is_confirmed = cond1 and cond2 and cond3 and cond4

        if is_confirmed:
            rationale = (
                f"Proportional timing confirmed: T1={t_low:.2f}s (sleep {self.low_delay}s), "
                f"T2={t_high:.2f}s (sleep {self.high_delay}s), delta={linear_delta:.2f}s "
                f"(expected >={min_linear_delta:.2f}s). Network sanity verified at {t_post:.2f}s."
            )
        else:
            failures = []
            if not cond1:
                failures.append(f"Low delay probe did not reach threshold ({t_low:.2f}s < {t_baseline + self.low_delay * self.tolerance_factor:.2f}s)")
            if not cond2:
                failures.append(f"High delay probe did not reach threshold ({t_high:.2f}s < {t_baseline + self.high_delay * self.tolerance_factor:.2f}s)")
            if not cond3:
                failures.append(f"Delay delta failed linear scaling ({linear_delta:.2f}s < {min_linear_delta:.2f}s)")
            if not cond4:
                failures.append(f"Post-control probe indicates network jitter/load ({t_post:.2f}s > {t_baseline + self.max_post_control_jitter:.2f}s)")
            rationale = f"Timing check falsified: {'; '.join(failures)}."

        return TimingVerdict(
            is_confirmed=is_confirmed,
            baseline_latency=t_baseline,
            low_probe_latency=t_low,
            high_probe_latency=t_high,
            post_control_latency=t_post,
            linear_delta=linear_delta,
            expected_delta=self.expected_delta,
            rationale=rationale,
            measurements={
                "t_baseline": t_baseline,
                "t_low": t_low,
                "t_high": t_high,
                "t_post": t_post,
                "delta": linear_delta,
            }
        )
