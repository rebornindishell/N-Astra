"""
Adaptive Rate Limit & Backoff Handler.
Intelligently handles HTTP 429 Too Many Requests and HTTP 503 Service Unavailable.
Respects Retry-After headers with randomized exponential jitter.
Target-agnostic and protocol-compliant.
"""

import email.utils
import random
import time
from typing import Dict, Optional


class BackoffHandler:
    """
    Manages rate-limiting backoff and retry calculations for real-world APIs.
    """

    def __init__(
        self,
        base_delay: float = 1.0,
        max_delay: float = 60.0,
        max_retries: int = 4,
        jitter_factor: float = 0.25
    ):
        self.base_delay = base_delay
        self.max_delay = max_delay
        self.max_retries = max_retries
        self.jitter_factor = jitter_factor

    def parse_retry_after(self, headers: Dict[str, str]) -> Optional[float]:
        """
        Parses standard RFC 7231 Retry-After header if present.
        Supports both delta-seconds ('120') and HTTP-date formats.
        """
        retry_val = None
        for k, v in headers.items():
            if k.lower() == "retry-after":
                retry_val = v.strip()
                break

        if not retry_val:
            return None

        # 1. Delta-seconds
        try:
            seconds = float(retry_val)
            return max(0.0, min(seconds, self.max_delay))
        except ValueError:
            pass

        # 2. HTTP-Date
        try:
            parsed_tuple = email.utils.parsedate_tz(retry_val)
            if parsed_tuple:
                target_timestamp = email.utils.mktime_tz(parsed_tuple)
                current_timestamp = time.time()
                delay = target_timestamp - current_timestamp
                return max(0.0, min(delay, self.max_delay))
        except Exception:
            pass

        return None

    def calculate_backoff(self, attempt: int, headers: Optional[Dict[str, str]] = None) -> float:
        """
        Calculates wait time before retrying.
        If Retry-After is supplied by the server, respects it; otherwise applies exponential backoff with jitter.
        """
        if headers:
            explicit_delay = self.parse_retry_after(headers)
            if explicit_delay is not None:
                # Add small jitter to explicit delay
                jitter = explicit_delay * self.jitter_factor * random.uniform(0.0, 1.0)
                return min(explicit_delay + jitter, self.max_delay)

        # Exponential backoff: base * 2^(attempt)
        exp_delay = self.base_delay * (2 ** min(attempt, 6))
        jitter = exp_delay * self.jitter_factor * random.uniform(-1.0, 1.0)
        calculated_delay = max(self.base_delay, exp_delay + jitter)
        return min(calculated_delay, self.max_delay)
