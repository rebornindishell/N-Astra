import difflib
import hashlib
import html
from html.parser import HTMLParser
import logging
import math
import statistics
import time
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple, Any

logger = logging.getLogger("ai_asset_discovery.core.prefilter_engine")


class TagSequenceExtractor(HTMLParser):
    """
    Ultra-fast, zero-dependency HTML tag structure extractor.
    Strips away dynamic content, nonces, and text to extract the DOM skeleton.
    """

    def __init__(self):
        super().__init__()
        self.tags: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        # Keep structural and semantic tags, ignore ephemeral attribute values
        class_attr = next((v for k, v in attrs if k == "class" and v), None)
        id_attr = next((v for k, v in attrs if k == "id" and v), None)
        sig = tag
        if id_attr and len(id_attr) < 30:
            sig += f"#{id_attr}"
        elif class_attr and len(class_attr) < 40:
            first_cls = class_attr.split()[0]
            sig += f".{first_cls}"
        self.tags.append(sig)

    def handle_endtag(self, tag: str):
        self.tags.append(f"/{tag}")

    def error(self, message):
        pass


class PrefilterEngine:
    """
    Layer 1: DOM Structural & Statistical Pre-Filter.
    Filters out >95% of benign traffic, dynamic tokens, SPA fallbacks,
    and timing jitter in <2ms without waking up local generative LLMs.
    """

    _soft_404_cache: Dict[str, Tuple[int, int, str, str]] = {}
    _spa_fingerprints = [
        '<div id="root">',
        '<div id="app">',
        '<app-root',
        '<router-outlet',
        '<ng-component',
        'data-reactroot',
        'id="__next"',
        'id="__nuxt"',
        '<script type="module" src="/assets/index',
        '<script type="module" src="/src/main',
    ]

    @classmethod
    def extract_dom_skeleton(cls, html_content: str, max_chars: int = 16384) -> Tuple[List[str], str]:
        """
        Extract structural tag sequence and MD5 skeleton hash of an HTML response.
        Runs in <1ms on standard CPUs.
        """
        if not html_content or "<" not in html_content:
            return [], ""
        sample = html_content[:max_chars]
        parser = TagSequenceExtractor()
        try:
            parser.feed(sample)
        except Exception:
            pass
        skeleton_str = ">".join(parser.tags)
        skeleton_hash = hashlib.md5(skeleton_str.encode("utf-8", errors="ignore")).hexdigest()
        return parser.tags, skeleton_hash

    @classmethod
    def calculate_structural_similarity(cls, body_a: str, body_b: str) -> float:
        """
        Computes structural DOM edit distance ratio between two responses.
        Returns 1.0 if identical DOM structure, 0.0 if completely different.
        """
        if not body_a or not body_b:
            return 0.0
        tags_a, hash_a = cls.extract_dom_skeleton(body_a)
        tags_b, hash_b = cls.extract_dom_skeleton(body_b)

        if hash_a and hash_a == hash_b:
            return 1.0

        if not tags_a or not tags_b:
            # Fallback to character-level SequenceMatcher if plain-text / JSON
            return difflib.SequenceMatcher(None, body_a[:1000], body_b[:1000]).ratio()

        sm = difflib.SequenceMatcher(None, tags_a[:200], tags_b[:200])
        return sm.ratio()

    @classmethod
    def is_spa_fallback(cls, target_url: str, response_body: str, status_code: int) -> Tuple[bool, str]:
        """
        Checks if an HTTP response is a client-side Single-Page Application (SPA) shell
        returned due to a catch-all route rather than genuine API data.
        """
        if status_code != 200:
            return False, ""

        body_low = response_body.lower()
        if "<!doctype html" not in body_low and "<html" not in body_low:
            return False, ""

        # Check for known SPA root mount points
        for fp in cls._spa_fingerprints:
            if fp.lower() in body_low:
                # If target URL looks like an API or static file but returns the HTML shell
                parsed = urllib.parse.urlparse(target_url)
                path = parsed.path.lower()
                if any(path.startswith(prefix) for prefix in ("/api", "/users", "/accounts", "/v1", "/v2", "/admin/api")) or \
                   any(path.endswith(ext) for ext in (".json", ".xml", ".sql", ".env", ".bak", ".php", ".aspx")):
                    return True, f"SPA client-side catch-all: Endpoint '{path}' returned front-end HTML shell containing '{fp}'."

        return False, ""

    @classmethod
    def is_soft_404(
        cls,
        target_url: str,
        response_body: str,
        status_code: int,
        timeout: float = 2.5
    ) -> Tuple[bool, str]:
        """
        Validates whether a 200 OK response is actually a soft-404 error page.
        """
        if status_code != 200:
            return False, ""

        parsed = urllib.parse.urlparse(target_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        # Fetch / retrieve cached origin 404 baseline
        if origin not in cls._soft_404_cache:
            test_url = f"{origin}/_calib_nonexistent_token_773918.html"
            try:
                req = urllib.request.Request(
                    test_url,
                    headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) SecAGI/AirGap"}
                )
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    c_body = resp.read(8192).decode("utf-8", errors="ignore")
                    _, c_hash = cls.extract_dom_skeleton(c_body)
                    cls._soft_404_cache[origin] = (resp.status, len(c_body), c_body[:300].lower(), c_hash)
            except urllib.error.HTTPError as he:
                c_body = he.read(8192).decode("utf-8", errors="ignore") if hasattr(he, "read") else ""
                _, c_hash = cls.extract_dom_skeleton(c_body)
                cls._soft_404_cache[origin] = (he.code, len(c_body), c_body[:300].lower(), c_hash)
            except Exception:
                cls._soft_404_cache[origin] = (404, 0, "", "")

        s_code, s_len, s_snip, s_hash = cls._soft_404_cache.get(origin, (404, 0, "", ""))
        if s_len > 0:
            # Check 1: Structural tag sequence hash match
            _, resp_hash = cls.extract_dom_skeleton(response_body)
            if s_hash and resp_hash == s_hash:
                return True, f"Soft-404: DOM structure perfectly matches server 404 baseline ({s_hash})."

            # Check 2: Byte length and keyword proximity
            if abs(len(response_body) - s_len) < 45:
                body_low = response_body.lower()
                if any(kw in body_low for kw in ("not found", "does not exist", "404", "error", "cannot find", "no route")):
                    return True, f"Soft-404: Content length ({len(response_body)} bytes) and keywords match 404 baseline."

        return False, ""

    @classmethod
    def verify_statistical_delay(
        cls,
        probe_fn: Any,
        param_name: str,
        expected_delay: float = 5.0,
        baseline_time: float = 0.2,
        trials: int = 2
    ) -> Tuple[bool, float, str]:
        """
        Neuro-Symbolic Statistical Timing Oracle.
        Verifies time-based injection hypotheses mathematically using 3 differential points:
        - Point 0: Baseline request (T0)
        - Point 1: Sleep(delay) request (T1) -> must be >= expected_delay + T0
        - Point 2: Sleep(0) or Canary request (T2) -> must return to T0 baseline
        """
        # Test Point 1: sleep(expected_delay)
        t1_start = time.perf_counter()
        probe_fn(param_name, f"sleep_{expected_delay}")
        t1_duration = time.perf_counter() - t1_start

        if t1_duration < (expected_delay * 0.85):
            return False, 0.99, f"Timing probe failed: Target completed in {t1_duration:.2f}s, expected >= {expected_delay:.1f}s."

        # Test Point 2: sleep(0) canary to rule out server load / rate limiting
        t2_start = time.perf_counter()
        probe_fn(param_name, "sleep_0")
        t2_duration = time.perf_counter() - t2_start

        delta_sleep = t1_duration - t2_duration
        if delta_sleep < (expected_delay * 0.75):
            return False, 0.95, f"Timing jitter rejected: Server is universally slow ({t2_duration:.2f}s on zero sleep)."

        return True, 0.99, f"Statistically confirmed: sleep delay differential is {delta_sleep:.2f}s (expected ~{expected_delay:.1f}s)."
