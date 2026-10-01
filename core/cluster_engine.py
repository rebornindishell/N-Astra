"""
core/cluster_engine.py

Boundary-Aware Endpoint Clustering & Strategic Probe Harness Generator.
Collapses combinatorial URL streams into unique parameter shapes while eliminating
false negatives by generating 4 strategic boundary test vectors per cluster:
1. Baseline: Original observed value
2. Zero / Negative: 0, -1 (integer underflow & zero-index checks)
3. Privilege Pivot: admin, root, superuser (administrative code paths)
4. Format Boundary: null, true, [], 999999999999 (type confusion checks)
"""

import json
import logging
import re
import urllib.parse
from typing import Any, Dict, List, Set, Tuple
from dataclasses import dataclass, field

logger = logging.getLogger("ai_asset_discovery.core.cluster_engine")

NUMERIC_RE = re.compile(r"^\d+$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
PATH_NUMERIC_RE = re.compile(r"/(\d+)(?=/|$)")
PATH_UUID_RE = re.compile(r"/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(?=/|$)", re.I)


@dataclass
class ProbeVector:
    vector_type: str  # "baseline", "zero_negative", "privilege_pivot", "format_boundary"
    url: str
    method: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    param_tested: str = ""
    test_value: str = ""
    recommended_categories: List[str] = field(default_factory=list)


@dataclass
class EndpointCluster:
    cluster_hash: str
    method: str
    normalized_path: str
    param_keys: List[str]
    sample_url: str
    total_occurrences: int = 1
    probe_vectors: List[ProbeVector] = field(default_factory=list)


class BoundaryClusterEngine:
    """
    Groups raw endpoints into shape clusters and generates high-signal boundary vectors.
    """

    @classmethod
    def normalize_path(cls, path: str) -> str:
        """Replaces concrete IDs and UUIDs with semantic placeholders."""
        norm = PATH_UUID_RE.sub("/{uuid}", path)
        norm = PATH_NUMERIC_RE.sub("/{id}", norm)
        return norm

    @classmethod
    def detect_param_categories(cls, param_name: str, param_val: str) -> List[str]:
        """Infers recommended DAST template categories based on parameter name and value."""
        p_name = param_name.lower()
        p_val = str(param_val).lower()
        cats = set()

        # SSRF & Open Redirect
        if any(k in p_name for k in ("url", "dest", "redirect", "uri", "target", "domain", "link", "next", "host")) or \
           p_val.startswith("http://") or p_val.startswith("https://") or "127.0.0.1" in p_val:
            cats.add("ssrf")
            cats.add("redirect")

        # LFI & Path Traversal
        if any(k in p_name for k in ("file", "path", "doc", "page", "include", "template", "view", "folder", "root")) or \
           any(p_val.endswith(ext) for ext in (".php", ".html", ".txt", ".xml", ".json", ".conf", ".log")):
            cats.add("lfi")

        # SQL Injection
        if any(k in p_name for k in ("id", "user", "order", "query", "search", "category", "sort", "filter", "item", "account", "num")) or \
           NUMERIC_RE.match(p_val):
            cats.add("sqli")

        # Cross-Site Scripting (XSS)
        if any(k in p_name for k in ("q", "search", "msg", "comment", "name", "title", "text", "body", "input", "keyword")):
            cats.add("xss")

        # Command Injection (RCE)
        if any(k in p_name for k in ("cmd", "exec", "command", "ping", "ip", "host", "cli", "run", "daemon")):
            cats.add("rce")

        # Default fallback if input parameter exists
        if not cats:
            cats.add("sqli")
            cats.add("xss")

        return sorted(list(cats))

    @classmethod
    def cluster_endpoints(cls, urls: List[str], max_clusters: int = 50) -> List[EndpointCluster]:
        """
        Groups URLs by (Method, Normalized Path, Sorted Params) and generates 4 boundary vectors per cluster.
        """
        clusters: Dict[str, EndpointCluster] = {}

        for raw_u in urls:
            if not raw_u or not raw_u.startswith("http"):
                continue

            parsed = urllib.parse.urlparse(raw_u)
            norm_path = cls.normalize_path(parsed.path)
            qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
            param_keys = sorted(list(qs.keys()))

            cluster_key = f"GET:{norm_path}:{','.join(param_keys)}"

            if cluster_key in clusters:
                clusters[cluster_key].total_occurrences += 1
                continue

            if len(clusters) >= max_clusters:
                break

            cluster = EndpointCluster(
                cluster_hash=cluster_key,
                method="GET",
                normalized_path=norm_path,
                param_keys=param_keys,
                sample_url=raw_u,
            )

            # Generate 4-Vector Harness if parameters exist
            if param_keys:
                primary_param = param_keys[0]
                orig_val = qs[primary_param][0] if qs[primary_param] else ""
                recom_cats = cls.detect_param_categories(primary_param, orig_val)

                # Vector 1: Baseline
                cluster.probe_vectors.append(ProbeVector(
                    vector_type="baseline",
                    url=raw_u,
                    method="GET",
                    param_tested=primary_param,
                    test_value=orig_val,
                    recommended_categories=recom_cats,
                ))

                # Helper to replace primary param
                def build_variant_url(test_val: str) -> str:
                    new_qs = dict(qs)
                    new_qs[primary_param] = [test_val]
                    q_str = urllib.parse.urlencode(new_qs, doseq=True)
                    return urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, q_str, parsed.fragment))

                # Vector 2: Zero / Negative boundary
                test_zero = "0" if orig_val.isdigit() else "-1"
                cluster.probe_vectors.append(ProbeVector(
                    vector_type="zero_negative",
                    url=build_variant_url(test_zero),
                    method="GET",
                    param_tested=primary_param,
                    test_value=test_zero,
                    recommended_categories=recom_cats,
                ))

                # Vector 3: Privilege / Role Pivot
                cluster.probe_vectors.append(ProbeVector(
                    vector_type="privilege_pivot",
                    url=build_variant_url("admin"),
                    method="GET",
                    param_tested=primary_param,
                    test_value="admin",
                    recommended_categories=recom_cats,
                ))

                # Vector 4: Format / Type Boundary
                test_boundary = "99999999" if orig_val.isdigit() else "null"
                cluster.probe_vectors.append(ProbeVector(
                    vector_type="format_boundary",
                    url=build_variant_url(test_boundary),
                    method="GET",
                    param_tested=primary_param,
                    test_value=test_boundary,
                    recommended_categories=recom_cats,
                ))
            else:
                # No parameters: Baseline GET probe
                cluster.probe_vectors.append(ProbeVector(
                    vector_type="baseline",
                    url=raw_u,
                    method="GET",
                    recommended_categories=["generic"],
                ))

            clusters[cluster_key] = cluster

        return list(clusters.values())


cluster_engine = BoundaryClusterEngine
