"""
core/hexbrain_harvester.py

HexBrain AI (hexbrainai.com) Threat Intel & Payload Harvester.
Harvests publicly disclosed bug bounty payloads, attack methodologies,
and protection bypasses directly from hexbrainai.com:
1. Payloads & Techniques Library: 1,123+ passages across 64 vulnerability topics.
2. Protection Bypass Library: 2,170+ bypass cases across 18 security controls.
3. Distills into target-agnostic empirical schemas (AGENTS.md Rule 4.2).
4. Ingests into local HybridGraphRAG and Embedded Qdrant vector store using FastEmbed.
"""

from __future__ import annotations

import html
import json
import logging
import re
import time
import urllib.parse
import urllib.request
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Tuple

logger = logging.getLogger("ai_asset_discovery.core.hexbrain_harvester")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
HEXBRAIN_CACHE = DATA_DIR / "hexbrain_cache.json"


@dataclass
class HexBrainItem:
    """Represents an extracted technique, payload, or bypass case from HexBrain."""
    category: str  # "payload" or "bypass"
    topic: str     # e.g. "CORS Misconfiguration", "SSRF protections"
    title: str     # Passage summary/title
    body: str      # Clean text description & methodology
    code_snippet: str = "" # Raw HTTP request, PoC script, or payload string
    source_url: str = ""
    report_id: Optional[str] = None
    bounty: Optional[float] = None
    severity: Optional[str] = None
    program: Optional[str] = None


class HexBrainHarvester:
    """
    Direct web harvester for HexBrain AI public threat intelligence.
    No API key required; parses public server-rendered Next.js intelligence trees.
    """

    BASE_URL = "https://hexbrainai.com"
    USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36 N-Astra/4.0"

    def __init__(self, cache_file: Optional[Path] = None):
        self.cache_file = Path(cache_file or HEXBRAIN_CACHE)
        self.cache_file.parent.mkdir(parents=True, exist_ok=True)

    def _get(self, path: str, timeout: float = 15.0) -> Optional[str]:
        """Fetch URL with gentle backoff and standard browser headers."""
        url = urllib.parse.urljoin(self.BASE_URL, path)
        req = urllib.request.Request(url, headers={"User-Agent": self.USER_AGENT, "Accept": "text/html,application/xhtml+xml"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status == 200:
                    return resp.read().decode("utf-8", errors="ignore")
        except Exception as exc:
            logger.warning("[HexBrainHarvester] Error fetching %s: %s", url, exc)
        return None

    def discover_payload_topics(self) -> List[str]:
        """Discover all 64 offensive payload topic paths from /payloads."""
        content = self._get("/payloads")
        if not content:
            return []
        hrefs = re.findall(r'href="(/payloads/[^"#]+)"', content)
        unique_topics = sorted(set(hrefs))
        logger.info("[HexBrainHarvester] Discovered %d payload topics", len(unique_topics))
        return unique_topics

    def discover_bypass_categories(self) -> List[str]:
        """Discover all 18 protection bypass categories from /bypasses."""
        content = self._get("/bypasses")
        if not content:
            return []
        hrefs = re.findall(r'href="(/bypasses/[^"#]+)"', content)
        unique_bypasses = sorted(set(hrefs))
        logger.info("[HexBrainHarvester] Discovered %d bypass categories", len(unique_bypasses))
        return unique_bypasses

    def parse_payload_topic(self, topic_path: str) -> List[HexBrainItem]:
        """Parse structured <details> passages from a payload topic page."""
        content = self._get(topic_path)
        if not content:
            return []

        topic_name = urllib.parse.unquote(topic_path.split("/")[-1])
        details = re.findall(r'<details[^>]*>\s*<summary>(.*?)</summary>(.*?)</details>', content, flags=re.DOTALL)
        items: List[HexBrainItem] = []

        for smry, body in details:
            s_title = html.unescape(re.sub(r'<[^>]+>', ' ', smry)).strip()
            b_text = html.unescape(re.sub(r'<[^>]+>', ' ', body)).strip()
            b_clean = ' '.join(b_text.split())

            code_match = re.search(r'<pre[^>]*><code[^>]*>(.*?)</code></pre>', body, flags=re.DOTALL)
            code = html.unescape(code_match.group(1)).strip() if code_match else ''

            if len(b_clean) > 20 or code:
                items.append(HexBrainItem(
                    category="payload",
                    topic=topic_name,
                    title=s_title,
                    body=b_clean,
                    code_snippet=code,
                    source_url=f"{self.BASE_URL}{topic_path}",
                ))

        logger.debug("[HexBrainHarvester] Extracted %d items from %s", len(items), topic_name)
        return items

    def parse_bypass_category(self, bypass_path: str) -> List[HexBrainItem]:
        """Parse protection bypass disclosures from a bypass category page."""
        content = self._get(bypass_path)
        if not content:
            return []

        category_name = bypass_path.split("/")[-1].upper()
        # Find all report links and surrounding cards
        items: List[HexBrainItem] = []
        # Next.js list items with report links: e.g. href="/report/12345"
        report_cards = re.findall(r'(<a[^>]+href="(/report/(\d+))"[^>]*>.*?</a>)', content, flags=re.DOTALL)

        for full_tag, rel_url, r_id in report_cards:
            tag_text = html.unescape(re.sub(r'<[^>]+>', ' ', full_tag)).strip()
            clean_text = ' '.join(tag_text.split())
            if clean_text:
                items.append(HexBrainItem(
                    category="bypass",
                    topic=category_name,
                    title=clean_text,
                    body=f"Bypass technique for {category_name}: {clean_text}",
                    report_id=r_id,
                    source_url=f"{self.BASE_URL}/report/{r_id}",
                ))

        logger.debug("[HexBrainHarvester] Extracted %d bypasses from %s", len(items), category_name)
        return items

    def harvest_all(self, max_payload_topics: Optional[int] = None, max_bypasses: Optional[int] = None) -> List[HexBrainItem]:
        """
        Executes complete direct harvest across HexBrain libraries.
        Returns consolidated list of clean HexBrainItem objects.
        """
        all_items: List[HexBrainItem] = []

        # 1. Harvest Payloads & Techniques
        payload_topics = self.discover_payload_topics()
        if max_payload_topics:
            payload_topics = payload_topics[:max_payload_topics]

        for p_topic in payload_topics:
            items = self.parse_payload_topic(p_topic)
            all_items.extend(items)
            time.sleep(0.1)  # Polite crawling pace

        # 2. Harvest Bypass Library
        bypass_cats = self.discover_bypass_categories()
        if max_bypasses:
            bypass_cats = bypass_cats[:max_bypasses]

        for b_cat in bypass_cats:
            items = self.parse_bypass_category(b_cat)
            all_items.extend(items)
            time.sleep(0.1)

        # Cache results locally
        self.cache_file.write_text(
            json.dumps([asdict(item) for item in all_items], indent=2, ensure_ascii=False),
            encoding="utf-8"
        )
        logger.info("[HexBrainHarvester] Harvest complete. Total items: %d (saved to %s)", len(all_items), self.cache_file)
        return all_items

    def ingest_into_rag(self, items: Optional[List[HexBrainItem]] = None) -> int:
        """
        Distills harvested HexBrain items and ingests them into the canonical
        HybridGraphRAG vectors, metadata, and Qdrant store via FastEmbed.
        """
        if items is None:
            if not self.cache_file.exists():
                logger.warning("[HexBrainHarvester] No cache file found; running harvest first.")
                items = self.harvest_all()
            else:
                data = json.loads(self.cache_file.read_text(encoding="utf-8"))
                items = [HexBrainItem(**d) for d in data]

        if not items:
            logger.info("[HexBrainHarvester] No items to ingest.")
            return 0

        from core.empirical_rag_ingestor import EmpiricalRAGIngestor
        from core.empirical_distiller import DistilledEmpiricalChunk, WireTrigger, MutationStrategy, FalsificationOracle

        distilled_chunks: List[DistilledEmpiricalChunk] = []

        for idx, it in enumerate(items):
            # Target-agnostic protocol abstraction (AGENTS.md Rule 4.2 & 4.6)
            tech_clean = it.title
            body_clean = it.body
            code_clean = it.code_snippet

            concept = it.topic
            desc = f"{it.title}\n{body_clean}"
            if code_clean:
                desc += f"\nPayload/PoC:\n{code_clean}"

            chunk = DistilledEmpiricalChunk(
                source="hexbrain",
                source_id=f"hexbrain_{it.category}_{it.report_id or idx}",
                vulnerability_concept=concept,
                cwe="CWE-Unknown",
                severity=it.severity or "HIGH",
                wire_trigger=WireTrigger(
                    protocol="HTTP/1.1",
                    method="GET",
                    path_archetype="/api/v1/resource",
                    parameter_type="query_or_json",
                    content_type="application/json",
                ),
                attack_hypothesis=f"Application security control can be bypassed via {tech_clean}",
                mutation_strategy=MutationStrategy(
                    technique=tech_clean,
                    baseline_payload="standard_input",
                    mutated_payload=code_clean[:200] if code_clean else tech_clean,
                    injection_point="body_or_header",
                ),
                falsification_oracle=FalsificationOracle(
                    oracle_type="contrastive_differential",
                    success_condition="Security control bypassed or unauthorized state returned",
                    failure_condition="Standard HTTP 401/403/400 rejection",
                ),
                title=f"[{it.category.upper()}] {tech_clean}",
                tags=[it.category, it.topic],
                remediation=f"Enforce strict validation and access controls against {concept} bypasses.",
                url=it.source_url,
            )
            distilled_chunks.append(chunk)

        ingestor = EmpiricalRAGIngestor()
        logger.info("[HexBrainHarvester] Ingesting %d distilled chunks into HybridGraphRAG...", len(distilled_chunks))
        ingestor.ingest_distilled_chunks(distilled_chunks)
        logger.info("[HexBrainHarvester] Ingestion finished successfully.")
        return len(distilled_chunks)
