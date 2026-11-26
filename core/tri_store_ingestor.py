"""
Tri-Store Knowledge Ingestor & Semantic Curation Engine.

Implements Phase 1 of the prioritized Agentic RAG architecture:
Segregates heterogeneous offensive intelligence into 3 distinct, high-precision stores:
1. Payloads Store (data/clean_payloads.json & data/clean_payloads_vectors.npy):
   - Atomic executable attack payloads from SecLists, PayloadsAllTheThings, BChecks, WAF evasion catalogs.
   - Enforces strict dialect tags (sqlite, mysql, postgres, mssql, etc.) and evasion attributes.
   - Purges all markdown boilerplate, tables of contents, and narrative intros.
2. Playbooks Store (data/clean_playbooks.json & data/clean_playbooks_vectors.npy):
   - Tactical methodologies, parser differential guides, and attack workflows from HackTricks, PortSwigger, and WSTG.
   - Filters out TOCs, reference-only lists, author credits, and social links.
3. Empirical PoC Store (data/clean_empirical_pocs.json & data/clean_empirical_pocs_vectors.npy):
   - Real-world bounty writeups from HexBrain cache containing concrete attack narratives and code snippets.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Set, Tuple

import numpy as np
from fastembed import TextEmbedding

logger = logging.getLogger("ai_asset_discovery.core.tri_store_ingestor")

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"

KNOWN_DIALECTS = [
    "sqlite",
    "mysql",
    "postgres",
    "postgresql",
    "mssql",
    "sqlserver",
    "oracle",
    "mariadb",
    "mongodb",
    "redis",
    "couchdb",
    "bigquery",
    "snowflake",
    "h2",
    "derby",
    "db2",
    "informix",
]

KNOWN_TECHS = KNOWN_DIALECTS + [
    "express",
    "node",
    "nodejs",
    "php",
    "python",
    "django",
    "flask",
    "fastapi",
    "java",
    "spring",
    "ruby",
    "rails",
    "aspnet",
    "dotnet",
    "nginx",
    "apache",
    "iis",
    "tomcat",
    "linux",
    "windows",
    "docker",
    "aws",
    "graphql",
    "xml",
    "json",
    "jwt",
]

EVASION_PATTERNS = [
    ("no-spaces", r"/\*\*\/|%09|%0a|%0c|%0d|\(1=1\)|join"),
    ("inline-comment", r"/\*\*\/"),
    ("hex-encoded", r"0x[0-9a-fA-F]{2,}|X'[0-9a-fA-F]{2,}'"),
    ("char-encoded", r"CHAR\(|CHR\("),
    ("boolean-based", r"\b(AND|OR)\b.*(=|>|<|LIKE|BETWEEN)", re.IGNORECASE),
    ("error-based", r"load_extension|extractvalue|updatexml|ctxsys|to_number", re.IGNORECASE),
    ("union-based", r"\bUNION\b.*\bSELECT\b", re.IGNORECASE),
    ("time-based", r"sleep|benchmark|waitfor|pg_sleep|randomblob", re.IGNORECASE),
    ("comment-less", r"OR\s+['\"][^'\"]*['\"]\s*=\s*['\"]", re.IGNORECASE),
]


class TriStoreIngestor:
    """
    Orchestrates clean atomic ingestion, normalization, and FastEmbed indexing for Tri-Store RAG.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        seclists_dir: Optional[str] = None,
        patt_dir: Optional[str] = None,
        hacktricks_dir: Optional[str] = None,
        wstg_dir: Optional[str] = None,
    ):
        self.seclists_dir = Path(seclists_dir or r"C:\Users\aditya.upadhya\Downloads\SecLists-master\SecLists-master")
        self.patt_dir = Path(patt_dir or r"C:\Users\aditya.upadhya\PayloadsAllTheThings")
        self.hacktricks_dir = Path(hacktricks_dir or r"C:\Users\aditya.upadhya\hacktricks")
        self.wstg_dir = Path(wstg_dir or r"C:\Users\aditya.upadhya\wstg")

        self.payloads_json = DATA_DIR / "clean_payloads.json"
        self.payloads_npy = DATA_DIR / "clean_payloads_vectors.npy"

        self.playbooks_json = DATA_DIR / "clean_playbooks.json"
        self.playbooks_npy = DATA_DIR / "clean_playbooks_vectors.npy"

        self.empirical_json = DATA_DIR / "clean_empirical_pocs.json"
        self.empirical_npy = DATA_DIR / "clean_empirical_pocs_vectors.npy"

        self._embedding_model: Optional[TextEmbedding] = None

    @property
    def embedding_model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info("Initializing FastEmbed (%s) ONNX model for Tri-Store...", self.MODEL_NAME)
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    # =========================================================================
    # 1. ATOMIC PAYLOAD STORE INGESTION
    # =========================================================================
    def ingest_payloads_store(self, max_per_file: int = 150) -> int:
        """
        Extracts, classifies, and embeds atomic code payloads from SecLists, PayloadsAllTheThings,
        and WAF evasion catalogs. Guarantees zero markdown boilerplate and strict dialect attribution.
        """
        print("[*] Ingesting Clean Payloads Store...")
        payload_records: List[Dict[str, Any]] = []
        seen_payloads: Set[str] = set()

        # 1A. PayloadsAllTheThings Code Block Extraction
        if self.patt_dir.exists():
            print("  -> Parsing PayloadsAllTheThings code blocks...")
            for root, _, files in os.walk(self.patt_dir):
                if any(p.startswith(".") or p in ("_template_vuln", "_LEARNING_AND_SOCIALS") for p in Path(root).parts):
                    continue
                folder_name = os.path.basename(root)
                cat = folder_name.replace("-", " ").replace("_", " ").lower()
                for f_name in files:
                    if not f_name.endswith(".md"):
                        continue
                    f_path = Path(root) / f_name
                    try:
                        with open(f_path, "r", encoding="utf-8", errors="ignore") as f:
                            text = f.read()

                        # Extract sections
                        sections = re.split(r'\n(?=##?\s+)', text)
                        for sec in sections:
                            header = sec.split("\n")[0].lstrip("#").strip()
                            h_low = header.lower()
                            if any(sk in h_low for sk in ("summary", "table of contents", "toc", "references", "index")):
                                continue

                            # Detect dialect from header and path
                            dialect = self._detect_dialect(header, f_path)

                            # Extract code blocks
                            code_blocks = re.findall(r'```(?:[a-zA-Z0-9_\-]+)?\n(.*?)```', sec, re.DOTALL)
                            for block in code_blocks:
                                lines = [l.strip() for l in block.splitlines() if l.strip()]
                                for line in lines:
                                    if len(line) < 3 or len(line) > 500 or line.startswith("#"):
                                        continue
                                    if line in seen_payloads:
                                        continue
                                    seen_payloads.add(line)
                                    evasion_tags = self._detect_evasion_tags(line)
                                    payload_records.append({
                                        "payload": line,
                                        "category": self._normalize_category(cat),
                                        "dialect": dialect,
                                        "context": "parameter",
                                        "evasion_tags": evasion_tags,
                                        "topic": header,
                                        "source": "PayloadsAllTheThings",
                                        "doc_type": "executable_payload",
                                    })
                    except Exception as e:
                        logger.debug("Error reading PATT file %s: %s", f_path, e)

        # 1B. SecLists Fuzzing & Payloads (Strictly Offensive Injection Categories)
        if self.seclists_dir.exists():
            print("  -> Parsing SecLists attack vectors (Databases, XSS, LFI, 403, Payloads)...", flush=True)
            targeted_roots = [
                self.seclists_dir / "Fuzzing" / "Databases",
                self.seclists_dir / "Fuzzing" / "XSS",
                self.seclists_dir / "Fuzzing" / "LFI",
                self.seclists_dir / "Fuzzing" / "403",
                self.seclists_dir / "Payloads",
            ]
            for s_root in targeted_roots:
                if not s_root.exists():
                    continue
                for f_path in s_root.rglob("*.txt"):
                    if not f_path.is_file():
                        continue
                    try:
                        rel = f_path.relative_to(s_root)
                        parts = [p.lower() for p in rel.parts]
                        stem = f_path.stem.lower()
                        cat = parts[0] if len(parts) > 1 else stem
                        dialect = self._detect_dialect(stem, f_path)

                        with open(f_path, "r", encoding="utf-8", errors="ignore") as f:
                            lines = [l.strip() for l in f if l.strip() and not l.startswith("#")]

                        sampled = lines[::max(1, len(lines) // max_per_file)][:max_per_file] if len(lines) > max_per_file else lines
                        for line in sampled:
                            if len(line) < 2 or len(line) > 500 or line in seen_payloads:
                                continue
                            seen_payloads.add(line)
                            payload_records.append({
                                "payload": line,
                                "category": self._normalize_category(cat),
                                "dialect": dialect,
                                "context": "parameter",
                                "evasion_tags": self._detect_evasion_tags(line),
                                "topic": stem,
                                "source": "SecLists",
                                "doc_type": "executable_payload",
                            })
                    except Exception as e:
                        logger.debug("Error reading SecLists file %s: %s", f_path, e)

        # 1C. Curated WAF Evasion Catalogs
        waf_dir = DATA_DIR / "offensive_knowledge" / "waf_evasion"
        if waf_dir.exists():
            print("  -> Ingesting Curated WAF Evasion catalogs...")
            for f_path in waf_dir.glob("*.json"):
                try:
                    with open(f_path, "r", encoding="utf-8") as jf:
                        items = json.load(jf)
                    if isinstance(items, dict):
                        items = items.get("payloads", [])
                    for it in items:
                        p_val = it.get("payload") if isinstance(it, dict) else None
                        if not p_val or p_val in seen_payloads or len(p_val) > 500:
                            continue
                        seen_payloads.add(p_val)
                        cat = it.get("category", f_path.stem.replace("-advanced", "").replace("-evasion", ""))
                        vendor = it.get("vendor", "generic")
                        dialect = self._detect_dialect(it.get("notes", "") + " " + f_path.stem, f_path)
                        payload_records.append({
                            "payload": p_val,
                            "category": self._normalize_category(cat),
                            "dialect": dialect,
                            "context": "parameter",
                            "evasion_tags": ["waf-evasion", vendor.lower()] + it.get("tags", []),
                            "topic": it.get("notes", "WAF Evasion Vector"),
                            "source": f_path.name,
                            "doc_type": "executable_payload",
                        })
                except Exception as e:
                    logger.debug("Error reading WAF evasion file %s: %s", f_path, e)

        print(f"[+] Total Clean Payloads Extracted: {len(payload_records)}")
        return self._embed_and_save(payload_records, self.payloads_json, self.payloads_npy, "payload")

    # =========================================================================
    # 2. METHODOLOGY & PLAYBOOK STORE INGESTION
    # =========================================================================
    def ingest_playbooks_store(self) -> int:
        """
        Parses HackTricks, OWASP WSTG, and PortSwigger solutions into atomic, actionable methodology chunks.
        Strictly purges TOCs, navigation summaries, and author blurbs.
        """
        print("[*] Ingesting Clean Playbooks Store...")
        playbook_records: List[Dict[str, Any]] = []

        # 2A. PortSwigger Labs and Solutions
        ps_file = DATA_DIR / "portswigger_labs_and_solutions.json"
        if ps_file.exists():
            print("  -> Ingesting PortSwigger Web Security Academy Labs & Solutions...")
            try:
                with open(ps_file, "r", encoding="utf-8") as f:
                    ps_labs = json.load(f)
                for lab in ps_labs:
                    title = lab.get("title", "")
                    cat = lab.get("category", "")
                    sol = lab.get("solution", "")
                    desc = lab.get("description", "")
                    if not sol and not desc:
                        continue
                    dialect = self._detect_dialect(f"{title} {desc} {sol}")
                    playbook_records.append({
                        "title": f"PortSwigger Lab: {title}",
                        "category": self._normalize_category(cat),
                        "dialect": dialect,
                        "content": f"Vulnerability: {title}\nCategory: {cat}\nDescription: {desc[:500]}\nSolution / Attack Method:\n{sol[:1200]}",
                        "source": "PortSwigger Academy",
                        "doc_type": "playbook",
                    })
            except Exception as e:
                logger.debug("Error reading PortSwigger labs: %s", e)

        # 2B. HackTricks Web Pentesting Wiki
        if self.hacktricks_dir.exists():
            print("  -> Ingesting HackTricks offensive methodology...")
            for root, _, files in os.walk(self.hacktricks_dir):
                if any(p.startswith(".") or p in ("_git", "gitbook") for p in Path(root).parts):
                    continue
                folder_name = os.path.basename(root)
                cat = folder_name.replace("-", " ").replace("_", " ").lower()

                for f_name in files:
                    if not f_name.endswith(".md"):
                        continue
                    f_path = Path(root) / f_name
                    try:
                        with open(f_path, "r", encoding="utf-8", errors="ignore") as f:
                            text = f.read()

                        sections = re.split(r'\n(?=##?\s+)', text)
                        for sec in sections:
                            sec = sec.strip()
                            if len(sec) < 120:
                                continue
                            header = sec.split("\n")[0].lstrip("#").strip()
                            h_low = header.lower()
                            if any(sk in h_low for sk in ("summary", "table of contents", "toc", "references", "index", "learning", "socials")):
                                continue
                            # Skip link lists
                            lines = sec.splitlines()
                            link_lines = sum(1 for l in lines if l.strip().startswith(("* [", "- [", "* [!")))
                            if len(lines) > 3 and (link_lines / len(lines)) > 0.6:
                                continue

                            dialect = self._detect_dialect(f"{header} {sec[:300]}", f_path)
                            playbook_records.append({
                                "title": f"HackTricks: {header}",
                                "category": self._normalize_category(cat),
                                "dialect": dialect,
                                "content": f"Topic: {header}\nCategory: {cat}\nTechnical Guidance:\n{sec[:1500]}",
                                "source": "HackTricks",
                                "doc_type": "playbook",
                            })
                    except Exception as e:
                        logger.debug("Error reading HackTricks file %s: %s", f_path, e)

        # 2C. OWASP WSTG v4.2
        if self.wstg_dir.exists():
            print("  -> Ingesting OWASP Web Security Testing Guide (WSTG)...")
            for root, _, files in os.walk(self.wstg_dir):
                for f_name in files:
                    if not f_name.endswith(".md"):
                        continue
                    f_path = Path(root) / f_name
                    try:
                        with open(f_path, "r", encoding="utf-8", errors="ignore") as f:
                            text = f.read()
                        if "## How to Test" in text:
                            test_sec = text.split("## How to Test", 1)[1].split("## Remediation")[0].strip()
                            header = text.splitlines()[0].lstrip("#").strip() if text.splitlines() else f_name
                            playbook_records.append({
                                "title": f"OWASP WSTG: {header}",
                                "category": self._normalize_category(f_path.parent.name),
                                "dialect": self._detect_dialect(header + " " + test_sec[:200]),
                                "content": f"Testing Methodology: {header}\n{test_sec[:1500]}",
                                "source": "OWASP WSTG",
                                "doc_type": "playbook",
                            })
                    except Exception as e:
                        logger.debug("Error reading WSTG file %s: %s", f_path, e)

        print(f"[+] Total Clean Playbooks Extracted: {len(playbook_records)}")
        return self._embed_and_save(playbook_records, self.playbooks_json, self.playbooks_npy, "playbook")

    # =========================================================================
    # 3. EMPIRICAL HACKERONE POC STORE INGESTION
    # =========================================================================
    def ingest_empirical_pocs_store(self) -> int:
        """
        Ingests real-world bug bounty writeups from HexBrain cache (containing full narrative and code snippets).
        Purges hollow report stubs lacking reproduction steps.
        """
        print("[*] Ingesting Clean Empirical PoC Store...")
        poc_records: List[Dict[str, Any]] = []
        cache_file = DATA_DIR / "hexbrain_cache.json"

        if cache_file.exists():
            try:
                with open(cache_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                items = data if isinstance(data, list) else list(data.values())
                for item in items:
                    if not isinstance(item, dict):
                        continue
                    body = item.get("body") or ""
                    snippet = item.get("code_snippet") or ""
                    title = item.get("title") or "Bug Bounty Disclosed Finding"
                    cat = item.get("category") or item.get("topic") or "web_vulnerability"
                    if len(body) < 80 and len(snippet) < 30:
                        continue

                    dialect = self._detect_dialect(f"{title} {body[:300]} {snippet}")
                    poc_records.append({
                        "title": f"Bounty PoC: {title}",
                        "category": self._normalize_category(cat),
                        "dialect": dialect,
                        "program": item.get("program", "Bug Bounty Program"),
                        "severity": item.get("severity", "MEDIUM"),
                        "content": f"Vulnerability: {title}\nProgram: {item.get('program', 'Bounty Program')}\nReproduction / Narrative:\n{body[:1000]}\nCode / PoC Snippet:\n{snippet[:500]}",
                        "source": "HackerOne / HexBrain",
                        "doc_type": "empirical_poc",
                    })
            except Exception as e:
                logger.debug("Error reading HexBrain cache: %s", e)

        print(f"[+] Total Clean Empirical PoCs Extracted: {len(poc_records)}")
        return self._embed_and_save(poc_records, self.empirical_json, self.empirical_npy, "empirical_poc")

    # =========================================================================
    # HELPER CLASSIFIERS & FAST EMBEDDING
    # =========================================================================
    def _detect_dialect(self, text: str, file_path: Optional[Path] = None) -> str:
        """Accurately extracts technology / database dialect with explicit SQLite support."""
        t_low = (text + " " + (str(file_path) if file_path else "")).lower()

        # Prioritize exact dialect keywords
        for d in KNOWN_DIALECTS:
            if re.search(rf"\b{re.escape(d)}\b", t_low):
                if d in ("postgresql", "postgres"):
                    return "postgres"
                if d in ("sqlserver", "mssql"):
                    return "mssql"
                return d

        # Check SQLite-specific syntax markers
        if any(marker in t_low for marker in ("sqlite_master", "sqlite_version", "load_extension", "randomblob", "glob '")):
            return "sqlite"

        # Check broader tech
        for t in KNOWN_TECHS:
            if re.search(rf"\b{re.escape(t)}\b", t_low):
                return t

        return "generic"

    def _normalize_category(self, cat: str) -> str:
        c = cat.lower().replace("-", "_").replace(" ", "_")
        if "sql" in c:
            return "sqli"
        if "xss" in c or "script" in c:
            return "xss"
        if "command" in c or "cmdi" in c or "rce" in c:
            return "cmdi"
        if "template" in c or "ssti" in c:
            return "ssti"
        if "traversal" in c or "lfi" in c or "rfi" in c:
            return "lfi"
        if "ssrf" in c:
            return "ssrf"
        if "xxe" in c or "xml" in c:
            return "xxe"
        if "upload" in c:
            return "file_upload"
        if "idor" in c or "bola" in c or "auth" in c:
            return "access_control"
        return c

    def _detect_evasion_tags(self, payload: str) -> List[str]:
        tags: List[str] = []
        for name, pattern, *flags in EVASION_PATTERNS:
            flag = flags[0] if flags else 0
            if re.search(pattern, payload, flag):
                tags.append(name)
        return tags

    def _embed_and_save(
        self,
        records: List[Dict[str, Any]],
        json_path: Path,
        npy_path: Path,
        store_type: str,
    ) -> int:
        """Generates normalized vector embeddings and atomically writes json metadata + npy vector matrix."""
        if not records:
            logger.warning("No records to embed for %s store.", store_type)
            return 0

        # Construct concise, high-density embedding strings
        text_chunks: List[str] = []
        for r in records:
            if store_type == "payload":
                tags_str = f" [{', '.join(r.get('evasion_tags', []))}]" if r.get("evasion_tags") else ""
                chunk = f"{r.get('category', '').upper()} payload ({r.get('dialect', 'generic')}){tags_str}: {r.get('payload', '')}"
            else:
                chunk = f"{r.get('title', '')}\nCategory: {r.get('category', '')}\nDialect: {r.get('dialect', 'generic')}\n{r.get('content', '')[:600]}"
            text_chunks.append(chunk)

        print(f"[*] Generating FastEmbed vectors for {len(text_chunks)} {store_type} records...", flush=True)
        t0 = time.time()
        emb_gen = self.embedding_model.embed(text_chunks, batch_size=512)
        vectors_list = list(emb_gen)
        matrix = np.array(vectors_list, dtype=np.float32)

        # L2 Normalize
        norms = np.linalg.norm(matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        normalized = matrix / norms
        dur = time.time() - t0
        print(f"[+] Embedding finished in {dur:.2f}s ({len(text_chunks)/max(0.001, dur):.1f} items/s)!", flush=True)

        # Atomically save
        np.save(str(npy_path), normalized)
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(records, jf, indent=2)

        mb = npy_path.stat().st_size / (1024 * 1024)
        print(f"[+] Persisted {store_type} store: {len(records)} records, matrix shape {normalized.shape} ({mb:.2f} MB) to {npy_path.name}", flush=True)
        return len(records)

    def run_all(self):
        """Builds all 3 clean stores."""
        t0 = time.time()
        print("=================================================================", flush=True)
        print("[*] Starting Tri-Store Clean Knowledge Re-Ingestion (Phase 1)...", flush=True)
        print("=================================================================", flush=True)
        p_count = self.ingest_payloads_store()
        pb_count = self.ingest_playbooks_store()
        poc_count = self.ingest_empirical_pocs_store()
        total_time = time.time() - t0
        print("=================================================================", flush=True)
        print(f"[+] Tri-Store Ingestion Complete in {total_time:.2f}s!", flush=True)
        print(f"    - Clean Payloads:   {p_count} vectors", flush=True)
        print(f"    - Clean Playbooks:  {pb_count} vectors", flush=True)
        print(f"    - Clean Bounty PoCs: {poc_count} vectors", flush=True)
        print("=================================================================", flush=True)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    ingestor = TriStoreIngestor()
    ingestor.run_all()
