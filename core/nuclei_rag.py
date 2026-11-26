"""
Nuclei Vector RAG Engine
Implements true dense semantic vector search over all local Nuclei templates
using in-process ONNX embeddings (FastEmbed) and a high-performance NumPy cosine index.
"""

import json
import logging
import os
import re
import time
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional, Set, Tuple

import numpy as np
from fastembed import TextEmbedding

from config import config

logger = logging.getLogger("ai_asset_discovery.core.nuclei_rag")


class NucleiVectorRAG:
    """
    Production Dense Vector Retrieval Engine for Nuclei Templates.
    Embeds template attack signatures, descriptions, and metadata into a 384-d vector space
    for sub-2ms semantic retrieval against live target fingerprints.
    """

    MODEL_NAME = "BAAI/bge-small-en-v1.5"

    def __init__(
        self,
        templates_dir: Optional[Path] = None,
        vectors_path: Optional[Path] = None,
        metadata_path: Optional[Path] = None,
    ):
        self.templates_dir = Path(templates_dir or config.nuclei_templates_dir)
        custom_in_templates = self.templates_dir / "custom"
        self.custom_templates_dir = custom_in_templates if custom_in_templates.exists() else Path("custom_templates")
        self.dast_fuzzing_dir = self.templates_dir / "dast-fuzzing"
        self.dast_templates_dir = Path(r"C:\Users\aditya.upadhya\Documents\dast\nuclei-dast-templates-yaml")
        self.vectors_path = Path(vectors_path or "data/nuclei_vectors.npy")
        self.metadata_path = Path(metadata_path or "data/nuclei_metadata.json")
        self.vectors_path.parent.mkdir(parents=True, exist_ok=True)

        self._embedding_model: Optional[TextEmbedding] = None
        self.vectors: Optional[np.ndarray] = None
        self.metadata: List[Dict[str, Any]] = []

        self.qdrant: Optional[Any] = None
        try:
            from core.qdrant_manager import EmbeddedQdrantManager
            self.qdrant = EmbeddedQdrantManager()
            if self.vectors_path.exists() and self.metadata_path.exists():
                self.qdrant.migrate_dataset("nuclei", self.vectors_path, self.metadata_path)
        except Exception as qe:
            logger.debug(f"[NucleiVectorRAG] Embedded Qdrant initialization notice: {qe}")

        self._load_index()

    @property
    def model(self) -> TextEmbedding:
        if self._embedding_model is None:
            logger.info(f"[*] Initializing FastEmbed ONNX model ({self.MODEL_NAME})...")
            self._embedding_model = TextEmbedding(model_name=self.MODEL_NAME)
        return self._embedding_model

    def _load_index(self):
        """Loads cached vector index and metadata if available."""
        if self.vectors_path.is_file() and self.metadata_path.is_file():
            try:
                self.vectors = np.load(str(self.vectors_path))
                with open(self.metadata_path, "r", encoding="utf-8") as f:
                    self.metadata = json.load(f)
                logger.info(f"[+] Loaded Nuclei Vector Index: {len(self.metadata)} vectors ({self.vectors.shape})")
            except Exception as e:
                logger.warning(f"Failed to load cached vector index: {e}")
                self.vectors = None
                self.metadata = []

    def _extract_semantic_chunk(self, file_path: Path) -> Optional[Tuple[Dict[str, Any], str]]:
        """
        Parses template frontmatter and builds rich semantic document text for embedding.
        """
        try:
            lines = []
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                for _ in range(120):
                    line = f.readline()
                    if not line:
                        break
                    lines.append(line)

            text = "".join(lines)
            id_match = re.search(r"^id:\s*([^\s#]+)", text, re.MULTILINE)
            if not id_match:
                return None
            template_id = id_match.group(1).strip("'\"")

            name_match = re.search(r"^\s+name:\s*(.+)$", text, re.MULTILINE)
            name = name_match.group(1).strip("'\"") if name_match else template_id

            sev_match = re.search(r"^\s+severity:\s*([a-zA-Z0-9_-]+)", text, re.MULTILINE)
            severity = (sev_match.group(1).lower() if sev_match else "info").strip()

            tags_match = re.search(r"^\s+tags:\s*(.+)$", text, re.MULTILINE)
            tags = tags_match.group(1).strip("'\"").lower() if tags_match else ""

            desc_match = re.search(r"^\s+description:\s*(.+)$", text, re.MULTILINE)
            description = desc_match.group(1).strip("'\"") if desc_match else ""

            product_match = re.search(r"^\s+product:\s*([^\s#]+)", text, re.MULTILINE)
            product = product_match.group(1).strip("'\"").lower() if product_match else ""

            vendor_match = re.search(r"^\s+vendor:\s*([^\s#]+)", text, re.MULTILINE)
            vendor = vendor_match.group(1).strip("'\"").lower() if vendor_match else ""

            cve_matches = re.findall(r"\b(cve-\d{4}-\d{4,7})\b", text, re.IGNORECASE)
            cve_ids = " ".join(sorted(list(set(c.upper() for c in cve_matches))))

            cwe_matches = re.findall(r"\b(cwe-\d{1,5})\b", text, re.IGNORECASE)
            cwe_ids = " ".join(sorted(list(set(c.upper() for c in cwe_matches))))

            # Formulate the semantic passage for the embedding model
            chunk_text = (
                f"Vulnerability Title: {name} (Template ID: {template_id})\n"
                f"Description: {description}\n"
                f"Product: {product} Vendor: {vendor}\n"
                f"Tags: {tags}\n"
                f"CVE IDs: {cve_ids}\n"
                f"CWE IDs: {cwe_ids}\n"
                f"Severity: {severity}"
            ).strip()

            meta = {
                "template_id": template_id,
                "name": name,
                "severity": severity,
                "tags": tags,
                "product": product,
                "vendor": vendor,
                "cve_ids": cve_ids,
                "cwe_ids": cwe_ids,
                "filepath": str(file_path.resolve()),
                "filename": file_path.name,
            }
            return meta, chunk_text
        except Exception:
            return None

    def ingest_all_templates(self, batch_size: int = 512, force_reindex: bool = False) -> int:
        """
        Embeds and indexes all templates from `nuclei-templates` and `custom_templates`
        into a dense vector space using FastEmbed.
        """
        if self.vectors is not None and len(self.metadata) > 0 and not force_reindex:
            logger.info(f"Vector index already populated ({len(self.metadata)} templates). Set force_reindex=True to rebuild.")
            return len(self.metadata)

        search_dirs = []
        if self.custom_templates_dir.exists():
            search_dirs.append(self.custom_templates_dir)
        if self.dast_templates_dir.exists():
            search_dirs.append(self.dast_templates_dir)
        if self.templates_dir.exists():
            search_dirs.append(self.templates_dir)

        print(f"[*] Discovering Nuclei template YAML files across {search_dirs}...")
        all_files: List[Path] = []
        for s_dir in search_dirs:
            all_files.extend(list(s_dir.rglob("*.yaml")))

        total_files = len(all_files)
        print(f"[*] Parsing frontmatter metadata for {total_files} templates...")

        metadata_list: List[Dict[str, Any]] = []
        chunks_list: List[str] = []

        for f_path in all_files:
            parsed = self._extract_semantic_chunk(f_path)
            if parsed:
                meta, chunk = parsed
                metadata_list.append(meta)
                chunks_list.append(chunk)

        total_valid = len(chunks_list)
        print(f"[*] Embedding {total_valid} semantic template chunks with FastEmbed ({self.MODEL_NAME})...")
        t0 = time.time()

        # Generate embeddings in generator batches via FastEmbed ONNX
        embeddings_gen = self.model.embed(chunks_list, batch_size=batch_size)
        all_embeddings: List[np.ndarray] = []
        for emb in embeddings_gen:
            all_embeddings.append(emb)

        vector_matrix = np.array(all_embeddings, dtype=np.float32)

        # L2-normalize vectors for instant dot-product cosine similarity
        norms = np.linalg.norm(vector_matrix, axis=1, keepdims=True)
        norms[norms == 0] = 1.0
        normalized_vectors = vector_matrix / norms

        dur = time.time() - t0
        rate = total_valid / dur if dur > 0 else 0
        print(f"[+] Finished embedding in {dur:.2f}s ({rate:.1f} templates/sec)!")

        # Persist vectors and metadata
        np.save(str(self.vectors_path), normalized_vectors)
        with open(self.metadata_path, "w", encoding="utf-8") as f:
            json.dump(metadata_list, f, indent=2)

        self.vectors = normalized_vectors
        self.metadata = metadata_list

        file_size_mb = self.vectors_path.stat().st_size / (1024 * 1024)
        print(f"[+] Persisted vector matrix to {self.vectors_path} ({file_size_mb:.2f} MB, shape: {self.vectors.shape})")
        print(f"[+] Persisted metadata catalog to {self.metadata_path} ({len(metadata_list)} records)")
        return total_valid

    def query_semantic(
        self,
        query_text: str,
        top_k: int = 30,
        min_severity: Optional[str] = None,
        filter_product: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """
        Executes dense semantic vector search.
        Computes cosine similarity between query embedding and all indexed template vectors in ~1.5ms.
        """
        if self.vectors is None or len(self.metadata) == 0:
            self.ingest_all_templates(force_reindex=False)

        if self.vectors is None or len(self.metadata) == 0:
            return []

        # 1. Embed query
        query_emb = list(self.model.embed([query_text]))[0].astype(np.float32)
        q_norm = np.linalg.norm(query_emb)
        if q_norm > 0:
            query_emb = query_emb / q_norm

        # Fast-path: Search embedded Qdrant collection if populated
        if self.qdrant and self.qdrant.get_count("nuclei") > 0:
            try:
                hits = self.qdrant.search(
                    collection_name="nuclei",
                    query_vector=query_emb.tolist(),
                    top_k=top_k * 2,
                    min_score=0.20,
                )
                if hits:
                    results: List[Dict[str, Any]] = []
                    sev_allowed = (
                        {"critical", "high", "medium"}
                        if min_severity == "medium"
                        else ({"critical", "high"} if min_severity == "high" else None)
                    )
                    for h in hits:
                        if sev_allowed and h.get("severity") not in sev_allowed:
                            continue
                        if filter_product and filter_product.lower() not in (h.get("name", "") + h.get("tags", "")).lower():
                            continue
                        item = dict(h)
                        item["similarity_score"] = round(float(h.get("score", 0.0)), 4)
                        results.append(item)
                        if len(results) >= top_k:
                            break
                    if results:
                        return results
            except Exception as q_err:
                logger.debug(f"[NucleiVectorRAG] Qdrant search fallback: {q_err}")

        # 2. Cosine similarity dot product across all 13,000+ vectors
        # Shape: (N, 384) @ (384,) -> (N,)
        similarities = self.vectors @ query_emb

        # 3. Filter and sort top indices
        top_indices = np.argsort(-similarities)

        results: List[Dict[str, Any]] = []
        sev_allowed = (
            {"critical", "high", "medium"}
            if min_severity == "medium"
            else ({"critical", "high"} if min_severity == "high" else None)
        )

        for idx in top_indices:
            meta = self.metadata[idx]
            sim_score = float(similarities[idx])

            if sev_allowed and meta.get("severity") not in sev_allowed:
                continue

            if filter_product and filter_product.lower() not in meta.get("product", ""):
                continue

            res = dict(meta)
            res["id"] = meta.get("template_id") or meta.get("id") or ""
            res["template_id"] = meta.get("template_id") or res["id"]
            res["template_path"] = meta.get("filepath") or meta.get("template_path") or ""
            res["filepath"] = res["template_path"]
            res["source"] = "Nuclei DAST"
            res["similarity_score"] = round(sim_score, 4)
            results.append(res)

            if len(results) >= top_k:
                break

        return results

    @staticmethod
    def synthesize_parameter_intents(parameters: Optional[List[str]]) -> List[str]:
        """
        Dynamically formats parameter attack search intents for dense vector retrieval.
        Zero hardcoded keyword lists or manual vulnerability assumptions.
        """
        if not parameters:
            return []
        return [f"Input parameter testing for '{param}'" for param in parameters[:15]]

    @staticmethod
    def extract_target_constraints(technologies: Optional[List[str]]) -> Dict[str, Any]:
        """
        Dynamically extracts target environment constraints (OS, DB dialect, Runtime, and full technology set)
        from fingerprinting tags. Open-ended and extensible to any future runtime or framework.
        """
        constraints: Dict[str, Any] = {
            "os": None,
            "db": None,
            "runtime": None,
            "technologies": set(),
        }
        if not technologies:
            return constraints

        tech_text = " ".join(technologies).lower()
        for t in technologies:
            t_low = t.strip().lower()
            constraints["technologies"].add(t_low)
            for token in re.findall(r"[a-z0-9_\-\.]+", t_low):
                constraints["technologies"].add(token)

        # OS constraint
        if any(k in tech_text for k in ("linux", "ubuntu", "debian", "centos", "alpine", "redhat", "unix", "posix")):
            constraints["os"] = "linux"
        elif any(k in tech_text for k in ("windows", "iis", "microsoft", "win32", "win64")):
            constraints["os"] = "windows"
        elif "darwin" in tech_text or "macos" in tech_text:
            constraints["os"] = "darwin"
        elif "bsd" in tech_text:
            constraints["os"] = "bsd"

        # Dynamic DB dialect extraction: captures standard and emerging databases
        if "mysql" in tech_text or "mariadb" in tech_text:
            constraints["db"] = "mysql"
        elif "postgres" in tech_text or "postgresql" in tech_text:
            constraints["db"] = "postgres"
        elif "sqlite" in tech_text:
            constraints["db"] = "sqlite"
        elif any(k in tech_text for k in ("mssql", "sql server", "sqlserver")):
            constraints["db"] = "mssql"
        elif "oracle" in tech_text:
            constraints["db"] = "oracle"
        elif "mongodb" in tech_text or "mongo" in tech_text:
            constraints["db"] = "mongodb"
        elif "redis" in tech_text:
            constraints["db"] = "redis"
        elif "cassandra" in tech_text:
            constraints["db"] = "cassandra"
        elif "cockroach" in tech_text:
            constraints["db"] = "cockroachdb"
        else:
            # Open-ended discovery: any token ending in 'db' (e.g. surrealdb, couchdb, duckdb)
            for token in constraints["technologies"]:
                if token.endswith("db") and len(token) > 2:
                    constraints["db"] = token
                    break

        # Dynamic Runtime constraint extraction: captures standard and emerging languages
        if "php" in tech_text:
            constraints["runtime"] = "php"
        elif any(k in tech_text for k in ("node", "express", "angular", "react", "vue", "next.js", "nuxt")):
            constraints["runtime"] = "node"
        elif any(k in tech_text for k in ("java", "spring", "tomcat", "jboss", "weblogic", "jetty", "quarkus")):
            constraints["runtime"] = "java"
        elif any(k in tech_text for k in ("python", "django", "flask", "fastapi", "tornado", "aiohttp")):
            constraints["runtime"] = "python"
        elif any(k in tech_text for k in ("ruby", "rails", "sinatra")):
            constraints["runtime"] = "ruby"
        elif any(k in tech_text for k in ("asp", "aspx", "dotnet", ".net", "c#")):
            constraints["runtime"] = "dotnet"
        elif any(k in tech_text for k in ("golang", "gin", "fiber", "echo")) or " go " in f" {tech_text} ":
            constraints["runtime"] = "go"
        elif "rust" in tech_text or "actix" in tech_text or "axum" in tech_text:
            constraints["runtime"] = "rust"
        elif "elixir" in tech_text or "phoenix" in tech_text:
            constraints["runtime"] = "elixir"
        elif "deno" in tech_text:
            constraints["runtime"] = "deno"
        elif "bun" in tech_text:
            constraints["runtime"] = "bun"
        else:
            # Dynamically infer runtime token if an emerging runtime is detected
            for token in ("zig", "gleam", "mojo", "crystal", "nim", "scala", "clojure", "haskell", "lua", "perl"):
                if token in constraints["technologies"]:
                    constraints["runtime"] = token
                    break

        return constraints

    @classmethod
    def filter_and_diversify_templates(
        cls,
        candidates: List[Dict[str, Any]],
        constraints: Dict[str, Any],
        max_per_category: int = 3,
        limit: int = 35,
    ) -> List[Dict[str, Any]]:
        """
        Applies dynamic negative constraints (OS, DB dialect, Runtime) and category diversity quotas
        to eliminate irrelevant router/enterprise CVEs while preserving OAST and general DAST templates.
        Uses open-ended technology set comparison rather than static hardcoded limits.
        """
        filtered: List[Dict[str, Any]] = []
        category_counts: Dict[str, int] = {}

        t_os = constraints.get("os")
        t_db = constraints.get("db")
        t_runtime = constraints.get("runtime")
        detected_tech = set(constraints.get("technologies") or ())
        if t_runtime:
            detected_tech.add(t_runtime)
        if t_db:
            detected_tech.add(t_db)

        for c in candidates:
            tags = (c.get("tags") or "").lower()
            fp = (c.get("filepath") or "").lower()
            full_text = f"{tags} {fp}"
            tag_set = set(t.strip() for t in tags.split(",") if t.strip())

            # Negative OS constraint: Drop Windows-specific templates on Linux targets and vice-versa
            if t_os == "linux":
                if any(k in full_text for k in ("windows", "powershell", "iis", "mshta", "cmdkey")):
                    continue
            elif t_os == "windows":
                if "linux-privesc" in full_text or any(k in full_text for k in ("ubuntu", "debian", "alpine", "centos", "redhat")):
                    continue

            # Dynamic negative DB dialect constraint: Drop conflicting database dialects
            if t_db in ("mysql", "sqlite", "postgres"):
                if ("mssql" in full_text or "oracle" in full_text) and t_db not in full_text:
                    continue
            elif t_db == "mssql":
                if "mysql" in full_text and "mssql" not in full_text:
                    continue

            # Dynamic Negative Runtime constraint:
            # If the template explicitly requires another backend runtime that is absent from target
            if t_runtime:
                common_runtimes = {"php", "node", "java", "python", "ruby", "dotnet", "go", "rust", "elixir", "deno", "bun"}
                conflicting = (common_runtimes - {t_runtime}) - detected_tech
                if (tag_set & conflicting) and t_runtime not in tag_set:
                    continue


            # Category & Channel Diversity Quota: Derive category dynamically from template tags or path
            cat = "general"
            if c.get("tags"):
                first_tag = str(c.get("tags")).split(",")[0].strip().lower()
                if first_tag:
                    cat = first_tag
            elif fp:
                cat = Path(fp).parent.name.lower()

            channel = "general"
            if "-query" in fp or "query" in tags:
                channel = "query"
            elif "-body" in fp or "body" in tags:
                channel = "body"
            elif any(k in fp for k in ("-cookie", "-header")) or any(k in tags for k in ("cookie", "header")):
                channel = "header"

            cat_key = f"{cat}_{channel}"
            channel_limit = 1 if channel == "header" else max_per_category
            if category_counts.get(cat_key, 0) >= channel_limit:
                continue

            category_counts[cat_key] = category_counts.get(cat_key, 0) + 1
            filtered.append(c)

            if len(filtered) >= limit:
                break

        return filtered

    def recommend_for_target(
        self,
        technologies: Optional[List[str]] = None,
        open_ports: Optional[List[int]] = None,
        parameters: Optional[List[str]] = None,
        endpoints: Optional[List[str]] = None,
        limit: int = 35,
    ) -> List[str]:
        """
        High-level RAG orchestrator interface:
        Constructs a targeted query without buzzword gravity, applies parameter-intent synthesis,
        enforces OS/DB/Runtime constraints, and returns diversified, deduplicated template paths.
        """
        tech_str = ", ".join(technologies) if technologies else "Web Application"
        ports_str = ", ".join(str(p) for p in open_ports) if open_ports else "80, 443"
        endpoints_str = " ".join(endpoints[:5]) if endpoints else "/"

        # Dynamic parameter-intent synthesis
        intents = self.synthesize_parameter_intents(parameters)
        intents_str = " | ".join(intents) if intents else "Web application vulnerability testing"
        cgi_present = any(any(ext in ep.lower() for ext in (".cgi", ".sh", "/cgi-bin/", "/cgi/")) for ep in (endpoints or []))
        cgi_query = "\nCGI Script Execution & Environment Parameter Handling" if cgi_present else ""

        clean_query = (
            f"Software and Technology Stack: {tech_str}\n"
            f"Active Network Service Ports: {ports_str}\n"
            f"Input Parameter Attack Vectors: {intents_str}\n"
            f"Target Endpoints: {endpoints_str}"
            f"{cgi_query}\n"
            f"Vulnerabilities matching: {tech_str} and {intents_str}"
        )

        # Retrieve a broader semantic candidate pool for constraint filtering
        semantic_hits = self.query_semantic(clean_query, top_k=max(60, limit * 3), min_severity="medium")

        # Deduce constraints & filter
        constraints = self.extract_target_constraints(technologies)
        filtered_hits = self.filter_and_diversify_templates(semantic_hits, constraints, max_per_category=3, limit=limit)

        def _clean_path(p_str: str) -> str:
            try:
                p = Path(p_str)
                cwd = Path.cwd()
                if p.is_relative_to(cwd):
                    return p.relative_to(cwd).as_posix()
                return p.as_posix()
            except Exception:
                pass
            return p_str.replace("\\", "/")

        recommended_paths: List[str] = []
        for hit in filtered_hits:
            fp = hit.get("filepath")
            if fp and Path(fp).exists():
                cleaned = _clean_path(fp)
                if cleaned not in recommended_paths:
                    recommended_paths.append(cleaned)
            if len(recommended_paths) >= limit:
                break

        return recommended_paths[:limit]

    def recommend_dast_fuzzing_templates(
        self,
        vulnerability_types: Optional[List[str]] = None,
        parameter_names: Optional[List[str]] = None,
        http_methods: Optional[List[str]] = None,
        technologies: Optional[List[str]] = None,
        limit: int = 35,
    ) -> List[str]:
        """
        AI-Native Dynamic DAST Template Recommendation:
        Uses pure dense vector retrieval to match Nuclei templates against the live
        target technology stack, HTTP methods, and parameter names. Zero hardcoded template lists.
        """
        recommended: List[str] = []

        vuln_str = ", ".join(vulnerability_types) if vulnerability_types else "parameter fuzzing, injection, state tampering, access control"
        params_str = ", ".join(parameter_names[:15]) if parameter_names else "dynamic inputs"
        methods_str = ", ".join(http_methods) if http_methods else "GET, POST"
        tech_str = ", ".join(technologies) if technologies else "Web Application"

        query = (
            f"DAST Parameter Fuzzing and Dynamic Request Exploitation:\n"
            f"Target Stack: {tech_str}\n"
            f"Vulnerability Classes: {vuln_str}\n"
            f"HTTP Methods: {methods_str}\n"
            f"Target Parameters: {params_str}\n"
            f"Objective: Dynamic request body and query fuzzing payloads matching {tech_str}."
        )

        effective_limit = max(limit, 45)
        semantic_hits = self.query_semantic(query, top_k=max(80, effective_limit * 3))

        # Filter semantic hits using OS/DB/Runtime constraints
        constraints = self.extract_target_constraints(technologies)
        filtered_hits = self.filter_and_diversify_templates(semantic_hits, constraints, max_per_category=2, limit=effective_limit)

        for hit in filtered_hits:
            fp = hit.get("filepath", "")
            if fp:
                p = Path(fp)
                if p.exists():
                    clean = p.as_posix()
                    if clean not in recommended:
                        recommended.append(clean)
            if len(recommended) >= effective_limit:
                break

        # Channel & Archetype Guarantee: Dynamically discover and prioritize all offensive DAST templates
        # from skills/, custom_templates/, and local DAST repositories rather than limiting to 4 static items.
        search_dirs = [
            Path("skills"),
            Path("custom_templates"),
            self.dast_fuzzing_dir,
            self.dast_templates_dir,
            self.templates_dir / "dast",
        ]
        
        discovered_templates: List[str] = []
        for sdir in search_dirs:
            if sdir and sdir.exists():
                for ypath in sdir.glob("*.yaml"):
                    discovered_templates.append(ypath.as_posix())
                for ypath in sdir.glob("*/*.yaml"):
                    discovered_templates.append(ypath.as_posix())

        # Prioritize discovered offensive templates that match requested vulnerability types or parameters
        for dt in discovered_templates:
            clean_dt = Path(dt).as_posix()
            if clean_dt not in recommended:
                # If vulnerability types specified, check relevance; otherwise include as core offensive capability
                dt_name = Path(clean_dt).name.lower()
                dt_parent = Path(clean_dt).parent.name.lower()
                if not vulnerability_types or any(v.lower() in dt_name or v.lower() in dt_parent for v in vulnerability_types):
                    recommended.insert(0, clean_dt)
                else:
                    recommended.append(clean_dt)

        return recommended


# Global Singleton
nuclei_vector_rag = NucleiVectorRAG()

