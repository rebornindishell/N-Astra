"""
Corrective & Agentic RAG (CRAG) Engine.
Implements Self-Reflective Retrieval, Quality Evaluation, and Query Decomposition
for autonomous security auditing.
Ensures offensive guidance matches target wire realities before hypothesis synthesis.
"""

import logging
import re
from typing import Dict, List, Any, Optional

logger = logging.getLogger("ai_asset_discovery.core.corrective_rag")


class CorrectiveRAGEngine:
    """
    Self-Reflective Corrective RAG:
    1. Evaluates retrieved offensive chunks against target wire observations.
    2. Filters out incongruent or hallucinated retrieval hits.
    3. Triggers autonomous query rewriting when retrieval quality is low.
    """

    def __init__(self, hybrid_rag: Any = None, hacktricks_rag: Any = None):
        self.hybrid_rag = hybrid_rag
        self.hacktricks_rag = hacktricks_rag

    def evaluate_retrieval_congruence(
        self,
        retrieved_chunk: Dict[str, Any],
        wire_context: Dict[str, Any],
    ) -> float:
        """
        Calculates congruence score (0.0 to 1.0) between retrieved offensive methodology
        and observed wire reality (Content-Type, method, status code, data format).
        """
        content = (retrieved_chunk.get("content") or retrieved_chunk.get("title") or "").lower()
        tags = [str(t).lower() for t in retrieved_chunk.get("tags") or []]
        chunk_text = f"{content} {' '.join(tags)}"

        score = 0.5  # Neutral baseline
        c_type = str(wire_context.get("content_type", "")).lower()
        body_sample = str(wire_context.get("body_sample", "")).strip()
        method = str(wire_context.get("method", "GET")).upper()

        # Extract dynamic format tokens from Content-Type and body structure
        wire_tokens = set(re.findall(r"[a-z0-9]+", c_type))
        if body_sample.startswith(("{", "[")):
            wire_tokens.add("json")
        elif body_sample.startswith("<"):
            wire_tokens.add("xml")
            if any(k in body_sample.lower() for k in ("soap", "envelope", "wsdl")):
                wire_tokens.add("soap")

        chunk_tokens = set(re.findall(r"[a-z0-9]+", chunk_text))

        # 1. Dynamic Format and Data Schema Alignment (REST, SOAP, GraphQL, gRPC, Protobuf, WebSockets, XML)
        if wire_tokens:
            overlap = wire_tokens & chunk_tokens
            if overlap:
                score += min(0.35, len(overlap) * 0.15)

        # 2. Dynamic HTTP/Transport Layer Alignment
        if method in ("POST", "PUT", "PATCH") and any(t in chunk_tokens for t in ("body", "input", "tamper", "upload", "submit", "mutation", "payload")):
            score += 0.15

        # 3. Transport Boundary Incompatibility
        # If the target is an HTTP/Web exchange, deprioritize chunks exclusively bound to non-web network daemons
        web_transports = {"http", "https", "web", "api", "rest", "soap", "graphql", "ws", "wss", "rpc", "xml", "json"}
        if any(w in c_type for w in ("json", "xml", "soap", "form", "text", "html", "graphql", "grpc")):
            non_web_daemons = {"smb", "snmp", "ftp", "telnet", "modbus", "dnp3", "bacnet"}
            if (non_web_daemons & chunk_tokens) and not (chunk_tokens & web_transports):
                score -= 0.4

        return max(0.0, min(1.0, score))

    def filter_and_correct_guidance(
        self,
        retrieved_items: List[Dict[str, Any]],
        wire_context: Dict[str, Any],
        min_congruence: float = 0.3,
    ) -> List[Dict[str, Any]]:
        """Filters retrieved snippets, keeping only congruent offensive techniques."""
        filtered = []
        for item in retrieved_items:
            congruence = self.evaluate_retrieval_congruence(item, wire_context)
            if congruence >= min_congruence:
                item_copy = dict(item)
                item_copy["congruence_score"] = round(congruence, 2)
                filtered.append(item_copy)
            else:
                logger.debug(
                    "[CRAG] Dropping incongruent technique '%s' (score=%.2f)",
                    item.get("title", "unknown"),
                    congruence,
                )
        return filtered

    def rewrite_query_on_low_confidence(
        self,
        original_query: str,
        wire_context: Dict[str, Any],
    ) -> str:
        """
        Autonomous query rewriting:
        Decomposes endpoint specifics into abstract technical wire and protocol vectors.
        Open-ended and dynamic across any serialization format (JSON, SOAP, GraphQL, form, multipart, etc.).
        """
        c_type = wire_context.get("content_type", "")
        method = wire_context.get("method", "GET")
        params = list(wire_context.get("all_params", {}).keys())

        tokens = ["HTTP", method]
        if c_type:
            media_tokens = re.findall(r"[a-z0-9]+", c_type.lower())
            tokens.append(f"{' '.join(media_tokens)} payload manipulation")
        elif params:
            tokens.append(f"parameter testing {' '.join(params[:3])}")
        else:
            tokens.append("web application workflow state")

        return " ".join(tokens)


# Global Singleton Instance
corrective_rag = CorrectiveRAGEngine()
