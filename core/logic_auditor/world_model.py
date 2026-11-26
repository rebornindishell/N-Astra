import time
import uuid
import logging
import json
import re
import urllib.parse
from typing import Dict, List, Any, Optional, Set, Tuple
from pydantic import BaseModel, Field
import networkx as nx

from .normalizer import EndpointNormalizer, NormalizedOperation
from .models import FrontierClass, FrontierItemStatus, InvestigationFrontierItem, StateDelta

logger = logging.getLogger("ai_asset_discovery.core.logic_auditor.world_model")


class EntityRecord(BaseModel):
    name: str
    value: str
    entity_type: str  # "integer", "uuid", "string", "slug"
    owner: str = "anonymous"
    source_op: str = ""
    timestamp: float = Field(default_factory=time.time)


class EntityStore:
    """
    Dynamic Entity Store and Producer-Consumer Dependency Linker.
    Grounded in Microsoft Research RESTler (USENIX Security 2020) and Enemy of the State (USENIX Security 2012).
    Automatically extracts runtime entity identifiers (UUIDs, integers, slugs, usernames, tokens)
    from structured HTTP responses and maps Producer -> Consumer relationships.
    """

    ID_KEY_PATTERNS = re.compile(
        r"^(id|_id|uuid|slug|username|email|token|key|code)$|"
        r"(_id|Id|_uuid|Uuid|_slug|Slug|_key|Key)$",
        re.I,
    )
    UUID_REGEX = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
    STOPWORDS = {"true", "false", "null", "none", "undefined", "success", "ok", "error", "message", "status"}

    def __init__(self):
        # normalized_name -> list of EntityRecord
        self._entities: Dict[str, List[EntityRecord]] = {}
        # exact value -> EntityRecord
        self._values: Dict[str, EntityRecord] = {}
        # producer_op -> set of entity names produced
        self._producer_ops: Dict[str, Set[str]] = {}
        # consumer_op -> set of entity names consumed
        self._consumer_ops: Dict[str, Set[str]] = {}
        # (producer_op, consumer_op, entity_name)
        self._dependencies: Set[Tuple[str, str, str]] = set()

    def _normalize_key(self, k: str) -> str:
        clean = re.sub(r"[^a-zA-Z0-9]", "", k).lower()
        # Strip synthetic prefix 'path' and trailing indices (e.g. 'path_id_1' -> 'id')
        clean = re.sub(r"^path", "", clean)
        clean = re.sub(r"\d+$", "", clean)
        return clean or k.lower()

    def harvest_from_response(
        self,
        response_body: Any,
        source_op: str = "",
        owner: str = "anonymous",
        status_code: int = 200,
    ) -> List[EntityRecord]:
        """
        Extracts live runtime entities from structured HTTP responses (JSON or HTML).
        Grounded in RESTler dynamic variable inference.
        """
        if status_code < 200 or status_code >= 400:
            return []

        harvested: List[EntityRecord] = []
        parsed_data = None

        if isinstance(response_body, (dict, list)):
            parsed_data = response_body
        elif isinstance(response_body, str) and response_body.strip():
            s_clean = response_body.strip()
            if (s_clean.startswith("{") and s_clean.endswith("}")) or (s_clean.startswith("[") and s_clean.endswith("]")):
                try:
                    parsed_data = json.loads(s_clean)
                except Exception:
                    parsed_data = None

        if parsed_data is not None:
            harvested.extend(self._harvest_json(parsed_data, source_op, owner))
        elif isinstance(response_body, str):
            harvested.extend(self._harvest_html(response_body, source_op, owner))

        for rec in harvested:
            k_norm = self._normalize_key(rec.name)
            if k_norm not in self._entities:
                self._entities[k_norm] = []
            if not any(e.value == rec.value for e in self._entities[k_norm]):
                self._entities[k_norm].append(rec)
            self._values[rec.value] = rec

            if "_all_ids" not in self._entities:
                self._entities["_all_ids"] = []
            if not any(e.value == rec.value for e in self._entities["_all_ids"]):
                self._entities["_all_ids"].append(rec)

            if source_op:
                if source_op not in self._producer_ops:
                    self._producer_ops[source_op] = set()
                self._producer_ops[source_op].add(rec.name)

        return harvested

    def register_entity_ownership(
        self,
        name: str,
        value: str,
        owner: str,
        entity_type: str = "string",
        source_op: str = "",
    ) -> EntityRecord:
        """
        Explicitly registers an entity and its authoritative owner in the Entity Ownership Ledger (AGENTS.md Section 6.1.1).
        """
        rec = EntityRecord(
            name=name,
            value=str(value),
            entity_type=entity_type,
            owner=owner,
            source_op=source_op,
        )
        k_norm = self._normalize_key(name)
        if k_norm not in self._entities:
            self._entities[k_norm] = []
        if not any(e.value == rec.value for e in self._entities[k_norm]):
            self._entities[k_norm].append(rec)
        self._values[rec.value] = rec

        if "_all_ids" not in self._entities:
            self._entities["_all_ids"] = []
        if not any(e.value == rec.value for e in self._entities["_all_ids"]):
            self._entities["_all_ids"].append(rec)
        return rec

    def get_cross_tenant_entities(self, requesting_owner: str) -> List[EntityRecord]:
        """
        Returns entities that belong to an owner other than requesting_owner (for BOLA/IDOR cross-persona verification).
        """
        return [
            rec for rec in self._values.values()
            if rec.owner and rec.owner != requesting_owner and rec.owner != "anonymous"
        ]

    def _harvest_json(self, data: Any, source_op: str, owner: str) -> List[EntityRecord]:
        records: List[EntityRecord] = []

        def _walk(obj: Any, parent_key: str = ""):
            if isinstance(obj, dict):
                for k, v in obj.items():
                    if isinstance(v, (dict, list)):
                        _walk(v, parent_key=k)
                    elif v is not None:
                        val_str = str(v).strip()
                        if not val_str or val_str.lower() in self.STOPWORDS:
                            continue
                        if self.ID_KEY_PATTERNS.search(k) or (parent_key and self.ID_KEY_PATTERNS.search(f"{parent_key}_{k}")):
                            rec_name = k if self.ID_KEY_PATTERNS.search(k) else f"{parent_key}_{k}"
                            etype = "integer" if val_str.isdigit() else ("uuid" if self.UUID_REGEX.match(val_str) else "string")
                            records.append(EntityRecord(name=rec_name, value=val_str, entity_type=etype, owner=owner, source_op=source_op))
            elif isinstance(obj, list):
                for item in obj[:50]:  # limit sample size
                    _walk(item, parent_key=parent_key)

        _walk(data)
        return records

    def _harvest_html(self, html: str, source_op: str, owner: str) -> List[EntityRecord]:
        records: List[EntityRecord] = []
        id_link_matches = re.findall(r'href=[\'"][^"\']*/([a-zA-Z0-9_-]+)/([0-9]{1,10}|[0-9a-fA-F-]{32,36})[\'"]', html)
        for entity_cls, val in id_link_matches[:20]:
            if val.lower() not in self.STOPWORDS:
                etype = "integer" if val.isdigit() else ("uuid" if self.UUID_REGEX.match(val) else "string")
                records.append(EntityRecord(name=f"{entity_cls}_id", value=val, entity_type=etype, owner=owner, source_op=source_op))
        return records

    def get_candidates_for_param(
        self,
        param_name: str,
        exclude_value: Optional[str] = None,
        exclude_owner: Optional[str] = None,
    ) -> List[str]:
        """
        Retrieves live harvested entity candidates matching a parameter name.
        Enables BOLA/IDOR cross-object substitution using real database objects.
        """
        k_norm = self._normalize_key(param_name)
        candidates: List[EntityRecord] = []

        # 1. Reverse lookup: If exclude_value matches an existing entity in _values, use its semantic category
        if exclude_value and str(exclude_value) in self._values:
            known_rec = self._values[str(exclude_value)]
            rec_norm = self._normalize_key(known_rec.name)
            if rec_norm in self._entities:
                candidates.extend(self._entities[rec_norm])

        # 2. Synthetic path segment reverse lookup (e.g. path_id_dmitry -> looks up 'dmitry' in _values)
        if not candidates and param_name.startswith("path_id_"):
            raw_val = param_name[8:]
            if raw_val in self._values:
                known_rec = self._values[raw_val]
                rec_norm = self._normalize_key(known_rec.name)
                if rec_norm in self._entities:
                    candidates.extend(self._entities[rec_norm])

        if not candidates and k_norm in self._entities:
            candidates.extend(self._entities[k_norm])

        # Suffix / fuzzy match (e.g. order_id matches id, basket_id matches id)
        if not candidates:
            for stored_k, recs in self._entities.items():
                if stored_k == "_all_ids":
                    continue
                if stored_k.endswith(k_norm) or k_norm.endswith(stored_k) or (k_norm in stored_k):
                    candidates.extend(recs)

        if not candidates and "_all_ids" in self._entities:
            candidates.extend(self._entities["_all_ids"][:5])

        res = []
        for c in candidates:
            if exclude_value and str(c.value) == str(exclude_value):
                continue
            if exclude_owner and c.owner == exclude_owner:
                continue
            if c.value not in res:
                res.append(c.value)
        return res

    def link_producer_consumer(self, producer_op: str, consumer_op: str, entity_name: str):
        self._dependencies.add((producer_op, consumer_op, entity_name))


class GraphNode(BaseModel):
    node_id: str
    node_type: str  # Application, UIRoute, Page, UIAction, HTTPOperation, Parameter, Entity, Identity, ApplicationState, Workflow, Observation
    attributes: Dict[str, Any] = Field(default_factory=dict)


class GraphEdge(BaseModel):
    source_id: str
    target_id: str
    relationship: str  # CONTAINS, TRIGGERS, HAS_PARAMETER, ACCESSES, OBSERVED_AS, EXERCISED, ENABLES, PRODUCES, PRECEDES
    attributes: Dict[str, Any] = Field(default_factory=dict)


class ApplicationWorldModel:
    """
    Graph-backed Application World Model (AWM).
    Shared canonical runtime representation of discovered application structure,
    exploration coverage, workflows, coarse states, identities, and HTTP/UI relationships.
    """

    def __init__(self, target_url: str):
        self.target_url = target_url.rstrip("/")
        self.graph = nx.MultiDiGraph()
        self.normalizer = EndpointNormalizer()
        
        # Fast in-memory lookup indexes for low-latency queries
        self._ui_routes: Dict[str, str] = {}           # normalized_route -> node_id
        self._http_operations: Dict[str, str] = {}     # canonical operation_id -> node_id
        self._identities: Dict[str, str] = {}          # identity_id -> node_id
        self._states: Dict[str, str] = {}              # state_id -> node_id
        self._current_state_id: str = "anonymous"
        self.frontier: Dict[str, InvestigationFrontierItem] = {}
        self.findings: List[Any] = []
        self.operations: Dict[str, Any] = {}
        self.observations: List[Any] = []
        self.entity_store = EntityStore()

        # Initialize Root Application Node
        app_node_id = f"app:{self.target_url}"
        self.graph.add_node(
            app_node_id,
            node_type="Application",
            target_url=self.target_url,
            created_at=time.time(),
        )

        # Initialize Default Coarse States (Protocol-neutral generic lifecycle states)
        self.add_state("anonymous", description="Unauthenticated guest / anonymous visitor")
        self.add_state("authenticated_user", description="Authenticated standard user session")
        self.add_state("authenticated_admin", description="Authenticated administrative session")
        self.add_state("resource_created", description="State following entity or resource creation")
        self.add_state("resource_mutated", description="State following entity or resource mutation")

        # Initialize Default Identity
        self.add_identity("anonymous", role="anonymous", session_ref="session_anonymous")

    @property
    def current_state(self) -> str:
        return self._current_state_id

    @current_state.setter
    def current_state(self, state_id: str):
        if state_id not in self._states:
            self.add_state(state_id)
        self._current_state_id = state_id

    def add_state(self, state_id: str, description: str = "") -> str:
        """Adds or retrieves a coarse application state node."""
        node_id = f"state:{state_id}"
        if node_id not in self.graph:
            self.graph.add_node(
                node_id,
                node_type="ApplicationState",
                state_id=state_id,
                description=description,
            )
            self._states[state_id] = node_id
        return node_id

    def add_page_state(
        self,
        url: str,
        state_fingerprint: str,
        title: str = "",
        dom_summary: str = "",
    ) -> str:
        """
        Adds or retrieves a concrete PageState node representing a unique visual/DOM application state.
        Deduplicates PageState nodes and links UIRoute -(RENDERS)-> PageState.
        """
        state_node = f"pagestate:{state_fingerprint}"
        if state_node not in self.graph:
            self.graph.add_node(
                state_node,
                node_type="PageState",
                fingerprint=state_fingerprint,
                url=url,
                title=title,
                dom_summary=dom_summary,
                created_at=time.time(),
                observation_count=1,
            )
            self._states[state_fingerprint] = state_node
        else:
            n_data = self.graph.nodes[state_node]
            n_data["observation_count"] = n_data.get("observation_count", 1) + 1
            if title and not n_data.get("title"):
                n_data["title"] = title
            if dom_summary and not n_data.get("dom_summary"):
                n_data["dom_summary"] = dom_summary

        norm_route = self.normalizer.normalize_ui_route(url)
        r_node = f"route:{norm_route}"
        if r_node not in self.graph:
            self.add_ui_route(norm_route, full_url=url)
        self.graph.add_edge(r_node, state_node, key="RENDERS", relationship="RENDERS")
        return state_node

    def record_ui_action_result(
        self,
        action_result: Any,
        current_url: str = "",
        state_fingerprint: str = "",
    ) -> str:
        """
        Records the verified execution result of a UIAction in the World Model.
        Links PageState -(CONTAINS)-> UIAction -(TRANSITIONS_TO)-> NextPageState.
        Deduplicates nodes and edges, preserves execution history, and gates transitions strictly on verified mutations.
        """
        sem_id = getattr(action_result, "semantic_id", "")
        scoped_ref = getattr(action_result, "scoped_ref", "")
        target_id = getattr(action_result, "target_id", "")
        act_id = sem_id or target_id or getattr(action_result, "action_id", "act_unknown")
        act_type = getattr(action_result, "action_type", "click")

        act_node = self.add_ui_action(
            action_id=act_id,
            action_type=act_type,
            associated_ui_route=current_url,
            semantic_id=sem_id,
            scoped_ref=scoped_ref,
        )

        # Update action node execution and verification properties
        act_data = self.graph.nodes[act_node]
        act_data["attempted"] = getattr(action_result, "attempted", True)
        act_data["resolved"] = getattr(action_result, "resolved", False)
        act_data["executed"] = getattr(action_result, "executed", False)
        act_data["execution_verified"] = getattr(action_result, "execution_verified", False)
        act_data["effect_observed"] = getattr(action_result, "effect_observed", False)
        act_data["success"] = getattr(action_result, "success", False)
        act_data["failure_reason"] = getattr(action_result, "failure_reason", None)
        act_data["error"] = getattr(action_result, "error", None)
        act_data["mutation_observed"] = getattr(action_result, "mutation_observed", False)
        act_data["url_changed"] = getattr(action_result, "url_changed", False)
        act_data["dialog_observed"] = getattr(action_result, "dialog_observed", False)
        act_data["duration_ms"] = getattr(action_result, "duration_ms", 0.0)
        act_data["verification_details"] = getattr(action_result, "verification_details", {})

        # Preserve execution history
        if "execution_history" not in act_data:
            act_data["execution_history"] = []

        # Resolve before and after fingerprints from arguments or action_result
        before_fp = state_fingerprint or getattr(action_result, "before_state_fingerprint", "") or getattr(action_result, "before_state_id", "")
        if str(before_fp).startswith("pagestate:"):
            before_fp = str(before_fp)[10:]
        after_fp = getattr(action_result, "after_state_fingerprint", "") or getattr(action_result, "after_state_id", "")
        if str(after_fp).startswith("pagestate:"):
            after_fp = str(after_fp)[10:]

        history_entry = {
            "timestamp": time.time(),
            "action_id": getattr(action_result, "action_id", ""),
            "attempted": getattr(action_result, "attempted", True),
            "resolved": getattr(action_result, "resolved", False),
            "executed": getattr(action_result, "executed", False),
            "execution_verified": getattr(action_result, "execution_verified", False),
            "effect_observed": getattr(action_result, "effect_observed", False),
            "success": getattr(action_result, "success", False),
            "failure_reason": getattr(action_result, "failure_reason", None),
            "duration_ms": getattr(action_result, "duration_ms", 0.0),
            "elapsed_seconds": getattr(action_result, "elapsed_seconds", 0.0),
            "before_state": before_fp,
            "after_state": after_fp,
        }
        act_data["execution_history"].append(history_entry)
        act_data["execution_count"] = len(act_data["execution_history"])

        if getattr(action_result, "executed", False):
            act_data["status"] = "EXECUTED"
        elif act_data.get("failure_reason") in ("element_not_found", "stale_reference", "detached_element"):
            fail_count = act_data.get("failure_count", 0) + 1
            act_data["failure_count"] = fail_count
            if fail_count >= 2:
                act_data["status"] = "EXHAUSTED"
                act_data["exhausted"] = True

        # Link source page state (deduplicated key)
        if before_fp:
            src_state = f"pagestate:{before_fp}"
            if src_state in self.graph:
                self.graph.add_edge(src_state, act_node, key="CONTAINS", relationship="CONTAINS")

        # Link resulting page state only if effect_observed is True and state actually changed
        effect_observed = getattr(action_result, "effect_observed", False)
        if effect_observed and after_fp and after_fp != before_fp:
            dst_state = f"pagestate:{after_fp}"
            if dst_state not in self.graph:
                self.add_page_state(
                    url=getattr(action_result, "page_id", current_url) or current_url,
                    state_fingerprint=after_fp
                )

            # Determine transition type
            url_changed = getattr(action_result, "url_changed", False)
            dialog_observed = getattr(action_result, "dialog_observed", False)
            if url_changed:
                trans_type = "navigation"
            elif dialog_observed:
                trans_type = "modal_reveal"
            else:
                trans_type = "dom_mutation"

            existing_edge = self.graph.get_edge_data(act_node, dst_state, key="TRANSITIONS_TO")
            if existing_edge:
                existing_edge["transition_count"] = existing_edge.get("transition_count", 1) + 1
                existing_edge["last_observed_at"] = time.time()
            else:
                self.graph.add_edge(
                    act_node,
                    dst_state,
                    key="TRANSITIONS_TO",
                    relationship="TRANSITIONS_TO",
                    transition_type=trans_type,
                    created_at=time.time(),
                    last_observed_at=time.time(),
                    transition_count=1,
                    action_id=act_node,
                )

        return act_node

    def record_state_transition(
        self,
        from_state: str,
        to_state: str,
        trigger_action: str = "",
    ) -> str:
        """Records a coarse or route-based state transition in the world model graph."""
        s1 = self.add_state(from_state)
        s2 = self.add_state(to_state)
        self.graph.add_edge(s1, s2, key="TRANSITION", relationship="TRANSITION", trigger_action=trigger_action)
        return f"{s1}->{s2}"

    def add_identity(self, identity_id: str, role: str = "standard_user", session_ref: Optional[str] = None) -> str:
        """Adds an identity entity to the graph. Decouples raw secrets using session_ref."""
        node_id = f"identity:{identity_id}"
        s_ref = session_ref or f"session_{identity_id}"
        if node_id not in self.graph:
            self.graph.add_node(
                node_id,
                node_type="Identity",
                identity_id=identity_id,
                role=role,
                session_ref=s_ref,
            )
            self._identities[identity_id] = node_id
        return node_id

    def add_ui_route(
        self,
        route_or_url: str,
        full_url: Optional[str] = None,
        discovered: bool = True,
        visited: bool = False,
        source: str = "discovery",
        provenance: str = "observed",
        title: Optional[str] = None,
    ) -> str:
        """
        Adds or updates a browser-navigable UI route node.
        Guarantees SPA hash routes (e.g. /#/basket) are preserved and distinct from APIs.
        """
        # Guard 1: Drop unrendered frontend template placeholders (e.g. {{href}}, %7B%7BblueSky%7D%7D)
        if self.normalizer.is_unrendered_template_route(route_or_url) or self.normalizer.is_unrendered_template_route(full_url or ""):
            return ""

        # Guard 2: Drop out-of-scope external links (AGENTS.md Section 6 Safety Boundary)
        if full_url and not self.normalizer.is_in_scope(full_url, self.target_url):
            return ""

        norm_route = self.normalizer.normalize_ui_route(route_or_url)
        node_id = f"route:{norm_route}"

        if full_url:
            resolved_full_url = full_url
        else:
            p_target = urllib.parse.urlparse(self.target_url)
            if norm_route.startswith("/"):
                resolved_full_url = f"{p_target.scheme}://{p_target.netloc}{norm_route}"
            else:
                resolved_full_url = urllib.parse.urljoin(self.target_url, norm_route)

        if node_id not in self.graph:
            self.graph.add_node(
                node_id,
                node_type="UIRoute",
                route=norm_route,
                full_url=resolved_full_url,
                discovered=discovered,
                visited=visited,
                source=source,
                provenance=provenance,
                title=title,
                visit_count=1 if visited else 0,
                created_at=time.time(),
            )
            # Edge: Application CONTAINS UIRoute
            self.graph.add_edge(f"app:{self.target_url}", node_id, relationship="CONTAINS")
            self._ui_routes[norm_route] = node_id
        else:
            # Update node properties
            node_data = self.graph.nodes[node_id]
            if visited:
                node_data["visited"] = True
                node_data["visit_count"] = node_data.get("visit_count", 0) + 1
            if title and not node_data.get("title"):
                node_data["title"] = title

        return node_id

    def mark_ui_route_visited(self, route_or_url: str, title: Optional[str] = None):
        """Marks a UI route as visited by the browser agent."""
        norm_route = self.normalizer.normalize_ui_route(route_or_url)
        node_id = f"route:{norm_route}"
        if node_id in self.graph:
            self.graph.nodes[node_id]["visited"] = True
            self.graph.nodes[node_id]["visit_count"] = self.graph.nodes[node_id].get("visit_count", 0) + 1
            if title:
                self.graph.nodes[node_id]["title"] = title
        else:
            self.add_ui_route(norm_route, visited=True, title=title)

    def record_http_operation(
        self,
        method: str,
        url: str,
        status_code: int = 200,
        query_params: Optional[Dict[str, Any]] = None,
        body_params: Optional[Dict[str, Any]] = None,
        source: str = "api_spec",
        provenance: str = "discovered",
        identity_id: str = "anonymous",
        **kwargs,
    ) -> str:
        """Compatibility wrapper forwarding to add_http_operation."""
        return self.add_http_operation(
            method=method,
            raw_url=url,
            discovered=True,
            executed=False,
            source=source,
            provenance=provenance,
            query_params=query_params,
            sample_body=body_params if isinstance(body_params, dict) else None,
            **kwargs,
        )

    def add_http_operation(
        self,
        method: str,
        raw_url: str,
        discovered: bool = True,
        executed: bool = False,
        source: str = "discovery",
        provenance: str = "inferred",
        query_params: Optional[Dict[str, Any]] = None,
        associated_ui_route: Optional[str] = None,
        sample_body: Optional[Dict[str, Any]] = None,
        path_defaults: Optional[Dict[str, Any]] = None,
        parameters: Optional[Dict[str, Any]] = None,
        **kwargs,
    ) -> str:
        """
        Adds or updates a logical HTTP operation node.
        Applies conservative endpoint normalization to merge identical REST paths while
        protecting legacy dispatchers, SPA routes, and versioned APIs.
        """
        # Guard: Never ingest attack-probe traffic into canonical operations or routes
        if provenance == "attack_probe":
            return ""
        # Guard: Drop unrendered template placeholders and out-of-scope operations
        if self.normalizer.is_unrendered_template_route(raw_url):
            return ""
        if raw_url and not self.normalizer.is_in_scope(raw_url, self.target_url):
            return ""

        effective_query_params = query_params if query_params is not None else parameters
        norm_op: NormalizedOperation = self.normalizer.normalize_http_operation(
            method=method,
            raw_url=raw_url,
            query_params=effective_query_params,
        )

        node_id = f"op:{norm_op.operation_id}"
        if node_id not in self.graph:
            self.graph.add_node(
                node_id,
                node_type="HTTPOperation",
                operation_id=norm_op.operation_id,
                method=norm_op.method,
                canonical_path=norm_op.canonical_path,
                raw_path=norm_op.raw_path,
                raw_url=raw_url,
                is_api=norm_op.is_api,
                is_ui_route=norm_op.is_ui_route,
                discovered=discovered,
                executed=executed,
                source=source,
                provenance=provenance,
                observation_count=1 if executed else 0,
                created_at=time.time(),
                sample_body=dict(sample_body or {}),
                path_defaults=dict(path_defaults or {}),
            )
            self._http_operations[norm_op.operation_id] = node_id
            self.graph.add_edge(f"app:{self.target_url}", node_id, relationship="CONTAINS")
        else:
            node_data = self.graph.nodes[node_id]
            if sample_body and not node_data.get("sample_body"):
                node_data["sample_body"] = dict(sample_body)
            if path_defaults and not node_data.get("path_defaults"):
                node_data["path_defaults"] = dict(path_defaults)
            if executed:
                node_data["executed"] = True
                node_data["observation_count"] = node_data.get("observation_count", 0) + 1

        # Link associated UI route if provided
        if associated_ui_route:
            norm_r = self.normalizer.normalize_ui_route(associated_ui_route)
            r_node = f"route:{norm_r}"
            if r_node in self.graph:
                self.graph.add_edge(r_node, node_id, relationship="TRIGGERS")

        # Register route / query / body parameters as Parameter nodes
        all_op_params = {**norm_op.route_parameters, **norm_op.query_parameters}
        if sample_body and isinstance(sample_body, dict):
            for bk, bv in sample_body.items():
                if bk not in all_op_params:
                    all_op_params[bk] = bv

        for param_name, param_val in all_op_params.items():
            param_node = f"param:{norm_op.operation_id}:{param_name}"
            if param_node not in self.graph:
                self.graph.add_node(
                    param_node,
                    node_type="Parameter",
                    name=param_name,
                    sample_value=str(param_val),
                )
                self.graph.add_edge(node_id, param_node, relationship="HAS_PARAMETER")

        return node_id

    def ingest_observation(
        self,
        raw_tx: Dict[str, Any],
        source: str = "browsergym",
        provenance: str = "observed",
        identity_id: str = "anonymous",
        ui_action: Optional[Dict[str, Any]] = None,
        associated_ui_route: Optional[str] = None,
    ) -> str:
        """
        Ingests a concrete HTTP network transaction observation into the World Model.
        Links Observation -> HTTPOperation and Identity -> Observation.
        """
        if provenance == "attack_probe":
            return ""

        raw_url = raw_tx.get("url") or raw_tx.get("endpoint") or ""
        method = (raw_tx.get("method") or "GET").upper()
        raw_status = raw_tx.get("status") if "status" in raw_tx else raw_tx.get("response", {}).get("status_code")
        status_code = int(raw_status) if raw_status is not None else 0
        headers = raw_tx.get("headers") or raw_tx.get("request", {}).get("headers") or {}
        post_data = raw_tx.get("post_data") or raw_tx.get("request", {}).get("body") or ""
        resp_body = raw_tx.get("response_body") or ""

        # 1. Add / Update canonical HTTPOperation
        op_node_id = self.add_http_operation(
            method=method,
            raw_url=raw_url,
            discovered=True,
            executed=True,
            source=source,
            provenance=provenance,
            associated_ui_route=associated_ui_route,
        )

        # 2. Create concrete Observation Node
        obs_id = f"obs:{uuid.uuid4().hex[:10]}"
        self.graph.add_node(
            obs_id,
            node_type="Observation",
            timestamp=time.time(),
            method=method,
            raw_url=raw_url,
            status_code=status_code,
            headers=headers,
            post_data=post_data,
            response_sample=resp_body[:1000] if resp_body else "",
            source=source,
            provenance=provenance,
            identity_id=identity_id,
        )

        # Edge: HTTPOperation OBSERVED_AS Observation
        self.graph.add_edge(op_node_id, obs_id, key="OBSERVED_AS", relationship="OBSERVED_AS")

        # Edge: Identity EXERCISED Observation
        ident_node = self.add_identity(identity_id)
        self.graph.add_edge(ident_node, obs_id, key="EXERCISED", relationship="EXERCISED")

        # 3. If UI action triggered this observation, link it
        if ui_action:
            act_route = associated_ui_route or ui_action.get("associated_ui_route")
            raw_act_id = ui_action.get("action_id")
            if not raw_act_id:
                raw_act_id = self.compute_semantic_action_id(
                    route=act_route,
                    action_type=ui_action.get("action_type", "click"),
                    label=ui_action.get("label") or ui_action.get("target_description", ""),
                    role=ui_action.get("role", "button"),
                    som_id=ui_action.get("som_id") or ui_action.get("target_element_id"),
                )

            act_node_id = self.add_ui_action(
                action_id=raw_act_id,
                role=ui_action.get("role", "button"),
                label=ui_action.get("label") or ui_action.get("target_description", ""),
                action_type=ui_action.get("action_type", "click"),
                target_selector=ui_action.get("target_selector"),
                associated_ui_route=act_route,
            )

            # Ensure UIRoute -(CONTAINS)-> UIAction edge exists
            if act_route:
                norm_r = self.normalizer.normalize_ui_route(act_route)
                r_node = f"route:{norm_r}"
                if r_node not in self.graph:
                    self.add_ui_route(norm_r)
                self.graph.add_edge(r_node, act_node_id, key="CONTAINS", relationship="CONTAINS")

            # Ensure UIAction -(TRIGGERS)-> HTTPOperation
            self.graph.add_edge(act_node_id, op_node_id, key="TRIGGERS", relationship="TRIGGERS")

        # 4. Dynamic Entity Harvesting (RESTler Producer-Consumer Linker)
        if 200 <= status_code < 400 and resp_body:
            try:
                self.entity_store.harvest_from_response(
                    response_body=resp_body,
                    source_op=op_node_id,
                    owner=identity_id,
                    status_code=status_code,
                )
            except Exception as e:
                logger.debug(f"[WorldModel] Entity harvest notice: {e}")

        return obs_id

    def get_entity_candidates(
        self,
        param_name: str,
        exclude_value: Optional[str] = None,
        exclude_owner: Optional[str] = None,
    ) -> List[str]:
        """Exposes dynamic harvested entities for parameter fuzzing and BOLA/IDOR substitution."""
        if hasattr(self, "entity_store"):
            return self.entity_store.get_candidates_for_param(
                param_name=param_name,
                exclude_value=exclude_value,
                exclude_owner=exclude_owner,
            )
        return []

    def add_observation(self, obs: Any) -> str:
        """Appends an observation and ingests it into the graph model, preserving HTTP methods."""
        self.observations.append(obs)
        if isinstance(obs, dict):
            obs_dict = obs
        elif hasattr(obs, "model_dump"):
            obs_dict = obs.model_dump()
            if "body_text" in obs_dict and "response_body" not in obs_dict:
                obs_dict["response_body"] = obs_dict["body_text"]
            if "status_code" in obs_dict and "status" not in obs_dict:
                obs_dict["status"] = obs_dict["status_code"]
        else:
            obs_dict = {
                "url": getattr(obs, "url", ""),
                "method": getattr(obs, "method", "GET") or "GET",
                "status": getattr(obs, "status_code", 200),
                "headers": getattr(obs, "headers", {}),
                "post_data": getattr(obs, "request_body", "") or getattr(obs, "body", "") or "",
                "response_body": getattr(obs, "body_text", "") or getattr(obs, "body_sample", "") or "",
            }
        return self.ingest_observation(obs_dict, source=getattr(obs, "source", "browser_engine") or "browser_engine")

    def compute_semantic_action_id(
        self,
        route: Optional[str] = None,
        action_type: str = "click",
        label: str = "",
        role: str = "button",
        som_id: Optional[Any] = None,
    ) -> str:
        """
        Derives a stable semantic identity for UI actions.
        Prioritizes route, action type, accessible label, role, and mark ID over volatile selectors.
        """
        import re
        norm_r = self.normalizer.normalize_ui_route(route or "/")
        r_slug = re.sub(r"[^a-zA-Z0-9_]", "_", norm_r.strip("/")).strip("_") or "root"
        act_slug = (action_type or "click").lower()
        lbl_slug = re.sub(r"[^a-zA-Z0-9_]", "_", (label or "").lower().strip())[:32].strip("_")
        role_slug = (role or "element").lower()

        parts = ["action", r_slug, act_slug]
        if lbl_slug:
            parts.append(lbl_slug)
        elif role_slug:
            parts.append(role_slug)
        if som_id is not None and str(som_id).strip():
            parts.append(f"som_{str(som_id).strip()}")

        return "_".join(parts)

    def add_ui_action(
        self,
        action_id: str,
        role: str = "button",
        label: str = "",
        action_type: str = "click",
        target_selector: Optional[str] = None,
        associated_ui_route: Optional[str] = None,
        requires_state: Optional[str] = None,
        produces_state: Optional[str] = None,
        semantic_id: Optional[str] = None,
        scoped_ref: Optional[str] = None,
    ) -> str:
        """Adds or updates a semantic UI action node, avoiding duplicate nodes across snapshots."""
        canonical_key = semantic_id or action_id
        if canonical_key.startswith("action:"):
            canonical_key = canonical_key[7:]
        node_id = f"action:{canonical_key}"

        if node_id not in self.graph:
            self.graph.add_node(
                node_id,
                node_type="UIAction",
                action_id=node_id,
                role=role,
                label=label,
                action_type=action_type,
                target_selector=target_selector,
                associated_ui_route=associated_ui_route,
                requires_state=requires_state,
                produces_state=produces_state,
                semantic_id=semantic_id or canonical_key,
                latest_scoped_ref=scoped_ref or (action_id if ":" in action_id and not action_id.startswith("action:") else None),
                observation_count=1,
                first_observed_at=time.time(),
                last_observed_at=time.time(),
                status="DISCOVERED",
                executed=False,
                exhausted=False,
            )
        else:
            node_d = self.graph.nodes[node_id]
            node_d["observation_count"] = node_d.get("observation_count", 1) + 1
            node_d["last_observed_at"] = time.time()
            if scoped_ref:
                node_d["latest_scoped_ref"] = scoped_ref
            if label and not node_d.get("label"):
                node_d["label"] = label
            if target_selector and not node_d.get("target_selector"):
                node_d["target_selector"] = target_selector
            if semantic_id and not node_d.get("semantic_id"):
                node_d["semantic_id"] = semantic_id
            if associated_ui_route and not node_d.get("associated_ui_route"):
                node_d["associated_ui_route"] = associated_ui_route

        if associated_ui_route:
            norm_r = self.normalizer.normalize_ui_route(associated_ui_route)
            r_node = f"route:{norm_r}"
            if r_node not in self.graph:
                self.add_ui_route(norm_r)
            self.graph.add_edge(r_node, node_id, key="CONTAINS", relationship="CONTAINS")

        if requires_state:
            s_node = self.add_state(requires_state)
            self.graph.add_edge(s_node, node_id, key="ENABLES", relationship="ENABLES")

        if produces_state:
            s_node = self.add_state(produces_state)
            self.graph.add_edge(node_id, s_node, key="PRODUCES", relationship="PRODUCES")

        return node_id

    def record_state_transition(
        self,
        from_state: str,
        to_state: str,
        trigger_action: Optional[str] = None,
    ):
        """Records an observed application state transition."""
        from_node = self.add_state(from_state)
        to_node = self.add_state(to_state)
        self.graph.add_edge(
            from_node,
            to_node,
            relationship="PRECEDES",
            trigger_action=trigger_action or "",
            timestamp=time.time(),
        )

    def add_action_precondition(self, action_id: str, required_state: str):
        """Specifies that an action requires a specific coarse state."""
        act_node = f"action:{action_id}" if not action_id.startswith("action:") else action_id
        st_node = self.add_state(required_state)
        self.graph.add_edge(st_node, act_node, relationship="ENABLES")
        if act_node in self.graph:
            self.graph.nodes[act_node]["requires_state"] = required_state

    def add_action_effect(self, action_id: str, produced_state: str):
        """Specifies that an action produces a specific coarse state."""
        act_node = f"action:{action_id}" if not action_id.startswith("action:") else action_id
        st_node = self.add_state(produced_state)
        self.graph.add_edge(act_node, st_node, relationship="PRODUCES")
        if act_node in self.graph:
            self.graph.nodes[act_node]["produces_state"] = produced_state

    # --- Query APIs for Exploration & Investigation ---

    def get_unexplored_ui_routes(self) -> List[Dict[str, Any]]:
        """Returns all discovered UI routes that have not yet been visited by the browser."""
        unvisited = []
        for n, data in self.graph.nodes(data=True):
            if data.get("node_type") == "UIRoute" and not data.get("visited", False):
                unvisited.append(data)
        return unvisited

    def get_all_ui_routes(self) -> List[Dict[str, Any]]:
        """Returns all registered UI routes in the World Model."""
        routes = []
        for n, data in self.graph.nodes(data=True):
            if data.get("node_type") == "UIRoute":
                routes.append(data)
        return routes

    def get_http_operations(self) -> List[Dict[str, Any]]:
        """Returns all registered HTTP operations in the World Model."""
        ops = []
        for n, data in self.graph.nodes(data=True):
            if data.get("node_type") == "HTTPOperation":
                ops.append(data)
        return ops

    def get_unexecuted_http_operations(self) -> List[Dict[str, Any]]:
        """Returns all discovered HTTP operations that have not yet been executed."""
        unexecuted = []
        for n, data in self.graph.nodes(data=True):
            if data.get("node_type") == "HTTPOperation" and not data.get("executed", False):
                unexecuted.append(data)
        return unexecuted

    def get_security_context(self, operation_id: str) -> Dict[str, Any]:
        """
        Supplies the Investigator and Scalpel with rich graph context for a canonical operation:
        - Canonical operation details
        - Exact observed raw requests
        - Extracted parameters
        - Associated identities
        - Associated UI routes & actions
        - Observation count & history
        """
        node_id = f"op:{operation_id}" if not operation_id.startswith("op:") else operation_id
        if node_id not in self.graph:
            return {"operation_id": operation_id, "error": "Operation not found in World Model"}

        op_data = dict(self.graph.nodes[node_id])
        
        # 1. Fetch observed transactions
        observations = []
        identities = set()
        for _, target, edge_data in self.graph.out_edges(node_id, data=True):
            if edge_data.get("relationship") == "OBSERVED_AS":
                obs_data = dict(self.graph.nodes[target])
                observations.append(obs_data)
                if obs_data.get("identity_id"):
                    identities.add(obs_data["identity_id"])

        # 2. Fetch parameters
        parameters = []
        for _, target, edge_data in self.graph.out_edges(node_id, data=True):
            if edge_data.get("relationship") == "HAS_PARAMETER":
                parameters.append(dict(self.graph.nodes[target]))

        # 3. Fetch triggering UI routes
        triggering_routes = self.get_linked_ui_routes(operation_id)

        return {
            "canonical_operation": op_data,
            "observation_count": len(observations),
            "observations": observations,
            "parameters": parameters,
            "identities": list(identities),
            "triggering_routes": triggering_routes,
            "current_application_state": self.current_state,
        }

    def get_linked_ui_routes(self, operation_id: str) -> List[str]:
        """Returns UIRoute full URLs (or routes) linked directly or via UIAction TRIGGERS edges."""
        node_id = f"op:{operation_id}" if not operation_id.startswith("op:") else operation_id
        if node_id not in self.graph:
            return []
        routes: List[str] = []
        seen: Set[str] = set()
        for src, _, edge_data in self.graph.in_edges(node_id, data=True):
            if edge_data.get("relationship") != "TRIGGERS":
                continue
            src_node = self.graph.nodes.get(src, {})
            if src_node.get("node_type") == "UIRoute":
                val = src_node.get("full_url") or src_node.get("route") or ""
                if val and val not in seen:
                    seen.add(val)
                    routes.append(val)
            elif src_node.get("node_type") == "UIAction":
                for r_src, _, r_edge in self.graph.in_edges(src, data=True):
                    r_node = self.graph.nodes.get(r_src, {})
                    if r_edge.get("relationship") == "CONTAINS" and r_node.get("node_type") == "UIRoute":
                        val = r_node.get("full_url") or r_node.get("route") or ""
                        if val and val not in seen:
                            seen.add(val)
                            routes.append(val)
        return routes

    def get_triage_candidates(self) -> List[Dict[str, Any]]:
        """
        Returns deduplicated canonical operations and discovered parameter-bearing routes
        that represent dynamic attack surfaces.
        Guarantees that discovered query-bearing links (e.g. /sqli/search?q=1) reach triage
        even if the browser has not physically navigated to them.
        """
        candidates = []
        seen_ops = set()

        # 1. Ingest observed HTTPOperations
        for n, data in self.graph.nodes(data=True):
            if data.get("node_type") != "HTTPOperation":
                continue
            if data.get("provenance") == "attack_probe":
                continue

            op_id = data.get("operation_id")
            seen_ops.add(op_id)
            # Check if this operation has any dynamic observations or parameters
            obs_nodes = [
                target for _, target, edge in self.graph.out_edges(n, data=True)
                if edge.get("relationship") == "OBSERVED_AS"
            ]

            candidates.append({
                "operation_id": op_id,
                "method": data.get("method"),
                "canonical_path": data.get("canonical_path"),
                "raw_url": data.get("raw_url"),
                "observation_count": len(obs_nodes),
                "is_api": data.get("is_api", False),
                "source": data.get("source"),
                "is_unexecuted_candidate": not data.get("executed", False) or len(obs_nodes) == 0,
            })

        # 2. Promote discovered parameter-bearing UIRoutes to triage candidates
        for n, data in self.graph.nodes(data=True):
            if data.get("node_type") != "UIRoute":
                continue

            raw_url = data.get("full_url") or data.get("route") or ""
            parsed = urllib.parse.urlparse(raw_url)
            # If route contains query parameters or dynamic parameter segments
            if parsed.query:
                q_params = urllib.parse.parse_qs(parsed.query)
                norm_route = self.normalizer.normalize_ui_route(raw_url)
                cand_op_id = f"GET:{norm_route}"
                if cand_op_id not in seen_ops:
                    seen_ops.add(cand_op_id)
                    candidates.append({
                        "operation_id": cand_op_id,
                        "method": "GET",
                        "canonical_path": parsed.path,
                        "raw_url": raw_url,
                        "observation_count": 0,
                        "is_api": False,
                        "source": data.get("source", "route_discovery"),
                        "is_unexecuted_candidate": True,
                        "query_parameters": {k: v[0] if len(v) == 1 else v for k, v in q_params.items()},
                    })

        return candidates

    def add_frontier_item(
        self,
        item_or_class: Any = None,
        target: Optional[str] = None,
        parent_id: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        priority: float = 1.0,
        frontier_class: Optional[FrontierClass] = None,
        target_ref: Optional[str] = None,
    ) -> InvestigationFrontierItem:
        """
        Adds or updates an investigation frontier item in the World Model.
        Accepts either an InvestigationFrontierItem instance or (FrontierClass, target, ...).
        Links item into the graph as a FrontierItem node.
        """
        if isinstance(item_or_class, InvestigationFrontierItem):
            item = item_or_class
        else:
            cls = frontier_class or item_or_class or FrontierClass.DISCOVERY
            tgt = target or target_ref or ""
            item_id = f"f_{uuid.uuid4().hex[:8]}"
            item = InvestigationFrontierItem(
                item_id=item_id,
                frontier_class=cls,
                target=tgt,
                parent_id=parent_id,
                priority=priority,
                payload_or_context=metadata or {},
            )
        self.frontier[item.item_id] = item
        node_id = f"frontier:{item.item_id}"
        self.graph.add_node(
            node_id,
            node_type="FrontierItem",
            frontier_class=item.frontier_class.value,
            target=item.target,
            parent_id=item.parent_id,
            status=item.status.value,
            priority=item.priority,
            attempt_count=item.attempt_count,
            block_reason=item.block_reason,
            created_at=item.created_at,
            updated_at=item.updated_at,
        )
        if item.parent_id:
            for candidate_node in (f"op:{item.parent_id}", f"route:{item.parent_id}", f"frontier:{item.parent_id}"):
                if self.graph.has_node(candidate_node):
                    self.graph.add_edge(candidate_node, node_id, relationship="SPAWNS_FRONTIER")
                    break
        return item

    def get_pending_frontier_items(self, frontier_class: Optional[FrontierClass] = None) -> List[InvestigationFrontierItem]:
        """Returns all unfinished (NEW, IN_PROGRESS, RETRYABLE_BLOCKED) frontier items."""
        pending = []
        for it in self.frontier.values():
            if it.status in (FrontierItemStatus.NEW, FrontierItemStatus.IN_PROGRESS, FrontierItemStatus.RETRYABLE_BLOCKED) or (it.status == FrontierItemStatus.BLOCKED and it.is_retryable):
                if frontier_class is None or it.frontier_class == frontier_class:
                    pending.append(it)
        pending.sort(key=lambda x: x.priority, reverse=True)
        return pending

    def get_frontier_item(self, item_id: str) -> Optional[InvestigationFrontierItem]:
        return self.frontier.get(item_id)

    def update_frontier_status(
        self,
        item_id: str,
        status: FrontierItemStatus,
        evidence_ref: Optional[str] = None,
        result_summary: Optional[str] = None,
        block_reason: Optional[str] = None,
    ):
        """Updates the status and evidence of a frontier item."""
        if item_id in self.frontier:
            it = self.frontier[item_id]
            it.status = status
            it.updated_at = time.time()
            if evidence_ref and evidence_ref not in it.evidence_refs:
                it.evidence_refs.append(evidence_ref)
            if result_summary and result_summary not in it.evidence_refs:
                it.evidence_refs.append(result_summary)
            if block_reason:
                it.block_reason = block_reason
            
            node_id = f"frontier:{item_id}"
            if self.graph.has_node(node_id):
                self.graph.nodes[node_id]["status"] = status.value
                self.graph.nodes[node_id]["updated_at"] = it.updated_at
                if block_reason:
                    self.graph.nodes[node_id]["block_reason"] = block_reason

    def record_node_reward(
        self,
        item_id: str,
        reward: float,
        evidence: Optional[str] = None,
    ) -> float:
        """
        Records empirical observation reward for a frontier / candidate node
        and backpropagates along parent edges up the tree in the WorldModel.
        Returns the updated average reward of the node.
        """
        if item_id in self.frontier:
            it = self.frontier[item_id]
            it.visits += 1
            it.total_reward += float(reward)
            it.average_reward = it.total_reward / max(it.visits, 1)
            it.updated_at = time.time()
            if evidence and evidence not in it.evidence_refs:
                it.evidence_refs.append(evidence)

            node_id = f"frontier:{item_id}"
            if self.graph.has_node(node_id):
                self.graph.nodes[node_id]["visits"] = it.visits
                self.graph.nodes[node_id]["total_reward"] = it.total_reward
                self.graph.nodes[node_id]["average_reward"] = it.average_reward

            # Backpropagate discounted reward to parent node if linked
            if it.parent_id and it.parent_id != item_id:
                self.record_node_reward(it.parent_id, reward * 0.8)

            return it.average_reward
        return float(reward)

    def get_frontier_summary(self) -> Dict[str, Any]:
        """Returns aggregate metrics across frontier classes and lifecycle statuses."""
        summary = {
            "total": len(self.frontier),
            "pending": len(self.get_pending_frontier_items()),
            "by_class": {},
            "by_status": {},
        }
        for it in self.frontier.values():
            c_name = it.frontier_class.value if hasattr(it.frontier_class, "value") else str(it.frontier_class)
            s_name = it.status.value if hasattr(it.status, "value") else str(it.status)
            summary["by_class"][c_name] = summary["by_class"].get(c_name, 0) + 1
            summary["by_status"][s_name] = summary["by_status"].get(s_name, 0) + 1
        return summary

    def is_investigation_frontier_exhausted(self) -> bool:
        """Returns True only when all non-deferred, non-blocked frontier items are resolved."""
        return len(self.get_pending_frontier_items()) == 0

    def record_generic_state_delta(
        self,
        from_state_id: str,
        to_state_id: str,
        before_obs: Optional[Dict[str, Any]] = None,
        after_obs: Optional[Dict[str, Any]] = None,
        trigger_action: str = "",
        cookie_changes: Optional[Dict[str, Any]] = None,
        storage_changes: Optional[Dict[str, Any]] = None,
        header_changes: Optional[Dict[str, Any]] = None,
        url_change: Optional[str] = None,
    ) -> Optional[StateDelta]:
        """
        Generic state delta modeling.
        Detects changes across cookies, headers, storage, and URL without cookie-name allowlists.
        """
        b_obs = before_obs or {}
        a_obs = after_obs or {}

        c_changes = dict(cookie_changes or {})
        if not c_changes and (b_obs.get("cookies") or a_obs.get("cookies")):
            before_cookies = b_obs.get("cookies", {})
            after_cookies = a_obs.get("cookies", {})
            for k, v in after_cookies.items():
                if before_cookies.get(k) != v:
                    c_changes[k] = {"before": before_cookies.get(k), "after": v}
            for k in before_cookies:
                if k not in after_cookies:
                    c_changes[k] = {"before": before_cookies[k], "after": None}

        u_change = url_change
        if not u_change and (b_obs.get("url") or a_obs.get("url")):
            url_before = b_obs.get("url", "")
            url_after = a_obs.get("url", "")
            u_change = f"{url_before} -> {url_after}" if url_before != url_after else None

        s_changes = dict(storage_changes or {})
        if not s_changes and (b_obs.get("storage") or a_obs.get("storage")):
            storage_before = b_obs.get("storage", {})
            storage_after = a_obs.get("storage", {})
            for k, v in storage_after.items():
                if storage_before.get(k) != v:
                    s_changes[k] = {"before": storage_before.get(k), "after": v}

        h_changes = dict(header_changes or {})
        if not h_changes and (b_obs.get("headers") or a_obs.get("headers")):
            header_before = b_obs.get("headers", {})
            header_after = a_obs.get("headers", {})
            for k, v in header_after.items():
                if header_before.get(k) != v:
                    h_changes[k] = {"before": header_before.get(k), "after": v}

        has_delta = bool(c_changes or s_changes or h_changes or u_change)
        if not has_delta:
            return None

        delta_id = f"delta_{uuid.uuid4().hex[:8]}"
        delta = StateDelta(
            delta_id=delta_id,
            from_state_id=from_state_id,
            to_state_id=to_state_id,
            cookie_changes=c_changes,
            storage_changes=s_changes,
            header_changes=h_changes,
            url_change=u_change,
            trigger_action=trigger_action,
        )

        delta_node = f"delta:{delta_id}"
        self.graph.add_node(
            delta_node,
            node_type="StateDelta",
            from_state=from_state_id,
            to_state=to_state_id,
            trigger_action=trigger_action,
            has_cookie_change=bool(c_changes),
            has_storage_change=bool(s_changes),
            has_url_change=bool(u_change),
        )
        self.record_state_transition(
            from_state=from_state_id,
            to_state=to_state_id,
            trigger_action=trigger_action,
        )
        return delta

    @staticmethod
    def _sanitize_snapshot_data(data: Dict[str, Any]) -> Dict[str, Any]:
        """Redacts raw cookies, authorization headers, and credentials from snapshot export."""
        clean = {}
        for k, v in data.items():
            k_low = k.lower()
            if k_low in ("cookie", "cookies", "authorization", "bearer_token", "password", "token", "secret", "auth_headers"):
                clean[k] = "[REDACTED_SECRET]"
            elif k_low == "headers" and isinstance(v, dict):
                clean_hdrs = {}
                for hk, hv in v.items():
                    if hk.lower() in ("cookie", "set-cookie", "authorization", "x-auth-token", "x-api-key", "token"):
                        clean_hdrs[hk] = "[REDACTED_SECRET]"
                    else:
                        clean_hdrs[hk] = hv
                clean[k] = clean_hdrs
            else:
                clean[k] = v
        return clean

    def export_snapshot(self) -> Dict[str, Any]:
        """Lightweight graph serialization for debugging or persistence without secrets."""
        nodes = []
        for n, d in self.graph.nodes(data=True):
            nodes.append({"id": n, **self._sanitize_snapshot_data(d)})
        edges = []
        for u, v, k, d in self.graph.edges(data=True, keys=True):
            edges.append({"source": u, "target": v, "key": k, **self._sanitize_snapshot_data(d)})
        return {
            "target_url": self.target_url,
            "current_state": self.current_state,
            "nodes_count": len(nodes),
            "edges_count": len(edges),
            "nodes": nodes,
            "edges": edges,
            "frontier_summary": self.get_frontier_summary(),
            "frontier_count": len(self.frontier),
        }

    # -------------------------------------------------------------------------
    # NetworkX Causal Graph & Reachability Analysis
    # -------------------------------------------------------------------------

    def get_shortest_transition_path(self, from_state_id: str, to_state_id: str) -> List[str]:
        """
        Calculates the shortest sequence of actions or transitions to move from from_state to to_state.
        """
        src = f"state:{from_state_id}" if not from_state_id.startswith("state:") else from_state_id
        dst = f"state:{to_state_id}" if not to_state_id.startswith("state:") else to_state_id

        if not self.graph.has_node(src) or not self.graph.has_node(dst):
            return []
        try:
            return nx.shortest_path(self.graph, source=src, target=dst)
        except (nx.NetworkXNoPath, nx.NodeNotFound):
            return []

    def get_reachable_operations(self, state_id: str) -> List[str]:
        """
        Returns all HTTP operations and UI routes reachable from a given application state.
        """
        node = f"state:{state_id}" if not state_id.startswith("state:") else state_id
        if not self.graph.has_node(node):
            return []
        try:
            descendants = nx.descendants(self.graph, node)
            return [d for d in descendants if d.startswith(("http_op:", "route:", "op:"))]
        except Exception as e:
            logger.debug(f"[WorldModel] Reachability query notice: {e}")
            return []

    def detect_unauthorized_boundary_crossing(
        self,
        unauth_state_id: str = "anonymous",
        protected_state_id: str = "authenticated_admin",
    ) -> List[str]:
        """
        Detects if an unauthenticated state can reach protected operations directly,
        revealing Broken Object Level / Function Level Authorization flaws.
        """
        unauth_ops = set(self.get_reachable_operations(unauth_state_id))
        protected_ops = set(self.get_reachable_operations(protected_state_id))
        overlap = list(unauth_ops.intersection(protected_ops))
        return overlap

    def add_finding(self, finding: Any) -> str:
        """
        Records a confirmed security finding into the World Model and attaches it to the graph.
        """
        if not hasattr(self, "findings"):
            self.findings = []
        self.findings.append(finding)

        f_id = getattr(finding, "finding_id", None) or f"finding_{uuid.uuid4().hex[:8]}"
        node_id = f"finding:{f_id}"
        if not self.graph.has_node(node_id):
            self.graph.add_node(
                node_id,
                node_type="Finding",
                finding_id=f_id,
                title=getattr(finding, "title", "Security Finding"),
                severity=getattr(finding, "severity", "HIGH"),
                vulnerability_type=getattr(finding, "vulnerability_type", "logic_flaw"),
                endpoint=getattr(finding, "endpoint", self.target_url),
                parameter=getattr(finding, "parameter", ""),
                created_at=time.time(),
            )
            # Attach finding to application root node
            app_node = f"app:{self.target_url}"
            if self.graph.has_node(app_node):
                self.graph.add_edge(app_node, node_id, relationship="HAS_VULNERABILITY")
        return node_id

    def record_security_finding(self, finding: Any) -> str:
        """Backward-compatible alias for add_finding."""
        return self.add_finding(finding)


