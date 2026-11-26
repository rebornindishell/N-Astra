import time
from enum import Enum
from typing import Dict, List, Any, Optional, Literal
from pydantic import BaseModel, Field, field_validator, ConfigDict


class MutationType(str, Enum):
    REPLACE = "replace"
    APPEND = "append"
    PREPEND = "prepend"
    JSON_TAMPER = "json_tamper"
    HEADER_INJECT = "header_inject"
    OMIT = "omit"
    PATH_ID = "path_id"
    PATH_SEGMENT = "path_segment"
    CONCURRENT = "concurrent"
    FILE_UPLOAD = "file_upload"


class VerificationOracleType(str, Enum):
    BOOLEAN_DIFFERENTIAL = "boolean_differential"
    SYNTAX_DIAGNOSTIC = "syntax_diagnostic"
    TIME_DELAY = "time_delay"
    LOCATION_REDIRECT = "location_redirect"
    OAST_CALLBACK = "oast_callback"
    ARITHMETIC_EVAL = "arithmetic_eval"
    CORS_MISCONFIG = "cors_misconfig"
    STATE_MUTATION = "state_mutation"
    BURST_RATE_LIMITING = "burst_rate_limiting"
    RACE_CONDITION = "race_condition"
    CONTAINS = "contains"
    NOT_CONTAINS = "not_contains"
    LENGTH_DELTA = "length_delta"
    QUANTITATIVE_DELTA = "quantitative_delta"
    STATUS_EQUALS = "status_equals"
    HEADER_CONTAINS = "header_contains"
    HEADER_MATCHES = "header_matches"
    SSRF_LOOPBACK = "ssrf_loopback"
    REGEX = "regex"


CANONICAL_MUTATION_TYPES = {m.value for m in MutationType}
CANONICAL_ORACLE_TYPES = {o.value for o in VerificationOracleType}


def canonicalize_mutation_type(v: Any) -> str:
    if not v or not isinstance(v, str):
        return MutationType.REPLACE.value
    v_clean = v.strip().lower()
    if v_clean in ("add", "insert"):
        return MutationType.APPEND.value
    try:
        return MutationType(v_clean).value
    except ValueError:
        return v_clean or MutationType.REPLACE.value


def canonicalize_oracle_type(v: Any) -> str:
    if not v or not isinstance(v, str):
        return VerificationOracleType.CONTAINS.value
    v_clean = v.strip().lower()
    if v_clean.endswith("_oracle"):
        v_clean = v_clean[:-7]
    alias_map = {
        "boolean_diff": VerificationOracleType.BOOLEAN_DIFFERENTIAL.value,
        "bool_diff": VerificationOracleType.BOOLEAN_DIFFERENTIAL.value,
        "differential": VerificationOracleType.BOOLEAN_DIFFERENTIAL.value,
        "timing": VerificationOracleType.TIME_DELAY.value,
        "time_delay": VerificationOracleType.TIME_DELAY.value,
        "diagnostic_error_syntax": VerificationOracleType.SYNTAX_DIAGNOSTIC.value,
        "syntax": VerificationOracleType.SYNTAX_DIAGNOSTIC.value,
        "collaborator_callback_oast": VerificationOracleType.OAST_CALLBACK.value,
        "collaborator": VerificationOracleType.OAST_CALLBACK.value,
        "oast": VerificationOracleType.OAST_CALLBACK.value,
        "state_mutation_check": VerificationOracleType.STATE_MUTATION.value,
    }
    if v_clean in alias_map:
        return alias_map[v_clean]
    try:
        return VerificationOracleType(v_clean).value
    except ValueError:
        return v_clean or VerificationOracleType.CONTAINS.value


class VerificationOracleSchema(BaseModel):
    """
    Typed verification oracle contract defining falsifiable empirical proof criteria
    for a security hypothesis before execution.
    """
    oracle_type: Literal[
        "boolean_differential",
        "time_delay",
        "oast_callback",
        "state_mutation",
        "syntax_diagnostic",
        "location_redirect",
        "contains",
    ] = Field(default="contains", description="Verification oracle type")
    quantitative_delta: int = Field(default=0, description="Minimum length difference or status code shift")
    latency_threshold_sec: float = Field(default=0.0, description="Latency baseline difference threshold for blind time delays")
    oast_token_required: bool = Field(default=False, description="Whether an out-of-band DNS/HTTP callback interaction is required")
    expected_verbatim_token: str = Field(default="", description="Verbatim wire token expected in response")
    baseline_absence: bool = Field(default=True, description="Enforces that expected token is absent in benign baseline")


class CandidateHypothesisSchema(BaseModel):
    parameter: str = Field(description="Exact wire parameter name to mutate")
    vulnerability_family: str = Field(description="Target-agnostic descriptive vulnerability class")
    rationale: str = Field(description="Natural language offensive hypothesis explaining wire plausibility")
    suggested_probe_direction: str = Field(default="", description="Brief non-destructive probe approach")
    probe_payload: str = Field(default="", description="Raw payload string to inject without parameter name or equals sign")
    secondary_payload: Optional[str] = Field(default=None, description="Falsifying or secondary counterpart payload for differential verification (e.g. False condition for boolean differential)")
    mutation_type: str = Field(default="replace", description="Mutation operator: replace, append, prepend, json_tamper, header_inject, omit, path_id, concurrent")
    oracle_type: str = Field(default="contains", description="Falsifiable verification oracle type")
    expected_value: str = Field(default="", description="Verbatim wire token (<=3 words) or empty string for differential oracles")
    baseline_absence: bool = True
    severity: str = Field(default="HIGH", description="Severity assessment: CRITICAL, HIGH, MEDIUM, LOW, INFO")
    verification_oracle: Optional[VerificationOracleSchema] = Field(default=None, description="Pre-execution falsifiable verification criteria")
    python_generator_code: Optional[str] = Field(default=None, description="Optional sandboxed Python probe generator function")

    @field_validator("mutation_type", mode="before")
    @classmethod
    def normalize_mutation_type(cls, v: Any) -> str:
        return canonicalize_mutation_type(v)

    @field_validator("oracle_type", mode="before")
    @classmethod
    def normalize_oracle_type(cls, v: Any) -> str:
        return canonicalize_oracle_type(v)

    @field_validator("probe_payload", mode="before")
    @classmethod
    def normalize_probe_payload(cls, v: Any) -> str:
        if isinstance(v, (dict, list)):
            import json
            return json.dumps(v)
        if v is not None and not isinstance(v, str):
            return str(v)
        return str(v or "")

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, v: Any) -> str:
        if not v or not isinstance(v, str):
            return "HIGH"
        v_up = v.strip().upper()
        if v_up in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            return v_up
        return "HIGH"


class SynthesisResponseSchema(BaseModel):
    backend_function: str = Field(default="", description="Inferred business logic and state machine transition")
    candidate_hypotheses: List[CandidateHypothesisSchema] = Field(default_factory=list)


# Type alias for canonical Cognitive Pentest Roadmap Stage 2
SecurityHypothesis = CandidateHypothesisSchema


class Turn2RefinementSchema(BaseModel):
    """
    Structured schema for Turn 2 adaptive probe refinement based on wire feedback.
    """
    parameter: str = Field(description="Target parameter name")
    vulnerability_family: str = Field(description="Vulnerability classification")
    diagnostic_insight: str = Field(description="Explanation of what the server wire response revealed")
    probe_payload: str = Field(description="Adapted and refined payload for Turn 2")
    secondary_payload: Optional[str] = Field(default=None, description="Optional falsifying or secondary counterpart payload for differential verification")
    mutation_type: str = Field(default="replace", description="Mutation type (replace, append, prepend, etc.)")
    oracle_type: Optional[str] = Field(default=None, description="Optional verification oracle type")
    expected_value: Optional[str] = Field(default=None, description="Expected value or pattern for the oracle")


class ReflexionEvasionPlan(BaseModel):
    """
    Structured reflexion mutation plan triggered when an operation receives
    a WAF block signal (e.g. F5 BIG-IP ASM Request Rejected or Cloudflare challenge).
    """
    active_block_rule: str = Field(description="Observed WAF or security filter signature")
    evasion_turn: int = Field(default=1, description="Retry attempt (1, 2, or 3)")
    evasion_strategy: Literal[
        "path_normalization",
        "parser_polymorphism",
        "stream_chunking",
        "polyglot_encoding",
    ] = Field(description="Targeted evasion mutation strategy")
    rationale: str = Field(description="Dynamic reasoning explaining why this mutation bypasses the detected filter")
    mutated_headers: Dict[str, str] = Field(default_factory=dict, description="Headers to inject (e.g. Content-Type switch)")
    mutated_body: str = Field(default="", description="Mutated wire payload or serialized body")
    chunked_transfer: bool = Field(default=False, description="Whether to dispatch via Transfer-Encoding: chunked")


class LLMProviderFailureError(Exception):
    """Raised when the remote or local LLM provider fails (HTTP 500, timeout, connection drop)."""
    pass


# Neutral, target-agnostic anti-automation and state synchronization token keys
NON_DATA_PARAMETERS = (
    "csrf", "csrf_token", "_csrf", "_token", "xsrf_token", "_xsrf",
    "authenticity_token", "antiforgery_token"
)



class FrontierClass(str, Enum):
    """Classes of unfinished investigative work in the platform."""
    DISCOVERY = "DISCOVERY"                    # Unvisited UI routes, unexpanded UI views/controls
    CHARACTERIZATION = "CHARACTERIZATION"      # Unprofiled operations, parameters, entities
    WORKFLOW = "WORKFLOW"                      # Multi-step state progressions
    HYPOTHESIS = "HYPOTHESIS"                  # Competing attack explanations awaiting experiment
    INVESTIGATION = "INVESTIGATION"            # Formulated active probes/experiments
    VERIFICATION = "VERIFICATION"              # Awaiting differential verification vs baseline
    RETRYABLE_BLOCKED = "RETRYABLE_BLOCKED"    # Blocked by transient provider error / timeout


class FrontierItemStatus(str, Enum):
    """Lifecycle states of a frontier item."""
    NEW = "NEW"
    IN_PROGRESS = "IN_PROGRESS"
    VERIFIED = "VERIFIED"
    FALSIFIED = "FALSIFIED"
    REFUTED = "REFUTED"
    BLOCKED = "BLOCKED"
    RETRYABLE_BLOCKED = "RETRYABLE_BLOCKED"
    DEFERRED = "DEFERRED"
    EXHAUSTED = "EXHAUSTED"


class InvestigationFrontierItem(BaseModel):
    """
    First-class representation of pending investigative work.
    """
    item_id: str
    frontier_class: FrontierClass
    target: str                                # route, operation_id, parameter_name, or action_id
    parent_id: Optional[str] = None            # candidate_id, operation_id, or hypothesis_id
    status: FrontierItemStatus = FrontierItemStatus.NEW
    priority: float = 0.0
    payload_or_context: Dict[str, Any] = Field(default_factory=dict)
    evidence_refs: List[str] = Field(default_factory=list)
    attempt_count: int = 0
    visits: int = 0
    total_reward: float = 0.0
    average_reward: float = 0.0
    depth: int = 0
    children_ids: List[str] = Field(default_factory=list)
    is_terminal: bool = False
    block_reason: Optional[str] = None
    is_retryable: bool = True
    created_at: float = Field(default_factory=time.time)
    updated_at: float = Field(default_factory=time.time)


class StateDelta(BaseModel):
    """
    Generic observed before/after application state delta.
    Does not use cookie-name allowlists.
    """
    delta_id: str
    from_state_id: str
    to_state_id: str
    cookie_changes: Dict[str, Any] = Field(default_factory=dict)
    storage_changes: Dict[str, Any] = Field(default_factory=dict)
    header_changes: Dict[str, Any] = Field(default_factory=dict)
    url_change: Optional[str] = None
    trigger_action: str = ""


class AuditCompletionStatus(str, Enum):
    """Formal audit run termination status."""
    COMPLETE = "COMPLETE"
    TIMEOUT_INCOMPLETE = "TIMEOUT_INCOMPLETE"
    SAFETY_LIMIT_INCOMPLETE = "SAFETY_LIMIT_INCOMPLETE"
    PROVIDER_FAILURE_INCOMPLETE = "PROVIDER_FAILURE_INCOMPLETE"
    BLOCKED_INCOMPLETE = "BLOCKED_INCOMPLETE"


class SafetyViolationError(Exception):
    """Raised when an agent action violates safety invariant guardrails."""
    pass


class WorkflowStep(BaseModel):
    step_number: int
    page_url: str
    action_type: str  # click, fill, select, navigate, compound_form_submit
    target_element_id: Optional[str] = None
    target_description: str
    input_value: Optional[str] = None
    compound_fields: List[Dict[str, Any]] = Field(default_factory=list)
    resulting_url: str
    xhr_calls: List[Dict[str, Any]] = Field(default_factory=list)


class WorkflowJourney(BaseModel):
    workflow_id: str
    title: str
    category: str  # auth, settings, admin, entity_lifecycle, operational
    initial_url: str
    steps: List[WorkflowStep] = Field(default_factory=list)
    state_transitions: List[str] = Field(default_factory=list)
    sensitive_operations: List[str] = Field(default_factory=list)


class StateTransition(BaseModel):
    from_state: str
    to_state: str
    trigger_action: str
    api_endpoint: Optional[str] = None
    http_method: str = "GET"


class ScalpelProbe(BaseModel):
    probe_id: str
    target_url: str
    http_method: str = "GET"
    target_parameter: str
    vulnerability_class: str = "general_hypothesis"  # Descriptive hypothesis classification tag
    original_value: Any = None
    mutated_value: Any = None
    rationale: str = ""
    baseline_status: int = 200
    probe_status: int = 200
    is_vulnerable: bool = False
    evidence: str = ""


class ContextEnvelope(BaseModel):
    """
    Context Envelope: Enriches raw network requests with UI intent,
    business semantics, identity role, and client state.
    """
    envelope_id: str
    timestamp: float = Field(default_factory=time.time)
    source: str = "browser"  # browser, discovery, manual
    
    # UI & Semantic Provenance
    ui_action: Optional[Dict[str, Any]] = None  # e.g. {type: 'click', label: 'Create Experiment', som_id: 12}
    business_action: Optional[str] = None       # e.g. "Order Placement", "Funds Transfer", "Account Registration"
    
    # Identity & State Context
    identity_role: str = "anonymous"            # anonymous, standard_user, admin
    user_id: Optional[str] = None
    client_state: Dict[str, Any] = Field(default_factory=dict)  # url, route, current_form
    api_auth_token: Optional[str] = None        # JWT or Bearer token extracted from this session
    workflow_sequence: List[str] = Field(default_factory=list)  # ordered list of prior envelope_ids in this workflow chain
    
    # Network Layer
    request: Dict[str, Any]                     # method, url, path, headers, query_params, body_params, raw_body
    response: Dict[str, Any]                    # status_code, headers, body_sample, latency_ms
    
    # Inferred Semantics & Classification
    semantic_variables: Dict[str, str] = Field(default_factory=dict)
    # e.g. {"order_id": "entity_key", "price": "client_asserted_value", "amount": "numeric_metric"}
    triage_classification: str = "boring"       # boring, interesting, security_candidate
    triage_reasons: List[str] = Field(default_factory=list)
    priority_score: float = 50.0
    investigation_status: str = "uninspected"   # uninspected, candidate, investigating, verified, benign
    visits: int = 0
    total_reward: float = 0.0
    average_reward: float = 0.0
    ucb1_score: float = 0.0
    baseline_profile: Optional[Dict[str, Any]] = None
    wire_traffic_samples: List[Dict[str, Any]] = Field(default_factory=list)
    formulated_hypotheses: Optional[List[Dict[str, Any]]] = None

    model_config = ConfigDict(extra="allow")


class VerificationOracle(BaseModel):
    """
    Detection oracle specifying the exact criterion to prove or disprove a vulnerability.
    """
    oracle_type: str = "contains"  # contains, not_contains, regex, status_equals, length_delta, boolean_differential, burst_rate_limiting, time_delay, syntax_diagnostic, location_redirect, oast_callback, state_mutation
    expected_value: Optional[str] = None
    baseline_absence: bool = True
    min_length_delta: Optional[int] = None
    secondary_payload: Optional[str] = None
    delay_seconds: float = 0.0
    expected_status: Optional[int] = None
    state_mutation_key: Optional[str] = None
    oast_token: Optional[str] = None
    description: str = ""  # human-readable description of what this oracle checks

    @field_validator("oracle_type", mode="before")
    @classmethod
    def normalize_oracle_type(cls, v: Any) -> str:
        return canonicalize_oracle_type(v)


class DynamicTestPlan(BaseModel):
    """
    Vulnerability-agnostic test plan dynamically formulated by LLM and RAG guidance.
    Supports multi-oracle strategy: Scalpel tries all oracles; confirmed if ANY triggers.
    """
    plan_id: str
    vulnerability_family: str
    target_parameter: str
    rationale: str
    mutation_type: str = "replace"  # replace, append, omit, json_tamper, header_inject, path_id, concurrent
    payload: str
    oracle: VerificationOracle                                # primary oracle
    additional_oracles: List[VerificationOracle] = Field(default_factory=list)  # fallback oracles
    rag_reference: str = ""
    severity: str = "HIGH"  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    remediation: str = ""
    burst_count: int = 1
    finding_title: Optional[str] = None
    vulnerability_type: Optional[str] = None
    workflow_chain: List[Dict[str, Any]] = Field(default_factory=list)  # prior steps needed for stateful replay
    is_refined: bool = False  # True if synthesized as an adaptive Turn 2 refinement
    turn: int = 1  # 1 for initial probe, 2 for adaptive refinement
    diagnostic_feedback: Optional[str] = None  # Wire clue/error that triggered Turn 2 refinement
    python_generator_code: Optional[str] = None  # Sandboxed Python generator function (AIxCC Buttercup pattern)
    target_keypath: Optional[str] = None  # Nested schema keypath for schema-preserving mutation
    # Additive Parameter Fuzzing: when the hypothesis identifies a data-sink parameter that is
    # referenced in the page text but NOT present in the original URL, set probe_mode="additive"
    # and extra_parameter_name to the absent parameter name so the payload is appended rather than
    # replacing an existing routing key.
    probe_mode: str = "replace"  # "replace" (default) | "additive"
    extra_parameter_name: Optional[str] = None  # Extra parameter to inject in additive mode
    parent_plan_id: Optional[str] = None  # Linked parent plan ID when refinement proposes a new child hypothesis
    arazzo_workflow: Optional[Any] = None  # Declarative Arazzo multi-step workflow for stateful / cross-identity testing

    @field_validator("mutation_type", mode="before")
    @classmethod
    def normalize_mutation_type(cls, v: Any) -> str:
        return canonicalize_mutation_type(v)

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, v: Any) -> str:
        if not v or not isinstance(v, str):
            return "HIGH"
        v_up = v.strip().upper()
        if v_up in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            return v_up
        return "HIGH"


class InvestigationHypothesis(BaseModel):
    """
    Hypothesis for targeted, non-destructive security testing of an observed transaction.
    """
    hypothesis_id: str
    vulnerability_family: str                   # BOLA, Client_Price_Tamper, Mass_Assignment, SQLi, SSRF, etc.
    envelope_id: str
    target_endpoint: str
    target_parameter: str
    rationale: str
    test_family: str                            # differential_auth, parameter_tamper, injection_probe, dynamic_rag
    payloads: List[Any] = Field(default_factory=list)
    verdict: str = "untested"                   # untested, confirmed, disproven, inconclusive
    evidence: str = ""
    empirical_reward: float = 0.0
    cancellation_token: Optional[str] = None    # Cooperative early-exit cancellation token (AIxCC RoboDuck pattern)
    execution_result: Optional[Any] = None      # Authoritative wire execution result


class LogicFinding(BaseModel):
    finding_id: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    vulnerability_type: str  # logic_flaw, idor, state_skipping, privilege_escalation, ssrf, sqli
    workflow_id: str
    endpoint: str
    parameter: Optional[str] = None
    description: str
    proof_of_concept: str
    remediation: str
    request_proof: Optional[Dict[str, Any]] = None
    response_proof: Optional[Dict[str, Any]] = None
    identity_context: Optional[str] = None
    hypothesis_id: Optional[str] = None
    oracle_verdict: Optional[str] = None
    rag_reference: Optional[str] = None
    executable_reproduction: Optional[str] = None
    cvss_score: Optional[float] = None
    cwe_id: Optional[str] = None


class ApplicationBlueprint(BaseModel):
    target_url: str
    application_name: str = "Target Application"
    domain_purpose: str = "Dynamic Application Audit"
    audit_mode: str = "autonomous"
    detected_user_roles: List[str] = Field(default_factory=list)
    core_entities: List[str] = Field(default_factory=list)
    public_endpoints: List[str] = Field(default_factory=list)
    protected_endpoints: List[str] = Field(default_factory=list)
    workflows: List[WorkflowJourney] = Field(default_factory=list)
    state_transitions: List[StateTransition] = Field(default_factory=list)
    context_envelopes: List[ContextEnvelope] = Field(default_factory=list)
    mermaid_diagram: str = ""
    findings: List[LogicFinding] = Field(default_factory=list)
    recon_exposures: List[Dict[str, Any]] = Field(default_factory=list)
    world_model_snapshot: Optional[Dict[str, Any]] = None
    audit_completion_status: AuditCompletionStatus = AuditCompletionStatus.COMPLETE
    frontier_backlog: Any = Field(default_factory=list)
    uninvestigated_items: List[InvestigationFrontierItem] = Field(default_factory=list)
    attack_chains: List[Dict[str, Any]] = Field(default_factory=list)

    def to_markdown(self) -> str:
        """Formats the blueprint into a comprehensive executive architectural document."""
        md = []
        md.append(f"# Application Blueprint & Architecture Specification\n")
        md.append(f"**Target:** `{self.target_url}`  ")
        md.append(f"**Audit Mode:** `{self.audit_mode.replace('_', ' ').title()}`  ")
        md.append(f"**Completion Status:** `{self.audit_completion_status.value}`  ")
        md.append(f"**Identity / Purpose:** {self.domain_purpose}  ")
        md.append(f"**Application Name:** {self.application_name}\n")
        if self.frontier_backlog:
            md.append("### Unfinished Investigation Frontier Backlog:")
            if isinstance(self.frontier_backlog, dict):
                for f_cls, count in self.frontier_backlog.items():
                    md.append(f"- **{f_cls}:** {count} pending items")
            elif isinstance(self.frontier_backlog, list):
                for item in self.frontier_backlog:
                    target_ref = item.get("target") or item.get("target_ref") or item.get("item_id")
                    f_cls = item.get("frontier_class", "ITEM")
                    md.append(f"- **{f_cls}:** {target_ref}")
            md.append("")
        
        md.append("## 1. User Roles & Identity Boundaries")
        if self.detected_user_roles:
            for r in self.detected_user_roles:
                md.append(f"- **{r}**")
        else:
            md.append("- *Anonymous Public User*")
        md.append("")

        md.append("## 2. Core Entities & Managed Resources")
        if self.core_entities:
            for e in self.core_entities:
                md.append(f"- `{e}`")
        else:
            md.append("- *Web Application Pages / Dynamic Forms*")
        md.append("")

        md.append("## 3. Discovered Application Workflows")
        if self.workflows:
            for w in self.workflows:
                md.append(f"### Workflow: {w.title} (`{w.workflow_id}`)")
                md.append(f"- **Category:** {w.category}")
                md.append(f"- **Entrypoint:** `{w.initial_url}`")
                md.append("- **Steps:**")
                for s in w.steps:
                    md.append(f"  {s.step_number}. {s.target_description} (`{s.action_type}`) ➔ `{s.resulting_url}`")
                    if s.xhr_calls:
                        for x in s.xhr_calls[:2]:
                            md.append(f"     *(API: {x.get('method', 'GET')} {x.get('url', '')})*")
                md.append("")
        else:
            md.append("- *No multi-step workflows detected; standard web presentation.*")
            md.append("")

        md.append("## 4. Application State Transition Flowchart")
        if self.mermaid_diagram:
            md.append("```mermaid")
            md.append(self.mermaid_diagram)
            md.append("```\n")
        else:
            md.append("*State machine visualization generated dynamically during audit.*\n")

        md.append("## 5. Security & Logic Findings")
        if self.findings:
            for f in self.findings:
                md.append(f"### [{f.severity}] {f.title}")
                md.append(f"- **Endpoint:** `{f.endpoint}`")
                if f.parameter:
                    md.append(f"- **Parameter:** `{f.parameter}`")
                md.append(f"- **Description:** {f.description}")
                md.append(f"- **Proof / Evidence:**\n```http\n{f.proof_of_concept}\n```")
                if f.executable_reproduction:
                    md.append(f"- **Canonical Execution Replay Trace:**\n```bash\n{f.executable_reproduction}\n```")
                md.append(f"- **Remediation:** {f.remediation}\n")
        else:
            md.append("✅ *Zero business logic violations detected across tested invariants.*")

        if self.context_envelopes:
            candidates = [e for e in self.context_envelopes if e.triage_classification == "security_candidate"]
            md.append("\n## 6. Context Envelopes & Attack Surface Triage")
            md.append(f"- **Total Intercepted Envelopes:** {len(self.context_envelopes)}")
            md.append(f"- **Security Candidate Transactions:** {len(candidates)}")
            if candidates:
                md.append("\n### High-Signal Candidate Transactions:")
                for c in candidates[:10]:
                    method = c.request.get("method", "GET")
                    path = c.request.get("path", "/")
                    action_str = f" (*Action:* {c.business_action})" if c.business_action else ""
                    md.append(f"- `{method} {path}`{action_str}")
                    if c.semantic_variables:
                        vars_str = ", ".join(f"`{k}` ({v})" for k, v in c.semantic_variables.items())
                        md.append(f"  - **Variables:** {vars_str}")
                    if c.triage_reasons:
                        reasons_str = "; ".join(c.triage_reasons[:3])
                        md.append(f"  - **Triage Signal:** {reasons_str}")
            md.append("")

        if self.attack_chains:
            md.append("\n## 7. Multi-Hop Attack Chains & Blast Radius Synthesis")
            for ch in self.attack_chains:
                title = ch.get("title", "Attack Path")
                severity = ch.get("severity", "HIGH")
                blast = ch.get("blast_radius_score", "N/A")
                md.append(f"### [{severity}] {title} (Blast Radius: {blast}/100)")
                for step in ch.get("steps", []):
                    step_num = step.get("step", 1)
                    phase = step.get("phase", "Execution")
                    ref = step.get("finding_ref", "")
                    md.append(f"- **Step {step_num} ({phase}):** {ref}")
                if ch.get("research_playbook"):
                    md.append("  - *Tactical Intelligence References:*")
                    for pb in ch["research_playbook"]:
                        md.append(f"    - [{pb.get('title', 'Advisory')}]({pb.get('url', '')})")

        if self.recon_exposures:
            md.append("\n## 8. Passive Reconnaissance & Asset Exposures")
            for rx in self.recon_exposures:
                md.append(f"### [{rx.get('severity', 'INFO')}] {rx.get('title', 'Recon Exposure')}")
                md.append(f"- **Endpoint:** `{rx.get('endpoint', '')}`")
                md.append(f"- **Classification:** `{rx.get('type', 'recon_exposure')}`")
                md.append(f"- **Description:** {rx.get('description', '')}")
                if rx.get("proof"):
                    md.append(f"- **Evidence:**\n```\n{rx.get('proof')}\n```")
                md.append("")

        return "\n".join(md)

