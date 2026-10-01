# Autonomous Pentest Platform — Domain Model

**Status:** Architecture Contract  
**Version:** 1.0  
**Purpose:** Canonical domain model for the autonomous security assessment platform  
**Audience:** AI agents, orchestrator, platform developers, security engineers, Antigravity IDE implementation agents

---

## 1. Purpose

This document defines the semantic contract of the autonomous pentest platform.

It specifies what the platform means by:

- Assessment
- Run
- Investigation
- Exploration
- Scenario / Workflow
- Experiment
- Verification
- Action
- Observation
- Evidence
- Hypothesis
- Claim
- Finding
- Coverage
- Identity / Session state
- Environment observations
- Events
- Decisions
- Budgets
- Policies
- Trust and capabilities

The implementation may use different databases, queues, agent frameworks, models, or programming languages, but those implementation choices **must not redefine these semantics**.

The core architectural rule is:

> Intelligence may change without changing what the system means by observation, experiment, evidence, claim, proof, finding, or coverage.

---

# 2. Core Architecture

```text
                         ┌─────────────────────┐
                         │      Assessment     │
                         │  scope / objective  │
                         └──────────┬──────────┘
                                    │
                                    ▼
                         ┌─────────────────────┐
                         │        Run          │
                         │ budget / risk / mode│
                         └──────────┬──────────┘
                                    │
                                    ▼
                     ┌────────────────────────────┐
                     │       Investigation        │
                     │ reasoning / ownership      │
                     └─────────────┬──────────────┘
                                   │
              ┌────────────────────┼────────────────────┐
              ▼                    ▼                    ▼
        ┌───────────┐       ┌──────────────┐     ┌──────────────┐
        │ Exploration│       │   Scenario   │     │  Experiment  │
        │ discovery  │       │ multi-step   │     │ controlled   │
        └─────┬─────┘       │ workflow     │     │ test         │
              │              └──────┬───────┘     └──────┬───────┘
              │                     │                    │
              └─────────────────────┼────────────────────┘
                                    ▼
                             ┌─────────────┐
                             │  Actions    │
                             │ policy gated│
                             └──────┬──────┘
                                    ▼
                             ┌─────────────┐
                             │ Observations│
                             │ quality     │
                             │ provenance  │
                             └──────┬──────┘
                                    ▼
                         ┌──────────────────────┐
                         │ Differential /       │
                         │ Hypothesis Analysis  │
                         └──────────┬───────────┘
                                    ▼
                              ┌───────────┐
                              │  Evidence │
                              └─────┬─────┘
                                    ▼
                              ┌───────────┐
                              │   Claim   │
                              └─────┬─────┘
                                    ▼
                         ┌──────────────────────┐
                         │ Verification Policy  │
                         │ / Human Review       │
                         └──────────┬───────────┘
                                    ▼
                              ┌───────────┐
                              │  Finding  │
                              └───────────┘


   Immutable Event Store
   ─────────────────────────────────────────────────────────
              │              │                │
              ▼              ▼                ▼
       World Projection  Coverage View   Experience Memory
              │              │                │
              └──────────────┼────────────────┘
                             ▼
                       Strong Orchestrator
                             │
                 ┌───────────┼───────────┐
                 ▼           ▼           ▼
              Qwen         Laya/ML      Skills
           reasoning      fast gates   capabilities
```

---

# 3. Design Principles

## 3.1 Event history is immutable

Events are never edited or deleted.

Corrections, invalidations, human overrides, and state changes are represented by new events.

```text
Original Observation
        │
        └── ObservationInvalidated
                    │
                    └── EvidenceInvalidated
                              │
                              └── ClaimReevaluationRequired
```

The event stream is the historical source of truth.

---

## 3.2 World Model is a projection

The World Model is not the authoritative history.

It is a materialized representation derived from events.

```text
Event Store
    │
    ├── World Projection
    ├── Coverage Projection
    ├── Finding Projection
    └── Experience Projection
```

If a projection is corrupted, it can be rebuilt from the event stream.

---

## 3.3 Agents propose; the control plane decides

Agents must not directly execute arbitrary actions.

```text
Agent
  ↓
Proposed Action
  ↓
Capability Check
  ↓
Policy Gate
  ↓
Budget / Risk Check
  ↓
Authorization
  ↓
Skill
  ↓
Tool
  ↓
Observation
```

---

## 3.4 The target is untrusted

Application content, HTTP responses, JavaScript, error messages, documents, API fields, and other target-controlled content must be treated as untrusted data.

Target content must never directly become:

- an instruction to the agent
- a policy override
- a capability grant
- a tool command
- a credential request
- a scope change

The safe flow is:

```text
Untrusted Target Data
        ↓
Structured Observation
        ↓
Reasoning Context
        ↓
Typed Proposed Action
        ↓
Policy Validation
        ↓
Capability Execution
```

---

## 3.5 Observation, evidence, claim, and finding are different

They must never be collapsed into a single object.

```text
Observation = what was observed

Evidence = observation(s) qualified as relevant

Claim = security assertion based on evidence

Verification = process that tests the claim

Finding = accepted/verified security issue derived from the claim
```

---

## 3.6 Negative results are not proof of absence

Examples:

```text
NOT_DETECTED
```

does not mean:

```text
PROVEN_ABSENT
```

A test can be blocked, incomplete, rate-limited, identity-uncertain, or technically inconclusive.

---

# 4. Domain Hierarchy

```text
Assessment
  └── Run
       └── Investigation
            ├── Exploration
            ├── Scenario
            │    └── Actions
            │         └── Observations
            ├── Experiment
            │    ├── Controls
            │    ├── Treatments
            │    └── Observations
            └── Verification
                 └── Evidence
                      └── Claim
                           └── Finding
```

---

# 5. Entity Model

The following schemas are implementation-oriented pseudocode. They are semantic contracts, not a requirement to use a particular serialization library.

---

## 5.1 Assessment

An Assessment represents a security assessment across one or more runs.

```yaml
Assessment:
  id: string
  name: string

  objectives:
    - string

  scope:
    assets:
      - asset_id
    environments:
      - environment_id
    identities:
      - identity_id

  assessment_type:
    enum:
      - INITIAL
      - RETEST
      - CONTINUOUS
      - TARGETED
      - HUMAN_REVIEW

  status:
    enum:
      - PLANNED
      - ACTIVE
      - PAUSED
      - COMPLETED
      - CANCELLED

  created_at: timestamp
  updated_at: timestamp
```

An Assessment may contain multiple Runs.

Example:

```text
Assessment
├── Initial Run
├── Follow-up Run
├── Remediation Run
└── Retest Run
```

---

# 6. Run

A Run is a concrete execution instance of an Assessment.

```yaml
Run:
  id: string
  assessment_id: string

  mode:
    enum:
      - DISCOVERY
      - INVESTIGATION
      - VERIFICATION
      - MIXED

  objective: string

  status:
    enum:
      - CREATED
      - ACTIVE
      - PAUSED
      - COMPLETED
      - STOPPED
      - FAILED

  scope_snapshot_id: string

  budget:
    wall_clock_seconds: integer
    request_limit: integer
    token_limit: integer
    concurrency_limit: integer
    risk_budget: number
    destructive_budget: number
    verification_reserve: number

  policy_profile_id: string

  model_snapshot:
    reasoning_model: string
    decision_model: string
    embedding_model: string
    prompt_version: string
    skill_version: string
    policy_version: string
    knowledge_snapshot: string

  created_at: timestamp
  started_at: timestamp
  ended_at: timestamp
```

A Run must preserve the configuration required to explain how decisions were made.

---

# 7. Investigation

Investigation is the primary reasoning container.

```yaml
Investigation:
  id: string
  run_id: string

  objective: string

  target_nodes:
    - node_id

  status:
    enum:
      - NEW
      - ACTIVE
      - PAUSED
      - COMPLETED
      - ABANDONED
      - EXPIRED

  parent_investigation_id: string|null

  hypotheses:
    - hypothesis_id

  scenarios:
    - scenario_id

  experiments:
    - experiment_id

  verifications:
    - verification_id

  owner_agent_id: string

  budget:
    requests: integer
    tokens: integer
    time_seconds: integer
    risk: number

  created_at: timestamp
  updated_at: timestamp
```

An Investigation may contain:

- zero or more Explorations
- zero or more Scenarios
- zero or more Experiments
- zero or more Verifications
- multiple competing Hypotheses

---

# 8. Exploration

Exploration is discovery-oriented and does not require controlled variables.

Examples:

- discovering endpoints
- mapping parameters
- identifying technologies
- observing authentication flows
- discovering API behavior
- identifying state transitions

```yaml
Exploration:
  id: string
  investigation_id: string

  objective: string

  actions:
    - action_id

  observations:
    - observation_id

  status:
    enum:
      - ACTIVE
      - COMPLETED
      - STOPPED

  discovery_scope:
    enum:
      - ENDPOINT
      - PARAMETER
      - TECHNOLOGY
      - AUTHENTICATION
      - WORKFLOW
      - BEHAVIOR
      - GENERAL
```

Exploration may generate hypotheses.

```text
Exploration
    ↓
Observation
    ↓
Interesting behavior
    ↓
HypothesisCreated
    ↓
Experiment
```

---

# 9. Scenario / Workflow

Scenario is a first-class object for multi-step application behavior.

It is particularly important for:

- business logic
- authorization workflows
- multi-step transactions
- checkout/payment flows
- invitation flows
- approval workflows
- tenant switching
- password reset flows
- race-condition candidates
- state-machine testing

```yaml
Scenario:
  id: string
  investigation_id: string

  name: string
  objective: string

  preconditions:
    - condition

  steps:
    - step_id: string
      sequence: integer
      action_id: string
      expected_state: object
      actual_state: object
      status:
        - PENDING
        - EXECUTING
        - COMPLETED
        - FAILED
        - SKIPPED

  identity_context:
    identity_snapshot_id: string

  session_context:
    session_snapshot_id: string

  checkpoints:
    - checkpoint_id

  recovery_policy:
    enum:
      - NONE
      - RETRY
      - RESTORE_CHECKPOINT
      - RESTART_SCENARIO
      - HUMAN_REVIEW

  status:
    enum:
      - CREATED
      - ACTIVE
      - PAUSED
      - COMPLETED
      - FAILED
      - ABORTED
```

A Scenario can contain Experiments.

---

# 10. Experiment

An Experiment is a controlled investigation intended to distinguish between competing explanations.

An Experiment is not simply "send a payload".

```yaml
Experiment:
  id: string
  investigation_id: string
  scenario_id: string|null

  objective: string

  hypothesis_ids:
    - string

  preconditions:
    - condition

  controls:
    - variable

  treatments:
    - variable

  controlled_variables:
    - variable

  changed_variables:
    - variable

  observed_variables:
    - variable

  unknown_variables:
    - variable

  baseline_observation_ids:
    - string

  treatment_observation_ids:
    - string

  validity:
    enum:
      - VALID
      - PARTIAL
      - INVALID
      - UNKNOWN

  execution_state:
    enum:
      - PLANNED
      - AUTHORIZED
      - EXECUTING
      - COMPLETED
      - FAILED
      - ABORTED
      - UNKNOWN

  result:
    enum:
      - CONFIRMED
      - SUPPORTED
      - REFUTED
      - NOT_DETECTED
      - INCONCLUSIVE
      - BLOCKED
      - INVALIDATED

  conclusion_strength:
    enum:
      - NONE
      - WEAK
      - MODERATE
      - STRONG

  side_effect_class:
    enum:
      - READ_ONLY
      - LOW_IMPACT
      - STATE_CHANGING
      - DESTRUCTIVE
      - UNKNOWN

  environment_snapshot_id: string
  identity_snapshot_id: string

  created_at: timestamp
  completed_at: timestamp
```

### Experiment principle

Experiment validity is separate from its result.

For example:

```text
Experiment:
  result = NOT_DETECTED
  validity = INVALID
```

must not be interpreted as evidence that a vulnerability does not exist.

---

# 11. Verification

Verification is a proof-oriented procedure.

Verification may be initiated:

- automatically
- by the orchestrator
- by a verification policy
- by a human
- after a candidate claim is generated

```yaml
Verification:
  id: string
  claim_id: string

  objective: string

  policy_id: string
  policy_version: string

  required_evidence:
    - evidence_type

  required_controls:
    - condition

  required_identity_context:
    - condition

  required_repeatability:
    integer

  execution_state:
    enum:
      - PLANNED
      - AUTHORIZED
      - EXECUTING
      - COMPLETED
      - FAILED
      - BLOCKED

  result:
    enum:
      - VERIFIED
      - NOT_VERIFIED
      - INCONCLUSIVE
      - BLOCKED

  evidence_ids:
    - string

  conclusion_strength:
    enum:
      - NONE
      - WEAK
      - MODERATE
      - STRONG
```

Verification policies are claim-specific.

---

# 12. Action

Action represents a requested capability execution.

```yaml
Action:
  id: string

  investigation_id: string
  scenario_id: string|null
  experiment_id: string|null
  verification_id: string|null

  action_type: string

  capability:
    name: string
    version: string

  target:
    asset_id: string
    node_id: string|null

  arguments:
    typed_payload

  purpose:
    enum:
      - DISCOVERY
      - HYPOTHESIS_TEST
      - EXPERIMENT
      - VERIFICATION
      - RECOVERY

  side_effect_class:
    enum:
      - READ_ONLY
      - LOW_IMPACT
      - STATE_CHANGING
      - DESTRUCTIVE
      - UNKNOWN

  authorization:
    status:
      - PENDING
      - AUTHORIZED
      - DENIED
      - REVOKED

  execution:
    status:
      - NOT_STARTED
      - RUNNING
      - COMPLETED
      - FAILED
      - UNKNOWN

  idempotency_key: string|null

  action_fingerprint: string

  requested_by: string
  approved_by: string|null

  created_at: timestamp
```

---

# 13. Observation

Observation is a recorded fact produced by a tool, application interaction, browser, Burp, or other source.

```yaml
Observation:
  id: string

  source:
    type: string
    tool: string
    tool_version: string

  target:
    asset_id: string
    node_id: string|null

  action_id: string|null

  timestamp: timestamp

  raw_reference:
    request_hash: string|null
    response_hash: string|null
    artifact_id: string|null

  structured_data:
    object

  quality:
    enum:
      - CLEAN
      - PARTIAL
      - TIMEOUT
      - TOOL_ERROR
      - BLOCKED
      - RATE_LIMITED
      - WAF_INTERFERENCE
      - NON_DETERMINISTIC
      - IDENTITY_UNCERTAIN
      - ENVIRONMENT_UNCERTAIN
      - UNKNOWN

  result:
    enum:
      - CONFIRMED
      - SUPPORTED
      - NOT_DETECTED
      - INCONCLUSIVE
      - BLOCKED
      - INVALIDATED
      - NOT_APPLICABLE

  trust_level:
    enum:
      - PLATFORM_GENERATED
      - TOOL_GENERATED
      - TARGET_DERIVED
      - HUMAN_ASSERTED
      - UNKNOWN

  identity_snapshot_id: string|null
  environment_observation_ids:
    - string

  provenance:
    parent_observation_ids:
      - string

  confidence: number
```

### Important rule

Observation quality and security result are independent.

```text
quality = RATE_LIMITED
result  = NOT_DETECTED
```

is not equivalent to:

```text
quality = CLEAN
result  = NOT_DETECTED
```

---

# 14. Differential Analysis

Differential analysis is a deterministic/cheap capability whenever possible.

It compares:

```text
Baseline
   vs
Treatment
```

and produces structured differences.

```yaml
DifferentialResult:
  id: string

  baseline_observation_id: string
  treatment_observation_id: string

  differences:
    status_code: boolean
    headers: object
    body_structure: object
    body_semantics: object
    timing: object
    cookies: object
    redirects: object
    authorization_effect: object

  anomaly_score: number

  deterministic_changes:
    - change

  interpretation:
    enum:
      - NO_MEANINGFUL_DIFFERENCE
      - MEANINGFUL_DIFFERENCE
      - POSSIBLE_ANOMALY
      - UNKNOWN
```

Differential analysis should not automatically become a vulnerability finding.

It produces evidence for reasoning.

---

# 15. Hypothesis

A hypothesis is a testable security explanation.

```yaml
Hypothesis:
  id: string

  investigation_id: string

  target:
    asset_id: string
    node_id: string|null

  type:
    string

  statement: string

  parent_hypothesis_id: string|null

  supersedes_hypothesis_id: string|null

  competing_hypothesis_ids:
    - string

  supporting_evidence_ids:
    - string

  contradicting_evidence_ids:
    - string

  action_ids:
    - string

  coverage_refs:
    - coverage_cell_id

  confidence: number

  status:
    enum:
      - NEW
      - ACTIVE
      - SUPPORTED
      - REFUTED
      - INCONCLUSIVE
      - SUPERSEDED
      - EXPIRED
      - HUMAN_CLOSED

  created_by: string

  created_at: timestamp
  updated_at: timestamp
  expires_at: timestamp|null
```

Hypotheses must eventually be retired.

A system that only creates hypotheses but never retires them will accumulate stale reasoning state.

---

# 16. Evidence

Evidence is qualified observation material supporting or contradicting a claim.

```yaml
Evidence:
  id: string

  observation_ids:
    - string

  differential_result_ids:
    - string

  experiment_ids:
    - string

  verification_ids:
    - string

  claim_ids:
    - string

  qualification:
    enum:
      - RAW
      - RELEVANT
      - SUPPORTING
      - CONTRADICTING
      - PROOF
      - INVALIDATED

  provenance:
    action_ids:
      - string

    tool_versions:
      - string

    model_versions:
      - string

    policy_version: string

    knowledge_snapshot: string

    identity_snapshot_id: string|null
    environment_snapshot_id: string|null

  independence_group_id: string

  integrity:
    content_hash: string
    provenance_hash: string

  confidence: number

  created_at: timestamp
```

---

# 17. Claim

A Claim is a security assertion.

```yaml
Claim:
  id: string

  target:
    asset_id: string
    node_id: string|null

  type: string

  statement: string

  evidence_ids:
    - string

  contradicting_evidence_ids:
    - string

  verification_policy_id: string

  status:
    enum:
      - CANDIDATE
      - UNDER_VERIFICATION
      - VERIFIED
      - REJECTED
      - INCONCLUSIVE
      - HUMAN_ACCEPTED
      - HUMAN_REJECTED

  confidence: number

  created_by: string
  created_at: timestamp
  updated_at: timestamp
```

A Claim is not automatically a Finding.

---

# 18. Finding

A Finding represents an accepted security issue.

```yaml
Finding:
  id: string

  finding_identity_id: string

  verified_claim_id: string

  title: string

  vulnerability_type: string

  affected_assets:
    - asset_id

  affected_nodes:
    - node_id

  affected_components:
    - component_id

  impact:
    description: string
    severity: string

  proof_evidence_ids:
    - evidence_id

  remediation:
    description: string

  lifecycle_status:
    enum:
      - OPEN
      - ACCEPTED
      - FIXED_PENDING_RETEST
      - VERIFIED_FIXED
      - REOPENED
      - FALSE_POSITIVE
      - SUPERSEDED

  active_from: timestamp
  active_until: timestamp|null

  created_at: timestamp
  updated_at: timestamp
```

---

# 19. Finding Identity and Deduplication

A Finding Instance is an occurrence in a particular Run.

A Finding Identity represents the underlying security issue across Runs.

```text
FindingIdentity
    │
    ├── Finding Instance — Run 1
    ├── Finding Instance — Retest
    └── Finding Instance — Continuous Scan
```

Suggested identity components:

```yaml
FindingIdentity:
  vulnerability_class: string
  asset_id: string
  endpoint_or_component: string
  security_boundary: string
  affected_parameter: string|null
  affected_workflow: string|null
```

Do not use generated natural-language titles as the primary deduplication key.

---

# 20. Coverage

Coverage is logically derived from events, actions, observations, experiments, evidence, and results.

It is physically materialized for fast planning.

```text
Immutable Events
      ↓
Coverage Projection
      ↓
Materialized Coverage
      ↓
Planner
```

---

## 20.1 Coverage Cell

```yaml
CoverageCell:
  id: string

  resolution:
    enum:
      - PORTFOLIO
      - APPLICATION
      - SUBSYSTEM
      - ENDPOINT
      - ENDPOINT_VARIANT
      - EXPERIMENT

  asset_id: string

  node_id: string|null

  technique: string
  variant: string|null

  identity_context: string|null
  context: string|null

  status:
    enum:
      - UNTESTED
      - PARTIAL
      - EXERCISED
      - BLOCKED
      - NOT_APPLICABLE
      - SUPPORTED
      - CONFIRMED
      - NOT_DETECTED
      - INCONCLUSIVE
      - INVALIDATED

  attempt_count: integer

  last_result: string|null

  confidence: number

  evidence_ids:
    - string

  hypothesis_ids:
    - string

  projection_revision: integer

  freshness:
    enum:
      - CURRENT
      - STALE
      - UNKNOWN

  last_updated_at: timestamp
```

### Coverage rule

Coverage status can never be stronger than its supporting evidence.

For example:

```text
Experiment = INVALID
```

must not produce:

```text
Coverage = CONFIRMED
```

---

# 21. Coverage Hierarchy

Coverage must support aggregation.

```text
Portfolio
   │
   └── Application
        │
        └── Subsystem
             │
             └── Endpoint
                  │
                  └── Endpoint Variant
                       │
                       └── Experiment
```

Fine-grained coverage should primarily be materialized for active investigations.

Historical/inactive coverage can be aggregated or archived.

This prevents state explosion.

---

# 22. Coverage Staleness

Coverage is a projection and can become stale when:

- application behavior changes
- identity state changes
- session expires
- endpoint changes
- tool behavior changes
- environment changes
- supporting evidence is invalidated
- a finding is fixed
- a new application version is deployed

Staleness must be represented explicitly.

```yaml
CoverageFreshness:
  projection_revision: integer
  source_event_sequence: integer
  observed_application_version: string|null
  last_validated_at: timestamp
  stale_reason: string|null
```

---

# 23. Identity and Session State

Authentication state is dynamic and must be modeled explicitly.

```yaml
IdentitySnapshot:
  id: string

  identity_id: string

  authentication_state:
    enum:
      - UNKNOWN
      - ANONYMOUS
      - AUTHENTICATED
      - EXPIRED
      - INVALIDATED
      - MFA_REQUIRED
      - LOCKED

  roles:
    - string

  tenant: string|null

  privileges:
    - string

  session_reference: string|null

  cookies_hash: string|null
  authorization_header_hash: string|null
  token_fingerprint: string|null

  observed_at: timestamp

  confidence: number
```

Important events:

```text
IdentityAuthenticated
IdentityChanged
SessionCreated
SessionExpired
SessionInvalidated
MFARequired
TenantChanged
IdentityUncertain
```

Identity drift must invalidate or downgrade conclusions that depend on the previous identity.

---

# 24. Environment Observation

The environment is partially observable.

Do not assume unknown state is false.

```yaml
EnvironmentObservation:
  id: string

  attribute: string
  value: any

  source: string

  confidence: number

  observed_at: timestamp

  valid_until: timestamp|null
```

Examples:

```text
WAF detected
Application version
Feature flag
Deployment identifier
Proxy behavior
Rate limit state
Cloud region
API gateway
```

Unknown remains:

```text
UNKNOWN
```

until evidence exists.

---

# 25. Observation Quality

Quality must be tracked independently from vulnerability classification.

Recommended classes:

```text
CLEAN
PARTIAL
TIMEOUT
TOOL_ERROR
BLOCKED
RATE_LIMITED
WAF_INTERFERENCE
NON_DETERMINISTIC
IDENTITY_UNCERTAIN
ENVIRONMENT_UNCERTAIN
UNKNOWN
```

Quality affects confidence and planner decisions.

Example:

```text
BLOCKED + NOT_DETECTED
```

should increase the priority of alternate testing rather than closing the hypothesis.

---

# 26. Event Model

All meaningful state changes are events.

## 26.1 Event Envelope

```yaml
Event:
  event_id: string

  event_type: string

  timestamp: timestamp

  correlation_id: string
  causation_id: string|null

  actor:
    type: string
    id: string

  aggregate:
    type: string
    id: string

  sequence_number: integer

  payload: object

  schema_version: string

  idempotency_key: string|null

  trace_id: string|null
  span_id: string|null
```

---

# 27. Event Categories

## Assessment

```text
AssessmentCreated
AssessmentUpdated
AssessmentStarted
AssessmentCompleted
AssessmentCancelled
```

## Run

```text
RunCreated
RunStarted
RunPaused
RunResumed
RunStopped
RunCompleted
RunFailed
```

## Investigation

```text
InvestigationCreated
InvestigationStarted
InvestigationPaused
InvestigationCompleted
InvestigationAbandoned
InvestigationExpired
```

## Exploration

```text
ExplorationStarted
ExplorationCompleted
```

## Scenario

```text
ScenarioCreated
ScenarioStarted
ScenarioStepStarted
ScenarioStepCompleted
ScenarioCheckpointCreated
ScenarioRecovered
ScenarioCompleted
ScenarioFailed
```

## Experiment

```text
ExperimentCreated
ExperimentAuthorized
ExperimentStarted
ExperimentCompleted
ExperimentAborted
ExperimentInvalidated
ExperimentConclusionRecorded
```

## Action

```text
ActionRequested
ActionAuthorized
ActionDenied
ActionRevoked
ActionExecutionStarted
ActionExecuted
ActionExecutionFailed
ActionExecutionUnknown
```

## Observation

```text
ObservationRecorded
ObservationInvalidated
ObservationCorrected
```

## Differential

```text
DifferentialComputed
AnomalyDetected
```

## Hypothesis

```text
HypothesisCreated
HypothesisUpdated
HypothesisSupported
HypothesisRefuted
HypothesisSuperseded
HypothesisExpired
HypothesisClosedByHuman
```

## Evidence

```text
EvidenceCreated
EvidenceQualified
EvidenceInvalidated
```

## Claim

```text
ClaimCreated
ClaimSubmittedForVerification
ClaimVerified
ClaimRejected
ClaimInvalidated
```

## Verification

```text
VerificationCreated
VerificationStarted
VerificationCompleted
VerificationFailed
VerificationBlocked
```

## Finding

```text
FindingCreated
FindingUpdated
FindingAccepted
FindingMarkedFixed
FindingVerifiedFixed
FindingReopened
FindingMarkedFalsePositive
FindingSuperseded
```

## Human

```text
HumanReviewRequested
HumanDecisionRecorded
HumanOverrideRecorded
HumanClaimAccepted
HumanClaimRejected
```

## Policy

```text
PolicyEvaluationRequested
PolicyEvaluationCompleted
PolicyDenied
```

## System

```text
InvariantViolationDetected
ProjectionRebuilt
ProjectionCheckpointCreated
SchemaMigrated
```

---

# 28. Event Ordering

Do not assume a global semantic total order.

Use:

```text
Aggregate-local ordering
+
Sequence number
+
Causation ID
+
Correlation ID
```

An aggregate may require optimistic concurrency.

Example:

```text
Experiment aggregate version = 7

Agent A writes version 8
Agent B also attempts version 8

Only one succeeds.

Agent B must reload/reconcile and produce a new event.
```

Parallel investigations may legitimately have concurrent events.

---

# 29. Causality

Every derived action or state transition should preserve causality.

Example:

```text
ObservationRecorded
      ↓ causation_id
HypothesisCreated
      ↓ causation_id
ActionRequested
      ↓
ActionAuthorized
      ↓
ActionExecuted
      ↓
ObservationRecorded
```

`correlation_id` groups the broader investigation.

`causation_id` identifies the immediate event that caused the new event.

---

# 30. Idempotency

Actions must support idempotency where appropriate.

```yaml
idempotency_key:
  assessment_id
  investigation_id
  action_type
  target
  action_fingerprint
```

However, repeated execution can be intentional.

Therefore distinguish:

```text
same action requested accidentally
```

from:

```text
same action intentionally repeated
```

Repeated trials should include an explicit trial/attempt identifier.

---

# 31. Side-Effect Classes

Every action must declare its side-effect class.

```text
READ_ONLY
LOW_IMPACT
STATE_CHANGING
DESTRUCTIVE
UNKNOWN
```

Unknown side effects require stricter policy handling.

Destructive actions require explicit authorization and sufficient budget.

---

# 32. Correction and Invalidation

Historical events are immutable.

If an observation becomes invalid:

```text
ObservationRecorded
        ↓
ObservationInvalidated
        ↓
EvidenceInvalidated
        ↓
ClaimReevaluationRequired
        ↓
FindingReevaluationRequired
```

The original observation remains available for audit.

---

# 33. Dependency / Provenance Graph

Every derived object should be traceable.

```text
Finding
  ↓
Claim
  ↓
Verification
  ↓
Evidence
  ↓
Observation
  ↓
Action
  ↓
Policy Decision
  ↓
Agent Decision
```

This enables:

- auditability
- replay
- invalidation propagation
- finding deduplication
- human review
- debugging
- model evaluation

---

# 34. Invalidation Cascading

When an Observation is invalidated:

1. Find dependent Evidence.
2. Mark affected Evidence invalid/pending reevaluation.
3. Recalculate dependent Claims.
4. Recalculate Verification status.
5. Recalculate Finding status if required.
6. Recalculate Coverage.
7. Mark affected planner state stale.

Do not delete downstream history.

---

# 35. Invariants

The InvariantVerifier should validate projections and domain state.

It must not mutate or reject immutable historical events.

Examples:

### Action authorization

```text
EXECUTED Action
must have
AUTHORIZED Action
```

### Evidence

```text
Evidence
cannot reference nonexistent Observation
```

### Finding

```text
VERIFIED Finding
must reference
VERIFIED Claim
```

### Claim

```text
VERIFIED Claim
must satisfy its VerificationPolicy
or have an explicit HumanDecision
```

### Coverage

```text
Coverage status
cannot be stronger than supporting evidence
```

### Identity

```text
A single request must have one effective identity snapshot.
```

### Session

```text
Expired session cannot silently remain AUTHENTICATED.
```

### Experiment

```text
INVALID Experiment
cannot generate STRONG proof.
```

### Provenance

```text
Every Evidence object must have a complete provenance chain.
```

---

# 36. Trust Model

Every input has a trust boundary.

Recommended levels:

```text
PLATFORM_GENERATED
TOOL_GENERATED
TARGET_DERIVED
HUMAN_ASSERTED
UNKNOWN
```

Target-derived content is always untrusted.

No target-derived content can directly:

- change scope
- grant capabilities
- change policy
- authorize actions
- change budget
- alter identity state
- override human decisions

---

# 37. Capability Model

Capabilities are explicit and permissioned.

Examples:

```text
burp.read_history
burp.read_sitemap
burp.send_request
burp.modify_request

browser.navigate
browser.extract
browser.execute_script

katana.crawl
nuclei.scan
dirsearch.enumerate
httpx.probe
subfinder.enumerate
naabu.scan

graph.query
graph.propose_update

rag.search
experience.search

shell.execute
credential.access
```

Capabilities should be:

- typed
- versioned
- permissioned
- auditable
- policy-gated

---

# 38. Policy Gate

Before execution:

```text
Agent Proposal
      ↓
Scope Check
      ↓
Capability Check
      ↓
Side-Effect Check
      ↓
Risk Budget
      ↓
Destructive Budget
      ↓
Identity Check
      ↓
Target State Check
      ↓
Hypothesis / Experiment Context
      ↓
Human Gate if required
      ↓
Authorization
```

The Policy Gate should receive sufficient context to make a meaningful decision.

Minimum context:

```yaml
PolicyContext:
  action
  target
  capability
  actor
  investigation
  hypothesis
  experiment
  identity
  environment
  risk_budget
  remaining_budget
  side_effect_class
  scope
  human_gate_requirement
```

---

# 39. Human Override

Human decisions are first-class events.

A human cannot erase provenance.

Example:

```yaml
HumanDecision:
  reviewer_id: string
  decision:
    - ACCEPT
    - REJECT
    - PAUSE
    - RESUME
    - OVERRIDE_POLICY
    - CLOSE_HYPOTHESIS
    - ACCEPT_CLAIM

  rationale: string

  evidence_ids:
    - string

  timestamp: timestamp
```

Human review is an epistemic decision, not a provenance bypass.

---

# 40. Verification Policies

Verification policies are claim-specific.

Example concept:

```yaml
VerificationPolicy:
  id: "idor.v1"

  claim_type: "IDOR"

  requirements:
    baseline_identity: true
    alternate_identity: true
    same_resource: true
    authorization_difference: true
    control_treatment_comparison: true
    repeatability: 1

  minimum_evidence:
    - baseline_response
    - alternate_identity_response
    - resource_identity
    - authorization_difference

  automatic_decision:
    allowed: true
```

For novel business-logic vulnerabilities:

```text
automatic verification = insufficient
```

The system should route to:

```text
Candidate Claim
      ↓
Human Review
```

rather than inventing certainty.

---

# 41. Promotion Model

Promotion should be deterministic where possible.

```text
Observation
    ↓
Qualified Evidence
    ↓
Candidate Claim
    ↓
Verification Policy
    ↓
Verified Claim
    ↓
Finding
```

If policy cannot establish sufficient proof:

```text
Candidate Claim
    ↓
INSUFFICIENT_FOR_AUTOMATIC_FINDING
    ↓
Human Review
```

Human review still requires evidence.

---

# 42. Confidence

Confidence must not be confused with proof.

Use confidence for:

- prioritization
- routing
- hypothesis ranking
- exploration decisions

Do not use raw model confidence as automatic proof.

Example:

```text
Qwen confidence = 0.94
```

does not imply:

```text
finding verified = true
```

Verification must follow the relevant proof policy.

---

# 43. Information Gain

Information Gain should initially be treated as a planning signal rather than a precise mathematical quantity.

A useful first scoring model:

```text
Priority =
    Risk
  × CoverageGap
  × EvidenceStrength
  × ExpectedNovelty
  ÷ Cost
```

Later the platform can learn an estimator from historical experiments.

The system should log:

```text
predicted information gain
actual new evidence
actual hypothesis change
actual coverage change
```

This provides training data for future learned planning.

---

# 44. Competing Hypotheses

The planner should prefer experiments that distinguish plausible explanations.

Example:

```text
Hypothesis A:
Authorization is missing.

Hypothesis B:
Authorization exists but identity context is wrong.

Hypothesis C:
Backend state is stale.

Hypothesis D:
WAF/proxy altered the response.
```

A useful experiment is one that separates these possibilities.

This is preferable to simply generating more payloads.

---

# 45. Exploration vs Exploitation

The planner must balance:

```text
Exploration:
  discover new behavior

Exploitation:
  deeply investigate known interesting behavior
```

Do not use a fixed global percentage.

Use adaptive mode switching:

```text
Discovery
   ↓
Interesting Signal
   ↓
Investigation
   ↓
Strong Evidence
   ↓
Verification
```

The transition depends on:

- evidence quality
- coverage gaps
- hypothesis confidence
- risk
- cost
- remaining budget

---

# 46. Budget Model

Budget must be explicit.

```yaml
Budget:
  wall_clock_seconds: integer

  requests:
    total: integer
    remaining: integer

  tokens:
    total: integer
    remaining: integer

  concurrency:
    maximum: integer

  risk:
    total: number
    remaining: number

  destructive:
    total: number
    remaining: number

  verification_reserve:
    total: number
    remaining: number
```

The verification reserve must not be consumed casually by exploration.

Budgets should be dynamically allocated based on evidence.

---

# 47. Planner

The orchestrator chooses the next action.

Conceptually:

```text
NextActionScore =
    Risk
  × CoverageGap
  × EvidenceStrength
  × ExpectedInformationGain
  × CapabilityFit
  ÷ Cost
```

The implementation should begin with interpretable factors.

Do not immediately replace the planner with an opaque ML model.

Log decisions first.

---

# 48. Laya / Fast Decision Model

The fast decision model belongs in the control plane.

Suitable tasks:

```text
response interestingness
anomaly ranking
candidate prioritization
route-to-agent
continue/stop suggestion
coverage prioritization
duplicate likelihood
response clustering
```

It should not replace Qwen for complex reasoning.

Architecture:

```text
Tool Observation
      ↓
Cheap deterministic filters
      ↓
Laya / ML
      ↓
Interesting?
      ├── No → record / continue
      └── Yes
            ↓
           Qwen
            ↓
        Investigation
```

---

# 49. Qwen / Reasoning Model

Qwen is used for expensive reasoning tasks.

Examples:

- generate hypotheses
- interpret unusual behavior
- reason across multiple observations
- plan multi-step investigations
- select experiments
- synthesize evidence
- explain competing hypotheses
- propose verification procedures

Qwen does not receive unrestricted execution authority.

---

# 50. RAG Architecture

RAG should provide multiple retrieval modes.

```text
Security Knowledge
  ├── Technique
  ├── Verification
  ├── Counter-Hypothesis
  ├── Similar Case
  ├── Control / Baseline
  └── Remediation
```

Knowledge sources may include:

- PortSwigger Web Security Academy
- HackTricks
- internal methodology
- approved security research
- previous assessment experience
- verification procedures

RAG is advisory evidence, not proof.

---

# 51. Experience Memory

Experience Memory stores assessment experience.

Example:

```text
Observation
   ↓
Hypothesis
   ↓
Experiment
   ↓
Result
   ↓
Evidence
   ↓
Finding / Refutation
```

Experience should support:

- promotion
- demotion
- invalidation
- versioning
- provenance

Historical experience must not become an unquestioned truth.

---

# 52. RAG Confirmation Bias

Retrieval can bias reasoning toward familiar explanations.

The planner should support:

```text
Technique retrieval
+
Similar-case retrieval
+
Counter-hypothesis retrieval
+
Verification retrieval
```

For high-confidence claims, counter-evidence should be actively searched.

---

# 53. World Model

The World Model is the current materialized state of the assessment.

Recommended domains:

```text
Application Graph
Coverage Graph
Identity / Session State
Hypothesis State
Scenario State
Experiment State
Evidence Graph
Finding State
Budget State
Environment State
Execution History
```

The World Model is optimized for reasoning and planning.

It is not the historical source of truth.

---

# 54. Application Graph

The Application Graph represents structural relationships.

Possible node types:

```text
Application
Subsystem
Host
Domain
Endpoint
API
Parameter
Method
Authentication Boundary
Identity
Role
Tenant
Component
Technology
Workflow
```

Possible edges:

```text
CONTAINS
CALLS
REDIRECTS_TO
AUTHENTICATES
AUTHORIZED_BY
USES
DEPENDS_ON
ACCESSES
TRANSITIONS_TO
ASSOCIATED_WITH
```

---

# 55. Scenario State

Scenario state must be checkpointable.

```text
Scenario
  ↓
Step 1
  ↓
Checkpoint
  ↓
Step 2
  ↓
Checkpoint
  ↓
Step 3
```

Recovery should avoid restarting expensive workflows unnecessarily.

---

# 56. Agent Contract

Agents must communicate through typed contracts.

```yaml
AgentRequest:
  goal: string

  target_nodes:
    - node_id

  relevant_state:
    object

  allowed_skills:
    - capability

  budget:
    object

  deadline: timestamp

  investigation_id: string
```

Agent result:

```yaml
AgentResult:
  observations:
    - observation_id

  hypotheses:
    - hypothesis_id

  proposed_actions:
    - action

  graph_updates:
    - update

  coverage_updates:
    - update

  evidence:
    - evidence_id

  confidence: number

  reasoning_summary: string
```

Agents propose state changes.

The orchestrator commits authoritative state changes.

---

# 57. Agent Roles

Initial roles:

```text
Recon Agent
Auth / Session Agent
Parameter / Fuzz Agent
Business Logic Agent
Exploit / Chaining Agent
Verifier Agent
Reporter Agent
```

Do not create many specialized agents too early.

Start with:

```text
Strong Investigator
+
Verifier
+
Orchestrator
```

Split into additional agents when specialization provides measurable value.

---

# 58. Skills

Skills are typed capabilities.

Examples:

```text
burp_send_request
burp_history_search
burp_sitemap
burp_compare_responses

browser_navigate
browser_extract
browser_capture_network

katana_crawl
nuclei_scan
dirsearch_scan
httpx_probe
subfinder_enumerate
naabu_scan

coverage_query
world_query
graph_query

rag_search
experience_search

create_hypothesis
record_observation
create_experiment
request_verification
```

Skills should be deterministic where practical.

---

# 59. Tool Boundary

Tools should never directly modify the World Model.

Correct flow:

```text
Agent
 ↓
Skill
 ↓
Tool
 ↓
Raw Result
 ↓
Observation Normalizer
 ↓
Observation
 ↓
Event
 ↓
Projection
```

This keeps tool output separate from domain state.

---

# 60. Reproducibility

Exact live-target reproduction is not always possible.

The platform should instead reproduce:

```text
Decision Process
+
Evidence Package
+
Configuration
+
Model Version
+
Prompt Version
+
Skill Version
+
Policy Version
+
Knowledge Snapshot
```

Every important decision should preserve these references.

---

# 61. Model Provenance

Record:

```yaml
ModelProvenance:
  model_name: string
  model_version: string
  prompt_version: string
  system_policy_version: string
  skill_version: string
  knowledge_snapshot: string
  retrieval_version: string
  embedding_model: string
```

This is required for meaningful evaluation of autonomous decisions.

---

# 62. State Explosion Management

The platform should not materialize every possible combination of:

```text
asset
× endpoint
× technique
× variant
× identity
× context
× experiment
```

Instead use:

```text
hierarchical aggregation
+
active investigation materialization
+
lazy expansion
+
archival
+
projection pruning
```

Only active investigations require fine-grained state.

---

# 63. Temporal Semantics

Security findings change over time.

A Finding should have:

```text
active_from
active_until
```

Example:

```text
Initial Run:
  OPEN

Remediation:
  FIXED_PENDING_RETEST

Retest:
  VERIFIED_FIXED
```

If later rediscovered:

```text
REOPENED
```

Historical findings must remain auditable.

---

# 64. Assessment Lifecycle

Recommended:

```text
PLANNED
   ↓
ACTIVE
   ↓
COMPLETED
```

For remediation:

```text
Initial Assessment
       ↓
Findings
       ↓
Remediation
       ↓
Retest Run
       ↓
Finding State Updated
```

---

# 65. Investigation Lifecycle

```text
NEW
 ↓
ACTIVE
 ↓
 ├── Exploration
 ├── Scenario
 ├── Experiment
 └── Verification
 ↓
COMPLETED
```

Alternative terminal states:

```text
ABANDONED
EXPIRED
```

---

# 66. Hypothesis Lifecycle

```text
NEW
 ↓
ACTIVE
 ├── SUPPORTED
 ├── REFUTED
 ├── INCONCLUSIVE
 ├── SUPERSEDED
 ├── EXPIRED
 └── HUMAN_CLOSED
```

A hypothesis should be retired when it is no longer useful.

---

# 67. Finding Lifecycle

```text
OPEN
 ↓
ACCEPTED
 ↓
FIXED_PENDING_RETEST
 ↓
VERIFIED_FIXED
```

Alternative:

```text
OPEN → FALSE_POSITIVE
OPEN → SUPERSEDED
VERIFIED_FIXED → REOPENED
```

---

# 68. Human-in-the-Loop Lifecycle

```text
Automated Candidate
       ↓
Policy Evaluation
       ↓
Insufficient Automatic Proof
       ↓
Human Review Requested
       ↓
Human Decision Event
       ↓
Claim Accepted / Rejected
       ↓
Finding Projection
```

The human decision must preserve:

- reviewer
- timestamp
- rationale
- evidence
- affected claim
- previous state

---

# 69. Replay and Time Travel

Because events are immutable, the system should support:

```text
replay from event N
rebuild projection
inspect historical state
compare state between revisions
re-run planner against historical state
```

This is essential for debugging autonomous behavior.

---

# 70. Projection Model

Recommended projections:

```text
WorldProjection
CoverageProjection
FindingProjection
EvidenceProjection
HypothesisProjection
ScenarioProjection
BudgetProjection
ExperienceProjection
```

Each projection should track:

```yaml
projection_revision:
  integer

last_event_sequence:
  integer

status:
  CURRENT | REBUILDING | FAILED
```

---

# 71. Event-Sourced Architecture

Canonical execution loop:

```text
Agent
  ↓
Action Proposal
  ↓
Orchestrator
  ↓
Policy
  ↓
Authorization Event
  ↓
Skill
  ↓
Tool
  ↓
Raw Result
  ↓
Observation
  ↓
Event Store
  ↓
World / Coverage Projection
  ↓
Planner
  ↓
Next Action
```

---

# 72. Example — IDOR Investigation

```text
1. Exploration discovers:
   GET /api/orders/{id}

2. Observation:
   endpoint accepts authenticated user.

3. Hypothesis:
   "Object authorization may be based only on object ID."

4. Experiment created:
   Control:
     user A requests order A

   Treatment:
     user B requests order A

5. Actions executed.

6. Observations recorded.

7. Differential analysis:
   treatment returns protected resource.

8. Evidence qualified.

9. Claim created:
   "User B can access User A's order."

10. Verification policy evaluates:
    - distinct identities
    - same resource
    - authorization boundary
    - control/treatment difference

11. Claim verified.

12. Finding created.
```

---

# 73. Example — Business Logic Scenario

```text
Scenario:
  Invite User

Step 1:
  Admin creates invitation

Step 2:
  Invite token generated

Step 3:
  User accepts invitation

Step 4:
  Tenant membership created

Hypothesis:
  "Invitation can be accepted twice."

Experiment:
  Control:
    accept once

  Treatment:
    replay acceptance

Observation:
  second acceptance succeeds

Differential:
  membership count changes unexpectedly

Evidence:
  repeated state transition

Verification:
  repeat using controlled account

Finding:
  only after verification policy or human review
```

---

# 74. Example — Session Drift

```text
Observation:
  authenticated session succeeds.

IdentitySnapshot:
  User A

Later:
  session expires.

Observation quality:
  IDENTITY_UNCERTAIN

A subsequent response must not automatically inherit:
  User A authenticated context

Event:
  SessionExpired

Projection:
  active identity becomes UNKNOWN / EXPIRED

Planner:
  requests session re-establishment.
```

---

# 75. Example — Evidence Invalidation

```text
Observation O1
    ↓
Evidence E1
    ↓
Claim C1
    ↓
Finding F1

Later:
  O1 is determined to be caused by WAF behavior.

Event:
  ObservationInvalidated(O1)

Projection:
  E1 = INVALIDATED

Claim:
  C1 = REEVALUATION_REQUIRED

Finding:
  F1 = REOPENED / PENDING_REVIEW

Coverage:
  corresponding cell = STALE
```

Nothing is deleted.

---

# 76. Security of the Autonomous System

The autonomous pentest platform itself must be treated as an attack surface.

Threats include:

- prompt injection
- malicious application responses
- malicious JavaScript
- poisoned knowledge
- poisoned experience memory
- malicious tool output
- credential exfiltration
- scope manipulation
- capability escalation
- policy bypass
- model hallucination
- agent-to-agent manipulation

Required controls:

```text
typed actions
+
capability allow-lists
+
policy gates
+
untrusted-data boundaries
+
immutable audit trail
+
human gates
+
provenance
+
budget enforcement
```

---

# 77. Knowledge Promotion

Knowledge should have lifecycle state.

```text
RAW
 ↓
REVIEWED
 ↓
TRUSTED
 ↓
DEPRECATED
 ↓
INVALIDATED
```

Experience should not automatically become authoritative security knowledge.

Promotion requires provenance and validation.

---

# 78. Planner Decision Record

Every significant planner decision should record:

```yaml
Decision:
  id: string

  selected_action_id: string|null

  alternatives:
    - action_id

  reasons:
    - reason

  rejected_reasons:
    - reason

  coverage_gap: object
  evidence_strength: object
  expected_information_gain: object
  risk: object
  cost: object

  model_provenance:
    object

  policy_version: string

  timestamp: timestamp
```

This makes autonomous behavior explainable.

---

# 79. Recommended Initial Implementation Boundary

The first implementation should prioritize:

```text
1. Domain objects
2. Event envelope
3. Event store interface
4. Projection interfaces
5. State machines
6. Invariants
7. Policy gate
8. Action / capability contract
9. Observation normalization
10. Coverage projection
11. Investigation manager
12. Strong Investigator
13. Verifier
14. Qwen integration
15. Laya / ML integration
```

Do not begin by implementing a large multi-agent framework.

---

# 80. Recommended Initial Agents

Start with:

```text
Orchestrator
    │
    ├── Investigator
    │
    └── Verifier
```

The Investigator can internally use:

```text
Exploration
Scenario
Experiment
Hypothesis
RAG
Experience Memory
```

Split into specialist agents after operational evidence demonstrates that specialization improves performance.

---

# 81. Recommended Initial Skills

Minimum useful set:

```text
world_read
coverage_query
graph_query
rag_search
experience_search

burp_history_search
burp_sitemap
burp_send_request
burp_compare_responses

browser_navigate
browser_extract

katana_crawl
nuclei_scan

create_hypothesis
create_experiment
record_observation
request_verification
```

---

# 82. Implementation Folder Structure

Suggested platform structure:

```text
platform/
│
├── domain/
│   ├── assessment.py
│   ├── run.py
│   ├── investigation.py
│   ├── scenario.py
│   ├── experiment.py
│   ├── hypothesis.py
│   ├── action.py
│   ├── observation.py
│   ├── evidence.py
│   ├── claim.py
│   ├── verification.py
│   ├── finding.py
│   ├── coverage.py
│   ├── identity.py
│   ├── environment.py
│   └── decision.py
│
├── events/
│   ├── envelope.py
│   ├── types.py
│   ├── schemas/
│   └── store.py
│
├── projections/
│   ├── world.py
│   ├── coverage.py
│   ├── findings.py
│   ├── evidence.py
│   ├── hypotheses.py
│   └── experience.py
│
├── orchestration/
│   ├── orchestrator.py
│   ├── planner.py
│   ├── investigation_manager.py
│   ├── budget_manager.py
│   └── policy_gate.py
│
├── agents/
│   ├── investigator.py
│   ├── verifier.py
│   └── specialists/
│
├── skills/
│   ├── burp/
│   ├── browser/
│   ├── nuclei/
│   ├── katana/
│   ├── graph/
│   ├── rag/
│   └── coverage/
│
├── models/
│   ├── qwen.py
│   ├── laya.py
│   └── embeddings.py
│
├── verification/
│   ├── policies/
│   └── verifier.py
│
├── security/
│   ├── capabilities.py
│   ├── trust.py
│   └── authorization.py
│
└── docs/
    └── domain_model.md
```

---

# 83. Implementation Order

## Phase 1 — Domain Contract

Implement:

```text
entities
state machines
event envelope
event types
validation
invariants
```

No autonomous reasoning yet.

---

## Phase 2 — Event / Projection Core

Implement:

```text
event store interface
append
read stream
sequence validation
idempotency
replay
projection engine
```

---

## Phase 3 — World Model

Implement:

```text
Application Graph
Identity State
Hypothesis State
Evidence Graph
Finding State
Coverage Projection
Budget State
```

---

## Phase 4 — Tool / Skill Boundary

Integrate:

```text
Burp MCP
Browser
Katana
Nuclei
httpx
dirsearch
subfinder
naabu
```

All tools must pass through typed skills.

---

## Phase 5 — Investigator

Implement one strong Investigator.

Responsibilities:

```text
read world
inspect coverage
retrieve knowledge
form hypotheses
select experiments
propose actions
interpret observations
update hypotheses
request verification
```

---

## Phase 6 — Verification

Implement deterministic verification policies for a limited set of well-defined vulnerability classes.

Example classes:

```text
IDOR / BOLA
authentication bypass
basic authorization failures
reflected XSS
SQL injection indicators
security misconfiguration
```

Expand gradually.

---

## Phase 7 — Fast Decision Layer

Add:

```text
Laya / ML
```

for:

```text
interestingness
ranking
routing
coverage prioritization
anomaly detection
duplicate detection
```

Initially keep Qwen in the loop for important decisions.

---

## Phase 8 — Experience Memory

Store:

```text
observation
hypothesis
experiment
result
evidence
finding/refutation
```

Use it for retrieval.

Only later consider learning from the accumulated dataset.

---

## Phase 9 — Multi-Agent Expansion

Only after the single Investigator + Verifier architecture is stable:

```text
Recon Agent
Auth Agent
Business Logic Agent
Parameter Agent
Exploit Agent
Reporter Agent
```

All agents must obey the same domain contracts.

---

# 84. Non-Negotiable Architectural Rules

1. **Events are immutable.**
2. **World Model is a projection.**
3. **Coverage is derived, not independently authoritative.**
4. **Agents propose; orchestrator authorizes.**
5. **Tools cannot directly mutate domain state.**
6. **Target content is untrusted.**
7. **Observation is not evidence.**
8. **Evidence is not a claim.**
9. **Claim is not automatically a finding.**
10. **Confidence is not proof.**
11. **NOT_DETECTED is not absence proven.**
12. **Invalid experiments cannot create strong proof.**
13. **Human decisions preserve provenance.**
14. **Identity/session state is explicit.**
15. **Unknown state is first-class.**
16. **Every meaningful action is auditable.**
17. **Every finding must have provenance.**
18. **Every autonomous decision must be explainable from recorded state.**
19. **Verification reserves must be protected.**
20. **Fine-grained state must be materialized selectively.**
21. **Hypotheses must be retired.**
22. **Invalidation must propagate through dependencies.**
23. **Model/tool/policy versions must be recorded.**
24. **Capability boundaries must be explicit.**
25. **The domain model is the API contract for all agents.**

---

# 85. Final Reference Architecture

```text
                           ┌───────────────────────┐
                           │      ASSESSMENT       │
                           └───────────┬───────────┘
                                       │
                                       ▼
                           ┌───────────────────────┐
                           │         RUN           │
                           │ goal / scope / budget │
                           └───────────┬───────────┘
                                       │
                                       ▼
                           ┌───────────────────────┐
                           │   STRONG ORCHESTRATOR │
                           └───────────┬───────────┘
                                       │
                  ┌────────────────────┼────────────────────┐
                  │                    │                    │
                  ▼                    ▼                    ▼
              Coverage              Policy               Budget
              Manager               Gate                 Manager
                  │                    │                    │
                  └────────────────────┼────────────────────┘
                                       ▼
                              ┌─────────────────┐
                              │   INVESTIGATOR  │
                              └────────┬────────┘
                                       │
                         ┌─────────────┼─────────────┐
                         ▼             ▼             ▼
                    Exploration    Scenario      Experiment
                         │             │             │
                         └─────────────┼─────────────┘
                                       ▼
                                    Actions
                                       │
                                  Policy Gate
                                       │
                                  Capabilities
                                       │
                         ┌─────────────┼─────────────┐
                         ▼             ▼             ▼
                       Burp          Browser       Tools
                         │             │             │
                         └─────────────┼─────────────┘
                                       ▼
                                  Observations
                                       │
                               Quality / Trust
                                       │
                              Differential Engine
                                       │
                                       ▼
                                  Hypotheses
                                       │
                              Qwen Reasoning
                                       │
                                       ▼
                                    Evidence
                                       │
                                       ▼
                                     Claim
                                       │
                              Verification Policy
                                       │
                              ┌────────┴────────┐
                              │                 │
                           Automatic          Human
                           Verification       Review
                              │                 │
                              └────────┬────────┘
                                       ▼
                                    Finding


              ┌────────────────────────────────────────────┐
              │              IMMUTABLE EVENT STORE         │
              └──────────────────────┬─────────────────────┘
                                     │
             ┌───────────────────────┼─────────────────────────┐
             ▼                       ▼                         ▼
      World Projection       Coverage Projection       Experience Memory
             │                       │                         │
             └───────────────────────┼─────────────────────────┘
                                     ▼
                              Persistent World Model
                                     │
                                     ▼
                              Next Planning Cycle


Fast Decision Layer:
    Laya / ML
        ↓
interestingness / anomaly / ranking / routing

Deep Reasoning Layer:
    Qwen
        ↓
hypotheses / experiments / planning / synthesis

Knowledge Layer:
    Vector RAG + Graph KB + Experience Memory

Proof Layer:
    Deterministic Verification + InvariantVerifier

Security Layer:
    Trust Boundary + Capabilities + Policy + Human Gates
```

---

# 86. Architectural End State

The platform should ultimately behave less like:

```text
LLM → tool → LLM → tool → report
```

and more like:

```text
GOAL
 ↓
PERSISTENT WORLD MODEL
 ↓
COVERAGE + HYPOTHESES + EVIDENCE
 ↓
NEXT-BEST INVESTIGATION
 ↓
CONTROLLED ACTION
 ↓
OBSERVATION
 ↓
DIFFERENTIAL ANALYSIS
 ↓
UPDATED WORLD MODEL
 ↓
VERIFICATION
 ↓
FINDING
```

The autonomous intelligence is therefore a replaceable component operating on top of a stable scientific and operational substrate.

The most important boundary is:

```text
                    DOMAIN CONTRACT
                         │
        ┌────────────────┼────────────────┐
        │                │                │
      Qwen             Laya             Human
        │                │                │
        └────────────────┼────────────────┘
                         │
                    Orchestrator
                         │
                    Domain Model
                         │
                  Immutable Events
                         │
                  Persistent State
```

This allows models, agents, tools, RAG systems, and planners to evolve without changing the fundamental semantics of the platform.
