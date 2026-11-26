# Graph Report - core  (2026-11-25)

## Corpus Check
- 264 files · ~311,356 words
- Verdict: corpus is large enough that graph structure adds value.
- Unclassified: 1 file(s) not represented in the graph (top: .zip 1)

## Summary
- 4603 nodes · 9406 edges · 243 communities (74 shown, 169 thin omitted)
- Extraction: 91% EXTRACTED · 9% INFERRED · 0% AMBIGUOUS · INFERRED: 840 edges (avg confidence: 0.92)
- Token cost: 0 input · 0 output

## Community Hubs (Navigation)
- auditor.py
- typing
- ApplicationWorldModel
- asyncio
- time
- BrowserEngine
- SessionManager
- security_context.py
- SASTFinding
- CognitiveExplorer
- InputVector
- .explore
- VerificationResult
- BrowserEngine
- NormalizedRequest
- cognitive_explorer.py
- PayloadVectorRAG
- CognitiveResponseCritic
- BrowserTaskAgent
- Observation
- APISpecIngestor
- AccessibilityAgent
- Path
- ExperimentPlan
- WAFEngine
- ActionDispatcher
- HybridGraphRAG
- Hypothesis
- EmbeddedQdrantManager
- AttackSurfaceKnowledgeGraph
- form_workflow.py
- api_spec_discovery.py
- SessionIdentity
- iast_agent.py
- .compute_structural_similarity
- RESTParameterNormalizer
- DualRoleAuthEngine
- InvariantVerifier
- .run_assessment
- FormSynthesizer
- PentestKnowledgeEngine
- .send_probe_detailed_async
- StigmergicBlackboard
- OASTFuzzer
- BrowserGymAdapter
- SmugglerAuditor
- EmpiricalDistiller
- NucleiDASTServerManager
- TestCaseBuilder
- tools/registry.py
- APIAuthEngine
- WireInterceptor
- DASTEntityStore
- IntelligentDASTEngine
- EntityStore
- NucleiVectorRAG
- SPACrawler
- PentestController
- OASTEngine
- TriStoreIngestor
- AccessibilityAgent
- DASTFinding
- differential_engine.py
- JWTTester
- OffensiveKnowledgeRetriever
- SoftwareVersionCVEDetector
- PentestRAGAdvisor
- ApiVectorRAG
- BrowserTaskAgent
- EphemeralAssetLedger
- VerificationContext
- HackTricksVectorRAG
- InvestigationSession
- APISpecIngestor
- RepeaterPlaybookEngine
- StatefulWorkflowRAG
- CDPInFlightInterceptor
- Operation
- CDPInFlightInterceptor
- AttackPathChainingEngine
- ExperimentExecutor
- HexBrainHarvester
- JSASTExtractor
- LayaDecision
- SessionHealer
- UnifiedToolArsenal
- architecture_guard.py
- PythonASTSecurityVisitor
- SingleToolRunner
- soap_contract.py
- WireInterceptor
- BurpKnowledgeInterface
- EmpiricalRAGHarvester
- AutonomousDispatcher
- LLMDASTAssistant
- RetrievalPlanner
- TriStoreRAG
- ToolRegistry
- AttackBlackboard
- ._handle_request
- WorkspaceSymbolIndexer
- SinglePacketRaceEngine
- security_reporter.py
- SessionManager
- TriageStore
- HttpToolManager
- Any
- CapecVectorRAG
- SwarmCopilotEngine
- core/semantic_diff.py
- DynamicPromptSynthesizer
- LLMConversationLogger
- TargetsVaultManager
- UnifiedKnowledgeRAG
- PromptInjectionProber
- BFLATester
- ._extract_from_callexpression
- ResponseNormalizer
- BaseWorker
- SafetyGovernanceHarness
- lancedb_vector_rag.py
- .export_devsecops_bundle
- documented_links.py
- IASTCorrelationManager
- TriageFeedbackStore
- ParameterNode
- domain/oracles.py
- empirical_distiller.py
- EmpiricalRAGIngestor
- FindingDeduplicator
- investigation_state.py
- HypothesisReasoningEngine
- AutonomousSkillLoader
- stealth_browser.py
- pentest_knowledge_engine/models.py
- train_laya_model.py
- PrefilterEngine
- RedirectResolver
- SecretScanner
- TargetRateLimiter
- AutonomousPentestAgent
- llm_triage_finding
- BOLATester
- OSVScannerCliRunner
- structural_diff.py
- CSRFTokenSynchronizer
- .execute_compound_form
- DynamicExecutor
- CandidateHypothesisSchema
- CognitiveTokenBudget
- PentestPlan
- ProcessGuardian
- AILlmAdapter
- SecondOrderTracker
- SessionSentry
- .cluster_endpoints
- CodeSecurityReport
- redact_secrets
- domain/models.py
- .execute_workflow
- xss_context_analyzer.py
- .assess_lethal_trifecta
- AuthProbeFinding
- .close_runtime
- CorrectiveRAGEngine
- CredentialHarvester
- backoff_handler.py
- IndependentVerifier
- PayloadGeneratorSafetyError
- schemathesis_auditor.py
- ComputeHashArgs
- SinkInventorySweeper
- CORSChecker
- LayaTriageEngine
- .process_transaction
- PoVSynthesizer
- PlaybookManager
- SessionToolManager
- AngularJSScanner
- AuthGateProber
- OperatorHint
- IntentNode
- ActionResult
- redirect_resolver.py
- OASTCorrelator
- .extract_fingerprint
- HexStrikeDecisionEngine
- OASTCallbackHandler
- TimingEngine
- AINucleiTemplateEngine
- .probe_paths
- GoalSynthesizer
- GoalSynthesizer
- ContextCompressor
- GraphQLAuditor
- MassAssignmentInvariant
- LFIInvariant
- LoopConvergenceDetector
- ToolResult
- FactNode
- EntityProfiler
- TagSequenceExtractor
- ParseResult
- transport/csrf_synchronizer.py
- OverlayManager
- ._read_only_restore
- OverlayManager
- AIPoCVerifier
- CorrelationType
- ingest_hexbrain_full.py
- aggregate_fleet_reports
- APISpecDiscoveryEngine
- JavaScriptAssetMiner

## God Nodes (most connected - your core abstractions)
1. `CognitiveExplorer` - 82 edges
2. `BrowserEngine` - 78 edges
3. `ApplicationWorldModel` - 64 edges
4. `ScalpelEngine` - 47 edges
5. `LogicAuditor` - 46 edges
6. `ContextEnvelope` - 45 edges
7. `HypothesisInvestigator` - 44 edges
8. `LogicFinding` - 40 edges
9. `Operation` - 34 edges
10. `VerificationContext` - 33 edges

## Surprising Connections (you probably didn't know these)
- `ExperimentExecutor` --uses--> `HTTPExchange`  [INFERRED]
  core/experiment/executor.py → core/evidence/models.py
- `main()` --uses--> `HexBrainHarvester`  [INFERRED]
  core/ingest_hexbrain_full.py → core/hexbrain_harvester.py
- `AutonomousPentestAgent` --uses--> `SendHttpRequestArgs`  [INFERRED]
  core/agent/react_agent.py → core/agent/tools/http_tools.py
- `AutonomousPentestAgent` --uses--> `ToolRegistry`  [INFERRED]
  core/agent/react_agent.py → core/agent/tools/registry.py
- `ToolRegistry` --uses--> `PermissionTier`  [INFERRED]
  core/agent/tools/registry.py → core/agent/tools/catalog.py

## Import Cycles
- None detected.

## Communities (243 total, 169 thin omitted)

### Community 0 - "auditor.py"
Cohesion: 0.02
Nodes (45): LogicAuditor, _on_graph_finding(), CausalAttackChainingEngine, CausalAttackNode, AutonomousCrawlerAgent, DiscoverySensor, PentestGraphState, PentestStateGraph (+37 more)

### Community 1 - "typing"
Cohesion: 0.03
Nodes (7): analyze_traffic(), analyze_traffic(), _is_valid_json(), is_benign_framework_error(), _clean_rule_name(), get_dataset_stats(), harvest_historical_findings()

### Community 2 - "ApplicationWorldModel"
Cohesion: 0.02
Nodes (13): _investigate_candidate(), BaseExplorationPolicy, ExplorationCandidate, ExplorationController, ExplorationMetrics, ExplorationStatus, HeuristicExplorationPolicy, InformationGainWeights (+5 more)

### Community 3 - "asyncio"
Cohesion: 0.04
Nodes (12): CommitStatus, main(), run_batch(), parse_cli_args(), run_cli(), parse_cli_args(), run_cli(), load_targets_from_manifest() (+4 more)

### Community 5 - "BrowserEngine"
Cohesion: 0.05
Nodes (8): BrowserEngine, handle_dialog(), advertised_result(), on_browser_step(), on_page_switched(), popups_for(), record_visited_route(), collect()

### Community 6 - "SessionManager"
Cohesion: 0.06
Nodes (6): ExpiredSessionError, IdentityProfile, PersonaContext, SessionManager, SessionRecord, UnresolvedIdentityError

### Community 7 - "security_context.py"
Cohesion: 0.06
Nodes (13): IdentityState, ObservationType, SecurityObservation, SecurityObservationNormalizer, SourceComponent, StimulusType, EntityType, RelationshipCertainty (+5 more)

### Community 8 - "SASTFinding"
Cohesion: 0.09
Nodes (16): CodeLocation, SASTFinding, Severity, SinkStatus, TriageStatus, VulnerabilityCategory, CSharpAnalyzer, CSourceAnalyzer (+8 more)

### Community 10 - "InputVector"
Cohesion: 0.07
Nodes (5): InputVector, KeyPathMutator, PathResolver, RequestIngestor, walk_element()

### Community 11 - ".explore"
Cohesion: 0.11
Nodes (8): collect_popups(), document_unavailable(), follow_popups(), handle_failed_popup(), recover_failed_read(), resume_tab(), switch_tab(), tab_available()

### Community 12 - "VerificationResult"
Cohesion: 0.12
Nodes (13): CausalEvidence, BFLAFunctionInvariant, BOLAObjectInvariant, JWTSignatureBypassInvariant, BaseInvariant, InvariantCheck, VerificationDecision, VerificationResult (+5 more)

### Community 14 - "NormalizedRequest"
Cohesion: 0.08
Nodes (4): BurpAdapter, NormalizedRequest, NormalizedResponse, BurpProxySync

### Community 15 - "cognitive_explorer.py"
Cohesion: 0.07
Nodes (10): BoundValue, BrowserAction, BrowserDecision, BrowserIndependenceCheck, BrowserOutcomeCheck, BrowserReadbackPlan, BrowserText, ModelConfigurationError (+2 more)

### Community 16 - "PayloadVectorRAG"
Cohesion: 0.09
Nodes (3): PayloadVectorRAG, PentestSkill, SkillRegistry

### Community 17 - "CognitiveResponseCritic"
Cohesion: 0.09
Nodes (3): BountyPromptEngine, CognitiveResponseCritic, CriticJudgment

### Community 18 - "BrowserTaskAgent"
Cohesion: 0.07
Nodes (8): ActionItem, StepExecutionResult, DistilledDOMState, DOMDistiller, DOMObservationError, BrowserTaskAgent, _on_explore_step(), TaskStep

### Community 19 - "Observation"
Cohesion: 0.08
Nodes (9): probe_session(), same_shape(), BrowserExplorationResult, NativeDialogResponse, parse_cli_args(), run_cli(), classify_graphql_response(), prepare_graphql_query() (+1 more)

### Community 20 - "APISpecIngestor"
Cohesion: 0.10
Nodes (3): APISpecIngestor, structural_type(), recurse_items()

### Community 22 - "Path"
Cohesion: 0.10
Nodes (5): SCAFinding, CodeSecurityOrchestrator, DependencyManifestParser, ReachabilityAnalyzer, SCAEngine

### Community 23 - "ExperimentPlan"
Cohesion: 0.10
Nodes (3): ExperimentPlan, ProbeDefinition, ExperimentPlanner

### Community 25 - "ActionDispatcher"
Cohesion: 0.12
Nodes (6): ActionDispatcher, position(), remaining(), ActionResolutionError, ActionResultItem, DistilledElement

### Community 27 - "Hypothesis"
Cohesion: 0.15
Nodes (4): BurpValidator, ConfirmedFinding, Hypothesis, Observation

### Community 30 - "AttackSurfaceKnowledgeGraph"
Cohesion: 0.15
Nodes (3): AttackSurfaceKnowledgeGraph, GraphEdge, GraphNode

### Community 31 - "form_workflow.py"
Cohesion: 0.13
Nodes (5): FormDescriptor, FormExecutionResult, FormFieldDescriptor, FormSubmitControl, FormWorkflowEngine

### Community 32 - "api_spec_discovery.py"
Cohesion: 0.12
Nodes (10): extract_spec_links_from_headers(), extract_spec_links_from_html(), extract_spec_links_from_json_config(), load_spec_wordlist(), parse_api_specification(), parse_openapi_swagger(), parse_postman_collection(), _traverse_items() (+2 more)

### Community 33 - "SessionIdentity"
Cohesion: 0.12
Nodes (6): TaskResult, BaselineProfile, SessionIdentity, VerificationOracleSchema, BaselineCalibrator, CognitiveHypothesisEngine

### Community 34 - "iast_agent.py"
Cohesion: 0.09
Nodes (7): AstraIASTASGIMiddleware, AstraIASTWSGIMiddleware, generate_nodejs_iast_agent_script(), IASTInstrumentation, patched_open(), patched_popen(), patched_system()

### Community 35 - ".compute_structural_similarity"
Cohesion: 0.10
Nodes (3): BolaVerificationVerdict, DualTenantEngine, NoiseMasker

### Community 40 - "FormSynthesizer"
Cohesion: 0.12
Nodes (4): FormSynthesizer, _fetch_page(), _is_url_in_scope(), get_leaf_paths()

### Community 41 - "PentestKnowledgeEngine"
Cohesion: 0.16
Nodes (6): PentestKnowledgeEngine, QueryContract, ScoredCandidate, TargetClassification, RelevanceRanker, TargetResolver

### Community 47 - "EmpiricalDistiller"
Cohesion: 0.13
Nodes (7): DistilledEmpiricalChunk, EmpiricalDistiller, RawVulnerabilityReport, main(), process_report(), main(), process_report()

### Community 49 - "TestCaseBuilder"
Cohesion: 0.14
Nodes (5): TestCaseBuilder, OperationalMethodology, RepresentativePayload, TestCase, PayloadSelector

### Community 50 - "tools/registry.py"
Cohesion: 0.19
Nodes (4): ExecutionBucket, PermissionTier, ToolCatalogEntry, Config

### Community 53 - "DASTEntityStore"
Cohesion: 0.10
Nodes (3): DASTDependencyGraph, DASTEntityStore, SyntheticEntity

### Community 54 - "IntelligentDASTEngine"
Cohesion: 0.16
Nodes (6): IntelligentDASTEngine, DASTCandidateOperation, ParameterDataType, ParameterLocation, SurgicalProbePlan, PayloadSynthesizer

### Community 55 - "EntityStore"
Cohesion: 0.13
Nodes (5): EntityRecord, EntityStore, _walk(), GraphEdge, GraphNode

### Community 57 - "SPACrawler"
Cohesion: 0.16
Nodes (3): crawl_spa(), SPACrawler, SPACrawlResult

### Community 62 - "DASTFinding"
Cohesion: 0.19
Nodes (3): DASTFinding, DASTProbeResult, UniversalDASTOracles

### Community 63 - "differential_engine.py"
Cohesion: 0.15
Nodes (5): DifferentialEngine, hash_body(), hash_headers(), normalize_volatile_fields(), ResponseSnapshot

### Community 64 - "JWTTester"
Cohesion: 0.15
Nodes (4): _b64_decode(), _b64_encode(), JWTTester, run_jwt_audit()

### Community 69 - "BrowserTaskAgent"
Cohesion: 0.15
Nodes (3): BrowserTaskAgent, TaskResult, TaskStep

### Community 71 - "VerificationContext"
Cohesion: 0.18
Nodes (6): HTTPExchange, Probe, ProbePurpose, AuthenticationBypassInvariant, VerificationContext, CMDiInvariant

### Community 79 - "Operation"
Cohesion: 0.13
Nodes (4): Operation, CanaryGuard, SessionDeadException, SessionStatus

### Community 81 - "AttackPathChainingEngine"
Cohesion: 0.16
Nodes (3): AttackPathChainingEngine, _extract_host(), normalize_primitive()

### Community 83 - "ExperimentExecutor"
Cohesion: 0.14
Nodes (3): EvidenceRecord, EvidenceStore, ExperimentExecutor

### Community 89 - "architecture_guard.py"
Cohesion: 0.14
Nodes (4): ArchitectureInvariantViolation, audit_file(), DeepConstitutionASTVisitor, enforce_architecture_invariants()

### Community 91 - "SingleToolRunner"
Cohesion: 0.16
Nodes (3): BrainstormAIFuzzer, PipelineEngine, SingleToolRunner

### Community 92 - "soap_contract.py"
Cohesion: 0.24
Nodes (12): build_soap_envelope(), classify_soap_response(), introspect_wsdl_operations(), declaration(), _parse_xml(), _payload(), prepare_soap_call(), body_element() (+4 more)

### Community 98 - "RetrievalPlanner"
Cohesion: 0.19
Nodes (4): ObjectiveExpansion, SubQuery, RetrievalPlanner, ObjectiveExpander

### Community 101 - "AttackBlackboard"
Cohesion: 0.17
Nodes (4): AttackBlackboard, DiscoveredService, TargetEndpoint, VerifiedFinding

### Community 104 - "SinglePacketRaceEngine"
Cohesion: 0.13
Nodes (3): RawWireSocket, SinglePacketRaceEngine, _worker()

### Community 105 - "security_reporter.py"
Cohesion: 0.28
Nodes (4): build_curl_command(), format_raw_http_request(), format_raw_http_response(), SecurityReporter

### Community 108 - "HttpToolManager"
Cohesion: 0.17
Nodes (3): FuzzParameterArgs, HttpToolManager, SendHttpRequestArgs

### Community 111 - "SwarmCopilotEngine"
Cohesion: 0.19
Nodes (3): ApprovalGateRequest, CopilotMessage, SwarmCopilotEngine

### Community 112 - "core/semantic_diff.py"
Cohesion: 0.18
Nodes (3): ResponseFingerprint, SemanticDiff, SemanticDiffEngine

### Community 119 - "._extract_from_callexpression"
Cohesion: 0.30
Nodes (4): key(), ExtractedEndpoint, traverse(), SchemaNormalizer

### Community 120 - "ResponseNormalizer"
Cohesion: 0.18
Nodes (3): ResponseNormalizer, SemanticDiffEngine, SemanticDiffResult

### Community 125 - "documented_links.py"
Cohesion: 0.31
Nodes (9): advertised_service_descriptions(), bind_documented_read(), _body_value(), _declared_api_key(), documented_response_links(), _local_object(), _operation_definition(), _request_value() (+1 more)

### Community 130 - "domain/oracles.py"
Cohesion: 0.19
Nodes (4): DynamicTestPlan, InvestigationHypothesis, OracleType, VerificationOracle

### Community 131 - "empirical_distiller.py"
Cohesion: 0.21
Nodes (3): FalsificationOracle, MutationStrategy, WireTrigger

### Community 134 - "investigation_state.py"
Cohesion: 0.22
Nodes (3): BurpHypothesisEngine, HypothesisStatus, InvestigationPhase

### Community 137 - "stealth_browser.py"
Cohesion: 0.17
Nodes (4): get_stealth_browser_args(), get_stealth_context_options(), inject_stealth_scripts(), is_stealth_driver_active()

### Community 138 - "pentest_knowledge_engine/models.py"
Cohesion: 0.21
Nodes (5): QueryIntentClassifier, PayloadFamilyResult, PayloadResponse, QueryIntent, QuerySpecificity

### Community 145 - "llm_triage_finding"
Cohesion: 0.24
Nodes (4): is_ambiguous_finding(), llm_triage_finding(), run_report_phase_triage(), _triage_unavailable()

### Community 152 - "CandidateHypothesisSchema"
Cohesion: 0.36
Nodes (3): CandidateHypothesisSchema, canonicalize_mutation_type(), canonicalize_oracle_type()

### Community 156 - "AILlmAdapter"
Cohesion: 0.17
Nodes (3): AILlmAdapter, GraphQLAdapter, XMLXXEAdapter

### Community 159 - ".cluster_endpoints"
Cohesion: 0.22
Nodes (3): BoundaryClusterEngine, EndpointCluster, ProbeVector

### Community 162 - "domain/models.py"
Cohesion: 0.24
Nodes (3): Finding, InputLocation, StructuralType

### Community 165 - "xss_context_analyzer.py"
Cohesion: 0.22
Nodes (3): XSSContextAnalyzer, XSSContextType, XSSReflectionContext

### Community 166 - ".assess_lethal_trifecta"
Cohesion: 0.27
Nodes (3): AgentToolPoisoningAuditor, ToolParameterSink, TrifectaAssessment

### Community 168 - ".close_runtime"
Cohesion: 0.24
Nodes (3): abort_forwarding(), guard(), stop_forwarding()

### Community 173 - "IndependentVerifier"
Cohesion: 0.22
Nodes (3): CandidateVulnerability, IndependentVerifier, VerifiedFindingRecord

### Community 213 - "ParseResult"
Cohesion: 0.33
Nodes (3): ExtractedFlag, ExtractedSecret, ParseResult

### Community 218 - "._read_only_restore"
Cohesion: 0.70
Nodes (3): guard(), release_after_navigation(), same_document()

## Knowledge Gaps
- **169 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `CognitiveExplorer` connect `CognitiveExplorer` to `domain/models.py`, `ApplicationWorldModel`, `BrowserEngine`, `InputVector`, `.explore`, `cognitive_explorer.py`, `BrowserTaskAgent`, `Observation`, `APISpecIngestor`, `AccessibilityAgent`, `ActionDispatcher`, `._read_only_restore`?**
  _High betweenness centrality (0.055) - this node is a cross-community bridge._
- **Should `auditor.py` be split into smaller, more focused modules?**
  _Cohesion score 0.018403581905203026 - nodes in this community are weakly interconnected._
- **Why does `BrowserEngine` connect `BrowserEngine` to `auditor.py`, `SessionIdentity`, `ApplicationWorldModel`, `asyncio`, `BrowserTaskAgent`, `.close_runtime`, `CognitiveExplorer`, `Operation`, `BrowserTaskAgent`, `Observation`, `APISpecIngestor`, `AccessibilityAgent`, `OverlayManager`, `WireInterceptor`?**
  _High betweenness centrality (0.054) - this node is a cross-community bridge._
- **Should `typing` be split into smaller, more focused modules?**
  _Cohesion score 0.02506265664160401 - nodes in this community are weakly interconnected._
- **Why does `LogicAuditor` connect `auditor.py` to `SessionIdentity`, `ApplicationWorldModel`, `SoftwareVersionCVEDetector`, `BrowserEngine`, `EphemeralAssetLedger`, `SessionManager`, `APISpecIngestor`, `RepeaterPlaybookEngine`, `InputVector`, `BrowserGymAdapter`, `AttackPathChainingEngine`, `APIAuthEngine`, `SPACrawler`?**
  _High betweenness centrality (0.037) - this node is a cross-community bridge._
- **Should `ApplicationWorldModel` be split into smaller, more focused modules?**
  _Cohesion score 0.02287390029325513 - nodes in this community are weakly interconnected._
- **Should `asyncio` be split into smaller, more focused modules?**
  _Cohesion score 0.035553410553410554 - nodes in this community are weakly interconnected._