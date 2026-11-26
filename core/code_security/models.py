"""
Data models and typed schemas for AI-based SAST, SCA, and IAST engine.
"""
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Dict, Any, List, Optional
import time


class VulnerabilityCategory(str, Enum):
    SQLI = "SQL Injection"
    COMMAND_INJECTION = "Command Injection"
    CODE_INJECTION = "Remote Code Execution / Code Injection"
    PATH_TRAVERSAL = "Path Traversal"
    FILE_INCLUSION = "File Inclusion (LFI/RFI)"
    XSS = "Cross-Site Scripting"
    DESERIALIZATION = "Insecure Deserialization"
    SSRF = "Server-Side Request Forgery"
    XXE = "XML External Entity (XXE)"
    BUFFER_OVERFLOW = "Buffer Overflow / Memory Corruption"
    FORMAT_STRING = "Format String Vulnerability"
    LDAP_INJECTION = "LDAP Injection"
    NOSQL_INJECTION = "NoSQL Injection"
    XPATH_INJECTION = "XPath Injection"
    PROTOTYPE_POLLUTION = "Prototype Pollution"
    SSTI = "Server-Side Template Injection (SSTI)"
    OPEN_REDIRECT = "Open Redirect"
    CORS_MISCONFIG = "CORS Misconfiguration"
    CSRF = "Cross-Site Request Forgery (CSRF)"
    REDOS = "Regular Expression Denial of Service (ReDoS)"
    BUSINESS_LOGIC = "Business Logic Flaw"
    IDOR = "Insecure Direct Object Reference (IDOR)"
    FILE_UPLOAD = "Unrestricted File Upload"
    LOG_FORGING = "Log Injection / Forging"
    ZIP_TRAVERSAL = "Zip Slip / Directory Traversal"
    CACHE_POISONING = "Web Cache Poisoning"
    HARDCODED_SECRET = "Hardcoded Secret / Credential"
    WEAK_CRYPTO = "Weak Cryptography / Insecure Random"
    SCA_VULNERABILITY = "Vulnerable Dependency (SCA)"
    IAST_RUNTIME_SINK = "Runtime Tainted Sink (IAST)"
    MISCONFIGURATION = "Security Misconfiguration"
    BROKEN_AUTH = "Broken Authentication / Authorization"
    RACE_CONDITION = "Race Condition / Concurrency Flaw"
    OTHER = "Code Security Flaw"


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class TriageStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    LIKELY_FP = "LIKELY_FP"
    NEEDS_REVIEW = "NEEDS_REVIEW"
    SUPPRESSED = "SUPPRESSED"


class SinkStatus(str, Enum):
    TAINTED = "TAINTED"       # Reached by user/untrusted input
    CONSTANT = "CONSTANT"     # Fed only hardcoded literals/constants
    UNREACHED = "UNREACHED"   # Dead code / uncalled sink function


@dataclass
class SinkRecord:
    id: str
    file_path: str
    line_number: int
    sink_category: str
    sink_function: str
    code_snippet: str
    status: SinkStatus = SinkStatus.CONSTANT
    taint_source: Optional[str] = None
    callee_signature: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["status"] = self.status.value
        return data


@dataclass
class CodeLocation:
    file_path: str
    line_number: int
    end_line_number: Optional[int] = None
    column: Optional[int] = None
    code_snippet: str = ""
    function_or_scope: Optional[str] = None


@dataclass
class SASTFinding:
    id: str
    title: str
    category: VulnerabilityCategory
    severity: Severity
    location: CodeLocation
    cwe_id: Optional[str] = None
    sink_function: Optional[str] = None
    taint_source: Optional[str] = None
    description: str = ""
    remediation: str = ""
    is_tainted: bool = True
    is_sanitized: bool = False
    ai_triage_verdict: TriageStatus = TriageStatus.NEEDS_REVIEW
    ai_confidence_score: float = 0.5
    ai_reasoning: str = ""
    engine: str = "ast_analyzer"

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["category"] = self.category.value
        data["severity"] = self.severity.value
        data["ai_triage_verdict"] = self.ai_triage_verdict.value
        return data


@dataclass
class SCAFinding:
    id: str
    package_name: str
    installed_version: str
    fixed_version: Optional[str]
    ecosystem: str  # PyPI, npm, Maven, Go
    manifest_file: str
    advisory_id: str  # GHSA-xxx or CVE-xxx
    title: str
    severity: Severity
    cvss_score: Optional[float] = None
    description: str = ""
    is_reachable: bool = False
    reachability_evidence: Optional[str] = None
    ai_triage_verdict: TriageStatus = TriageStatus.NEEDS_REVIEW
    ai_reasoning: str = ""

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        data["ai_triage_verdict"] = self.ai_triage_verdict.value
        return data


@dataclass
class IASTTrace:
    trace_id: str
    timestamp: float
    endpoint: str
    http_method: str
    tainted_param_name: str
    tainted_param_value: str
    sink_name: str
    sink_args: List[str]
    stack_trace: List[str]
    vulnerability_category: VulnerabilityCategory
    severity: Severity
    correlated_dast_probe_id: Optional[str] = None
    confirmed_exploit: bool = False

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        data["vulnerability_category"] = self.vulnerability_category.value
        data["severity"] = self.severity.value
        return data


@dataclass
class CodeSecurityReport:
    target_path: str
    scan_timestamp: float = field(default_factory=time.time)
    sast_findings: List[SASTFinding] = field(default_factory=list)
    sca_findings: List[SCAFinding] = field(default_factory=list)
    iast_traces: List[IASTTrace] = field(default_factory=list)
    sink_inventory: List[SinkRecord] = field(default_factory=list)
    summary_counts: Dict[str, int] = field(default_factory=dict)

    def compute_summary(self) -> Dict[str, int]:
        counts = {
            "total_sast": len(self.sast_findings),
            "sast_critical": sum(1 for f in self.sast_findings if f.severity == Severity.CRITICAL),
            "sast_high": sum(1 for f in self.sast_findings if f.severity == Severity.HIGH),
            "sast_medium": sum(1 for f in self.sast_findings if f.severity == Severity.MEDIUM),
            "sast_low": sum(1 for f in self.sast_findings if f.severity == Severity.LOW),
            "total_sca": len(self.sca_findings),
            "sca_reachable": sum(1 for f in self.sca_findings if f.is_reachable),
            "total_iast": len(self.iast_traces),
            "iast_confirmed": sum(1 for t in self.iast_traces if t.confirmed_exploit),
            "total_sinks": len(self.sink_inventory),
            "sinks_tainted": sum(1 for s in self.sink_inventory if s.status == SinkStatus.TAINTED),
            "sinks_constant": sum(1 for s in self.sink_inventory if s.status == SinkStatus.CONSTANT),
            "sinks_unreached": sum(1 for s in self.sink_inventory if s.status == SinkStatus.UNREACHED),
        }
        self.summary_counts = counts
        return counts

    def to_dict(self) -> Dict[str, Any]:
        self.compute_summary()
        return {
            "target_path": self.target_path,
            "scan_timestamp": self.scan_timestamp,
            "summary": self.summary_counts,
            "sast_findings": [f.to_dict() for f in self.sast_findings],
            "sca_findings": [f.to_dict() for f in self.sca_findings],
            "iast_traces": [t.to_dict() for t in self.iast_traces],
            "sink_inventory": [s.to_dict() for s in self.sink_inventory],
        }
