"""Pydantic schemas shared across the API."""
from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


SEVERITY_WEIGHT = {
    Severity.critical: 40,
    Severity.high: 25,
    Severity.medium: 12,
    Severity.low: 5,
    Severity.info: 1,
}


class Finding(BaseModel):
    id: str
    title: str
    severity: Severity
    category: str
    evidence: str
    remediation: str
    mitre: list[str] = Field(default_factory=list)  # technique ids e.g. ["T1557"]


class CausalNode(BaseModel):
    id: str
    label: str
    # observation = raw finding, condition = latent enabling factor, goal = attacker objective
    kind: Literal["observation", "condition", "goal"]
    severity: Severity = Severity.info
    detail: str = ""


class CausalEdge(BaseModel):
    source: str
    target: str
    mechanism: str            # the "because" explanation on the causal arrow
    probability: float = 1.0  # structural strength P(effect | cause)


class Intervention(BaseModel):
    """A do()-operator action that severs a causal path."""
    target_goal: str
    action: str
    breaks_edges: list[tuple[str, str]] = Field(default_factory=list)
    residual_risk: float


class CausalGraph(BaseModel):
    nodes: list[CausalNode] = Field(default_factory=list)
    edges: list[CausalEdge] = Field(default_factory=list)
    interventions: list[Intervention] = Field(default_factory=list)


class ProofObligation(BaseModel):
    goal: str
    verdict: Literal["exploitable", "not_exploitable", "unknown"]
    solver: str = "z3"
    model: dict[str, bool] = Field(default_factory=dict)  # satisfying assignment
    mitigating_assumption: Optional[str] = None
    explanation: str = ""
    ai_explanation: Optional[str] = None  # optional plain-English gloss (LLM, off correctness path)


class MitreTechnique(BaseModel):
    id: str
    name: str
    tactic: str
    url: str


class OwaspItem(BaseModel):
    """One OWASP Top 10 (2021) category and whether this target is at risk."""
    id: str                                  # e.g. "A02"
    name: str
    status: Literal["at_risk", "ok"]
    finding_ids: list[str] = Field(default_factory=list)
    note: str = ""


class Cve(BaseModel):
    id: str                                  # CVE-YYYY-NNNN
    product: str
    version_seen: Optional[str] = None
    cvss: float = 0.0
    severity: Severity = Severity.medium
    summary: str
    # detected  = fingerprint + version confirm the CVE applies
    # potential = product is present but version is hidden, cannot rule out
    status: Literal["detected", "potential"]
    url: str
    in_kev: bool = False                     # on CISA Known-Exploited-Vulnerabilities list
    ransomware_linked: bool = False          # KEV flags known ransomware-campaign use
    confirmed: bool = False                  # a safe active probe confirmed exploitability
    source: Literal["version", "fingerprint"] = "version"  # how the CVE was selected


class AiCheck(BaseModel):
    """One AI-crawler / AI-ingestion exposure check (data-governance angle)."""
    id: str
    label: str
    status: Literal["exposed", "protected", "info"]
    detail: str = ""


class VendorRisk(BaseModel):
    """A detected third-party vendor/integration and its supply-chain risk."""
    name: str
    category: str                            # Payment / Cloud / CRM / CDN / ...
    detected_via: str                        # header / body / cookie / CSP
    risk: Severity = Severity.low
    notes: str = ""                          # misconfig / secret / compliance guidance
    cves: list[str] = Field(default_factory=list)


class ApiEndpoint(BaseModel):
    path: str
    url: str
    method: str = "GET"
    status_code: int = 0
    discovered_via: str = ""                 # robots.txt / probe / openapi
    kind: str = "rest"                       # rest / graphql / openapi-doc
    findings: list[Finding] = Field(default_factory=list)
    owasp_api: list[str] = Field(default_factory=list)  # API1..API10 ids


class ActiveProbe(BaseModel):
    """Result of one active (intrusive) safety test."""
    id: str
    technique: str                            # e.g. "Reflected XSS", "SQLi (error-based)"
    target: str                               # url/param exercised
    method: str = "GET"
    result: Literal["vulnerable", "not_vulnerable", "inconclusive", "skipped"]
    evidence: str = ""
    payload: str = ""                         # the benign marker payload used
    findings: list[Finding] = Field(default_factory=list)


class ScanRequest(BaseModel):
    url: str
    label: Optional[str] = None
    # "passive" (default, safe recon) or "active" (intrusive, requires authorization)
    mode: Literal["passive", "active"] = "passive"
    # explicit operator attestation that they are authorized to actively test the target.
    # active probes are refused unless this is true AND the host is an attached site.
    authorized: bool = False


class ScanResult(BaseModel):
    id: str
    url: str
    label: Optional[str] = None
    created_at: datetime
    status: Literal["queued", "scanning", "complete", "error"]
    mode: Literal["passive", "active"] = "passive"
    risk_score: int = 0                     # 0-100
    grade: str = "?"                        # A-F
    reachable: bool = True
    tls: dict = Field(default_factory=dict)
    findings: list[Finding] = Field(default_factory=list)
    causal: CausalGraph = CausalGraph()
    proofs: list[ProofObligation] = Field(default_factory=list)
    mitre: list[MitreTechnique] = Field(default_factory=list)
    owasp: list[OwaspItem] = Field(default_factory=list)
    cves: list[Cve] = Field(default_factory=list)
    apis: list[ApiEndpoint] = Field(default_factory=list)
    ai_exposure: list[AiCheck] = Field(default_factory=list)  # AI-crawler exposure checks
    vendors: list[VendorRisk] = Field(default_factory=list)   # third-party supply-chain risk
    active_probes: list[ActiveProbe] = Field(default_factory=list)
    active_note: str = ""                    # authorization / mode status message
    network: list[dict] = Field(default_factory=list)  # open ports (active+authorized only)
    alert_sent: bool = False                 # webhook fired for a confirmed critical
    alert_note: str = ""
    error: Optional[str] = None


class Site(BaseModel):
    """An 'attached' monitored website."""
    id: str
    url: str
    label: str
    attached_at: datetime
    last_scan_id: Optional[str] = None
    last_risk_score: int = 0
    last_grade: str = "?"


# --- Static code security analysis (SAST) modality ---------------------------
class CodeFinding(BaseModel):
    id: str
    rule: str
    title: str
    severity: Severity
    category: str                            # Secret / Injection / Crypto / IaC / Deps / ...
    cwe: str = ""                            # e.g. CWE-89
    owasp: str = ""                          # e.g. A03
    file: str
    line: int
    snippet: str
    remediation: str
    confidence: Literal["high", "medium", "low"] = "medium"
    exploit_impact: str = ""                  # what an attacker does with this (esp. secrets)


class CodeScanResult(BaseModel):
    id: str
    source: str                              # github url or uploaded filename
    created_at: datetime
    files_scanned: int = 0
    total_files: int = 0                     # before filtering
    languages: dict[str, int] = Field(default_factory=dict)  # extension -> file count
    risk_score: int = 0
    grade: str = "?"
    findings: list[CodeFinding] = Field(default_factory=list)
    summary: dict[str, int] = Field(default_factory=dict)     # severity -> count
    owasp: list[OwaspItem] = Field(default_factory=list)
    error: Optional[str] = None


# --- Host-log / Sigma pipeline (separate modality from URL scanning) ----------
class HostDetection(BaseModel):
    id: str
    rule: str                                # human name of the Sigma-style rule
    tool: str                                # mimikatz / pwdump / getmail / ...
    technique: str                           # ATT&CK id, e.g. T1003.001
    tactic: str
    severity: Severity
    evidence: str
    event_ref: str                           # which event matched
    source: Literal["sigma", "ioc-hash"]


class HostChainStep(BaseModel):
    id: str
    label: str
    reached: bool


class HostScanResult(BaseModel):
    id: str
    source: str
    created_at: datetime
    events_parsed: int
    detections: list[HostDetection] = Field(default_factory=list)
    chain: list[HostChainStep] = Field(default_factory=list)
    proof: Optional[ProofObligation] = None  # Z3: is domain-admin/impact reachable?
    mitre: list[MitreTechnique] = Field(default_factory=list)
