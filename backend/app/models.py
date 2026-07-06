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
    active_probes: list[ActiveProbe] = Field(default_factory=list)
    active_note: str = ""                    # authorization / mode status message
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
