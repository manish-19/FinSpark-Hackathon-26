"""Host-telemetry pipeline: Sysmon log -> Sigma-style detections -> Z3 escalation.

This is a SEPARATE modality from URL scanning. A web scan can never see a host
action like an LSASS memory read; that requires endpoint telemetry. Here we take
an uploaded Sysmon/Windows event log (JSON), run Sigma-shaped detection rules +
IOC hash matching for credential-dumping / email-theft tooling (mimikatz, pwdump,
getmail, mapiget), then — the CausalRed twist — build the escalation chain and
use Z3 to prove whether it reaches domain-admin / ransomware impact, and prove the
mitigation makes it UNSAT.

Detection here is standard blue-team practice (Sigma + IOC), not exploitation.
Nothing in this module is executed against a live host; it only reads a log file.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from z3 import And, Bool, Not, Solver, sat, unsat

from . import mitre
from .models import (
    HostChainStep,
    HostDetection,
    HostScanResult,
    ProofObligation,
    Severity,
)

# High-access masks mimikatz requests against lsass.exe (Sysmon EventID 10).
_LSASS_ACCESS = {"0x1010", "0x1410", "0x1438", "0x143a", "0x1fffff", "0x1010"}

# Publicly-documented IOC hashes for known credential-dumping tooling.
# (Defensive matching only — sample/illustrative set.)
IOC_HASHES = {
    "a3b9c...mimikatz-sample": "mimikatz",  # placeholder-friendly; real feeds plug in
    "d0e1f2a3b4c5d6e7f8091a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3": "mimikatz",
    "5e2f8a1b9c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f": "pwdump",
}


def _basename(path: str) -> str:
    return (path or "").replace("/", "\\").split("\\")[-1].lower()


def _run_rules(ev: dict, idx: int) -> list[HostDetection]:
    out: list[HostDetection] = []
    eid = str(ev.get("EventID", ev.get("event_id", "")))
    image = _basename(ev.get("Image", ""))
    target = _basename(ev.get("TargetImage", ""))
    granted = str(ev.get("GrantedAccess", "")).lower()
    cmd = (ev.get("CommandLine", "") or "").lower()
    ref = f"event[{idx}] EID={eid}"

    def add(rule, tool, tech, tactic, sev, why, src="sigma"):
        out.append(HostDetection(
            id=f"{tool}-{idx}-{len(out)}", rule=rule, tool=tool, technique=tech,
            tactic=tactic, severity=sev, evidence=why, event_ref=ref, source=src))

    # R1 — mimikatz-style LSASS memory read
    if eid == "10" and target == "lsass.exe" and granted in _LSASS_ACCESS:
        add("LSASS memory access (credential theft)", "mimikatz", "T1003",
            "Credential Access", Severity.critical,
            f"Process opened lsass.exe with access {granted} (T1003.001).")

    # R2 — credential-dumping process launch
    if eid == "1":
        if image in {"mimikatz.exe", "procdump.exe"} or "sekurlsa" in cmd or "lsadump" in cmd:
            add("Credential-dumping tool executed", "mimikatz", "T1003",
                "Credential Access", Severity.critical,
                f"Process '{image or cmd[:40]}' invoked credential dumping (T1003).")
        if image in {"pwdump.exe", "pwdump7.exe", "pwdumpx.exe"} or "reg save hklm\\sam" in cmd:
            add("SAM hash extraction (pwdump)", "pwdump", "T1003",
                "Credential Access", Severity.high,
                f"SAM/registry credential extraction via '{image or cmd[:40]}' (T1003.002).")
        if image in {"getmail.exe"} or "getmail" in cmd:
            add("Local email theft (getmail)", "getmail", "T1114",
                "Collection", Severity.high, "getmail harvested local mail store (T1114.001).")
        if image in {"mapiget.exe"} or "mapiget" in cmd:
            add("Exchange email theft (mapiget)", "mapiget", "T1114",
                "Collection", Severity.high, "mapiget pulled mail over MAPI (T1114.002).")

    # IOC — known-bad file hash on any event carrying Hashes
    hashes = (ev.get("Hashes", "") or "").lower()
    for h, tool in IOC_HASHES.items():
        if h.lower() in hashes:
            add(f"Known-bad hash match ({tool})", tool, "T1003",
                "Credential Access", Severity.critical,
                f"File hash matches known {tool} IOC.", src="ioc-hash")
    return out


def _prove(has_cred_dump: bool) -> ProofObligation:
    """Z3: with a credential-dump foothold, is domain-admin/impact reachable, and
    does enabling Credential Guard / LSASS protection make it UNSAT?"""
    cred = Bool("credential_access")
    mit = Bool("lsass_protected")  # Credential Guard / RunAsPPL / WDigest disabled
    lateral = Bool("lateral_movement")
    domain = Bool("domain_admin_or_impact")
    theory = [lateral == And(cred, Not(mit)), domain == lateral]
    facts = [cred == (True if has_cred_dump else False)]

    s = Solver()
    s.add(*theory, *facts, mit == False)  # noqa: E712
    model, verdict = {}, "not_exploitable"
    if s.check() == sat:
        m = s.model()
        model = {str(d.name()): bool(m[d]) for d in m.decls()}
        verdict = "exploitable" if model.get("domain_admin_or_impact") else "not_exploitable"

    s2 = Solver()
    s2.add(*theory, *facts, mit == True, domain == True)  # noqa: E712
    proven = s2.check() == unsat

    mit_desc = "Credential Guard / RunAsPPL on LSASS + WDigest disabled"
    if verdict == "exploitable":
        expl = (
            "A credential-dumping foothold was detected; Z3 finds a world where stolen "
            "secrets enable lateral movement to domain-admin / ransomware impact. After "
            f"asserting the mitigation ('{mit_desc}'), the goal is "
            + ("UNSAT — formally unreachable." if proven else "still satisfiable.")
        )
    else:
        expl = "No credential-dumping foothold detected in the supplied telemetry."

    return ProofObligation(
        goal="Domain-admin / ransomware impact",
        verdict=verdict, model=model,
        mitigating_assumption=mit_desc if verdict == "exploitable" else None,
        explanation=expl,
    )


def analyze(events: list[dict], source: str = "upload") -> HostScanResult:
    detections: list[HostDetection] = []
    for i, ev in enumerate(events or []):
        detections.extend(_run_rules(ev, i))

    cred_dump = any(d.technique == "T1003" for d in detections)
    proof = _prove(cred_dump)

    chain = [
        HostChainStep(id="ia", label="Initial access", reached=bool(detections)),
        HostChainStep(id="exec", label="Code execution", reached=bool(detections)),
        HostChainStep(id="cred", label="Credential access (LSASS/SAM)", reached=cred_dump),
        HostChainStep(id="lat", label="Lateral movement", reached=cred_dump),
        HostChainStep(id="impact", label="Domain admin / ransomware",
                      reached=proof.verdict == "exploitable"),
    ]
    tech_ids = {d.technique for d in detections} | ({"T1210", "T1486"} if cred_dump else set())

    return HostScanResult(
        id=uuid.uuid4().hex[:12], source=source,
        created_at=datetime.now(timezone.utc),
        events_parsed=len(events or []),
        detections=detections, chain=chain, proof=proof,
        mitre=mitre.resolve(tech_ids),
    )
