"""Causal attack-graph construction (the 'Causal Red' engine).

We model each attacker objective as a Structural Causal Model (SCM):

    observation(s)  --mechanism-->  latent condition(s)  --mechanism-->  goal

Instead of "header missing => bad", we encode *why* a set of observations
mechanistically enables an objective, attach a structural strength to each arrow,
and expose do()-interventions that sever the path (Pearl's do-calculus).

This is a transparent rule-based SCM. It exposes the exact interfaces a learned
GNN causal-discovery model (DoWhy + PyTorch-Geometric) would populate, so the
heuristic layer can be swapped for a trained one without changing the API.
"""
from __future__ import annotations

from dataclasses import dataclass

from .models import (
    CausalEdge,
    CausalGraph,
    CausalNode,
    Finding,
    Intervention,
    Severity,
    SEVERITY_WEIGHT,
)


@dataclass
class GoalRule:
    goal_id: str
    goal_label: str
    goal_detail: str
    # observation finding-id prefixes that feed this goal
    triggers: list[str]
    condition_id: str
    condition_label: str
    mechanism_obs_to_cond: str
    mechanism_cond_to_goal: str
    intervention: str


# The attacker-objective library. Each rule is one causal pathway.
GOAL_RULES: list[GoalRule] = [
    GoalRule(
        goal_id="goal-session-hijack",
        goal_label="Session Hijacking",
        goal_detail="Adversary rides an authenticated user session to impersonate them.",
        triggers=["cookie-", "no-https", "hdr-missing-content-security-policy"],
        condition_id="cond-token-exposed",
        condition_label="Session token is interceptable / stealable",
        mechanism_obs_to_cond="Cookies without HttpOnly/Secure are readable by script or "
                              "over cleartext, exposing the bearer token.",
        mechanism_cond_to_goal="A stolen bearer token is replayed as-is; the server cannot "
                               "distinguish it from the legitimate holder.",
        intervention="Set HttpOnly+Secure+SameSite on session cookies and enforce HTTPS.",
    ),
    GoalRule(
        goal_id="goal-mitm-downgrade",
        goal_label="AiTM / TLS Downgrade",
        goal_detail="Adversary-in-the-middle strips or downgrades transport encryption.",
        triggers=["no-https", "hdr-missing-strict-transport-security", "tls-legacy"],
        condition_id="cond-transport-weak",
        condition_label="Transport can be coerced to a weaker mode",
        mechanism_obs_to_cond="Without HSTS (or with legacy TLS enabled) a client can be "
                              "steered onto an unauthenticated/weak channel.",
        mechanism_cond_to_goal="On a weak channel the attacker reads and rewrites traffic in "
                               "transit, defeating confidentiality and integrity.",
        intervention="Enforce HSTS preload and disable TLS < 1.2 (prefer 1.3-only).",
    ),
    GoalRule(
        goal_id="goal-xss-execution",
        goal_label="Client-Side Code Execution (XSS)",
        goal_detail="Attacker executes script in a victim's authenticated browser context.",
        triggers=["hdr-missing-content-security-policy", "csp-unsafe-inline",
                  "hdr-missing-x-content-type-options"],
        condition_id="cond-script-injectable",
        condition_label="Untrusted script can run in page origin",
        mechanism_obs_to_cond="A missing/loose CSP removes the browser-enforced allowlist that "
                              "would otherwise block injected inline script.",
        mechanism_cond_to_goal="Injected script runs with the page's origin privileges: reads "
                               "the DOM, tokens, and acts as the user.",
        intervention="Ship a strict CSP (no unsafe-inline; nonce/hash based) + nosniff.",
    ),
    GoalRule(
        goal_id="goal-clickjacking",
        goal_label="UI Redress (Clickjacking)",
        goal_detail="Victim is tricked into actioning the site inside an invisible frame.",
        triggers=["hdr-missing-x-frame-options"],
        condition_id="cond-framable",
        condition_label="Page can be embedded by a hostile origin",
        mechanism_obs_to_cond="No X-Frame-Options / frame-ancestors lets any origin iframe "
                              "the page.",
        mechanism_cond_to_goal="Overlaying a transparent frame captures the victim's clicks "
                               "against sensitive controls.",
        intervention="Set X-Frame-Options: DENY or CSP frame-ancestors 'self'.",
    ),
    GoalRule(
        goal_id="goal-recon-targeting",
        goal_label="Targeted Exploit Selection",
        goal_detail="Attacker fingerprints the stack to pick a matching known exploit.",
        triggers=["disclosure-", "hdr-missing-referrer-policy",
                  "hdr-missing-permissions-policy"],
        condition_id="cond-stack-known",
        condition_label="Server stack & version are identifiable",
        mechanism_obs_to_cond="Version-bearing headers reveal exact software builds.",
        mechanism_cond_to_goal="Known build => known CVEs => a pre-built exploit is chosen "
                               "instead of blind probing.",
        intervention="Strip version/tech headers and tighten Referrer/Permissions policy.",
    ),
    GoalRule(
        goal_id="goal-fund-movement",
        goal_label="Unauthorized Fund Movement",
        goal_detail="An attacker reaches a business-critical money flow (transfer/payout).",
        # a reachable money endpoint, or an auth/session weakness on a site that exposes one,
        # or a proven code-exec that reaches the payment backend.
        triggers=["bizflow-money-open", "jwt-alg-none", "jwt-weak-cookie",
                  "bizflow-money-present", "active-noauth", "api-noauth", "cve-confirmed-",
                  "active-userenum", "active-bruteforce", "bizflow-login-surface"],
        condition_id="cond-money-reachable",
        condition_label="A fund-movement path is reachable by an unauthenticated/forged actor",
        mechanism_obs_to_cond="A money-movement endpoint answers without valid credentials, or a "
                              "forgeable session/JWT lets an attacker assume an authenticated user.",
        mechanism_cond_to_goal="With that access the attacker invokes transfer/payout APIs and "
                               "moves funds — direct financial theft.",
        intervention="Enforce authentication + per-object authorization and signed, verified "
                     "sessions on every fund-movement endpoint; add transaction anomaly monitoring.",
    ),
    GoalRule(
        goal_id="goal-ransomware",
        goal_label="Ransomware Deployment",
        goal_detail="Attacker gains code execution on the host and encrypts data for extortion.",
        # a proven code-exec foothold (active SQLi/LFI) or a ransomware-linked
        # actively-exploited CVE is what turns web access into host impact.
        triggers=["ransomware-cve-", "active-sqli", "active-lfi", "active-file-"],
        condition_id="cond-code-exec",
        condition_label="Attacker can execute code on the host",
        mechanism_obs_to_cond="An exploited RCE-class weakness (SQLi/LFI/known-exploited CVE) "
                              "yields command execution on the server.",
        mechanism_cond_to_goal="With code execution the attacker stages an encryptor, deletes "
                               "shadow copies, and detonates ransomware across reachable data.",
        intervention="Patch the exploited CVE / close the RCE vector; enforce least-privilege, "
                     "network segmentation, and offline immutable backups.",
    ),
    GoalRule(
        goal_id="goal-malware-driveby",
        goal_label="Drive-by Malware Delivery",
        goal_detail="Injected/hosted content pushes malware to visitors' browsers.",
        triggers=["hdr-missing-content-security-policy", "csp-unsafe-inline",
                  "hdr-missing-x-content-type-options", "active-xss-"],
        condition_id="cond-content-injectable",
        condition_label="Untrusted active content can run in the page",
        mechanism_obs_to_cond="A missing/loose CSP + no nosniff lets injected scripts or "
                              "mistyped content execute in the origin.",
        mechanism_cond_to_goal="That foothold silently redirects or drops a malware/spyware "
                               "payload into every visitor's session.",
        intervention="Ship a strict CSP (no unsafe-inline), set nosniff, and integrity-check "
                     "third-party scripts (SRI).",
    ),
]


def _worst(findings: list[Finding]) -> Severity:
    order = [Severity.critical, Severity.high, Severity.medium, Severity.low, Severity.info]
    present = {f.severity for f in findings}
    for s in order:
        if s in present:
            return s
    return Severity.info


def _prob(findings: list[Finding]) -> float:
    """Structural strength P(goal | observations): more/worse obs => stronger."""
    w = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
    return round(min(0.98, 0.35 + w / 120), 2)


def build_graph(findings: list[Finding]) -> CausalGraph:
    by_id = {f.id: f for f in findings}
    nodes: dict[str, CausalNode] = {}
    edges: list[CausalEdge] = []
    interventions: list[Intervention] = []

    for f in findings:
        nodes[f.id] = CausalNode(
            id=f.id, label=f.title, kind="observation",
            severity=f.severity, detail=f.evidence,
        )

    for rule in GOAL_RULES:
        matched = [
            f for f in findings
            if any(f.id == t or f.id.startswith(t) for t in rule.triggers)
        ]
        if not matched:
            continue

        p = _prob(matched)
        cond = CausalNode(
            id=rule.condition_id, label=rule.condition_label,
            kind="condition", severity=_worst(matched),
            detail=rule.mechanism_obs_to_cond,
        )
        goal = CausalNode(
            id=rule.goal_id, label=rule.goal_label, kind="goal",
            severity=_worst(matched), detail=rule.goal_detail,
        )
        nodes[cond.id] = cond
        nodes[goal.id] = goal

        for f in matched:
            edges.append(CausalEdge(
                source=f.id, target=cond.id,
                mechanism=rule.mechanism_obs_to_cond,
                probability=round(min(0.95, 0.4 + SEVERITY_WEIGHT[f.severity] / 60), 2),
            ))
        edges.append(CausalEdge(
            source=cond.id, target=goal.id,
            mechanism=rule.mechanism_cond_to_goal, probability=p,
        ))

        interventions.append(Intervention(
            target_goal=rule.goal_id,
            action=rule.intervention,
            breaks_edges=[(cond.id, rule.goal_id)],
            # do(intervention) severs cond->goal, collapsing reachability
            residual_risk=round(p * 0.05, 3),
        ))

    return CausalGraph(
        nodes=list(nodes.values()), edges=edges, interventions=interventions,
    )
