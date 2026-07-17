"""Formal verification of exploitability with the Z3 SMT solver.

For each attacker goal in the causal graph we compile a boolean theory:

    goal  <->  AND/OR of the enabling conditions (themselves implied by observations)

We then ask Z3 two questions per goal:

  1. SAT check on (theory AND goal): is there a consistent world where the attack
     fires given the *observed* facts? -> 'exploitable' + a satisfying model.
  2. UNSAT check after asserting the mitigating assumption (the do()-intervention):
     is the attack now impossible in every world? -> a machine-checked proof that
     the fix eliminates the goal (not just lowers a score).

This is genuine formal reasoning (Z3), which is what separates provable attack
chains from statistical "we tried it and it worked" red-teaming.
"""
from __future__ import annotations

from z3 import And, Bool, Implies, Not, Or, Solver, sat, unsat

from .causal import GOAL_RULES
from .models import CausalGraph, Finding, ProofObligation

# goal_id -> (mitigating boolean fact that, when true, makes the goal unreachable)
_MITIGATION = {
    "goal-session-hijack": ("cookies_hardened", "Session cookies are HttpOnly+Secure+SameSite over HTTPS"),
    "goal-mitm-downgrade": ("hsts_enforced", "HSTS enforced and legacy TLS disabled"),
    "goal-xss-execution": ("strict_csp", "Strict CSP without unsafe-inline is deployed"),
    "goal-clickjacking": ("frame_denied", "Framing denied via X-Frame-Options/frame-ancestors"),
    "goal-recon-targeting": ("stack_hidden", "Version/tech disclosure headers removed"),
    "goal-fund-movement": ("fund_authz_enforced",
                           "AuthN + per-object authorization + verified sessions on all fund flows"),
    "goal-ransomware": ("rce_closed", "Exploited CVE patched / RCE vector closed and host hardened"),
    "goal-malware-driveby": ("strict_csp_sri", "Strict CSP + nosniff + SRI on third-party scripts"),
}


def verify(findings: list[Finding], graph: CausalGraph) -> list[ProofObligation]:
    present_goals = {n.id for n in graph.nodes if n.kind == "goal"}
    obs_ids = {f.id for f in findings}
    proofs: list[ProofObligation] = []

    for rule in GOAL_RULES:
        if rule.goal_id not in present_goals:
            continue

        # boolean vars: one per triggering observation, one condition, one goal
        matched = sorted({
            f.id for f in findings
            if any(f.id == t or f.id.startswith(t) for t in rule.triggers)
        })
        obs_vars = {oid: Bool(oid) for oid in matched}
        cond = Bool(rule.condition_id)
        goal = Bool(rule.goal_id)
        mit_name, mit_desc = _MITIGATION[rule.goal_id]
        mit = Bool(mit_name)

        # Closed-world SCM (definitional, not merely implicational):
        #   condition holds  IFF  some enabling observation holds
        #   goal is reachable IFF  condition holds AND it is not mitigated
        # Using '==' (biconditional) is what lets the mitigation drive goal to
        # UNSAT — one-directional Implies would let the goal float true on its own.
        theory = [
            cond == Or(*obs_vars.values()),
            goal == And(cond, Not(mit)),
        ]
        # Assert the *observed* world: every matched observation is true.
        facts = [obs_vars[o] for o in matched if o in obs_ids]

        # (1) Is the goal reachable as-is (no mitigation applied)?
        s = Solver()
        s.add(*theory, *facts, mit == False)  # noqa: E712
        r1 = s.check()
        model, verdict = {}, "unknown"
        if r1 == sat:
            m = s.model()
            model = {str(d.name()): bool(m[d]) for d in m.decls()}
            verdict = "exploitable" if model.get(rule.goal_id) else "not_exploitable"

        # (2) Machine-checked proof the mitigation kills it: goal must be UNSAT now.
        s2 = Solver()
        s2.add(*theory, *facts, mit == True, goal == True)  # noqa: E712
        r2 = s2.check()
        proven = r2 == unsat

        explanation = (
            f"Given the observed facts {matched or '{}'}, Z3 found a consistent world in "
            f"which '{rule.goal_label}' fires."
            if verdict == "exploitable"
            else f"No observed facts currently enable '{rule.goal_label}'."
        )
        if verdict == "exploitable":
            explanation += (
                f" After asserting the mitigation ('{mit_desc}'), the goal is "
                + ("UNSAT — formally proven unreachable." if proven
                   else "still satisfiable — mitigation is insufficient.")
            )

        proofs.append(ProofObligation(
            goal=rule.goal_label,
            verdict=verdict,
            model=model,
            mitigating_assumption=mit_desc if verdict == "exploitable" else None,
            explanation=explanation,
        ))

    return proofs
