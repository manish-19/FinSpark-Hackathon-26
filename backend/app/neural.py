"""Pluggable neural / RL scoring layer (extension point).

The hackathon build ships a fast, deterministic heuristic that mimics the OUTPUT
contract of the planned models so the rest of the pipeline is production-shaped:

  * SpikingRiskScorer  -> would be a snnTorch SNN over the finding feature vector.
  * RedTeamPlanner     -> would be an RLlib policy proposing next attack actions.

Swap these classes for trained models without touching the API surface.
"""
from __future__ import annotations

from .models import Finding, SEVERITY_WEIGHT, Severity


class SpikingRiskScorer:
    """Heuristic stand-in for a snnTorch spiking risk model.

    Contract: features -> risk in [0, 100] and a letter grade.
    """

    backend = "heuristic-v1 (snnTorch-compatible)"

    def score(self, findings: list[Finding]) -> tuple[int, str]:
        raw = sum(SEVERITY_WEIGHT[f.severity] for f in findings)
        # squashing so many low findings can't dominate one critical
        crit = sum(1 for f in findings if f.severity == Severity.critical)
        risk = min(100, raw + crit * 8)
        grade = (
            "A" if risk < 10 else
            "B" if risk < 25 else
            "C" if risk < 45 else
            "D" if risk < 70 else "F"
        )
        return int(risk), grade


class RedTeamPlanner:
    """Heuristic stand-in for an RLlib red-team policy.

    Contract: given goals present, suggest the highest-leverage next actions.
    """

    backend = "greedy-heuristic (RLlib-compatible)"

    def next_actions(self, goal_labels: list[str]) -> list[str]:
        playbook = {
            "Session Hijacking": "Attempt token replay from an XSS/interception foothold.",
            "AiTM / TLS Downgrade": "Stage an on-path proxy and offer legacy cipher suites.",
            "Client-Side Code Execution (XSS)": "Probe reflected params for CSP bypass gadgets.",
            "UI Redress (Clickjacking)": "Craft an overlay frame targeting a state-changing action.",
            "Targeted Exploit Selection": "Map disclosed version to CVE feed and select an exploit.",
        }
        return [playbook[g] for g in goal_labels if g in playbook][:3]


scorer = SpikingRiskScorer()
planner = RedTeamPlanner()
