"""Optional plain-English gloss for Z3 proofs (LLM, OFF the correctness path).

The LLM never decides exploitability, never sees the target, never runs code.
Z3 has already produced the verdict; this module only asks a hosted, OpenAI-
compatible model to *narrate* that verdict in plain English for the report.

Activation is entirely env-driven and fails safe:
  * LLM_API_KEY   — required; if unset, this module is a no-op and the existing
                    templated `explanation` text is used unchanged.
  * LLM_BASE_URL  — default https://api.deepseek.com/v1 (DeepSeek's own endpoint).
                    Point at OpenRouter / Groq / any OpenAI-compatible host to swap.
  * LLM_MODEL     — default "deepseek-chat" (DeepSeek-V3). Override per provider,
                    e.g. "deepseek/deepseek-chat" (OpenRouter) or "llama-3.3-70b" (Groq).

Any error (no key, timeout, bad response) leaves the proofs exactly as Z3 made
them — the feature can never break or alter an assessment.
"""
from __future__ import annotations

import os

import httpx

from .models import ProofObligation

_API_KEY = os.getenv("LLM_API_KEY")
_BASE_URL = os.getenv("LLM_BASE_URL", "https://api.deepseek.com/v1").rstrip("/")
_MODEL = os.getenv("LLM_MODEL", "deepseek-chat")
_TIMEOUT = float(os.getenv("LLM_TIMEOUT", "20"))

SYSTEM = (
    "You are a security analyst writing for an enterprise audit report. You are "
    "given a FORMAL verdict already proven by the Z3 SMT solver — treat it as "
    "ground truth and never contradict it. In 2-3 sentences, plain English, no "
    "markdown, explain WHY the attack is (or is not) possible and, if a mitigation "
    "is given, why it eliminates the attack. Be concrete and non-alarmist."
)


def enabled() -> bool:
    return bool(_API_KEY)


def _prompt(p: ProofObligation) -> str:
    lines = [
        f"Attacker goal: {p.goal}",
        f"Z3 verdict: {p.verdict}",
        f"Solver facts (satisfying model): {p.model or 'none'}",
    ]
    if p.mitigating_assumption:
        lines.append(f"Proven mitigation (makes goal UNSAT): {p.mitigating_assumption}")
    lines.append(f"Machine explanation: {p.explanation}")
    return "\n".join(lines)


async def _ask(client: httpx.AsyncClient, p: ProofObligation) -> str | None:
    try:
        resp = await client.post(
            f"{_BASE_URL}/chat/completions",
            headers={"Authorization": f"Bearer {_API_KEY}"},
            json={
                "model": _MODEL,
                "messages": [
                    {"role": "system", "content": SYSTEM},
                    {"role": "user", "content": _prompt(p)},
                ],
                "temperature": 0.2,
                "max_tokens": 180,
            },
        )
        resp.raise_for_status()
        text = resp.json()["choices"][0]["message"]["content"].strip()
        return text or None
    except Exception:  # noqa: BLE001 - gloss is best-effort; never fail the scan
        return None


async def annotate(proofs: list[ProofObligation]) -> None:
    """Attach `ai_explanation` to each proof in place. No-op without an API key."""
    if not enabled() or not proofs:
        return
    async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
        for p in proofs:
            gloss = await _ask(client, p)
            if gloss:
                p.ai_explanation = gloss
