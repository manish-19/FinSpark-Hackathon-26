"""Fire a Slack/Discord webhook when Z3 CONFIRMS an exploitable critical.

Deliberately gated on the formal verdict, not on an LLM or a raw severity guess:
an alert only goes out when the Z3 layer has proven at least one attack goal
exploitable AND the assessment crosses the risk threshold. That keeps on-call
from being paged on false positives.

Env-driven and fails safe:
  * ALERT_WEBHOOK_URL — Slack or Discord incoming-webhook URL. Unset => no-op.
  * ALERT_MIN_RISK    — risk score (0-100) required to page. Default 70 (grade F/D).

Free by design: Slack/Discord incoming webhooks need no paid service, no SDK.
"""
from __future__ import annotations

import os

import httpx

from .models import ScanResult

_WEBHOOK = os.getenv("ALERT_WEBHOOK_URL")
_MIN_RISK = int(os.getenv("ALERT_MIN_RISK", "70"))
_TIMEOUT = float(os.getenv("ALERT_TIMEOUT", "10"))
_DASH = os.getenv("DASHBOARD_URL", "http://localhost:5173")


def _confirmed_criticals(scan: ScanResult) -> list[str]:
    """Attack goals Z3 proved exploitable."""
    return [p.goal for p in scan.proofs if p.verdict == "exploitable"]


def should_alert(scan: ScanResult) -> tuple[bool, str]:
    if not _WEBHOOK:
        return False, "no ALERT_WEBHOOK_URL configured"
    proven = _confirmed_criticals(scan)
    if not proven:
        return False, "no Z3-confirmed exploitable goals"
    if scan.risk_score < _MIN_RISK:
        return False, f"risk {scan.risk_score} below threshold {_MIN_RISK}"
    return True, f"{len(proven)} Z3-confirmed exploitable goal(s), risk {scan.risk_score}"


def _kind(url: str) -> str:
    if "discord.com/api/webhooks" in url or "discordapp.com/api/webhooks" in url:
        return "discord"
    return "slack"  # slack + most generic incoming-webhook receivers accept {text}


def _text(scan: ScanResult, proven: list[str]) -> str:
    active = sum(1 for p in scan.active_probes if p.result == "vulnerable")
    lines = [
        f":rotating_light: CausalRed — {len(proven)} PROVEN exploitable attack chain(s)",
        f"Target: {scan.url}",
        f"Grade: {scan.grade} (risk {scan.risk_score}/100) · mode: {scan.mode}",
        f"Z3-proven goals: {', '.join(proven)}",
    ]
    if active:
        lines.append(f"Active probes confirmed: {active}")
    lines.append(f"Report: {_DASH}/scan/{scan.id}")
    return "\n".join(lines)


async def maybe_alert(scan: ScanResult) -> None:
    """Send the webhook if warranted; record the outcome on the scan. Never raises."""
    ok, reason = should_alert(scan)
    scan.alert_note = reason
    if not ok:
        return
    proven = _confirmed_criticals(scan)
    body = _text(scan, proven)
    payload = {"content": body} if _kind(_WEBHOOK) == "discord" else {"text": body}
    try:
        async with httpx.AsyncClient(timeout=_TIMEOUT) as client:
            resp = await client.post(_WEBHOOK, json=payload)
            resp.raise_for_status()
        scan.alert_sent = True
        scan.alert_note = f"alert sent — {reason}"
    except Exception as exc:  # noqa: BLE001 - alerting must never break a scan
        scan.alert_note = f"alert failed ({exc.__class__.__name__}) — {reason}"
