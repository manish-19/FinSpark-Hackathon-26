"""Brute-force PROTECTION assessment — AUTHORIZED USE ONLY.

This does NOT crack credentials and is not a brute-force attack. It verifies
whether a login endpoint has the controls that stop brute force / credential
stuffing (CWE-307, MITRE T1110), by sending a small, capped number of
deliberately-wrong logins to a NON-EXISTENT account and checking for protections:

  * rate limiting        (429 / 503, Retry-After, RateLimit-*/X-RateLimit-* headers)
  * lockout / throttling ("too many attempts", "temporarily locked", "try later")
  * CAPTCHA challenge     (appears after N attempts)
  * response backoff      (later attempts get progressively slower)
  * status escalation     (normal auth-fail turns into a blocking status)

Safety guardrails:
  * Authorized + attached-site gate (same as all intrusive probes).
  * Non-destructive: a random NON-EXISTENT username is used, so no real account
    is locked or compromised; wrong passwords only; nothing is ever cracked.
  * Bounded: MAX_ATTEMPTS total (default 8) — cannot be a DoS; no wordlist.

Validation is multi-signal and conservative: "no protection" is only concluded
after enough clean attempts were actually observed, to avoid false positives.
"""
from __future__ import annotations

import secrets
import time
from urllib.parse import urljoin, urlparse

import httpx

from .models import ActiveProbe, Finding, Severity

USER_AGENT = "CausalRed-BFProtect/0.1 (+authorized-assessment)"
MAX_ATTEMPTS = 8          # hard cap — enough to reveal protection, far below abuse
MIN_CLEAN = 6             # need this many un-throttled attempts to conclude "unprotected"
PER_TIMEOUT = 8.0

LOGIN_PATHS = ["/login", "/api/login", "/api/auth/login", "/signin", "/users/login",
               "/api/v1/auth/login", "/session"]
WRONG_PWS = ["wrong-Pass-1!", "Password123!", "Qwerty!2024", "Letmein!99",
             "Admin!2023", "Spring!2024", "Winter!2023", "Hunter2!x"]

RATE_HEADERS = ("retry-after", "ratelimit-limit", "ratelimit-remaining",
                "x-ratelimit-limit", "x-ratelimit-remaining", "x-rate-limit")
BLOCK_STATUS = {429, 503, 423}
BLOCK_WORDS = ["too many", "rate limit", "try again later", "temporarily locked",
               "account locked", "locked out", "slow down", "blocked", "captcha",
               "verify you are human", "suspicious activity", "please wait"]


def assess(attempts: list[dict]) -> tuple[str, str]:
    """Pure verdict function over the observed attempts (testable)."""
    if not attempts:
        return "skipped", "no attempts made"
    for a in attempts:
        if a["status"] in BLOCK_STATUS:
            return "protected", f"rate-limited (HTTP {a['status']}) after {a['n']} attempts"
        if a["rate_header"]:
            return "protected", "rate-limit headers present (Retry-After / RateLimit-*)"
        if any(w in a["text"] for w in BLOCK_WORDS):
            return "protected", f"throttle/lockout/CAPTCHA message after {a['n']} attempts"

    # status escalation: a later attempt returns a different (blocking) status
    first_status = attempts[0]["status"]
    if any(a["status"] != first_status for a in attempts[3:]):
        return "protected", "auth-failure status changed on later attempts (throttling)"

    # response backoff: last third much slower than first third
    if len(attempts) >= 6:
        head = sum(a["time"] for a in attempts[:2]) / 2
        tail = sum(a["time"] for a in attempts[-2:]) / 2
        if tail > max(0.6, head * 2.2):
            return "protected", f"response backoff detected ({int(head*1000)}ms → {int(tail*1000)}ms)"

    if len(attempts) >= MIN_CLEAN:
        return "vulnerable", (f"{len(attempts)} rapid failed logins accepted with no rate limit, "
                              "lockout, backoff or CAPTCHA")
    return "inconclusive", f"only {len(attempts)} attempts observed (endpoint unstable)"


async def run(base_url: str) -> tuple[list[ActiveProbe], list[Finding]]:
    parsed = urlparse(base_url if "://" in base_url else "https://" + base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    probes: list[ActiveProbe] = []

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=PER_TIMEOUT,
        headers={"User-Agent": USER_AGENT}, verify=False,  # noqa: S501 read-only assessment
    ) as client:
        # locate a login endpoint (bounded)
        target = None
        for path in LOGIN_PATHS:
            try:
                r = await client.get(urljoin(root, path))
                if r.status_code not in (404, 410):
                    target = urljoin(root, path)
                    break
            except Exception:  # noqa: BLE001
                continue
        if target is None:
            return [], []

        # non-existent username so no real account can be locked
        user = f"nouser_{secrets.token_hex(4)}@no-such-domain-{secrets.token_hex(3)}.invalid"
        attempts: list[dict] = []
        for i in range(MAX_ATTEMPTS):
            body = {"username": user, "email": user, "user": user, "password": WRONG_PWS[i]}
            t0 = time.perf_counter()
            try:
                resp = await client.post(target, json=body)
                if resp.status_code in (400, 415):
                    resp = await client.post(target, data=body)
            except Exception:  # noqa: BLE001
                break
            dt = time.perf_counter() - t0
            hdr = {k.lower() for k in resp.headers}
            attempts.append({
                "n": i + 1, "status": resp.status_code, "len": len(resp.text),
                "text": resp.text[:3000].lower(), "time": dt,
                "rate_header": any(h in hdr for h in RATE_HEADERS),
            })
            # stop early the moment a protection is observed (don't keep hammering)
            if (resp.status_code in BLOCK_STATUS
                    or any(h in hdr for h in RATE_HEADERS)
                    or any(w in resp.text[:3000].lower() for w in BLOCK_WORDS)):
                break

        verdict, evidence = assess(attempts)
        p = ActiveProbe(
            id=f"bruteforce-{secrets.token_hex(3)}",
            technique="Brute-Force Protection Test", target=target, method="POST",
            result=verdict, evidence=evidence, payload=f"{len(attempts)} failed logins (non-existent user)")
        if verdict == "vulnerable":
            p.findings.append(Finding(
                id="active-bruteforce", title="Login lacks brute-force protection",
                severity=Severity.high, category="Auth / Brute Force (Active)",
                evidence=f"{target}: {evidence}.",
                remediation="Add rate limiting, progressive delays/lockout, and CAPTCHA after "
                            "repeated failures; alert on credential-stuffing patterns.",
                mitre=["T1110"]))
        probes.append(p)

    findings = [f for p in probes for f in p.findings]
    return probes, findings
