"""Business-impact analysis — can an attacker reach a critical money flow?

Findings mean little to a bank as "missing header"; they mean everything as
"an attacker can reach fund transfer." This module passively locates
business-critical endpoints (transfer / payment / payout / wallet), the
authentication surface (login / register — enumeration vectors), and JWT/session
weaknesses, then emits findings that drive a dedicated causal goal
("Unauthorized Fund Movement") which Z3 proves reachable — with the counterfactual
mitigation that severs it.

Passive and bounded: GET a curated path list with a request budget. A money-flow
endpoint is only flagged 'open' when it answers 2xx *without credentials* — i.e.
an actual broken-access-control condition, not a guess.
"""
from __future__ import annotations

import asyncio
import base64
import json
import re
from urllib.parse import urljoin, urlparse

import httpx

from .models import Finding, Severity

USER_AGENT = "CausalRed-Scanner/0.1 (+authorized-assessment)"
CONCURRENCY = 6
TIMEOUT = 6.0

# business-critical money-movement endpoints
MONEY_PATHS = [
    "/transfer", "/api/transfer", "/fund-transfer", "/api/v1/transfer",
    "/payment", "/payments", "/api/payments", "/payout", "/payouts",
    "/withdraw", "/api/withdraw", "/wallet", "/api/wallet", "/beneficiary",
    "/api/v1/transactions", "/account/balance", "/api/account/balance",
    "/upi/pay", "/neft", "/imps",
]
LOGIN_PATHS = ["/login", "/signin", "/api/login", "/api/auth/login", "/register",
               "/signup", "/api/register", "/auth"]

_JWT = re.compile(r"eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{0,}")


def _jwt_alg(token: str) -> str | None:
    try:
        head = token.split(".", 1)[0]
        head += "=" * (-len(head) % 4)
        return json.loads(base64.urlsafe_b64decode(head)).get("alg")
    except Exception:  # noqa: BLE001
        return None


async def analyze(url: str) -> list[Finding]:
    parsed = urlparse(url if "://" in url else "https://" + url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    findings: list[Finding] = []
    sem = asyncio.Semaphore(CONCURRENCY)

    async with httpx.AsyncClient(
        follow_redirects=False, timeout=TIMEOUT,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json,*/*"},
        verify=False,  # noqa: S501 read-only recon
    ) as client:

        async def get(path):
            async with sem:
                try:
                    return path, await client.get(urljoin(root, path))
                except Exception:  # noqa: BLE001
                    return path, None

        results = await asyncio.gather(*(get(p) for p in MONEY_PATHS + LOGIN_PATHS))

    jwt_seen = False
    for path, resp in results:
        if resp is None:
            continue
        ctype = resp.headers.get("content-type", "")
        is_money = path in MONEY_PATHS

        # JWT / session weakness (from any response)
        if not jwt_seen:
            blob = " ".join(resp.headers.get_list("set-cookie")) + " " + resp.text[:2000]
            m = _JWT.search(blob)
            if m:
                jwt_seen = True
                alg = _jwt_alg(m.group(0))
                if alg and alg.lower() == "none":
                    findings.append(Finding(
                        id="jwt-alg-none", title="JWT 'none' algorithm accepted",
                        severity=Severity.critical, category="Broken Authentication",
                        evidence="A JWT with alg=none was observed — signatures are not enforced.",
                        remediation="Reject 'none'; pin a strong algorithm and verify signatures.",
                        mitre=["T1550"]))
                elif "set-cookie" in {k.lower() for k in resp.headers} and "httponly" not in blob.lower():
                    findings.append(Finding(
                        id="jwt-weak-cookie", title="Session/JWT token in non-HttpOnly cookie",
                        severity=Severity.high, category="Broken Authentication",
                        evidence="A bearer/JWT token is exposed to script (missing HttpOnly).",
                        remediation="Store session tokens in HttpOnly+Secure+SameSite cookies.",
                        mitre=["T1539"]))

        if is_money:
            if 200 <= resp.status_code < 300 and "json" in ctype:
                findings.append(Finding(
                    id=f"bizflow-money-open-{path.strip('/').replace('/', '-')}",
                    title=f"Money-movement endpoint reachable without auth: {path}",
                    severity=Severity.critical, category="Broken Access Control (Business)",
                    evidence=f"GET {path} returned {resp.status_code} {ctype} with no credentials.",
                    remediation="Enforce authentication + per-object authorization on all fund flows.",
                    mitre=["T1190", "T1657"]))
            elif resp.status_code in (401, 403, 405):
                findings.append(Finding(
                    id=f"bizflow-money-present-{path.strip('/').replace('/', '-')}",
                    title=f"Critical financial endpoint exposed: {path}",
                    severity=Severity.low, category="Attack Surface (Business)",
                    evidence=f"{path} exists (HTTP {resp.status_code}) — a high-value target.",
                    remediation="Ensure strong authN/Z and monitoring on fund-movement endpoints.",
                    mitre=["T1657"]))
        elif 200 <= resp.status_code < 400:
            findings.append(Finding(
                id="bizflow-login-surface", title="Authentication surface exposed (enumeration vector)",
                severity=Severity.low, category="Attack Surface (Business)",
                evidence=f"Login/registration endpoint present at {path}.",
                remediation="Use generic auth errors and rate-limit to prevent user enumeration.",
                mitre=["T1589", "T1078"]))

    # de-dup the login-surface finding (only need one)
    seen, out = set(), []
    for f in findings:
        if f.id in seen:
            continue
        seen.add(f.id)
        out.append(f)
    return out
