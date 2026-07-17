"""Active username / account enumeration — AUTHORIZED USE ONLY.

Confirms whether an application discloses which accounts exist, by sending a
KNOWN-INVALID username and a PLAUSIBLE username to the auth endpoints and looking
for a *differential* response across four independent signals (CWE-204,
MITRE T1589 — Gather Victim Identity Information):

  1. HTTP status code           (e.g. 200 vs 401)
  2. Response body length       (normalized delta)
  3. Message content            (login: "user not found" vs "invalid password";
                                 register: "email already exists";
                                 forgot: "reset link sent" vs "no account")
  4. Response timing            (bcrypt/argon runs only for real users -> slower)

Guardrails (same as the other intrusive probes):
  * Runs only under the active + authorized gate, against attached sites.
  * Non-destructive: /login and /forgot-password are non-mutating; /register is
    probed with an intentionally-invalid password so no account is created.
  * Bounded request budget + gentle concurrency; no brute force (a handful of
    probes per endpoint, never a wordlist).
"""
from __future__ import annotations

import asyncio
import secrets
import time
from urllib.parse import urljoin, urlparse

import httpx

from .models import ActiveProbe, Finding, Severity

USER_AGENT = "CausalRed-LoginEnum/0.1 (+authorized-assessment)"
MAX_REQUESTS = 30
PER_TIMEOUT = 8.0

ENDPOINTS = {
    "login": ["/login", "/api/login", "/api/auth/login", "/signin", "/users/login",
              "/api/v1/auth/login", "/session"],
    "forgot": ["/forgot-password", "/api/forgot-password", "/password/reset",
               "/api/password/forgot", "/account/recover", "/api/auth/forgot"],
    "register": ["/register", "/signup", "/api/register", "/api/auth/register"],
}

# message families
NEG = ["not found", "no account", "no user", "doesn't exist", "does not exist",
       "invalid username", "unknown user", "no such user", "not registered", "not recognized"]
PW_INVALID = ["invalid password", "incorrect password", "wrong password",
              "password is incorrect", "bad password"]
EXISTS = ["already exist", "already registered", "already taken", "already in use",
          "email exists", "is taken", "duplicate"]
RESET_SENT = ["reset link", "email sent", "check your email", "sent you", "instructions",
              "we have sent", "link has been sent"]


class _Budget:
    def __init__(self, n: int) -> None:
        self.n = n

    def take(self) -> bool:
        if self.n <= 0:
            return False
        self.n -= 1
        return True


async def _post(client, budget, url, user, kind) -> dict | None:
    """POST a credential probe; try JSON then form. Returns timing + response facts."""
    if not budget.take():
        return None
    pw = "a" if kind == "register" else "Wr0ng-Passw0rd!x9"   # register: invalid -> no account
    bodies = {"username": user, "email": user, "user": user, "login": user}
    if kind != "forgot":
        bodies["password"] = pw
    t0 = time.perf_counter()
    try:
        r = await client.post(url, json=bodies)
        if r.status_code in (400, 415):  # server wants form encoding
            if not budget.take():
                return None
            r = await client.post(url, data=bodies)
    except Exception:  # noqa: BLE001
        return None
    dt = time.perf_counter() - t0
    return {"status": r.status_code, "len": len(r.text),
            "text": r.text[:4000].lower(), "time": dt, "user": user}


def decide(kind: str, base: list[dict], cand: dict) -> tuple[str, str]:
    """Differential verdict from two baseline (invalid) probes + one candidate."""
    if len(base) < 2:
        return "inconclusive", "insufficient baselines"
    b0, b1 = base[0], base[1]
    if b0["status"] != b1["status"] or abs(b0["len"] - b1["len"]) > max(60, 0.1 * b0["len"]):
        return "inconclusive", "baseline responses are noisy/inconsistent"

    base_status, base_len = b0["status"], (b0["len"] + b1["len"]) / 2
    base_time = (b0["time"] + b1["time"]) / 2
    base_txt = b0["text"]
    ct = cand["text"]
    strong = med = 0
    why: list[str] = []

    if cand["status"] != base_status:
        strong += 1
        why.append(f"status {base_status}->{cand['status']}")
    if abs(cand["len"] - base_len) > max(40, 0.05 * base_len):
        med += 1
        why.append(f"body length {int(base_len)}->{cand['len']}")

    if kind == "login":
        if any(p in ct for p in PW_INVALID) and not any(p in base_txt for p in PW_INVALID):
            strong += 1
            why.append("valid user elicits a password error (not user-not-found)")
        if any(p in base_txt for p in NEG) and not any(p in ct for p in NEG):
            med += 1
            why.append("'user not found' shown only for the invalid username")
    elif kind == "register":
        if any(p in ct for p in EXISTS) and not any(p in base_txt for p in EXISTS):
            strong += 1
            why.append("'email already exists' discloses account existence")
    elif kind == "forgot":
        if any(p in ct for p in RESET_SENT) and any(p in base_txt for p in NEG):
            strong += 1
            why.append("'reset sent' vs 'no account' discloses existence")
        elif any(p in ct for p in RESET_SENT) and not any(p in base_txt for p in RESET_SENT):
            med += 1
            why.append("differential reset-response between users")

    if cand["time"] - base_time > 0.4 and cand["time"] > 0.3:
        med += 1
        why.append(f"timing +{int((cand['time'] - base_time) * 1000)}ms (hashing tell)")

    score = strong * 2 + med
    if score >= 2:
        return "vulnerable", " ; ".join(why)
    return "not_vulnerable", "no reliable differential across signals"


async def _enumerate(client, budget, root, kind, path, domain) -> ActiveProbe | None:
    url = urljoin(root, path)
    token = secrets.token_hex(4)
    invalid = [f"nouser_{token}@no-such-domain-{token}.invalid", f"zzq_{token}_{secrets.token_hex(3)}"]
    candidates = ["admin", "administrator", "test", f"admin@{domain}"]

    base = []
    for u in invalid:
        r = await _post(client, budget, url, u, kind)
        if r is None:
            return None
        base.append(r)

    best = None
    for u in candidates[:3]:
        c = await _post(client, budget, url, u, kind)
        if c is None:
            break
        verdict, why = decide(kind, base, c)
        if verdict == "vulnerable":
            best = (verdict, why, u)
            break
        if best is None:
            best = (verdict, why, u)
    if best is None:
        return None

    verdict, why, user = best
    p = ActiveProbe(
        id=f"userenum-{kind}-{token}", technique=f"Username Enumeration ({kind})",
        target=url, method="POST", result=verdict,
        evidence=(f"Differential response for '{user}' vs invalid users: {why}"
                  if verdict == "vulnerable" else why),
        payload=f"invalid vs '{user}'")
    if verdict == "vulnerable":
        p.findings.append(Finding(
            id=f"active-userenum-{kind}", title=f"Username enumeration on {kind} ({path})",
            severity=Severity.medium, category="Auth / Enumeration (Active)",
            evidence=f"{path} reveals whether an account exists — {why}.",
            remediation="Return identical responses/timing for valid and invalid accounts; "
                        "add generic messaging and rate limiting.",
            mitre=["T1589", "T1078"]))
    return p


async def run(base_url: str) -> tuple[list[ActiveProbe], list[Finding]]:
    parsed = urlparse(base_url if "://" in base_url else "https://" + base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    domain = parsed.hostname or "example.com"
    budget = _Budget(MAX_REQUESTS)
    probes: list[ActiveProbe] = []

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=PER_TIMEOUT,
        headers={"User-Agent": USER_AGENT}, verify=False,  # noqa: S501 read-only assessment
    ) as client:
        # find the first responding endpoint per category (avoid wasting the budget)
        async def exists(path: str) -> bool:
            if not budget.take():
                return False
            try:
                r = await client.get(urljoin(root, path))
                return r.status_code not in (404, 410)
            except Exception:  # noqa: BLE001
                return False

        for kind, paths in ENDPOINTS.items():
            for path in paths:
                if await exists(path):
                    pr = await _enumerate(client, budget, root, kind, path, domain)
                    if pr is not None:
                        probes.append(pr)
                    break  # one endpoint per category is enough

    findings = [f for p in probes for f in p.findings]
    order = {"vulnerable": 0, "inconclusive": 1, "not_vulnerable": 2, "skipped": 3}
    probes.sort(key=lambda p: order.get(p.result, 9))
    return probes, findings
