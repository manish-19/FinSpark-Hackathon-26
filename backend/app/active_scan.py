"""Active (intrusive) assessment — AUTHORIZED USE ONLY.

Unlike ``scanner.py`` (passive recon), this module sends crafted requests to
actively confirm vulnerabilities. It is modelled on what OWASP ZAP / Nuclei /
Nikto do during an authorized penetration test, with three hard guardrails:

  1. Authorization gate — the pipeline only invokes this when the caller passed
     ``authorized=true`` AND the target is an *attached* site (asserted ownership).
  2. Non-destructive detection — every probe uses a benign canary/marker payload
     or read-only request and detects via reflection / error-signature / header
     differential. There are deliberately NO destructive payloads (no DROP/DELETE),
     NO denial-of-service / flooding, and NO detection-evasion.
  3. Bounded budget — a global request cap + concurrency limit so a scan can never
     turn into a hammering / resource-exhaustion event against the target.

Findings are confirmations of exploitability, which feed the same causal + Z3
pipeline as passive findings.
"""
from __future__ import annotations

import asyncio
import re
import secrets
from html import escape
from urllib.parse import parse_qs, urljoin, urlparse, urlencode, urlunparse

import httpx

from .models import ActiveProbe, Finding, Severity

USER_AGENT = "CausalRed-ActiveScanner/0.1 (+authorized-pentest)"

# --- safety budget -----------------------------------------------------------
MAX_REQUESTS = 60          # hard cap on total requests for one active scan
CONCURRENCY = 5            # simultaneous in-flight requests
PER_REQUEST_TIMEOUT = 8.0

# --- detection signatures ----------------------------------------------------
SQL_ERRORS = [
    "you have an error in your sql syntax", "warning: mysql", "mysql_fetch",
    "unclosed quotation mark", "quoted string not properly terminated",
    "pg::syntaxerror", "postgresql", "sqlite3::", "sqlite_error",
    "ora-00933", "ora-01756", "odbc sql server driver", "syntax error at or near",
]
PASSWD_SIG = re.compile(r"root:.*?:0:0:")
SENSITIVE_FILES = [
    (".git/config", "[core]"),
    (".env", "="),
    ("config.php.bak", "<?php"),
    ("wp-config.php.bak", "DB_PASSWORD"),
    (".htpasswd", ":$"),
    ("backup.sql", "INSERT INTO"),
]


class _Budget:
    """Shared request counter + concurrency limiter across all probes."""

    def __init__(self, limit: int) -> None:
        self.remaining = limit
        self.sem = asyncio.Semaphore(CONCURRENCY)
        self._lock = asyncio.Lock()

    async def take(self) -> bool:
        async with self._lock:
            if self.remaining <= 0:
                return False
            self.remaining -= 1
            return True


async def _get(client, budget, method, url, **kw):
    if not await budget.take():
        return None
    async with budget.sem:
        try:
            return await client.request(method, url, timeout=PER_REQUEST_TIMEOUT, **kw)
        except Exception:  # noqa: BLE001
            return None


# --- injection-point discovery ----------------------------------------------
_LINK_RE = re.compile(r'href=["\']([^"\']*\?[^"\']+)["\']', re.I)
_FORM_RE = re.compile(r"<form[^>]*>.*?</form>", re.I | re.S)
_ACTION_RE = re.compile(r'action=["\']([^"\']*)["\']', re.I)
_METHOD_RE = re.compile(r'method=["\']([^"\']*)["\']', re.I)
_INPUT_RE = re.compile(r'name=["\']([^"\']+)["\']', re.I)


def _points_from_html(base_url: str, html: str) -> list[dict]:
    points: list[dict] = []
    # 1. links carrying query parameters
    for href in list(set(_LINK_RE.findall(html)))[:8]:
        full = urljoin(base_url, href)
        q = parse_qs(urlparse(full).query)
        for param in q:
            points.append({"url": full, "param": param, "method": "GET"})
    # 2. forms
    for form in _FORM_RE.findall(html)[:5]:
        action = _ACTION_RE.search(form)
        method = (_METHOD_RE.search(form) or [None, "get"])
        method = (method.group(1) if hasattr(method, "group") else "get").upper()
        action_url = urljoin(base_url, action.group(1)) if action else base_url
        for name in list(set(_INPUT_RE.findall(form)))[:4]:
            points.append({"url": action_url, "param": name, "method": method})
    # de-dup
    seen, out = set(), []
    for p in points:
        key = (p["url"], p["param"], p["method"])
        if key not in seen:
            seen.add(key)
            out.append(p)
    return out[:12]


def _inject(url: str, param: str, value: str) -> str:
    parts = urlparse(url)
    q = parse_qs(parts.query)
    q[param] = [value]
    return urlunparse(parts._replace(query=urlencode(q, doseq=True)))


# --- individual probes -------------------------------------------------------
async def _probe_xss(client, budget, pt) -> ActiveProbe:
    token = secrets.token_hex(4)
    canary = f'"\'><cxr{token}>'          # benign, non-executable marker tag
    tgt = _inject(pt["url"], pt["param"], canary)
    resp = await _get(client, budget, "GET", tgt)
    p = ActiveProbe(id=f"xss-{pt['param']}-{token}", technique="Reflected XSS",
                    target=f"{pt['param']} @ {pt['url']}", method="GET",
                    result="inconclusive", payload=canary)
    if resp is None:
        p.result = "skipped"
        return p
    if f"<cxr{token}>" in resp.text:       # reflected unencoded => breaks out of context
        p.result = "vulnerable"
        p.evidence = f"Marker reflected unencoded in response to param '{pt['param']}'."
        p.findings.append(Finding(
            id=f"active-xss-{pt['param']}", title=f"Reflected XSS in '{pt['param']}'",
            severity=Severity.high, category="Injection (Active)",
            evidence=p.evidence, remediation="Context-encode output; deploy a strict CSP.",
            mitre=["T1059"]))
    elif escape(canary) in resp.text or canary in resp.text:
        p.result = "not_vulnerable"
        p.evidence = "Marker reflected but HTML-encoded (properly neutralised)."
    else:
        p.result = "not_vulnerable"
    return p


async def _probe_sqli(client, budget, pt) -> ActiveProbe:
    token = secrets.token_hex(3)
    payload = "'\"`)"                       # syntax-breaker; error-based detection only
    tgt = _inject(pt["url"], pt["param"], payload)
    resp = await _get(client, budget, "GET", tgt)
    p = ActiveProbe(id=f"sqli-{pt['param']}-{token}", technique="SQLi (error-based)",
                    target=f"{pt['param']} @ {pt['url']}", method="GET",
                    result="inconclusive", payload=payload)
    if resp is None:
        p.result = "skipped"
        return p
    low = resp.text.lower()
    hit = next((s for s in SQL_ERRORS if s in low), None)
    if hit:
        p.result = "vulnerable"
        p.evidence = f"Database error signature '{hit}' surfaced after quote injection."
        p.findings.append(Finding(
            id=f"active-sqli-{pt['param']}", title=f"SQL injection in '{pt['param']}'",
            severity=Severity.critical, category="Injection (Active)",
            evidence=p.evidence,
            remediation="Use parameterised queries / prepared statements; never concatenate input.",
            mitre=["T1190"]))
    else:
        p.result = "not_vulnerable"
    return p


async def _probe_traversal(client, budget, pt) -> ActiveProbe:
    payload = "../../../../../../etc/passwd"    # read-only proof, no writes
    tgt = _inject(pt["url"], pt["param"], payload)
    resp = await _get(client, budget, "GET", tgt)
    p = ActiveProbe(id=f"lfi-{pt['param']}", technique="Path Traversal (read-only)",
                    target=f"{pt['param']} @ {pt['url']}", method="GET",
                    result="inconclusive", payload=payload)
    if resp is None:
        p.result = "skipped"
        return p
    if PASSWD_SIG.search(resp.text):
        p.result = "vulnerable"
        p.evidence = "Response contained /etc/passwd contents (root:...:0:0)."
        p.findings.append(Finding(
            id=f"active-lfi-{pt['param']}", title=f"Path traversal / LFI in '{pt['param']}'",
            severity=Severity.critical, category="Broken Access Control (Active)",
            evidence=p.evidence,
            remediation="Canonicalise & allow-list file paths; never pass user input to the FS.",
            mitre=["T1190"]))
    else:
        p.result = "not_vulnerable"
    return p


async def _probe_open_redirect(client, budget, pt) -> ActiveProbe:
    marker = "https://cxr-redirect-probe.example"
    tgt = _inject(pt["url"], pt["param"], marker)
    resp = await _get(client, budget, "GET", tgt, follow_redirects=False)
    p = ActiveProbe(id=f"redir-{pt['param']}", technique="Open Redirect",
                    target=f"{pt['param']} @ {pt['url']}", method="GET",
                    result="inconclusive", payload=marker)
    if resp is None:
        p.result = "skipped"
        return p
    loc = resp.headers.get("location", "")
    if resp.status_code in (301, 302, 303, 307, 308) and "cxr-redirect-probe.example" in loc:
        p.result = "vulnerable"
        p.evidence = f"Location redirected to attacker-controlled host: {loc}"
        p.findings.append(Finding(
            id=f"active-redir-{pt['param']}", title=f"Open redirect via '{pt['param']}'",
            severity=Severity.medium, category="Broken Access Control (Active)",
            evidence=p.evidence,
            remediation="Allow-list redirect destinations; reject absolute external URLs.",
            mitre=["T1189"]))
    else:
        p.result = "not_vulnerable"
    return p


async def _probe_cors(client, budget, base_url) -> ActiveProbe:
    evil = "https://cxr-evil-origin.example"
    resp = await _get(client, budget, "GET", base_url, headers={"Origin": evil})
    p = ActiveProbe(id="cors-active", technique="CORS Misconfiguration (active)",
                    target=base_url, method="GET", result="inconclusive", payload=f"Origin: {evil}")
    if resp is None:
        p.result = "skipped"
        return p
    acao = resp.headers.get("access-control-allow-origin", "")
    acac = resp.headers.get("access-control-allow-credentials", "").lower()
    if acao == evil or (acao == "*" and acac == "true"):
        p.result = "vulnerable"
        p.evidence = f"Server reflected attacker Origin (ACAO={acao}, credentials={acac or 'n/a'})."
        p.findings.append(Finding(
            id="active-cors", title="Exploitable CORS trust of arbitrary origin",
            severity=Severity.high, category="Security Misconfiguration (Active)",
            evidence=p.evidence,
            remediation="Reflect only a strict allow-list of origins; never combine '*' with credentials.",
            mitre=["T1190"]))
    else:
        p.result = "not_vulnerable"
    return p


async def _probe_methods(client, budget, base_url) -> ActiveProbe:
    resp = await _get(client, budget, "OPTIONS", base_url)
    p = ActiveProbe(id="http-methods", technique="Dangerous HTTP Methods",
                    target=base_url, method="OPTIONS", result="inconclusive")
    if resp is None:
        p.result = "skipped"
        return p
    allow = resp.headers.get("allow", "").upper()
    risky = [m for m in ("PUT", "DELETE", "TRACE", "CONNECT", "PATCH") if m in allow]
    if risky:
        p.result = "vulnerable"
        p.evidence = f"Server advertises risky methods: {', '.join(risky)} (Allow: {allow})."
        p.findings.append(Finding(
            id="active-methods", title=f"Dangerous HTTP methods enabled: {', '.join(risky)}",
            severity=Severity.medium, category="Security Misconfiguration (Active)",
            evidence=p.evidence,
            remediation="Disable write/debug methods (PUT/DELETE/TRACE) at the server/WAF.",
            mitre=["T1190"]))
    else:
        p.result = "not_vulnerable"
        p.evidence = f"Allow: {allow or 'not advertised'}"
    return p


async def _probe_sensitive_files(client, budget, base_url) -> list[ActiveProbe]:
    parts = urlparse(base_url)
    root = f"{parts.scheme}://{parts.netloc}/"
    out: list[ActiveProbe] = []
    for path, sig in SENSITIVE_FILES:
        resp = await _get(client, budget, "GET", urljoin(root, path))
        p = ActiveProbe(id=f"file-{path}", technique="Sensitive File Exposure",
                        target=urljoin(root, path), method="GET", result="inconclusive", payload=path)
        if resp is None:
            p.result = "skipped"
            out.append(p)
            continue
        if resp.status_code == 200 and sig.lower() in resp.text.lower()[:4000]:
            p.result = "vulnerable"
            p.evidence = f"{path} is publicly readable (matched signature)."
            p.findings.append(Finding(
                id=f"active-file-{path}", title=f"Sensitive file exposed: /{path}",
                severity=Severity.high, category="Security Misconfiguration (Active)",
                evidence=p.evidence,
                remediation=f"Block access to /{path}; move secrets outside the web root.",
                mitre=["T1592"]))
        else:
            p.result = "not_vulnerable"
        out.append(p)
    return out


async def run_active(base_url: str) -> list[ActiveProbe]:
    """Run the authorized active test suite against base_url. Bounded + safe."""
    if "://" not in base_url:
        base_url = "https://" + base_url
    budget = _Budget(MAX_REQUESTS)
    probes: list[ActiveProbe] = []

    async with httpx.AsyncClient(
        follow_redirects=True, headers={"User-Agent": USER_AGENT},
        verify=False,  # noqa: S501 read-only assessment
    ) as client:
        # seed injection points with the target URL's own query params...
        points: list[dict] = []
        for param in parse_qs(urlparse(base_url).query):
            points.append({"url": base_url, "param": param, "method": "GET"})
        # ...then discover more from the homepage HTML (links + forms)
        home = await _get(client, budget, "GET", base_url)
        if home is not None:
            points += _points_from_html(base_url, home.text)
        # de-dup across both sources
        seen, deduped = set(), []
        for pt in points:
            key = (pt["url"], pt["param"], pt["method"])
            if key not in seen:
                seen.add(key)
                deduped.append(pt)
        points = deduped[:14]

        # parameter-driven probes (XSS / SQLi / traversal / open redirect)
        param_tasks = []
        for pt in points:
            param_tasks += [
                _probe_xss(client, budget, pt),
                _probe_sqli(client, budget, pt),
                _probe_traversal(client, budget, pt),
                _probe_open_redirect(client, budget, pt),
            ]
        # host/header/method probes (no params needed)
        infra_tasks = [
            _probe_cors(client, budget, base_url),
            _probe_methods(client, budget, base_url),
        ]

        results = await asyncio.gather(*param_tasks, *infra_tasks, return_exceptions=True)
        probes = [r for r in results if isinstance(r, ActiveProbe)]
        probes += await _probe_sensitive_files(client, budget, base_url)

    # vulnerable first, then inconclusive, then clean
    order = {"vulnerable": 0, "inconclusive": 1, "not_vulnerable": 2, "skipped": 3}
    probes.sort(key=lambda p: order.get(p.result, 9))
    return probes
