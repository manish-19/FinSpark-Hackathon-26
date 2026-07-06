"""Passive API surface discovery + per-endpoint OWASP API Top 10 (2023) checks.

We probe a small, curated set of *conventional* API descriptor/health paths with
ordinary GETs (the same requests a browser or an API catalog crawler would make)
and analyze whatever responds. No fuzzing, no auth bypass attempts, no writes.

For every endpoint that responds we produce findings mapped to the OWASP API
Security Top 10 so the report covers "all APIs for the website", not just the HTML.
"""
from __future__ import annotations

import asyncio
from urllib.parse import urljoin, urlparse

import httpx

from .models import ApiEndpoint, Finding, Severity

USER_AGENT = "CausalRed-Scanner/0.1 (+authorized-assessment)"

# conventional discovery paths (descriptor docs, health, common bases)
PROBE_PATHS = [
    ("/openapi.json", "openapi-doc"),
    ("/swagger.json", "openapi-doc"),
    ("/v2/api-docs", "openapi-doc"),
    ("/api-docs", "openapi-doc"),
    ("/swagger-ui.html", "openapi-doc"),
    ("/graphql", "graphql"),
    ("/api", "rest"),
    ("/api/v1", "rest"),
    ("/api/health", "rest"),
    ("/api/status", "rest"),
    ("/.well-known/openid-configuration", "rest"),
    ("/robots.txt", "meta"),
]

# OWASP API Security Top 10 (2023) — for the report legend
OWASP_API_2023 = {
    "API1": "Broken Object Level Authorization",
    "API2": "Broken Authentication",
    "API3": "Broken Object Property Level Authorization",
    "API4": "Unrestricted Resource Consumption",
    "API5": "Broken Function Level Authorization",
    "API6": "Unrestricted Access to Sensitive Business Flows",
    "API7": "Server Side Request Forgery",
    "API8": "Security Misconfiguration",
    "API9": "Improper Inventory Management",
    "API10": "Unsafe Consumption of APIs",
}


def _analyze(url: str, path: str, kind: str, resp: httpx.Response) -> ApiEndpoint:
    ep = ApiEndpoint(
        path=path, url=url, method="GET", status_code=resp.status_code,
        discovered_via="probe", kind=kind,
    )
    lower = {k.lower(): v for k, v in resp.headers.items()}
    ctype = lower.get("content-type", "")
    owasp: set[str] = set()

    ok = 200 <= resp.status_code < 300
    is_json = "json" in ctype

    # API9 Improper Inventory Management — an exposed machine-readable spec
    if kind == "openapi-doc" and ok:
        ep.findings.append(Finding(
            id=f"api-docs-{path}",
            title="API specification publicly exposed",
            severity=Severity.medium,
            category="API Inventory",
            evidence=f"{path} returned {resp.status_code} ({ctype}).",
            remediation="Restrict API docs to internal networks / authenticated staff.",
            mitre=["T1592"],
        ))
        owasp |= {"API9", "API8"}

    # API2 Broken Authentication — data endpoint returns 2xx JSON with no auth
    if kind in {"rest", "graphql"} and ok and is_json:
        ep.findings.append(Finding(
            id=f"api-noauth-{path}",
            title="API endpoint responds without authentication",
            severity=Severity.high,
            category="API Access Control",
            evidence=f"GET {path} → {resp.status_code} {ctype} with no credentials.",
            remediation="Require authN/authZ; return 401/403 for anonymous access.",
            mitre=["T1190"],
        ))
        owasp |= {"API1", "API2"}

    # API8 Security Misconfiguration — permissive CORS
    acao = lower.get("access-control-allow-origin", "")
    if acao == "*":
        ep.findings.append(Finding(
            id=f"api-cors-{path}",
            title="Wildcard CORS on API endpoint",
            severity=Severity.medium,
            category="API Misconfiguration",
            evidence=f"Access-Control-Allow-Origin: * on {path}.",
            remediation="Reflect only an allow-list of trusted origins; avoid '*'.",
            mitre=["T1190"],
        ))
        owasp.add("API8")

    # API4 Unrestricted Resource Consumption — no rate-limit signalling
    if kind in {"rest", "graphql"} and ok and not any(
        h in lower for h in ("x-ratelimit-limit", "ratelimit-limit", "retry-after")
    ):
        owasp.add("API4")

    # API8 — verbose server errors leaking stack/traces
    if resp.status_code >= 500 and any(
        w in resp.text[:2000].lower() for w in ("traceback", "exception", "stack trace", "at java")
    ):
        ep.findings.append(Finding(
            id=f"api-verbose-{path}",
            title="Verbose error disclosure on API endpoint",
            severity=Severity.medium,
            category="API Misconfiguration",
            evidence=f"{path} returned a {resp.status_code} with a stack trace.",
            remediation="Return generic errors; log details server-side only.",
            mitre=["T1592"],
        ))
        owasp |= {"API8"}

    ep.owasp_api = sorted(owasp)
    return ep


async def discover(base_url: str) -> list[ApiEndpoint]:
    parsed = urlparse(base_url if "://" in base_url else "https://" + base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    endpoints: list[ApiEndpoint] = []

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=8.0,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json,*/*"},
        verify=False,  # noqa: S501 read-only recon
    ) as client:

        async def probe(path: str, kind: str) -> ApiEndpoint | None:
            url = urljoin(root + "/", path.lstrip("/"))
            try:
                resp = await client.get(url)
            except Exception:  # noqa: BLE001
                return None
            # 404/405 => nothing meaningful here; skip noise
            if resp.status_code in (404, 405, 501):
                return None
            return _analyze(url, path, kind, resp)

        results = await asyncio.gather(*(probe(p, k) for p, k in PROBE_PATHS))
        endpoints = [e for e in results if e is not None]

    # de-dup by path, keep those with findings first
    endpoints.sort(key=lambda e: (not e.findings, e.path))
    return endpoints
