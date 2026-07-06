"""Real, non-intrusive attack-surface reconnaissance.

Everything here is passive: we make ordinary HTTPS requests (like a browser) and
inspect the response. No exploitation, no fuzzing, no DoS — safe to run against
sites you are authorized to assess.
"""
from __future__ import annotations

import asyncio
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import httpx

from .models import Finding, Severity

USER_AGENT = "CausalRed-Scanner/0.1 (+authorized-assessment)"

# header -> (nice name, mitre ids, remediation) for headers that MUST be present
REQUIRED_HEADERS = {
    "strict-transport-security": (
        "HTTP Strict Transport Security (HSTS)",
        ["T1557", "T1600"],
        "Add 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload'.",
    ),
    "content-security-policy": (
        "Content Security Policy (CSP)",
        ["T1189", "T1059"],
        "Define a restrictive CSP; avoid 'unsafe-inline' and wildcard sources.",
    ),
    "x-content-type-options": (
        "X-Content-Type-Options",
        ["T1189"],
        "Set 'X-Content-Type-Options: nosniff'.",
    ),
    "x-frame-options": (
        "X-Frame-Options / frame-ancestors",
        ["T1189"],
        "Set 'X-Frame-Options: DENY' or a CSP 'frame-ancestors' directive.",
    ),
    "referrer-policy": (
        "Referrer-Policy",
        ["T1592"],
        "Set 'Referrer-Policy: strict-origin-when-cross-origin'.",
    ),
    "permissions-policy": (
        "Permissions-Policy",
        ["T1592"],
        "Set a Permissions-Policy to disable unused browser features.",
    ),
}

DISCLOSURE_HEADERS = ["server", "x-powered-by", "x-aspnet-version", "x-runtime"]


def _normalize(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


async def _inspect_tls(host: str, port: int = 443) -> dict:
    """Synchronous ssl handshake run in a worker thread."""

    def _handshake() -> dict:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # we only *read* the cert/version, never trust-gate
        with socket.create_connection((host, port), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert(binary_form=False) or {}
                cipher = ssock.cipher() or ("", "", 0)
                # try to read the notAfter without full validation
                der = ssock.getpeercert(binary_form=True)
                return {
                    "version": ssock.version(),
                    "cipher": cipher[0],
                    "cipher_bits": cipher[2],
                    "has_cert": der is not None,
                }

    try:
        return await asyncio.to_thread(_handshake)
    except Exception as exc:  # noqa: BLE001 - report any TLS failure as data
        return {"error": str(exc)}


def _analyze_headers(headers: httpx.Headers, is_https: bool) -> list[Finding]:
    findings: list[Finding] = []
    lower = {k.lower(): v for k, v in headers.items()}

    for key, (name, mitre, fix) in REQUIRED_HEADERS.items():
        if key == "strict-transport-security" and not is_https:
            continue
        if key not in lower:
            sev = Severity.high if key in {
                "content-security-policy", "strict-transport-security"} else Severity.medium
            findings.append(Finding(
                id=f"hdr-missing-{key}",
                title=f"Missing security header: {name}",
                severity=sev,
                category="Security Headers",
                evidence=f"Response did not include '{key}'.",
                remediation=fix,
                mitre=mitre,
            ))

    csp = lower.get("content-security-policy", "")
    if csp and "unsafe-inline" in csp:
        findings.append(Finding(
            id="csp-unsafe-inline",
            title="CSP allows 'unsafe-inline'",
            severity=Severity.medium,
            category="Security Headers",
            evidence="Content-Security-Policy contains 'unsafe-inline'.",
            remediation="Remove 'unsafe-inline'; use nonces or hashes for scripts/styles.",
            mitre=["T1059"],
        ))

    for h in DISCLOSURE_HEADERS:
        if h in lower and lower[h].strip():
            findings.append(Finding(
                id=f"disclosure-{h}",
                title=f"Technology disclosure via '{h}'",
                severity=Severity.low,
                category="Information Disclosure",
                evidence=f"{h}: {lower[h]}",
                remediation=f"Remove or obfuscate the '{h}' response header.",
                mitre=["T1592"],
            ))
    return findings


def _analyze_cookies(resp: httpx.Response) -> list[Finding]:
    findings: list[Finding] = []
    for raw in resp.headers.get_list("set-cookie"):
        low = raw.lower()
        name = raw.split("=", 1)[0].strip()
        problems = []
        if "secure" not in low:
            problems.append("missing Secure")
        if "httponly" not in low:
            problems.append("missing HttpOnly")
        if "samesite" not in low:
            problems.append("missing SameSite")
        if problems:
            findings.append(Finding(
                id=f"cookie-{name}",
                title=f"Weak cookie flags on '{name}'",
                severity=Severity.high if "missing HttpOnly" in problems else Severity.medium,
                category="Session Security",
                evidence=f"Cookie '{name}': {', '.join(problems)}.",
                remediation="Set Secure, HttpOnly and SameSite=Lax/Strict on session cookies.",
                mitre=["T1539"],
            ))
    return findings


async def run_scan(url: str) -> dict:
    """Return a dict: {reachable, tls, findings, meta}."""
    url = _normalize(url)
    parsed = urlparse(url)
    host = parsed.hostname or ""
    is_https = parsed.scheme == "https"
    findings: list[Finding] = []
    meta: dict = {"final_url": url, "scanned_at": datetime.now(timezone.utc).isoformat()}

    tls_task = _inspect_tls(host) if is_https and host else None

    try:
        async with httpx.AsyncClient(
            follow_redirects=True, timeout=15.0,
            headers={"User-Agent": USER_AGENT}, verify=False,  # noqa: S501 read-only recon
        ) as client:
            resp = await client.get(url)
    except Exception as exc:  # noqa: BLE001
        return {"reachable": False, "tls": {}, "findings": [], "meta": meta, "error": str(exc)}

    meta["final_url"] = str(resp.url)
    meta["status_code"] = resp.status_code
    meta["server"] = resp.headers.get("server", "unknown")
    meta["headers"] = {k.lower(): v for k, v in resp.headers.items()}

    # HTTP (not HTTPS) is itself a finding
    if str(resp.url).startswith("http://"):
        findings.append(Finding(
            id="no-https",
            title="Site served over plaintext HTTP",
            severity=Severity.critical,
            category="Transport Security",
            evidence=f"Final URL after redirects is {resp.url}",
            remediation="Force HTTPS and redirect all HTTP traffic (301) to HTTPS.",
            mitre=["T1557", "T1600"],
        ))

    findings += _analyze_headers(resp.headers, is_https)
    findings += _analyze_cookies(resp)

    tls = {}
    if tls_task is not None:
        tls = await tls_task
        ver = tls.get("version", "")
        if ver in {"TLSv1", "TLSv1.1", "SSLv3"}:
            findings.append(Finding(
                id="tls-legacy",
                title=f"Legacy TLS protocol negotiated ({ver})",
                severity=Severity.high,
                category="Transport Security",
                evidence=f"Server negotiated {ver} with cipher {tls.get('cipher')}.",
                remediation="Disable TLS < 1.2; prefer TLS 1.3-only where possible.",
                mitre=["T1557", "T1600"],
            ))

    return {"reachable": True, "tls": tls, "findings": findings, "meta": meta}
