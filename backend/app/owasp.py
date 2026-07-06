"""OWASP Top 10 (2021) coverage computed from findings + CVEs.

We map each finding/CVE to the OWASP category it evidences, then emit a full
10-item scorecard (every category reported, at_risk or ok) so the report shows
coverage, not just hits.
"""
from __future__ import annotations

from .models import Cve, Finding, OwaspItem

OWASP_2021 = [
    ("A01", "Broken Access Control"),
    ("A02", "Cryptographic Failures"),
    ("A03", "Injection"),
    ("A04", "Insecure Design"),
    ("A05", "Security Misconfiguration"),
    ("A06", "Vulnerable & Outdated Components"),
    ("A07", "Identification & Authentication Failures"),
    ("A08", "Software & Data Integrity Failures"),
    ("A09", "Security Logging & Monitoring Failures"),
    ("A10", "Server-Side Request Forgery (SSRF)"),
]

# finding-id prefix -> OWASP category id
FINDING_MAP: list[tuple[str, str]] = [
    ("no-https", "A02"),
    ("tls-legacy", "A02"),
    ("hdr-missing-strict-transport-security", "A02"),
    ("hdr-missing-content-security-policy", "A03"),
    ("csp-unsafe-inline", "A03"),
    ("hdr-missing-x-content-type-options", "A03"),
    ("hdr-missing-x-frame-options", "A05"),
    ("hdr-missing-referrer-policy", "A05"),
    ("hdr-missing-permissions-policy", "A05"),
    ("disclosure-", "A05"),
    ("cookie-", "A07"),
    ("api-noauth-", "A01"),
    ("api-cors-", "A05"),
    ("api-verbose-", "A09"),
    ("api-docs-", "A05"),
]


def _cat_for_finding(fid: str) -> str | None:
    for prefix, cat in FINDING_MAP:
        if fid == prefix or fid.startswith(prefix):
            return cat
    return None


def compute(findings: list[Finding], cves: list[Cve]) -> list[OwaspItem]:
    hits: dict[str, list[str]] = {cid: [] for cid, _ in OWASP_2021}
    notes: dict[str, str] = {}

    for f in findings:
        cat = _cat_for_finding(f.id)
        if cat:
            hits[cat].append(f.id)

    # any CVE => vulnerable/outdated components
    if cves:
        hits["A06"].extend(c.id for c in cves)
        notes["A06"] = f"{len(cves)} CVE(s) linked to detected components."

    items: list[OwaspItem] = []
    for cid, name in OWASP_2021:
        ids = hits[cid]
        items.append(OwaspItem(
            id=cid,
            name=name,
            status="at_risk" if ids else "ok",
            finding_ids=ids,
            note=notes.get(cid, f"{len(ids)} signal(s)" if ids else "No evidence observed."),
        ))
    return items
