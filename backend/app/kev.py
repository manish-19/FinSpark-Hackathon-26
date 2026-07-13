"""Cross-reference correlated CVEs against the CISA KEV catalog.

CISA's Known-Exploited-Vulnerabilities feed marks each CVE with
`knownRansomwareCampaignUse` ("Known"/"Unknown"). We already fetch this feed for
the UI ticker; here we index it and tag any CVE we correlated on the target that
is (a) actively exploited (in KEV) and (b) linked to ransomware campaigns.

A ransomware-linked, actively-exploited CVE is escalated to a critical finding so
it flows into the causal graph + Z3 proofs like any other observation. Fully
env-free and fail-safe: if the feed is unreachable, CVEs are left unannotated.
"""
from __future__ import annotations

import time

import httpx

from .models import Cve, Finding, Severity
from .threatfeed import KEV_URL

_CACHE: dict = {"ts": 0.0, "idx": {}}
_TTL = 3600


async def _index() -> dict[str, dict]:
    now = time.time()
    if _CACHE["idx"] and now - _CACHE["ts"] < _TTL:
        return _CACHE["idx"]
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(KEV_URL)
            resp.raise_for_status()
            data = resp.json()
        idx = {
            v.get("cveID"): {
                "ransomware": v.get("knownRansomwareCampaignUse", "") == "Known",
                "name": v.get("vulnerabilityName", ""),
                "dateAdded": v.get("dateAdded", ""),
            }
            for v in data.get("vulnerabilities", [])
        }
        _CACHE.update(ts=now, idx=idx)
        return idx
    except Exception:  # noqa: BLE001 - best-effort enrichment
        return _CACHE["idx"] or {}


async def annotate(cves: list[Cve]) -> list[Finding]:
    """Tag CVEs with KEV/ransomware flags; return escalated findings for the
    *detected* ones (potential/version-unknown CVEs are flagged but not escalated)."""
    if not cves:
        return []
    idx = await _index()
    extra: list[Finding] = []
    for c in cves:
        info = idx.get(c.id)
        if not info:
            continue
        c.in_kev = True
        c.ransomware_linked = info["ransomware"]
        if c.status != "detected":
            continue  # don't raise a critical on an unconfirmed version
        if info["ransomware"]:
            extra.append(Finding(
                id=f"ransomware-cve-{c.id}",
                title=f"Ransomware-linked, actively-exploited CVE: {c.id}",
                severity=Severity.critical,
                category="Actively Exploited (Ransomware)",
                evidence=f"{c.id} in {c.product} is on CISA KEV and tied to known "
                         f"ransomware campaigns.",
                remediation=f"Emergency-patch {c.id}; isolate the host and verify "
                            f"offline, immutable backups.",
                mitre=["T1190", "T1486", "T1490"],
            ))
        else:
            extra.append(Finding(
                id=f"kev-cve-{c.id}",
                title=f"Actively-exploited CVE (CISA KEV): {c.id}",
                severity=Severity.high,
                category="Actively Exploited",
                evidence=f"{c.id} in {c.product} is on the CISA Known-Exploited list.",
                remediation=f"Prioritize patching {c.id} ahead of non-exploited CVEs.",
                mitre=["T1190"],
            ))
    return extra
