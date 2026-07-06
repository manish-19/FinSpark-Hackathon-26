"""Orchestrates one full assessment: scan -> causal SCM -> Z3 proofs -> score."""
from __future__ import annotations

from datetime import datetime, timezone

import asyncio

from . import active_scan, apis, causal, cve, mitre, owasp, scanner, verify
from .models import ScanResult
from .neural import scorer


async def assess(scan: ScanResult, authorized: bool = False) -> ScanResult:
    """Run an assessment.

    ``scan.mode == "active"`` runs intrusive probes, but ONLY when ``authorized``
    is True (the pipeline sets this from ScanRequest.authorized *and* proof that
    the host is an attached/owned site). Otherwise it silently degrades to passive.
    """
    run_active = scan.mode == "active" and authorized

    # site scan + API discovery (+ active suite, if authorized) run concurrently
    tasks = [scanner.run_scan(scan.url), apis.discover(scan.url)]
    if run_active:
        tasks.append(active_scan.run_active(scan.url))
    results = await asyncio.gather(*tasks)
    raw, discovered = results[0], results[1]
    probes = results[2] if run_active else []

    scan.reachable = raw.get("reachable", False)

    if not scan.reachable:
        scan.status = "error"
        scan.error = raw.get("error", "host unreachable")
        return scan

    scan.tls = raw["tls"]
    meta = raw.get("meta", {})
    scan.findings = list(raw["findings"])

    # fold per-API findings into the master finding list
    scan.apis = discovered
    for ep in discovered:
        scan.findings.extend(ep.findings)

    # active-probe confirmations become first-class findings too
    scan.active_probes = probes
    for pr in probes:
        scan.findings.extend(pr.findings)
    if scan.mode == "active" and not authorized:
        scan.active_note = (
            "Active mode requested but not authorized — the target must be an "
            "attached site and the request must set authorized=true. Ran passive only."
        )
    elif run_active:
        vuln = sum(1 for p in probes if p.result == "vulnerable")
        scan.active_note = f"Active suite executed: {len(probes)} probes, {vuln} confirmed vulnerable."

    # CVE correlation from disclosed fingerprints
    scan.cves = cve.correlate(meta, meta.get("headers"))

    # causal + formal layers operate on the full finding set
    scan.causal = causal.build_graph(scan.findings)
    scan.proofs = verify.verify(scan.findings, scan.causal)

    mitre_ids = {t for f in scan.findings for t in f.mitre}
    scan.mitre = mitre.resolve(mitre_ids)
    scan.owasp = owasp.compute(scan.findings, scan.cves)

    scan.risk_score, scan.grade = scorer.score(scan.findings)
    scan.status = "complete"
    scan.created_at = scan.created_at or datetime.now(timezone.utc)
    return scan
