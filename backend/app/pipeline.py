"""Orchestrates one full assessment: scan -> causal SCM -> Z3 proofs -> score."""
from __future__ import annotations

from datetime import datetime, timezone

import asyncio

from . import apis, causal, cve, mitre, owasp, scanner, verify
from .models import ScanResult
from .neural import scorer


async def assess(scan: ScanResult) -> ScanResult:
    # site scan and API discovery run concurrently
    raw, discovered = await asyncio.gather(
        scanner.run_scan(scan.url),
        apis.discover(scan.url),
    )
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
