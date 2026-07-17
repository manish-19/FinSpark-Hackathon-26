"""Orchestrates one full assessment: scan -> causal SCM -> Z3 proofs -> score."""
from __future__ import annotations

from datetime import datetime, timezone

import asyncio

from . import (
    active_scan, aiexposure, alerts, apis, bizflow, bruteforce, causal, cve, cve_probe,
    explain, kev, login_enum, mitre, netscan, owasp, scanner, vendors, verify,
)
from .models import ScanResult
from .neural import scorer


async def assess(scan: ScanResult, authorized: bool = False) -> ScanResult:
    """Run an assessment.

    ``scan.mode == "active"`` runs intrusive probes, but ONLY when ``authorized``
    is True (the pipeline sets this from ScanRequest.authorized *and* proof that
    the host is an attached/owned site). Otherwise it silently degrades to passive.
    """
    run_active = scan.mode == "active" and authorized

    # passive engines run concurrently; active suite & network scan appended when authorized.
    tasks = [
        scanner.run_scan(scan.url), apis.discover(scan.url), aiexposure.evaluate(scan.url),
        bizflow.analyze(scan.url),
    ]
    if run_active:
        tasks.append(active_scan.run_active(scan.url))
        tasks.append(netscan.scan(scan.url))
        tasks.append(login_enum.run(scan.url))
        tasks.append(bruteforce.run(scan.url))
    results = await asyncio.gather(*tasks)
    raw, discovered, (ai_checks, ai_findings) = results[0], results[1], results[2]
    biz_findings = results[3]
    probes = results[4] if run_active else []
    net = results[5] if run_active else {"open": [], "findings": []}
    enum_probes, _ = results[6] if run_active else ([], [])
    bf_probes, _ = results[7] if run_active else ([], [])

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

    # AI-crawler exposure (passive, always runs)
    scan.ai_exposure = ai_checks
    scan.findings.extend(ai_findings)

    # business-impact (fund-movement reachability) findings feed the causal goal
    scan.findings.extend(biz_findings)

    # third-party / supply-chain vendor risk (passive)
    scan.vendors, vendor_findings = await vendors.detect(scan.url, meta.get("headers"))
    scan.findings.extend(vendor_findings)

    # active-probe confirmations (incl. username enumeration + brute-force test) → findings
    scan.active_probes = probes + enum_probes + bf_probes
    for pr in scan.active_probes:
        scan.findings.extend(pr.findings)

    # network scan (open ports / exposed services) — active+authorized only
    scan.network = net["open"]
    scan.findings.extend(net["findings"])
    if scan.mode == "active" and not authorized:
        scan.active_note = (
            "Active mode requested but not authorized — the target must be an "
            "attached site and the request must set authorized=true. Ran passive only."
        )
    elif run_active:
        vuln = sum(1 for p in probes if p.result == "vulnerable")
        scan.active_note = f"Active suite executed: {len(probes)} probes, {vuln} confirmed vulnerable."

    # CVE correlation from disclosed fingerprints, then cross-reference CISA KEV
    # (actively-exploited / ransomware-linked) — escalated CVEs become findings.
    scan.cves = cve.correlate(meta, meta.get("headers"))
    scan.findings.extend(await kev.annotate(scan.cves))

    # Fingerprint-driven CVE engine — stack-relevant CVEs, confirm what's safe.
    # active+authorized only; adds applicable CVEs and confirmed findings.
    if run_active:
        applicable, cve_findings = await cve_probe.run(
            scan.url, meta.get("headers"), scan.cves, net["open"])
        existing = {c.id for c in scan.cves}
        for c in applicable:
            if c.id not in existing:
                scan.cves.append(c)
                existing.add(c.id)
        scan.findings.extend(cve_findings)

    # causal + formal layers operate on the full finding set
    scan.causal = causal.build_graph(scan.findings)
    scan.proofs = verify.verify(scan.findings, scan.causal)

    mitre_ids = {t for f in scan.findings for t in f.mitre}
    scan.mitre = mitre.resolve(mitre_ids)
    scan.owasp = owasp.compute(scan.findings, scan.cves)

    scan.risk_score, scan.grade = scorer.score(scan.findings)

    # optional, off-correctness-path add-ons (both no-op without their env config):
    #   - LLM plain-English gloss on the (already-final) Z3 proofs
    #   - webhook alert when Z3 confirmed an exploitable critical
    await explain.annotate(scan.proofs)
    await alerts.maybe_alert(scan)

    scan.status = "complete"
    scan.created_at = scan.created_at or datetime.now(timezone.utc)
    return scan
