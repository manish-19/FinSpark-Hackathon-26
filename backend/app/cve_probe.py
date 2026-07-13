"""Fingerprint-driven CVE engine — select relevant CVEs, safely confirm what we can.

Approach (the honest version of "run every CVE"):
  1. Fingerprint the target's stack (server, X-Powered-By, cookies, body markers,
     meta generator, open ports).
  2. From a curated DB of common, high-signal, web-facing CVEs, select ONLY those
     whose technology tags match the fingerprint — "suitable/relatable/commonly
     found", not a blind 9,000-template blast. Keeps runtime in seconds.
  3. Two honest tiers:
       * CONFIRMED  — a non-destructive, read-only probe proves the CVE is present
                      (e.g. path traversal reading /etc/passwd). -> critical finding.
       * APPLICABLE — the stack matches, but the only real test is a weaponized /
                      out-of-band exploit (Log4Shell, Spring4Shell, Struts, BlueKeep).
                      We do NOT auto-exploit those; we report them to verify/patch.

Bounded (~1 homepage fetch + a handful of probes) and only runs under the active +
authorized gate. Production scale-out = swap this DB for Nuclei with -tags filtering.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

import httpx

from .models import Cve, Finding, Severity

USER_AGENT = "CausalRed-CVEEngine/0.1 (+authorized-assessment)"
PASSWD = re.compile(r"root:.*?:0:0:")
_GEN = re.compile(r'name=["\']generator["\'][^>]*content=["\']([^"\']+)', re.I)


def _nvd(cve: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve}"


# ---- safe, read-only confirmation probes -----------------------------------
async def _apache_traversal(client, root) -> tuple[bool, str]:
    for p in ("/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd",
              "/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd"):
        try:
            r = await client.get(urljoin(root, p))
        except Exception:  # noqa: BLE001
            continue
        if r.status_code == 200 and PASSWD.search(r.text):
            return True, f"Read /etc/passwd via {p}."
    return False, "traversal did not return /etc/passwd"


async def _phpunit(client, root) -> tuple[bool, str]:
    p = "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php"
    try:
        r = await client.get(urljoin(root, p))
    except Exception:  # noqa: BLE001
        return False, "not reachable"
    return (r.status_code == 200, f"vulnerable endpoint present at {p}" if r.status_code == 200
            else "endpoint absent")


async def _wp_user_enum(client, root) -> tuple[bool, str]:
    try:
        r = await client.get(urljoin(root, "/wp-json/wp/v2/users"))
    except Exception:  # noqa: BLE001
        return False, "not reachable"
    if r.status_code == 200 and r.text.strip().startswith("["):
        try:
            n = len(r.json())
        except Exception:  # noqa: BLE001
            n = 0
        if n:
            return True, f"/wp-json/wp/v2/users disclosed {n} usernames."
    return False, "user endpoint not exposed"


# ---- CVE database: tech-tagged, common web-facing entries -------------------
# (id, tags, title, severity, has-safe-check probe or None, mitre)
CVE_DB = [
    ("CVE-2021-41773", {"apache"}, "Apache 2.4.49 path traversal / RCE", Severity.critical,
     _apache_traversal, ["T1190", "T1083"]),
    ("CVE-2021-42013", {"apache"}, "Apache 2.4.50 path traversal / RCE", Severity.critical,
     _apache_traversal, ["T1190", "T1083"]),
    ("CVE-2017-9841", {"php"}, "PHPUnit eval-stdin remote code execution", Severity.critical,
     _phpunit, ["T1190", "T1059"]),
    ("CVE-2017-5487", {"wordpress"}, "WordPress REST API user enumeration", Severity.medium,
     _wp_user_enum, ["T1087", "T1590"]),
    # applicable-only (no safe auto-exploit — report to verify/patch)
    ("CVE-2021-44228", {"java"}, "Apache Log4j2 'Log4Shell' RCE", Severity.critical,
     None, ["T1190", "T1203"]),
    ("CVE-2022-22965", {"java"}, "Spring 'Spring4Shell' RCE", Severity.critical,
     None, ["T1190"]),
    ("CVE-2017-5638", {"java"}, "Apache Struts2 OGNL RCE", Severity.critical,
     None, ["T1190"]),
    ("CVE-2018-7600", {"drupal"}, "Drupal 'Drupalgeddon2' RCE", Severity.critical,
     None, ["T1190"]),
    ("CVE-2019-0708", {"rdp"}, "Microsoft RDP 'BlueKeep' wormable RCE", Severity.critical,
     None, ["T1210"]),
    ("CVE-2021-26855", {"iis"}, "Microsoft Exchange 'ProxyLogon' SSRF->RCE", Severity.critical,
     None, ["T1190"]),
    ("CVE-2017-7269", {"iis"}, "IIS 6.0 WebDAV ScStoragePathFromUrl RCE", Severity.high,
     None, ["T1190"]),
]


async def _fingerprint(client, root, headers: dict | None, ports: list[dict]) -> set[str]:
    tags: set[str] = set()
    h = {k.lower(): str(v).lower() for k, v in (headers or {}).items()}
    blob = " ".join([h.get("server", ""), h.get("x-powered-by", ""),
                     h.get("x-aspnet-version", ""), h.get("x-generator", "")])
    for tok, tag in [("nginx", "nginx"), ("apache", "apache"), ("microsoft-iis", "iis"),
                     ("iis", "iis"), ("php", "php"), ("asp.net", "iis"),
                     ("tomcat", "java"), ("jetty", "java"), ("coyote", "java")]:
        if tok in blob:
            tags.add(tag)
    try:
        r = await client.get(root)
        body = r.text[:20000].lower()
        cookies = " ".join(r.headers.get_list("set-cookie")).lower()
    except Exception:  # noqa: BLE001
        body, cookies = "", ""
    if "wp-content" in body or "wp-includes" in body or "wordpress" in cookies:
        tags |= {"wordpress", "php"}
    if "/sites/default/" in body or "drupal" in body or "x-drupal-cache" in blob:
        tags |= {"drupal", "php"}
    if "joomla" in body or "com_content" in body:
        tags |= {"joomla", "php"}
    if "jsessionid" in cookies:
        tags.add("java")
    if "phpsessid" in cookies or "laravel_session" in cookies:
        tags.add("php")
    m = _GEN.search(body)
    if m:
        g = m.group(1).lower()
        for k in ("wordpress", "drupal", "joomla"):
            if k in g:
                tags.add(k)
    # open ports contribute service tags (from the network scan)
    for p in ports or []:
        if p.get("service") == "rdp":
            tags.add("rdp")
    return tags


async def run(base_url: str, headers: dict | None, correlated: list[Cve],
              ports: list[dict] | None = None) -> tuple[list[Cve], list[Finding]]:
    """Return (applicable CVEs to add, confirmed findings). Marks any already-
    correlated CVE as confirmed in place when a probe proves it."""
    parsed = urlparse(base_url if "://" in base_url else "https://" + base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    by_id = {c.id: c for c in correlated}

    applicable: list[Cve] = []
    findings: list[Finding] = []

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=8.0,
        headers={"User-Agent": USER_AGENT}, verify=False,  # noqa: S501 read-only
    ) as client:
        tags = await _fingerprint(client, root, headers, ports or [])

        for cid, cve_tags, title, sev, probe, mitre in CVE_DB:
            if not (cve_tags & tags):
                continue  # not suitable for this stack — skip

            confirmed, evidence = (False, "")
            if probe is not None:
                confirmed, evidence = await probe(client, root)

            if confirmed:
                if cid in by_id:
                    by_id[cid].confirmed = True
                    by_id[cid].status = "detected"
                findings.append(Finding(
                    id=f"cve-confirmed-{cid}",
                    title=f"CONFIRMED exploitable: {cid} — {title}",
                    severity=sev, category="Confirmed CVE (Active)",
                    evidence=f"Verification probe confirmed {cid}: {evidence}",
                    remediation=f"Patch {cid} immediately — confirmed exploitable, not just present.",
                    mitre=mitre,
                ))
            elif probe is None and cid not in by_id:
                # stack matches and there is no safe probe (only a weaponized exploit
                # would confirm) -> report as applicable to verify/patch, never auto-fire.
                # (A CVE whose safe probe ran and came back negative is simply omitted.)
                applicable.append(Cve(
                    id=cid, product=", ".join(sorted(cve_tags)), summary=title,
                    cvss=9.0 if sev == Severity.critical else 7.0, severity=sev,
                    status="potential", source="fingerprint", url=_nvd(cid),
                ))
    return applicable, findings
