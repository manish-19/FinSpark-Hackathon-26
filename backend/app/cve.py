"""CVE correlation from passive fingerprints.

We read the product/version leaked by response headers (Server, X-Powered-By,
X-AspNet-Version, ...) and correlate against a curated local CVE knowledge base.

  * detected  -> a version was disclosed AND it falls in the vulnerable range.
  * potential -> the product is present but the version is hidden, so we cannot
                 confirm it is patched (reported so it is not silently ignored).

The KB below is a hand-picked slice of well-documented, high-signal CVEs. In a
production build this table is the projection of an NVD/OSV mirror; kept local so
the demo needs no paid vuln-intel API.
"""
from __future__ import annotations

import re

from .models import Cve, Severity

# product -> list of (cve_id, cvss, severity, max_vulnerable_version, summary)
# max_vulnerable_version: versions <= this are affected (None = version-independent)
KB: dict[str, list[tuple]] = {
    "nginx": [
        ("CVE-2021-23017", 8.1, Severity.high, "1.20.0",
         "Off-by-one in the resolver allowing memory corruption / potential RCE."),
        ("CVE-2019-20372", 7.5, Severity.high, "1.17.6",
         "error_page request smuggling enabling response splitting."),
    ],
    "apache": [
        ("CVE-2021-41773", 7.5, Severity.high, "2.4.49",
         "Path traversal + RCE in httpd 2.4.49 (mod_cgi)."),
        ("CVE-2021-42013", 9.8, Severity.critical, "2.4.50",
         "Path traversal / RCE bypass of the 2.4.49 fix."),
        ("CVE-2021-44790", 9.8, Severity.critical, "2.4.51",
         "Buffer overflow in mod_lua multipart parsing."),
    ],
    "openssl": [
        ("CVE-2014-0160", 7.5, Severity.high, "1.0.1f",
         "Heartbleed — heartbeat over-read leaks memory (keys, sessions)."),
        ("CVE-2022-3786", 7.5, Severity.high, "3.0.6",
         "X.509 punycode buffer overflow (stack)."),
    ],
    "php": [
        ("CVE-2019-11043", 9.8, Severity.critical, "7.3.10",
         "php-fpm + nginx underflow leading to remote code execution."),
    ],
    "openssh": [
        ("CVE-2024-6387", 8.1, Severity.high, "9.7",
         "regreSSHion — signal-handler race enabling unauth RCE."),
    ],
    "iis": [
        ("CVE-2015-1635", 10.0, Severity.critical, "7.5",
         "HTTP.sys remote code execution (MS15-034)."),
    ],
}

# tokens that reveal a product family in disclosure headers
ALIASES = {
    "nginx": "nginx",
    "apache": "apache",
    "httpd": "apache",
    "openssl": "openssl",
    "php": "php",
    "openssh": "openssh",
    "microsoft-iis": "iis",
    "iis": "iis",
}

_VER = re.compile(r"(\d+(?:\.\d+){1,3})")


def _parse_version(v: str) -> tuple[int, ...]:
    return tuple(int(x) for x in v.split("."))


def _leq(a: str, b: str) -> bool:
    """version a <= version b (component-wise, padded)."""
    ta, tb = _parse_version(a), _parse_version(b)
    n = max(len(ta), len(tb))
    ta += (0,) * (n - len(ta))
    tb += (0,) * (n - len(tb))
    return ta <= tb


def _url(cve_id: str) -> str:
    return f"https://nvd.nist.gov/vuln/detail/{cve_id}"


def correlate(meta: dict, extra_headers: dict | None = None) -> list[Cve]:
    """Given scan meta (server, x-powered-by, ...) return correlated CVEs."""
    blob = " ".join(str(v) for v in [
        meta.get("server", ""),
        (extra_headers or {}).get("x-powered-by", ""),
        (extra_headers or {}).get("x-aspnet-version", ""),
    ]).lower()

    out: list[Cve] = []
    seen: set[str] = set()
    for token, product in ALIASES.items():
        if token not in blob:
            continue
        # try to grab a version adjacent to the token
        m = re.search(re.escape(token) + r"[/ ]?" + _VER.pattern, blob)
        version = m.group(1) if m else None

        for cve_id, cvss, sev, max_vuln, summary in KB.get(product, []):
            if cve_id in seen:
                continue
            if version and max_vuln and _leq(version, max_vuln):
                status = "detected"
            elif version and max_vuln and not _leq(version, max_vuln):
                continue  # disclosed version is patched for this CVE
            else:
                status = "potential"  # version hidden -> cannot confirm patched
            seen.add(cve_id)
            out.append(Cve(
                id=cve_id, product=product, version_seen=version,
                cvss=cvss, severity=sev, summary=summary,
                status=status, url=_url(cve_id),
            ))
    # sort: detected first, then by cvss desc
    out.sort(key=lambda c: (c.status != "detected", -c.cvss))
    return out
