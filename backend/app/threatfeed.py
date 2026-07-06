"""Live threat-intelligence feed for the UI ticker.

Source: CISA Known Exploited Vulnerabilities (KEV) catalog — a free, public-domain
JSON feed of CVEs that are being actively exploited in the wild. No API key.
    https://www.cisa.gov/known-exploited-vulnerabilities-catalog

Cached in-process for an hour; falls back to a small bundled snapshot when offline
so the dashboard never renders empty.
"""
from __future__ import annotations

import time

import httpx

KEV_URL = (
    "https://www.cisa.gov/sites/default/files/feeds/"
    "known_exploited_vulnerabilities.json"
)

_CACHE: dict = {"ts": 0.0, "items": []}
_TTL = 3600  # 1 hour

# Minimal offline fallback (used only if the live fetch fails).
_FALLBACK = [
    {"id": "CVE-2024-3400", "title": "Palo Alto PAN-OS GlobalProtect command injection",
     "vendor": "Palo Alto", "severity": "critical",
     "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-3400", "date": "2024-04-12"},
    {"id": "CVE-2023-4966", "title": "Citrix NetScaler 'CitrixBleed' sensitive info disclosure",
     "vendor": "Citrix", "severity": "critical",
     "url": "https://nvd.nist.gov/vuln/detail/CVE-2023-4966", "date": "2023-10-10"},
    {"id": "CVE-2021-44228", "title": "Apache Log4j2 'Log4Shell' remote code execution",
     "vendor": "Apache", "severity": "critical",
     "url": "https://nvd.nist.gov/vuln/detail/CVE-2021-44228", "date": "2021-12-10"},
    {"id": "CVE-2024-6387", "title": "OpenSSH 'regreSSHion' unauth remote code execution",
     "vendor": "OpenBSD", "severity": "high",
     "url": "https://nvd.nist.gov/vuln/detail/CVE-2024-6387", "date": "2024-07-01"},
]


def _severity_for(ransomware: str) -> str:
    return "critical" if ransomware == "Known" else "high"


async def get_feed(limit: int = 24) -> dict:
    now = time.time()
    if _CACHE["items"] and now - _CACHE["ts"] < _TTL:
        return {"source": "cisa-kev (cached)", "items": _CACHE["items"][:limit]}

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(KEV_URL)
            resp.raise_for_status()
            data = resp.json()
        vulns = data.get("vulnerabilities", [])
        # newest first
        vulns.sort(key=lambda v: v.get("dateAdded", ""), reverse=True)
        items = [
            {
                "id": v.get("cveID"),
                "title": f"{v.get('vendorProject','')} {v.get('product','')}: "
                         f"{v.get('vulnerabilityName','')}".strip(),
                "vendor": v.get("vendorProject", ""),
                "severity": _severity_for(v.get("knownRansomwareCampaignUse", "")),
                "url": f"https://nvd.nist.gov/vuln/detail/{v.get('cveID')}",
                "date": v.get("dateAdded", ""),
            }
            for v in vulns[:60]
        ]
        _CACHE.update(ts=now, items=items)
        return {"source": "cisa-kev (live)", "items": items[:limit]}
    except Exception as exc:  # noqa: BLE001
        return {"source": f"fallback ({exc.__class__.__name__})", "items": _FALLBACK[:limit]}
