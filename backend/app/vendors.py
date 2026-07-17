"""Third-party / supply-chain risk detection (passive).

Banks and enterprises run on integrations — payment gateways, cloud, CRM, CDN.
Each is attack surface the bank doesn't fully control. This module fingerprints
which vendors a target integrates with (from response headers, HTML/JS markers,
cookies and CSP) and maps each to its characteristic supply-chain risk chain:

    Vendor  ->  known issues / CVEs  ->  misconfiguration classes  ->  secrets  ->  risk

Fully passive (one homepage fetch, reusing headers already captured), no auth,
no probing of the vendor. Detections become VendorRisk entries plus low-noise
findings so the supply-chain surface is visible in the report.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

import httpx

from .models import Finding, Severity, VendorRisk

USER_AGENT = "CausalRed-Scanner/0.1 (+authorized-assessment)"


# name, category, marker regex (searched over headers+body+cookies+csp), risk, notes, cves
VENDOR_DB: list[tuple] = [
    ("Razorpay", "Payment", r"razorpay|checkout\.razorpay\.com|rzp_", Severity.medium,
     "Payment gateway in scope for PCI-DSS. Verify webhook signature validation and that "
     "no rzp_live secret key ships client-side.", []),
    ("Stripe", "Payment", r"js\.stripe\.com|stripe\.com/v3|pk_live_|sk_live_", Severity.medium,
     "PCI-scoped. Ensure only publishable keys are client-side; secret keys server-only.", []),
    ("PayPal", "Payment", r"paypal\.com/sdk|paypalobjects\.com|braintreegateway", Severity.medium,
     "PCI-scoped payment flow. Validate IPN/webhook authenticity server-side.", []),
    ("AWS S3", "Cloud", r"s3[.-][a-z0-9-]*\.amazonaws\.com|x-amz-request-id|x-amz-bucket-region",
     Severity.high, "Check for public/misconfigured buckets and over-broad bucket policies; "
     "confirm no AWS keys in client code.", []),
    ("AWS CloudFront", "CDN", r"cloudfront\.net|x-amz-cf-id|via:.*cloudfront", Severity.low,
     "Verify origin is locked to CloudFront (OAC) and not directly reachable.", []),
    ("Microsoft Azure", "Cloud", r"azurewebsites\.net|azureedge\.net|blob\.core\.windows\.net|x-azure-ref",
     Severity.high, "Check for public blob containers and exposed storage account keys / SAS tokens.", []),
    ("Salesforce", "CRM", r"salesforce\.com|force\.com|visualforce|\.my\.salesforce", Severity.high,
     "Review Guest User / community sharing rules — a top cause of CRM data exposure.",
     ["CVE-2021-36373"]),
    ("Zoho", "SaaS", r"zoho\.com|zohostatic|zohopublic|zohocdn", Severity.medium,
     "Validate OAuth scopes and public-share links on Zoho apps.", []),
    ("Cloudflare", "CDN/WAF", r"cloudflare|cf-ray|__cf_bm", Severity.low,
     "Confirm origin IP isn't leaked (bypassing the WAF) and WAF rules are enabled.", []),
    ("Google Cloud / Firebase", "Cloud", r"firebaseio\.com|appspot\.com|googleapis\.com|gstatic\.com",
     Severity.medium, "Check Firebase DB rules (public read/write) and exposed API keys.", []),
    ("Zendesk", "Support", r"zendesk\.com|zdassets", Severity.low,
     "Review help-center privacy and agent-token exposure.", []),
    ("Twilio", "Comms", r"twilio\.com|twiml", Severity.medium,
     "Ensure Account SID/Auth Token are server-side only.", []),
    ("Okta / Auth0", "Identity", r"okta\.com|auth0\.com", Severity.medium,
     "Validate redirect-URI allow-lists and tenant misconfig; identity is a high-value target.", []),
]
_COMPILED = [(n, c, re.compile(rx, re.I), sev, notes, cves) for n, c, rx, sev, notes, cves in VENDOR_DB]


async def detect(url: str, headers: dict | None) -> tuple[list[VendorRisk], list[Finding]]:
    parsed = urlparse(url if "://" in url else "https://" + url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    hdr_blob = " ".join(f"{k}: {v}" for k, v in (headers or {}).items())

    body, cookies, csp = "", "", ""
    try:
        async with httpx.AsyncClient(
            follow_redirects=True, timeout=10.0,
            headers={"User-Agent": USER_AGENT}, verify=False,  # noqa: S501 read-only
        ) as client:
            r = await client.get(root)
            body = r.text[:60000]
            cookies = " ".join(r.headers.get_list("set-cookie"))
            csp = r.headers.get("content-security-policy", "")
    except Exception:  # noqa: BLE001
        pass

    haystack = f"{hdr_blob}\n{cookies}\n{csp}\n{body}"
    vendors: list[VendorRisk] = []
    findings: list[Finding] = []
    for name, category, rx, sev, notes, cves in _COMPILED:
        m = rx.search(haystack)
        if not m:
            continue
        via = ("header" if m.re.search(hdr_blob) else
               "cookie" if m.re.search(cookies) else
               "csp" if m.re.search(csp) else "body")
        vendors.append(VendorRisk(
            name=name, category=category, detected_via=via, risk=sev, notes=notes, cves=cves))
        if sev in (Severity.high, Severity.medium):
            findings.append(Finding(
                id=f"vendor-{name.split()[0].lower()}",
                title=f"Third-party dependency: {name} ({category})",
                severity=Severity.low if sev == Severity.medium else Severity.medium,
                category="Supply-Chain / Third-Party",
                evidence=f"Detected {name} via {via}. Supply-chain surface the org partly controls.",
                remediation=notes,
                mitre=["T1195", "T1199"],
            ))
    vendors.sort(key=lambda v: {Severity.high: 0, Severity.medium: 1, Severity.low: 2}.get(v.risk, 3))
    return vendors, findings
