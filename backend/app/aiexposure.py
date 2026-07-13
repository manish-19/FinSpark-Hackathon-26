"""AI-crawler exposure checks (data-governance / leakage angle).

Passive, non-intrusive: fetches robots.txt, the homepage, and a couple of
well-known policy files, then evaluates whether AI engines (GPTBot, ClaudeBot,
PerplexityBot, Google-Extended, CCBot, Bytespider, …) can crawl, parse and
ingest the site — and whether that ingestion leaks site structure or PII.

Framed as security/governance, not SEO: uncontrolled AI ingestion means your
content (and any exposed PII or internal paths) is silently absorbed into model
training sets and answer engines, outside your data-governance boundary.
"""
from __future__ import annotations

import re
from urllib.parse import urljoin, urlparse

import httpx

from .models import AiCheck, Finding, Severity

USER_AGENT = "CausalRed-Scanner/0.1 (+authorized-assessment)"

# Major AI crawler user-agents (training + answer-engine + image ingestion).
AI_BOTS = [
    "GPTBot", "ChatGPT-User", "OAI-SearchBot", "ClaudeBot", "Claude-Web",
    "anthropic-ai", "PerplexityBot", "Google-Extended", "CCBot", "Bytespider",
    "Amazonbot", "Applebot-Extended", "meta-externalagent", "cohere-ai",
    "Diffbot", "ImagesiftBot", "YouBot", "Omgilibot",
]
# The high-traffic ones we specifically flag if left unblocked.
NOTABLE = {"gptbot", "claudebot", "google-extended", "ccbot", "perplexitybot", "bytespider"}

_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_SENSITIVE = ("admin", "api", "internal", "private", "backup", "staging", "secret", ".git")


def _parse_robots(text: str) -> dict[str, list[str]]:
    """user-agent (lowercased) -> list of Disallow paths. Handles grouped agents."""
    groups: dict[str, list[str]] = {}
    current: list[str] = []
    for raw in text.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, val = (p.strip() for p in line.split(":", 1))
        key = key.lower()
        if key == "user-agent":
            ua = val.lower()
            current = groups.setdefault(ua, [])
        elif key == "disallow" and current is not None:
            current.append(val)
    return groups


def _blocked(groups: dict[str, list[str]], bot: str) -> bool:
    b = bot.lower()
    for ua in (b, "*"):
        if any(d.strip() == "/" for d in groups.get(ua, [])):
            return True
    return False


async def evaluate(url: str) -> tuple[list[AiCheck], list[Finding]]:
    parsed = urlparse(url if "://" in url else "https://" + url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    checks: list[AiCheck] = []
    findings: list[Finding] = []

    async def add(cid, label, status, detail=""):
        checks.append(AiCheck(id=cid, label=label, status=status, detail=detail))

    async with httpx.AsyncClient(
        follow_redirects=True, timeout=10.0,
        headers={"User-Agent": USER_AGENT}, verify=False,  # noqa: S501 read-only
    ) as client:
        async def get(path):
            try:
                return await client.get(urljoin(root, path))
            except Exception:  # noqa: BLE001
                return None

        robots = await get("/robots.txt")
        home = await get("/")
        llms = await get("/llms.txt")
        aitxt = await get("/ai.txt")
        sitemap = await get("/sitemap.xml")

        robots_txt = robots.text if robots and robots.status_code == 200 else ""
        groups = _parse_robots(robots_txt)
        home_body = home.text if home else ""
        home_headers = {k.lower(): v for k, v in (home.headers.items() if home else [])}

        # 1 — robots.txt present (crawl governance baseline)
        await add("robots", "robots.txt crawl policy",
                  "protected" if robots_txt else "exposed",
                  "Present." if robots_txt else "Absent — no crawl governance at all.")

        # 2 — AI crawlers allowed
        allowed = [b for b in AI_BOTS if not _blocked(groups, b)]
        notable_allowed = [b for b in allowed if b.lower() in NOTABLE]
        await add("ai-bots", "AI crawler access",
                  "exposed" if notable_allowed else "protected",
                  f"{len(allowed)}/{len(AI_BOTS)} AI crawlers not blocked"
                  + (f" (incl. {', '.join(notable_allowed)})" if notable_allowed else ""))
        if notable_allowed:
            findings.append(Finding(
                id="ai-crawlers-unblocked",
                title="Major AI crawlers can freely ingest this site",
                severity=Severity.medium,
                category="AI Data Governance",
                evidence=f"robots.txt does not block: {', '.join(notable_allowed)}.",
                remediation="Disallow AI crawler user-agents in robots.txt, set "
                            "'X-Robots-Tag: noai, noimageai', and publish an llms.txt policy.",
                mitre=["T1592", "T1590"],
            ))

        # 3 — X-Robots-Tag AI directives
        xrt = home_headers.get("x-robots-tag", "").lower()
        await add("x-robots-tag", "X-Robots-Tag AI directives",
                  "protected" if ("noai" in xrt or "noimageai" in xrt) else "info",
                  xrt or "No noai/noimageai directive set.")

        # 4 / 5 — llms.txt / ai.txt policy files
        await add("llms-txt", "llms.txt AI-usage policy",
                  "protected" if (llms and llms.status_code == 200) else "info",
                  "Published." if (llms and llms.status_code == 200) else "Not published.")
        await add("ai-txt", "ai.txt policy",
                  "protected" if (aitxt and aitxt.status_code == 200) else "info",
                  "Published." if (aitxt and aitxt.status_code == 200) else "Not published.")

        # 6 — TDM reservation (EU text-&-data-mining opt-out)
        tdm = "tdm-reservation" in xrt or "tdm-reservation" in home_body.lower()
        await add("tdm", "TDM opt-out (EU) present", "protected" if tdm else "info",
                  "Declared." if tdm else "No text-&-data-mining reservation declared.")

        # 7 — robots.txt discloses sensitive paths (leaks structure to bots + attackers)
        disallows = [d for ds in groups.values() for d in ds]
        leaked = sorted({p for p in disallows for s in _SENSITIVE if s in p.lower()})
        await add("robots-leak", "Sensitive paths in robots.txt",
                  "exposed" if leaked else "protected",
                  f"Discloses: {', '.join(leaked[:6])}" if leaked else "No sensitive paths listed.")
        if leaked:
            findings.append(Finding(
                id="ai-robots-path-leak",
                title="robots.txt discloses internal paths to crawlers",
                severity=Severity.low,
                category="AI Data Governance",
                evidence=f"Disallow entries reveal: {', '.join(leaked[:8])}.",
                remediation="Don't enumerate secret paths in robots.txt; enforce authz instead.",
                mitre=["T1592"],
            ))

        # 8 — sitemap URL inventory exposure
        smap = sitemap.text if sitemap and sitemap.status_code == 200 else ""
        url_count = smap.count("<loc>")
        await add("sitemap", "Sitemap URL inventory",
                  "info" if url_count else "protected",
                  f"{url_count} URLs handed to crawlers." if url_count else "No sitemap.xml.")

        # 9 — PII scrapeable in homepage HTML
        emails = sorted(set(_EMAIL.findall(home_body)))[:10]
        await add("pii", "Scrapeable PII (emails) in HTML",
                  "exposed" if emails else "protected",
                  f"{len(emails)} email(s) exposed in page source." if emails else "None found.")
        if emails:
            findings.append(Finding(
                id="ai-pii-scrapeable",
                title="Personal data (emails) is scrapeable by AI crawlers",
                severity=Severity.medium,
                category="AI Data Governance",
                evidence=f"Emails in HTML source: {', '.join(emails[:5])}"
                         + (" …" if len(emails) > 5 else "") + ".",
                remediation="Obfuscate or gate contact data; it is being ingested into LLMs.",
                mitre=["T1592", "T1119"],
            ))

        # 10 — structured data (machine-ingestible)
        struct = "application/ld+json" in home_body or "schema.org" in home_body or "itemscope" in home_body
        await add("structured", "Structured data (schema.org/JSON-LD)", "info" if struct else "info",
                  "Present — content is trivially machine-parseable." if struct else "None detected.")

        # 11 — Open Graph (answer-engine surfacing)
        og = 'property="og:' in home_body or "property='og:" in home_body
        await add("opengraph", "Open Graph metadata", "info" if og else "info",
                  "Present — optimized for AI/answer-engine surfacing." if og else "None.")

        # 12 — server-rendered content volume (ingestibility)
        text_only = re.sub(r"<[^>]+>", " ", home_body)
        words = len(text_only.split())
        await add("ssr", "Server-rendered text volume",
                  "info", f"~{words} words rendered server-side (crawler-ingestible).")

    return checks, findings
