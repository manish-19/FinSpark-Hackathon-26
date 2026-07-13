"""Bounded, authorized network port scan (nmap-style) — async TCP connect.

Wall-time is bounded by (ports / concurrency) * timeout, so a top-ports sweep at
high concurrency finishes in ~1-2s even when every port is filtered. Only runs
under the same authorization gate as active scanning; it is a connect scan +
light banner grab (no exploitation, no raw-socket/SYN tricks).

Exposed high-risk services (databases, RDP/SMB, cleartext admin) become findings
that flow into the causal graph + Z3 pipeline like any other observation.
"""
from __future__ import annotations

import asyncio
import socket
from urllib.parse import urlparse

from .models import Finding, Severity

CONCURRENCY = 200
TIMEOUT = 1.0
BANNER_TIMEOUT = 0.6

# curated "top ports" with service name + risk-if-internet-exposed
PORTS: dict[int, tuple[str, Severity, str]] = {
    21: ("ftp", Severity.high, "Cleartext file transfer / creds."),
    22: ("ssh", Severity.info, "Admin service — restrict by source IP."),
    23: ("telnet", Severity.critical, "Cleartext remote admin — never expose."),
    25: ("smtp", Severity.low, "Mail relay — check for open relay."),
    53: ("dns", Severity.low, "DNS — check for recursion/AXFR."),
    110: ("pop3", Severity.medium, "Cleartext mail retrieval."),
    135: ("msrpc", Severity.high, "Windows RPC exposed."),
    139: ("netbios", Severity.high, "NetBIOS exposed."),
    143: ("imap", Severity.medium, "Cleartext mail."),
    445: ("smb", Severity.critical, "SMB exposed — ransomware/wormable surface."),
    1433: ("mssql", Severity.critical, "Database exposed to network."),
    1521: ("oracle", Severity.critical, "Database exposed to network."),
    2049: ("nfs", Severity.high, "Network file share exposed."),
    2375: ("docker", Severity.critical, "Unauth Docker API = host takeover."),
    3306: ("mysql", Severity.critical, "Database exposed to network."),
    3389: ("rdp", Severity.high, "RDP exposed — brute-force/BlueKeep surface."),
    4444: ("metasploit", Severity.high, "Common C2/handler port open."),
    5432: ("postgres", Severity.critical, "Database exposed to network."),
    5900: ("vnc", Severity.high, "Remote desktop exposed."),
    5985: ("winrm", Severity.medium, "Windows remote management exposed."),
    6379: ("redis", Severity.critical, "Redis often unauth = RCE/data theft."),
    7001: ("weblogic", Severity.high, "WebLogic — frequent RCE target."),
    9200: ("elasticsearch", Severity.critical, "ES often unauth = data theft."),
    11211: ("memcached", Severity.high, "Memcached — amplification/data leak."),
    15672: ("rabbitmq", Severity.medium, "Broker mgmt UI exposed."),
    27017: ("mongodb", Severity.critical, "MongoDB often unauth = data theft."),
    80: ("http", Severity.info, "Web service."),
    443: ("https", Severity.info, "Web service (TLS)."),
    8080: ("http-alt", Severity.info, "Alt web service."),
    8443: ("https-alt", Severity.info, "Alt web service (TLS)."),
    8000: ("http-alt", Severity.info, "Alt web service."),
    8888: ("http-alt", Severity.info, "Alt web service."),
}


async def _probe(host: str, port: int, sem: asyncio.Semaphore) -> dict | None:
    async with sem:
        try:
            fut = asyncio.open_connection(host, port)
            reader, writer = await asyncio.wait_for(fut, timeout=TIMEOUT)
        except Exception:  # noqa: BLE001 - closed/filtered/refused
            return None
        banner = ""
        try:
            data = await asyncio.wait_for(reader.read(80), timeout=BANNER_TIMEOUT)
            banner = data.decode("latin-1", "ignore").strip().replace("\r", " ").replace("\n", " ")
        except Exception:  # noqa: BLE001
            pass
        finally:
            writer.close()
        return {"port": port, "banner": banner[:80]}


async def scan(url_or_host: str) -> dict:
    parsed = urlparse(url_or_host if "://" in url_or_host else "https://" + url_or_host)
    host = parsed.hostname or url_or_host
    try:
        socket.gethostbyname(host)
    except Exception:  # noqa: BLE001
        return {"open": [], "findings": []}

    sem = asyncio.Semaphore(CONCURRENCY)
    results = await asyncio.gather(*(_probe(host, p, sem) for p in PORTS))
    open_ports = [r for r in results if r]

    findings: list[Finding] = []
    ports_out: list[dict] = []
    for r in sorted(open_ports, key=lambda x: x["port"]):
        name, sev, why = PORTS[r["port"]]
        ports_out.append({"port": r["port"], "service": name, "state": "open", "banner": r["banner"]})
        if sev in (Severity.info,):
            continue
        findings.append(Finding(
            id=f"net-port-{r['port']}",
            title=f"Exposed service: {name} (port {r['port']})",
            severity=sev,
            category="Network Exposure",
            evidence=f"TCP {r['port']}/{name} open"
                     + (f" — banner: {r['banner']}" if r["banner"] else "") + f". {why}",
            remediation=f"Firewall port {r['port']} to trusted sources; disable if unused; "
                        f"require auth/TLS.",
            mitre=["T1046", "T1190"],
        ))
    return {"open": ports_out, "findings": findings}
