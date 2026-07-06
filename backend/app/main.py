"""Causal Red API — FastAPI application."""
from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timezone

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

from . import __version__, threatfeed
from .models import ScanRequest, ScanResult, Site
from .neural import planner, scorer
from .pipeline import assess
from .store import store

app = FastAPI(title="Causal Red API", version=__version__)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


@app.get("/api/health")
async def health() -> dict:
    return {
        "status": "ok",
        "version": __version__,
        "engines": {
            "scanner": "passive-recon-v1",
            "causal": "rule-scm-v1",
            "verifier": "z3",
            "risk": scorer.backend,
            "planner": planner.backend,
        },
    }


@app.get("/api/threatfeed")
async def threat_feed(limit: int = 24) -> dict:
    """Live 'latest attacks & CVEs' feed (CISA KEV) for the UI ticker."""
    return await threatfeed.get_feed(limit)


@app.get("/api/sites", response_model=list[Site])
async def list_sites() -> list[Site]:
    return store.list_sites()


@app.post("/api/sites", response_model=Site, status_code=201)
async def attach_site(req: ScanRequest) -> Site:
    if not req.url.strip():
        raise HTTPException(400, "url is required")
    site = Site(
        id=uuid.uuid4().hex[:12],
        url=req.url.strip(),
        label=req.label or req.url.strip(),
        attached_at=_now(),
    )
    store.save_site(site)
    return site


@app.delete("/api/sites/{site_id}", status_code=204)
async def detach_site(site_id: str) -> None:
    if not store.delete_site(site_id):
        raise HTTPException(404, "site not found")


async def _run_pipeline(scan_id: str, site: Site | None, authorized: bool) -> None:
    scan = store.get_scan(scan_id)
    if scan is None:
        return
    scan.status = "scanning"
    store.save_scan(scan)
    try:
        # active probes require BOTH operator attestation (authorized) AND that the
        # target is an attached/owned site — enforced here, not trusted from the client.
        await assess(scan, authorized=authorized and site is not None)
    except Exception as exc:  # noqa: BLE001
        scan.status = "error"
        scan.error = str(exc)
    store.save_scan(scan)
    if site is not None and scan.status == "complete":
        site.last_scan_id = scan.id
        site.last_risk_score = scan.risk_score
        site.last_grade = scan.grade
        store.save_site(site)


@app.post("/api/scans", response_model=ScanResult, status_code=202)
async def create_scan(req: ScanRequest) -> ScanResult:
    site = None
    for s in store.list_sites():
        if s.url == req.url.strip() or s.id == req.label:
            site = s
            break
    scan = ScanResult(
        id=uuid.uuid4().hex[:12],
        url=req.url.strip(),
        label=req.label,
        created_at=_now(),
        status="queued",
        mode=req.mode,
    )
    store.save_scan(scan)
    # fire-and-forget; frontend polls GET /api/scans/{id}
    asyncio.create_task(_run_pipeline(scan.id, site, req.authorized))
    return scan


@app.get("/api/scans/{scan_id}", response_model=ScanResult)
async def get_scan(scan_id: str) -> ScanResult:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "scan not found")
    return scan


@app.get("/api/scans/{scan_id}/redteam")
async def red_team(scan_id: str) -> dict:
    scan = store.get_scan(scan_id)
    if scan is None:
        raise HTTPException(404, "scan not found")
    goals = [n.label for n in scan.causal.nodes if n.kind == "goal"]
    return {"scan_id": scan_id, "goals": goals, "next_actions": planner.next_actions(goals)}
