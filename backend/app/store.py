"""Persistence. In-memory by default; transparently uses Redis if REDIS_URL is set.

Kept tiny and dependency-optional so the demo runs with zero infrastructure,
while still showing the Redis-backed path for 'scalable, real-time inference'.
"""
from __future__ import annotations

import json
import os
from typing import Optional

from .models import ScanResult, Site

_REDIS_URL = os.getenv("REDIS_URL")


class _MemoryStore:
    def __init__(self) -> None:
        self.sites: dict[str, Site] = {}
        self.scans: dict[str, ScanResult] = {}

    def save_site(self, site: Site) -> None:
        self.sites[site.id] = site

    def get_site(self, sid: str) -> Optional[Site]:
        return self.sites.get(sid)

    def list_sites(self) -> list[Site]:
        return sorted(self.sites.values(), key=lambda s: s.attached_at, reverse=True)

    def delete_site(self, sid: str) -> bool:
        return self.sites.pop(sid, None) is not None

    def save_scan(self, scan: ScanResult) -> None:
        self.scans[scan.id] = scan

    def get_scan(self, sid: str) -> Optional[ScanResult]:
        return self.scans.get(sid)


class _RedisStore(_MemoryStore):
    def __init__(self, url: str) -> None:
        super().__init__()
        import redis  # lazy import; only needed if REDIS_URL set

        self.r = redis.from_url(url, decode_responses=True)

    def save_site(self, site: Site) -> None:
        super().save_site(site)
        self.r.hset("sites", site.id, site.model_dump_json())

    def save_scan(self, scan: ScanResult) -> None:
        super().save_scan(scan)
        self.r.set(f"scan:{scan.id}", scan.model_dump_json(), ex=86400)


def _build():
    if _REDIS_URL:
        try:
            return _RedisStore(_REDIS_URL)
        except Exception as exc:  # noqa: BLE001
            print(f"[store] Redis unavailable ({exc}); falling back to memory.")
    return _MemoryStore()


store = _build()
