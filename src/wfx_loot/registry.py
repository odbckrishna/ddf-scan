"""Opt-in (--registry-lookups) npm registry metadata for Module 6.4. GET only, registry host only."""

from __future__ import annotations

import threading
from datetime import datetime
from urllib.parse import quote

import httpx

from wfx_loot.models import parse_time

NPM = "registry.npmjs.org"


class RegistryClient:
    def __init__(self, timeout: float = 20.0, max_lookups: int = 300, max_bytes: int = 15_000_000, transport: httpx.BaseTransport | None = None):
        self.max_lookups = max_lookups
        self.max_bytes = max_bytes
        self.lookups = 0
        self._cache: dict[str, dict | None] = {}
        self._lock = threading.Lock()
        self._client = httpx.Client(timeout=timeout, transport=transport, follow_redirects=False,
                                    headers={"User-Agent": "wfx-loot (read-only IOC scanner)", "Accept": "application/json"},
                                    event_hooks={"request": [self._guard]})

    @staticmethod
    def _guard(request: httpx.Request) -> None:
        if request.method != "GET" or request.url.host != NPM:
            raise RuntimeError(f"registry client refuses {request.method} {request.url.host}")

    def npm(self, name: str) -> dict | None:
        with self._lock:
            if name in self._cache:
                return self._cache[name]
            if self.lookups >= self.max_lookups:
                return None
            self.lookups += 1
        doc = None
        try:
            path = "@" + quote(name[1:], safe="") if name.startswith("@") else quote(name, safe="")
            r = self._client.get(f"https://{NPM}/{path}")
            if r.status_code == 200 and len(r.content) <= self.max_bytes:
                doc = r.json()
        except (httpx.HTTPError, ValueError):
            doc = None
        with self._lock:
            self._cache[name] = doc
        return doc

    def close(self) -> None:
        self._client.close()


def published_in_window(doc: dict | None, version: str, since: datetime) -> tuple[bool, str | None, str | None]:
    """(published_since, publisher, publish_time) for one version."""
    if not doc:
        return False, None, None
    t = parse_time((doc.get("time") or {}).get(version))
    ver = (doc.get("versions") or {}).get(version) or {}
    publisher = (ver.get("_npmUser") or {}).get("name")
    return (t is not None and t >= since), publisher, (doc.get("time") or {}).get(version)
