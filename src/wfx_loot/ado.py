"""Read-only Azure DevOps REST client: GET only, host allow-list, throttling aware, paging, retries.

Structural guarantees (enforced on every request by an httpx event hook, not by convention):
  * only GET/HEAD requests can leave this client;
  * only dev.azure.com (the organisation's REST APIs, build logs and run summaries) and
    auditservice.dev.azure.com (audit log) can be contacted - Telegram and IOC hosts are unreachable;
  * the token is never logged or echoed in errors.

Authentication uses a Microsoft Entra access token or the Azure Pipelines OAuth job token
(System.AccessToken), both sent as Bearer tokens. Without a token only public projects are readable.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any, Callable, Iterator
from urllib.parse import quote

import httpx

log = logging.getLogger("wfx_loot.ado")

ALLOWED_HOSTS = ("dev.azure.com", "auditservice.dev.azure.com")
API = "7.1"
PREVIEW = {
    "variablegroups": "7.1-preview.2",
    "securefiles": "7.1-preview.1",
    "serviceendpoint": "7.1-preview.4",
    "pipelinepermissions": "7.1-preview.1",
    "generalsettings": "7.1-preview.1",
    "importrequests": "7.1-preview.1",
    "audit": "7.1-preview.1",
}
_OPTIONAL = (401, 403, 404, 409, 410)


class AzureError(RuntimeError):
    def __init__(self, status: int, message: str, path: str = ""):
        super().__init__(f"Azure DevOps API {status} for {path}: {message}")
        self.status = status
        self.path = path


class NotAvailable(AzureError):
    """401/403/404: the token cannot read it, or it does not exist."""


class RateLimitExhausted(AzureError):
    pass


class ReadOnlyViolation(RuntimeError):
    pass


def enc(value: str) -> str:
    return quote(str(value), safe="")


class AzureDevOpsClient:
    def __init__(self, token: str | None = None, bearer: bool = True, timeout: float = 30.0,
                 transport: httpx.BaseTransport | None = None, max_wait: float = 900.0,
                 sleep: Callable[[float], None] = time.sleep, retries: int = 4):
        self.token = token
        self.max_wait = max_wait
        self.retries = retries
        self._sleep = sleep
        self._lock = threading.Lock()
        self._pause_until = 0.0
        self._cache: dict[str, Any] = {}
        self.requests = 0
        headers = {"Accept": "application/json", "User-Agent": "wfx-loot (read-only IOC scanner)"}
        auth = None
        if token and bearer:
            headers["Authorization"] = f"Bearer {token}"
        elif token:
            auth = ("", token)
        self._client = httpx.Client(headers=headers, auth=auth, timeout=timeout, transport=transport,
                                    follow_redirects=False, event_hooks={"request": [self._guard]})

    # ------------------------------------------------------------------ guards

    @staticmethod
    def _guard(request: httpx.Request) -> None:
        if request.method not in ("GET", "HEAD"):
            raise ReadOnlyViolation(f"refusing {request.method}: wfx-loot is read-only")
        if request.url.scheme != "https" or (request.url.host or "").lower() not in ALLOWED_HOSTS:
            raise ReadOnlyViolation(f"refusing request to non-allow-listed host {request.url.host}")

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "AzureDevOpsClient":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()

    # ------------------------------------------------------------------ core

    @staticmethod
    def url(org: str, path: str, host: str = "dev.azure.com") -> str:
        return f"https://{host}/{enc(org)}/{path.lstrip('/')}"

    def _wait_if_paused(self) -> None:
        with self._lock:
            delay = self._pause_until - time.time()
        if delay > 0:
            if delay > self.max_wait:
                raise RateLimitExhausted(429, f"throttled for {int(delay)}s (> --max-wait); resume later with --resume")
            log.warning("Azure DevOps throttling: pausing %.0fs", delay)
            self._sleep(delay)

    def _pause(self, seconds: float) -> None:
        with self._lock:
            self._pause_until = max(self._pause_until, time.time() + seconds)

    def request(self, url: str, params: dict | None = None, api: str | None = API, accept: str | None = None) -> httpx.Response:
        query = dict(params or {})
        if api:
            query.setdefault("api-version", api)
        attempt = 0
        while True:
            self._wait_if_paused()
            attempt += 1
            try:
                resp = self._client.get(url, params=query, headers={"Accept": accept} if accept else None)
            except ReadOnlyViolation:
                raise
            except httpx.HTTPError as exc:
                if attempt > self.retries:
                    raise AzureError(0, f"network error: {exc.__class__.__name__}", _short(url)) from exc
                self._sleep(min(30, 2 ** attempt))
                continue
            self.requests += 1
            retry_after = resp.headers.get("retry-after")
            if resp.status_code in (429, 503) and attempt <= self.retries:
                wait = _seconds(retry_after) or min(60.0, 5.0 * attempt)
                if wait > self.max_wait:
                    raise RateLimitExhausted(resp.status_code, f"throttled for {int(wait)}s; resume later with --resume", _short(url))
                self._pause(wait)
                continue
            if retry_after and resp.status_code < 400:
                # Azure DevOps announces delays on successful responses; slow down before the next call.
                wait = _seconds(retry_after) or 0
                if wait:
                    self._pause(min(wait, self.max_wait))
            if resp.status_code >= 500 and attempt <= self.retries:
                self._sleep(min(30, 2 ** attempt))
                continue
            return resp

    def _check(self, resp: httpx.Response, url: str, optional: bool) -> None:
        status = resp.status_code
        if status == 203 or 300 <= status < 400:
            status = 401  # sign-in page / redirect: not authenticated
        elif status < 400 and "json" not in resp.headers.get("content-type", "json") and resp.content:
            status = 401
        if status < 400:
            return
        msg = _message(resp)
        if status in _OPTIONAL and optional:
            raise NotAvailable(status, msg, _short(url))
        if status == 429:
            raise RateLimitExhausted(status, msg, _short(url))
        raise AzureError(status, msg, _short(url))

    def get(self, url: str, params: dict | None = None, api: str | None = API, optional: bool = False) -> Any:
        resp = self.request(url, params, api)
        self._check(resp, url, optional)
        return resp.json() if resp.content else None

    def get_optional(self, url: str, params: dict | None = None, api: str | None = API) -> tuple[Any, int]:
        """(json, status); 401/403/404/409/410 give (None, status) instead of raising."""
        try:
            return self.get(url, params, api, optional=True), 200
        except NotAvailable as exc:
            return None, exc.status

    def cached(self, url: str, params: dict | None = None, api: str | None = API) -> tuple[Any, int]:
        """get_optional, memoised: project-level data (policies, service connections) is shared by repositories."""
        key = url + "?" + "&".join(f"{k}={v}" for k, v in sorted((params or {}).items())) + f"#{api}"
        with self._lock:
            if key in self._cache:
                return self._cache[key]
        value = self.get_optional(url, params, api)
        with self._lock:
            self._cache[key] = value
        return value

    def get_text(self, url: str, max_bytes: int = 20_000_000, api: str | None = API) -> str | None:
        """Build logs / run-summary attachments (dev.azure.com only). None when unavailable."""
        resp = self.request(url, None, api, accept="text/plain, application/octet-stream, */*")
        if resp.status_code != 200:
            return None
        return resp.content[:max_bytes].decode("utf-8", "replace")

    def values(self, url: str, params: dict | None = None, api: str | None = API, limit: int | None = None,
               stop: Callable[[dict], bool] | None = None, optional: bool = False) -> Iterator[dict]:
        """Continuation-token paging (x-ms-continuationtoken header or continuationToken in the body)."""
        query = dict(params or {})
        count = 0
        while True:
            resp = self.request(url, query, api)
            self._check(resp, url, optional)
            data = resp.json() if resp.content else {}
            items = data.get("value", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
            for item in items:
                if stop is not None and stop(item):
                    return
                yield item
                count += 1
                if limit is not None and count >= limit:
                    return
            token = resp.headers.get("x-ms-continuationtoken") or (data.get("continuationToken") if isinstance(data, dict) else None)
            if not token or not items:
                return
            query["continuationToken"] = token

    def skip_pages(self, url: str, params: dict | None = None, api: str | None = API, limit: int = 1000, page: int = 200,
                   stop: Callable[[dict], bool] | None = None, optional: bool = False) -> Iterator[dict]:
        """$top/$skip paging (pull requests, pushes)."""
        skip = 0
        while skip < limit:
            top = min(page, limit - skip)
            resp = self.request(url, {**(params or {}), "$top": top, "$skip": skip}, api)
            self._check(resp, url, optional)
            data = resp.json() if resp.content else {}
            items = data.get("value", []) if isinstance(data, dict) else []
            for item in items:
                if stop is not None and stop(item):
                    return
                yield item
            if len(items) < top:
                return
            skip += len(items)


def _seconds(value: str | None) -> float | None:
    try:
        return max(0.0, float(value)) if value else None
    except ValueError:
        return None


def _short(url: str) -> str:
    return url.split("?", 1)[0].replace("https://", "")


def _message(resp: httpx.Response) -> str:
    try:
        data = resp.json()
        if isinstance(data, dict) and data.get("message"):
            return str(data["message"])[:300]
    except ValueError:
        pass
    if resp.status_code in (203, 302, 401):
        return "authentication required (sign in with Microsoft Entra ID)"
    return resp.reason_phrase or "error"
