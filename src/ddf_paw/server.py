"""Web application: JSON API + static single-page UI (no CDN; optional Microsoft Entra or GitHub sign-in)."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
import logging
import mimetypes
import os
import secrets
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from fnmatch import fnmatch
from pathlib import Path
from typing import Any, Callable

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from ddf_paw import __version__
from ddf_paw.azure import AzureApiError, AzureCatalog, discover_organizations, repo_url_for, valid_name, valid_org
from ddf_paw.azure_auth import ADO_SCOPE
from ddf_paw.azure_cli import AzureCliCredential
from ddf_paw.config import Settings
from ddf_paw.consolidate import batch_summary, consolidate
from ddf_paw.demo import DEMO_ORG, DemoCatalog, DemoGitHubCatalog, demo_github_lookup, demo_lookup
from ddf_paw.engine import run_scan
from ddf_paw.github import GitHubApiError, GitHubCatalog, account_login
from ddf_paw.github_auth import GitHubAuthError, GitHubCliCredential, poll_device_flow, start_device_flow
from ddf_paw.models import ScanWindow
from ddf_paw.registry import CHECKS, THREAT_PACKS, load_all
from ddf_paw.repo_url import (
    GITHUB_HOST,
    RepoRef,
    RepoUrlError,
    github_url_for,
    parse_local_folder,
    parse_repo_url,
    valid_github_owner,
    valid_github_repo,
    validate_host,
)
from ddf_paw.store import Store

log = logging.getLogger("ddf_paw")
mimetypes.add_type("application/manifest+json", ".webmanifest")
mimetypes.add_type("image/svg+xml", ".svg")
WEB_DIR = Path(__file__).parent / "web"

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
    "connect-src 'self' https://login.microsoftonline.com; font-src 'self'; frame-ancestors 'none'; "
    "base-uri 'none'; form-action 'self'; object-src 'none'"
)


class ScanOptions(BaseModel):
    """Leave both out for a deep scan. With `since` (and optionally `until`, default now): a date-range scan."""

    since: datetime | None = None
    until: datetime | None = None


class ScanRequest(ScanOptions):
    url: str | None = Field(None, max_length=2048)
    path: str | None = Field(None, max_length=4096)  # a folder on this server (DDF_ALLOW_LOCAL)


class VerdictRequest(BaseModel):
    verdict: str | None = Field(None, pattern="^(right|wrong)$")
    note: str | None = Field(None, max_length=2000)


class BatchRepo(BaseModel):
    project: str = Field("", max_length=256)  # Azure DevOps project; GitHub has none
    name: str = Field(..., min_length=1, max_length=256)


class BatchRequest(ScanOptions):
    platform: str = Field("azure", pattern="^(azure|github)$")
    org: str = Field(..., min_length=1, max_length=50)  # Azure DevOps organization or GitHub owner
    repos: list[BatchRepo] = Field(..., min_length=1, max_length=100)
    name: str | None = Field(None, max_length=120)


CATALOG_TTL = 300  # seconds an organization/project/repository listing is reused


def scan_window(opts: ScanOptions) -> ScanWindow | None:
    """The request's date range, or None for a deep scan. Raises HTTP 400 for an impossible range."""
    if opts.since is None:
        if opts.until is not None:
            raise HTTPException(status_code=400, detail="Choose a start date for the date range.")
        return None
    since = opts.since if opts.since.tzinfo else opts.since.replace(tzinfo=timezone.utc)
    now = datetime.now(timezone.utc).astimezone(since.tzinfo)
    if since > now:
        raise HTTPException(status_code=400, detail="The start date is in the future.")
    until, until_now = opts.until, opts.until is None
    if until is not None:
        until = until if until.tzinfo else until.replace(tzinfo=timezone.utc)
        if until >= now:
            until, until_now = None, True
    try:
        return ScanWindow(since, until or now, until_now)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def window_key(window: ScanWindow | None) -> str:
    return "deep" if window is None else f"{window.since.isoformat()}|{'now' if window.until_now else window.until.isoformat()}"


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    load_all()
    store = Store(settings.db_path)
    pool = ThreadPoolExecutor(max_workers=settings.workers, thread_name_prefix="scan")
    app = FastAPI(title="DDF-Paw", version=__version__, docs_url="/api/docs", redoc_url=None, openapi_url="/api/openapi.json")
    app.state.settings = settings
    app.state.store = store

    expected_auth = None
    if settings.basic_auth:
        expected_auth = "Basic " + base64.b64encode(settings.basic_auth.encode()).decode()

    @app.middleware("http")
    async def guard(request: Request, call_next):
        if expected_auth and request.url.path != "/api/health":
            supplied = request.headers.get("authorization", "")
            if not secrets.compare_digest(supplied.encode(), expected_auth.encode()):
                return Response(status_code=401, headers={"WWW-Authenticate": 'Basic realm="DDF-Paw"'})
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    modes: dict[str, str] = {}  # scan id -> window_key, so a running scan is reused only for the same mode

    def execute(scan_id: str, url: str | RepoRef, token: str | None = None, window: ScanWindow | None = None,
                github_token: str | None = None) -> None:
        def sink(stage: str, progress: float, message: str) -> None:
            store.progress(scan_id, stage, progress, message)

        try:
            report = run_scan(url, replace(settings, azure_token=token, github_token=github_token), progress=sink,
                              scan_id=scan_id, window=window)
            store.finish(scan_id, report)
        except Exception as exc:  # surface every failure to the UI
            log.exception("scan %s failed", scan_id)
            store.fail(scan_id, str(exc) or exc.__class__.__name__)

    def execute_demo(scan_id: str, project: str, repo: str, window: ScanWindow | None = None, platform: str = "azure") -> None:
        """Demo mode: scan a synthetic repository of the fictitious organization (no network)."""
        from ddf_paw.demo import build_demo, cleanup_demo

        def sink(stage: str, progress: float, message: str) -> None:
            store.progress(scan_id, stage, progress, message)

        path = None
        try:
            sink("clone", 0.01, "Generating the synthetic demo repository")
            settings.work_dir.mkdir(parents=True, exist_ok=True)
            ref, client, path = build_demo(settings.work_dir, repo=repo, project=project, platform=platform)
            api = {"github_client": client} if platform == "github" else {"azure_client": client}
            report = run_scan(ref, settings, progress=sink, scan_id=scan_id, window=window, **api)
            report["repo"]["provider"] = platform
            report["repo"]["demo"] = True
            store.finish(scan_id, report)
        except Exception as exc:
            log.exception("demo scan %s failed", scan_id)
            store.fail(scan_id, str(exc) or exc.__class__.__name__)
        finally:
            if path is not None:
                cleanup_demo(path)

    # ------------------------------------------------------------------ Azure DevOps catalog

    cache: dict[tuple, tuple[float, Any]] = {}
    cache_lock = threading.Lock()

    def cached(key: tuple, producer: Callable[[], Any], refresh: bool = False) -> Any:
        now = time.monotonic()
        with cache_lock:
            hit = cache.get(key)
            if hit and hit[0] > now and not refresh:
                return hit[1]
        value = producer()
        with cache_lock:
            cache[key] = (now + CATALOG_TTL, value)
            if len(cache) > 512:
                for k in [k for k, (exp, _) in cache.items() if exp <= now] or list(cache)[:128]:
                    cache.pop(k, None)
        return value

    def browse_enabled() -> bool:
        return any(fnmatch("dev.azure.com", pattern) for pattern in settings.allowed_hosts)

    def is_demo_org(org: str) -> bool:
        return settings.demo and org.lower() == DEMO_ORG

    def redirect_uri() -> str:
        return settings.azure_redirect_uri or f"http://localhost:{settings.port}/"

    az_cli = AzureCliCredential(settings.azure_tenant_id) if settings.azure_cli else None

    def signed_in_token(request: Request) -> tuple[str | None, str]:
        """The browser's Microsoft sign-in if any, else the Azure CLI sign-in when DDF_AZURE_CLI is on."""
        token = request.headers.get("x-azure-devops-token", "").strip()
        if not token:
            cli_token = az_cli.try_token() if az_cli else None
            return (cli_token, "azure-cli") if cli_token else (None, "anonymous")
        if len(token) > 16_384:
            raise HTTPException(status_code=400, detail="Invalid Azure DevOps access token.")
        return token, hashlib.sha256(token.encode("utf-8")).hexdigest()

    def oauth_enabled() -> bool:
        return bool(settings.azure_client_id)

    # ------------------------------------------------------------------ GitHub sign-in

    gh_cli = GitHubCliCredential() if settings.github_cli else None

    def signed_in_github(request: Request) -> tuple[str | None, str]:
        """The browser's GitHub sign-in if any, else the GitHub CLI sign-in when DDF_GITHUB_CLI is on."""
        token = request.headers.get("x-github-token", "").strip()
        if not token:
            cli_token = gh_cli.try_token() if gh_cli else None
            return (cli_token, "github-cli") if cli_token else (None, "anonymous")
        if len(token) > 1000 or any(ch.isspace() for ch in token):
            raise HTTPException(status_code=400, detail="Invalid GitHub access token.")
        return token, "gh:" + hashlib.sha256(token.encode("utf-8")).hexdigest()

    def github_browse_enabled() -> bool:
        return any(fnmatch(GITHUB_HOST, pattern) for pattern in settings.allowed_hosts)

    def is_demo_owner(owner: str) -> bool:
        return settings.demo and owner.lower() == DEMO_ORG

    def github_not_connected() -> str:
        if gh_cli:
            return gh_cli.status()["error"] or "GitHub CLI sign-in unavailable."
        if settings.github_client_id:
            return "Sign in with GitHub to list your organizations, or enter an owner name to browse public repositories."
        return ("Not connected to GitHub. Run `gh auth login`, then restart DDF-Paw with `uv run ddf-paw serve --github-cli` "
                "(or set DDF_GITHUB_CLIENT_ID for Sign in with GitHub in the browser). Public repositories: enter the owner name.")

    def check_github_owner(owner: str) -> str:
        if not valid_github_owner(owner):
            raise HTTPException(status_code=400, detail="Invalid GitHub owner name.")
        if is_demo_owner(owner):
            return DEMO_ORG
        if not github_browse_enabled():
            raise HTTPException(status_code=403, detail="github.com is not in DDF_ALLOWED_HOSTS.")
        if settings.github_orgs and owner.lower() not in {o.lower() for o in settings.github_orgs}:
            raise HTTPException(status_code=403, detail="This owner is not in DDF_GITHUB_ORGS.")
        return owner

    def github_call(token: str | None, fn: Callable[[Any], Any]) -> Any:
        client = GitHubCatalog(token, settings.http_timeout, settings.verify_tls)
        try:
            return fn(client)
        except GitHubApiError as exc:
            if exc.status == 404:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            if exc.status in (401, 403, 429):
                hint = "" if token else " " + github_not_connected()
                raise HTTPException(status_code=403, detail=str(exc) + hint) from exc
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        finally:
            client.close()

    device_flows: dict[str, dict[str, Any]] = {}
    device_lock = threading.Lock()

    def check_org(org: str) -> str:
        if not valid_org(org):
            raise HTTPException(status_code=400, detail="Invalid organization name.")
        if is_demo_org(org):
            return DEMO_ORG
        if not browse_enabled():
            raise HTTPException(status_code=403, detail="dev.azure.com is not in DDF_ALLOWED_HOSTS.")
        if settings.azure_orgs and org.lower() not in {o.lower() for o in settings.azure_orgs}:
            raise HTTPException(status_code=403, detail="This organization is not in DDF_AZURE_ORGS.")
        return org

    def catalog_call(org: str, token: str | None, fn: Callable[[Any], Any]) -> Any:
        client = DemoCatalog() if is_demo_org(org) else AzureCatalog(org, token, settings.http_timeout, settings.verify_tls)
        try:
            return fn(client)
        except AzureApiError as exc:
            if exc.status == 404:
                raise HTTPException(status_code=404, detail=f"Organization or project not found in '{org}'.") from exc
            if exc.status in (401, 403, 203) or (exc.status and 300 <= exc.status < 400):
                hint = "" if token else " " + not_connected()
                raise HTTPException(status_code=403, detail=str(exc) + hint) from exc
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        finally:
            client.close()

    def with_scan_url(org: str, rows: list[dict]) -> list[dict]:
        return [{**r, "scan_url": repo_url_for(org, r["project"], r["name"])} for r in rows]

    # ------------------------------------------------------------------ API

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__}

    @app.get("/api/auth/config")
    def auth_config():
        return {
            "configured": oauth_enabled(),
            "client_id": settings.azure_client_id,
            "tenant_id": settings.azure_tenant_id,
            "redirect_uri": redirect_uri(),
            "scope": ADO_SCOPE,
        }

    def not_connected() -> str:
        if az_cli:
            return az_cli.status()["error"] or "Azure CLI sign-in unavailable."
        if oauth_enabled():
            return "Sign in with Microsoft to discover your organizations, or enter an organization name to browse public projects."
        return ("Not connected to Azure DevOps. Run `az login`, then restart DDF-Paw with `uv run ddf-paw serve --azure-cli` "
                "(or set DDF_AZURE_CLIENT_ID for Microsoft sign-in in the browser). Public projects: enter the organization name.")

    @app.get("/api/meta")
    def meta(request: Request):
        enabled = set(settings.enabled_threat_packs)
        browser_signed_in = bool(request.headers.get("x-azure-devops-token", "").strip())
        github_browser = bool(request.headers.get("x-github-token", "").strip())
        return {
            "version": __version__,
            "azure_sso_configured": oauth_enabled(),
            "azure_authenticated": bool(signed_in_token(request)[0]),
            "azure_cli": (
                {"enabled": True, **az_cli.status(), "in_use": not browser_signed_in}
                if az_cli else {"enabled": False, "signed_in": False, "error": None, "account": None, "in_use": False}
            ),
            "git_token_configured": bool(settings.git_token),
            "allowed_hosts": settings.allowed_hosts,
            "checks": len([c for c in CHECKS.values() if not c.threat or c.threat in enabled]),
            "threat_packs": [
                {"id": p.id, "name": p.name, "tagline": p.tagline} for p in THREAT_PACKS.values() if p.id in enabled
            ],
            "analysis_local": True,
            "local_folders": {
                "enabled": settings.allow_local,
                "roots": [str(r) for r in settings.local_roots] if settings.allow_local else [],
                "windows": os.name == "nt",
            },
            "azure_browse": {
                "enabled": browse_enabled() or settings.demo,
                "orgs_restricted": bool(settings.azure_orgs),
                "demo": settings.demo,
            },
            "github": {
                "sso_configured": bool(settings.github_client_id),
                "authenticated": bool(signed_in_github(request)[0]),
                "cli": (
                    {"enabled": True, **gh_cli.status(), "in_use": not github_browser}
                    if gh_cli else {"enabled": False, "signed_in": False, "error": None, "account": None, "in_use": False}
                ),
                "browse": {
                    "enabled": github_browse_enabled() or settings.demo,
                    "orgs_restricted": bool(settings.github_orgs),
                    "demo": settings.demo,
                },
            },
        }

    # ------------------------------------------------------------------ GitHub: sign-in, owners, repositories

    @app.post("/api/github/device")
    def github_device_start():
        """Start "Sign in with GitHub" (OAuth device flow): the user enters the code at github.com/login/device."""
        if not settings.github_client_id:
            raise HTTPException(status_code=400, detail="Sign in with GitHub is not configured on this server (DDF_GITHUB_CLIENT_ID).")
        try:
            flow = start_device_flow(settings.github_client_id, settings.github_scopes)
        except GitHubAuthError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        handle = secrets.token_urlsafe(24)
        now = time.monotonic()
        with device_lock:
            for k in [k for k, v in device_flows.items() if v["expires"] <= now]:
                device_flows.pop(k, None)
            if len(device_flows) >= 50:
                raise HTTPException(status_code=429, detail="Too many sign-ins in progress. Try again in a few minutes.")
            device_flows[handle] = {"device_code": flow["device_code"], "expires": now + flow["expires_in"],
                                    "interval": flow["interval"], "next": now + flow["interval"]}
        return {"handle": handle, "user_code": flow["user_code"], "verification_uri": flow["verification_uri"],
                "expires_in": flow["expires_in"], "interval": flow["interval"]}

    @app.post("/api/github/device/{handle}")
    def github_device_poll(handle: str):
        now = time.monotonic()
        with device_lock:
            entry = device_flows.get(handle)
            if entry is None or entry["expires"] <= now:
                device_flows.pop(handle, None)
                raise HTTPException(status_code=404, detail="This sign-in has expired. Start again.")
            if now < entry["next"]:
                return {"status": "pending", "interval": entry["interval"]}
            entry["next"] = now + entry["interval"]
            code = entry["device_code"]
        try:
            result = poll_device_flow(settings.github_client_id or "", code)
        except GitHubAuthError as exc:
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        with device_lock:
            if result["status"] == "slow_down" and handle in device_flows:
                device_flows[handle]["interval"] = max(device_flows[handle]["interval"] + 5, result.get("interval", 0))
                device_flows[handle]["next"] = time.monotonic() + device_flows[handle]["interval"]
            elif result["status"] not in ("pending", "slow_down"):
                device_flows.pop(handle, None)
        if result["status"] == "done":
            token = result["access_token"]
            return {"status": "done", "access_token": token, "login": account_login(token, settings.http_timeout, settings.verify_tls)}
        if result["status"] in ("pending", "slow_down"):
            return {"status": "pending", "interval": device_flows.get(handle, {}).get("interval", 5)}
        return {"status": result["status"], "detail": result.get("detail")}

    @app.get("/api/github/owners")
    def github_owners(request: Request, refresh: bool = False):
        token, auth_key = signed_in_github(request)
        owners: list[dict[str, str]] = []
        error = None
        if settings.demo:
            owners.append({"name": DEMO_ORG, "kind": "org", "label": DEMO_ORG, "source": "demo"})
        if settings.github_orgs:
            owners += [{"name": o, "kind": "org", "label": o, "source": "config"} for o in settings.github_orgs
                       if valid_github_owner(o) and not is_demo_owner(o)]
        elif not github_browse_enabled():
            error = "github.com is not in DDF_ALLOWED_HOSTS."
        elif not token:
            error = github_not_connected()
        else:
            try:
                rows = cached(("gh-owners", auth_key), lambda: github_call(token, lambda c: c.owners()), refresh)
                owners += [{**r, "source": "sso"} for r in rows if r["name"].lower() != DEMO_ORG or not settings.demo]
            except HTTPException as exc:
                error = f"Your GitHub accounts could not be listed ({exc.detail}). Enter an owner name instead, or set DDF_GITHUB_ORGS."
        return {
            "owners": owners,
            "restricted": bool(settings.github_orgs),
            "sso_configured": bool(settings.github_client_id),
            "authenticated": bool(token),
            "discovery_error": error,
            "demo": settings.demo,
        }

    @app.get("/api/github/repos")
    def github_repos(request: Request, owner: str, refresh: bool = False):
        owner = check_github_owner(owner)
        if is_demo_owner(owner):
            return {"owner": owner, "repos": DemoGitHubCatalog().repositories(owner)}
        token, auth_key = signed_in_github(request)
        viewer = cached(("gh-viewer", auth_key), lambda: account_login(token, settings.http_timeout, settings.verify_tls)) if token else None
        rows = cached(("gh-repos", owner.lower(), auth_key), lambda: github_call(token, lambda c: c.repositories(owner, viewer)), refresh)
        return {"owner": owner, "repos": rows}

    @app.get("/api/azure/orgs")
    def azure_orgs(request: Request, refresh: bool = False):
        token, auth_key = signed_in_token(request)
        orgs: list[dict[str, str]] = []
        error = None
        if settings.demo:
            orgs.append({"name": DEMO_ORG, "source": "demo"})
        if settings.azure_orgs:
            orgs += [{"name": o, "source": "config"} for o in settings.azure_orgs if valid_org(o)]
        elif not browse_enabled():
            error = "dev.azure.com is not in DDF_ALLOWED_HOSTS."
        elif not token:
            error = not_connected()
        else:
            try:
                names = cached(("orgs", auth_key), lambda: discover_organizations(token, settings.http_timeout, settings.verify_tls), refresh)
                orgs += [{"name": n, "source": "sso"} for n in names]
            except AzureApiError as exc:
                error = f"Organizations could not be discovered ({exc}). Enter the organization name instead, or set DDF_AZURE_ORGS."
        return {
            "orgs": orgs,
            "restricted": bool(settings.azure_orgs),
            "sso_configured": oauth_enabled(),
            "authenticated": bool(token),
            "discovery_error": error,
            "demo": settings.demo,
        }

    @app.get("/api/azure/projects")
    def azure_projects(request: Request, org: str, refresh: bool = False):
        org = check_org(org)
        token, auth_key = signed_in_token(request)
        projects = cached(("projects", org.lower(), auth_key), lambda: catalog_call(org, token, lambda c: c.projects()), refresh)
        return {"org": org, "projects": projects}

    @app.get("/api/azure/repos")
    def azure_repos(request: Request, org: str, project: list[str] = Query(default=[]), refresh: bool = False):
        org = check_org(org)
        token, auth_key = signed_in_token(request)
        names = list(dict.fromkeys(p for p in project if p))
        if len(names) > 200 or any(not valid_name(p) for p in names):
            raise HTTPException(status_code=400, detail="Invalid project selection.")
        errors: dict[str, str] = {}
        if not names or len(names) > 8:
            # One organization-wide call is cheaper than many per-project calls.
            rows = cached(("repos", org.lower(), None, auth_key), lambda: catalog_call(org, token, lambda c: c.repositories(None)), refresh)
            wanted = {n.lower() for n in names}
            rows = [r for r in rows if not wanted or r["project"].lower() in wanted]
        else:
            rows = []
            for name in names:
                try:
                    rows += cached(("repos", org.lower(), name.lower(), auth_key),
                                   lambda name=name: catalog_call(org, token, lambda c: c.repositories(name)), refresh)
                except HTTPException as exc:
                    errors[name] = str(exc.detail)
            if errors and not rows:
                raise HTTPException(status_code=403 if any("refused" in e for e in errors.values()) else 404,
                                    detail=next(iter(errors.values())))
        return {"org": org, "repos": with_scan_url(org, rows), "errors": errors}

    # ------------------------------------------------------------------ batches (multi-repository scans)

    @app.post("/api/batches", status_code=202)
    def create_batch(body: BatchRequest, request: Request):
        window = scan_window(body)
        if body.platform == "github":
            return create_github_batch(body, request, window)
        token, _ = signed_in_token(request)
        org = check_org(body.org)
        demo = is_demo_org(org)
        seen: set[tuple[str, str]] = set()
        targets: list[dict[str, Any]] = []
        if not demo:
            try:
                validate_host("dev.azure.com", settings)
            except RepoUrlError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        for r in body.repos:
            if not valid_name(r.project) or not valid_name(r.name):
                raise HTTPException(status_code=400, detail="Invalid project or repository name.")
            key = (r.project.lower(), r.name.lower())
            if key in seen:
                continue
            seen.add(key)
            if demo:
                found = demo_lookup(r.project, r.name)
                if found is None:
                    raise HTTPException(status_code=400, detail=f"{r.project}/{r.name} cannot be scanned (empty or disabled).")
                project, name, _ = found
                targets.append({"url": repo_url_for(org, project, name), "display": f"{org}/{project}/{name}",
                                "demo": (project, name)})
            else:
                try:
                    ref = parse_repo_url(repo_url_for(org, r.project, r.name), settings, check_host=False)
                except RepoUrlError as exc:
                    raise HTTPException(status_code=400, detail=str(exc)) from exc
                targets.append({"url": ref.url, "display": ref.display_name, "demo": None})
        batch_id = uuid.uuid4().hex[:12]
        scan_ids = [uuid.uuid4().hex[:12] for _ in targets]
        for sid, t in zip(scan_ids, targets):
            store.create(sid, t["url"], t["display"], "azure", batch_id=batch_id)
        n = len(targets)
        name = (body.name or "").strip() or f"{org} - {n} repositor{'y' if n == 1 else 'ies'}"
        store.create_batch(batch_id, name, org, scan_ids)
        for sid, t in zip(scan_ids, targets):
            if t["demo"]:
                pool.submit(execute_demo, sid, *t["demo"], window)
            else:
                pool.submit(execute, sid, t["url"], token, window)
        return {"id": batch_id, "scan_ids": scan_ids, "name": name}

    def create_github_batch(body: BatchRequest, request: Request, window: ScanWindow | None) -> dict:
        owner = check_github_owner(body.org)
        demo = is_demo_owner(owner)
        token, _ = signed_in_github(request)
        if not demo:
            try:
                validate_host(GITHUB_HOST, settings)
            except RepoUrlError as exc:
                raise HTTPException(status_code=400, detail=str(exc)) from exc
        targets: list[dict[str, Any]] = []
        seen: set[str] = set()
        for r in body.repos:
            if not valid_github_repo(r.name):
                raise HTTPException(status_code=400, detail="Invalid repository name.")
            if r.name.lower() in seen:
                continue
            seen.add(r.name.lower())
            demo_target = None
            if demo:
                found = demo_github_lookup(r.name)
                if found is None:
                    raise HTTPException(status_code=400, detail=f"{owner}/{r.name} cannot be scanned (empty or archived).")
                demo_target = (found[0], found[1])
            name = demo_target[1] if demo_target else r.name
            targets.append({"url": github_url_for(owner, name), "display": f"{owner}/{name}", "demo": demo_target})
        batch_id = uuid.uuid4().hex[:12]
        scan_ids = [uuid.uuid4().hex[:12] for _ in targets]
        for sid, t in zip(scan_ids, targets):
            store.create(sid, t["url"], t["display"], "github", batch_id=batch_id)
        n = len(targets)
        name = (body.name or "").strip() or f"{owner} (GitHub) - {n} repositor{'y' if n == 1 else 'ies'}"
        store.create_batch(batch_id, name, owner, scan_ids)
        for sid, t in zip(scan_ids, targets):
            if t["demo"]:
                pool.submit(execute_demo, sid, *t["demo"], window, "github")
            else:
                pool.submit(execute, sid, t["url"], None, window, token)
        return {"id": batch_id, "scan_ids": scan_ids, "name": name}

    @app.get("/api/batches")
    def list_batches(limit: int = 20):
        out = []
        for b in store.list_batches(min(max(limit, 1), 100)):
            summary = batch_summary(b, store.batch_scans(b))
            summary["repos"] = [s["display_name"] for s in summary.pop("scans")]
            out.append(summary)
        return {"batches": out}

    def load_batch(batch_id: str) -> tuple[dict, list[dict]]:
        batch = store.get_batch(batch_id)
        if batch is None:
            raise HTTPException(status_code=404, detail="Consolidated report not found")
        return batch, store.batch_scans(batch)

    @app.get("/api/batches/{batch_id}")
    def get_batch(batch_id: str):
        batch, scans = load_batch(batch_id)
        return batch_summary(batch, scans)

    def batch_report(batch_id: str) -> dict:
        batch, scans = load_batch(batch_id)
        reports = {s["id"]: r for s in scans if s["status"] == "done" and (r := store.report(s["id"])) is not None}
        return consolidate(batch, scans, reports, store.verdicts_for(list(reports)))

    @app.get("/api/batches/{batch_id}/report")
    def get_batch_report(batch_id: str):
        return batch_report(batch_id)

    @app.get("/api/batches/{batch_id}/report.json")
    def download_batch_report(batch_id: str):
        return Response(
            json.dumps(batch_report(batch_id), indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="ddf-consolidated-{batch_id}.json"'},
        )

    @app.get("/api/batches/{batch_id}/checklist.csv")
    def download_batch_checklist(batch_id: str):
        rep = batch_report(batch_id)
        repos = {r["scan_id"]: r for r in rep["repos"]}
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Repository", "Project", "Item", "ID", "Category", "Title", "Result", "Severity", "Findings",
                    "Summary", "Reviewer verdict", "Reviewer note"])
        for check in rep["checks"]:
            for sid, cell in check["cells"].items():
                r = repos[sid]
                w.writerow([_csv_safe(c) for c in (
                    r["name"], r["project"], "check", check["id"], check["category"], check["title"], cell["status"].upper(),
                    cell["severity"], cell["findings"], cell["summary"], (cell["verdict"] or "").upper(), cell["note"] or "",
                )])
        for n in rep["notes"]:
            if n["kind"] != "finding":
                continue
            w.writerow([_csv_safe(c) for c in (
                n["repo"], n["project"], "finding", n["item_id"], n["check_id"], n["title"], "", n["severity"], "", "",
                (n["verdict"] or "").upper(), n["note"] or "",
            )])
        return Response(
            buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="ddf-consolidated-checklist-{batch_id}.csv"'},
        )

    @app.delete("/api/batches/{batch_id}")
    def delete_batch(batch_id: str):
        if not store.delete_batch(batch_id):
            raise HTTPException(status_code=404, detail="Consolidated report not found")
        return {"deleted": batch_id}

    # ------------------------------------------------------------------ single scans

    @app.get("/api/scans")
    def list_scans(limit: int = 30, standalone: bool = False):
        return {"scans": store.list(min(max(limit, 1), 200), standalone=standalone)}

    @app.post("/api/scans", status_code=202)
    def create_scan(body: ScanRequest, request: Request):
        window = scan_window(body)
        if body.path is not None:
            return create_local_scan(body.path, window)
        if not body.url:
            raise HTTPException(status_code=400, detail="Enter a repository URL.")
        if settings.demo:
            try:
                demo_ref = parse_repo_url(body.url, settings, check_host=False)
            except RepoUrlError:
                demo_ref = None
            in_demo = demo_ref is not None and (demo_ref.organization or "").lower() == DEMO_ORG
            if in_demo and demo_ref.host == GITHUB_HOST:
                found = demo_github_lookup(demo_ref.repository)
                if found:
                    project, name, _ = found
                    scan_id = uuid.uuid4().hex[:12]
                    store.create(scan_id, github_url_for(DEMO_ORG, name), f"{DEMO_ORG}/{name}", "github")
                    pool.submit(execute_demo, scan_id, project, name, window, "github")
                    return {"id": scan_id, "reused": False, "warning": None}
            found = demo_lookup(demo_ref.project or "", demo_ref.repository) if in_demo and demo_ref.host == "dev.azure.com" else None
            if found:
                project, name, _ = found
                scan_id = uuid.uuid4().hex[:12]
                store.create(scan_id, repo_url_for(DEMO_ORG, project, name), f"{DEMO_ORG}/{project}/{name}", "azure")
                pool.submit(execute_demo, scan_id, project, name, window)
                return {"id": scan_id, "reused": False, "warning": None}
        try:
            ref = parse_repo_url(body.url, settings)
        except RepoUrlError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        for s in store.list(50):
            if s["url"] == ref.url and s["status"] in {"queued", "running"} and modes.get(s["id"]) == window_key(window):
                return {"id": s["id"], "reused": True}
        # Each platform's token goes only to that platform.
        token = signed_in_token(request)[0] if ref.provider == "azure" else None
        gh_token = signed_in_github(request)[0] if ref.provider == "github" else None
        scan_id = uuid.uuid4().hex[:12]
        store.create(scan_id, ref.url, ref.display_name, ref.provider)
        modes[scan_id] = window_key(window)
        pool.submit(execute, scan_id, body.url, token, window, gh_token)
        return {"id": scan_id, "reused": False, "warning": "Credentials in the URL were ignored." if ref.credentials_stripped else None}

    def create_local_scan(raw: str, window: ScanWindow | None) -> dict:
        try:
            ref = parse_local_folder(raw, settings)
        except RepoUrlError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        for s in store.list(50):
            if s["url"] == ref.url and s["status"] in {"queued", "running"} and modes.get(s["id"]) == window_key(window):
                return {"id": s["id"], "reused": True}
        scan_id = uuid.uuid4().hex[:12]
        store.create(scan_id, ref.url, ref.display_name, ref.provider)
        modes[scan_id] = window_key(window)
        pool.submit(execute, scan_id, ref, None, window)
        return {"id": scan_id, "reused": False, "warning": None}

    @app.get("/api/scans/{scan_id}")
    def get_scan(scan_id: str):
        scan = store.get(scan_id)
        if scan is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        scan["verdicts"] = store.verdicts(scan_id)
        if scan.get("batch_id"):
            batch = store.get_batch(scan["batch_id"])
            scan["batch"] = {"id": batch["id"], "name": batch["name"]} if batch else None
        return scan

    @app.delete("/api/scans/{scan_id}")
    def delete_scan(scan_id: str):
        if not store.delete(scan_id):
            raise HTTPException(status_code=404, detail="Scan not found")
        return {"deleted": scan_id}

    @app.put("/api/scans/{scan_id}/verdicts/{item_id}")
    def put_verdict(scan_id: str, item_id: str, body: VerdictRequest):
        if store.get(scan_id, with_report=False) is None:
            raise HTTPException(status_code=404, detail="Scan not found")
        if len(item_id) > 64:
            raise HTTPException(status_code=400, detail="Invalid item id")
        store.set_verdict(scan_id, item_id, body.verdict, (body.note or "").strip() or None)
        return {"item_id": item_id, "verdict": body.verdict, "note": body.note}

    @app.get("/api/scans/{scan_id}/report.json")
    def download_report(scan_id: str):
        scan = store.get(scan_id)
        if scan is None or not scan.get("report"):
            raise HTTPException(status_code=404, detail="Report not available")
        report = scan["report"]
        report["reviewer_verdicts"] = store.verdicts(scan_id)
        return Response(
            json.dumps(report, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="ddf-paw-{scan_id}.json"'},
        )

    @app.get("/api/scans/{scan_id}/checklist.csv")
    def download_checklist(scan_id: str):
        scan = store.get(scan_id)
        if scan is None or not scan.get("report"):
            raise HTTPException(status_code=404, detail="Report not available")
        verdicts = store.verdicts(scan_id)
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["ID", "Category", "Check", "Result", "Severity", "Findings", "Summary", "Recommendation", "Reviewer verdict", "Reviewer note"])
        for item in scan["report"]["checklist"]:
            v = verdicts.get(item["id"], {})
            row = [
                item["id"], item["category"], item["title"], item["status"].upper(), item["severity"], item["total_findings"],
                item["summary"], item["recommendation"], (v.get("verdict") or "").upper(), v.get("note") or "",
            ]
            w.writerow([_csv_safe(c) for c in row])
        return Response(
            buf.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="ddf-checklist-{scan_id}.csv"'},
        )

    # ------------------------------------------------------------------ UI

    app.mount("/static", StaticFiles(directory=WEB_DIR), name="static")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(WEB_DIR / "index.html", media_type="text/html")

    @app.exception_handler(404)
    async def not_found(request: Request, exc):
        if request.url.path.startswith("/api/"):
            detail = getattr(exc, "detail", "Not found")
            return JSONResponse({"detail": detail}, status_code=404)
        return FileResponse(WEB_DIR / "index.html", media_type="text/html")

    return app


def _csv_safe(value) -> str:
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text
