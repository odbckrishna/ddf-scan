"""Minimal, read-only Azure DevOps REST clients.

* ``AzureDevOpsClient``: Git, Policy and Audit APIs for one repository.
* ``AzureCatalog``: lists the projects and repositories of an organization.
* ``discover_organizations``: the organizations the signed-in user can see.

Only GET requests are issued, and only to the organization/collection host of the
repository being scanned (plus auditservice.dev.azure.com for the audit log and
app.vssps.visualstudio.com for organization discovery).
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Iterator
from urllib.parse import quote

import httpx

from ddf_paw import __version__
from ddf_paw.repo_url import RepoRef

log = logging.getLogger(__name__)


class AzureApiError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


# Azure DevOps organization names: letters, digits, '-', '_', '.'; at most 50 characters.
ORG_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$")
# Project / repository names: no control characters, at most 256 characters (Azure's limits are lower).
_NAME_RE = re.compile(r"^[^\x00-\x1f\x7f]{1,256}$")


def valid_org(name: str | None) -> bool:
    return bool(name) and bool(ORG_NAME_RE.match(name))  # type: ignore[arg-type]


def valid_name(name: str | None) -> bool:
    return bool(name) and bool(_NAME_RE.match(name)) and name.strip() == name  # type: ignore[union-attr]


def repo_url_for(org: str, project: str, repo: str) -> str:
    """Canonical Azure Repos clone URL for an organization/project/repository triple."""
    return (
        f"https://dev.azure.com/{quote(org, safe='')}/{quote(project, safe='')}"
        f"/_git/{quote(repo, safe='')}"
    )


class _AzureHttp:
    """Shared read-only transport: auth, API-version fallback, sign-in detection, paging."""

    def __init__(self, token: str | None, timeout: int = 30, verify: bool = True):
        self.api_version = "7.1"
        headers = {"Accept": "application/json", "User-Agent": f"ddf-paw/{__version__}"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.http = httpx.Client(
            timeout=timeout,
            verify=verify,
            follow_redirects=False,
            headers=headers,
        )

    def close(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------ transport

    def _get(self, url: str, params: dict[str, Any] | None = None) -> tuple[Any, httpx.Headers]:
        query = dict(params or {})
        query.setdefault("api-version", self.api_version)
        try:
            resp = self.http.get(url, params=query)
        except httpx.HTTPError as exc:
            raise AzureApiError(f"Network error calling Azure DevOps: {exc.__class__.__name__}") from exc

        if resp.status_code == 400 and "api-version" in resp.text.lower() and self.api_version != "6.0":
            # Older Azure DevOps Server: fall back to a widely supported API version.
            self.api_version = "6.0"
            return self._get(url, {k: v for k, v in query.items() if k != "api-version"})

        ctype = resp.headers.get("content-type", "")
        if resp.status_code in (401, 403) or resp.status_code == 203 or 300 <= resp.status_code < 400:
            raise AzureApiError(
                "Azure DevOps API refused the request (authentication/authorization). "
                f"Sign in with Microsoft Entra ID; the account needs {self.scope_hint} access.",
                resp.status_code,
            )
        if resp.status_code == 404:
            raise AzureApiError("Azure DevOps resource not found (check organization/project/repository).", 404)
        if resp.status_code >= 400:
            raise AzureApiError(f"Azure DevOps API error HTTP {resp.status_code}", resp.status_code)
        if "json" not in ctype:
            raise AzureApiError("Azure DevOps API returned a non-JSON response (likely a sign-in page).", resp.status_code)
        return resp.json(), resp.headers

    def _paged_skip(self, url: str, params: dict[str, Any], limit: int, page: int = 500) -> Iterator[dict]:
        skip = 0
        while skip < limit:
            data, _ = self._get(url, {**params, "$top": min(page, limit - skip), "$skip": skip})
            items = data.get("value", []) if isinstance(data, dict) else []
            yield from items
            if len(items) < min(page, limit - skip):
                return
            skip += len(items)

    def _paged_token(self, url: str, params: dict[str, Any], limit: int) -> Iterator[dict]:
        token = None
        count = 0
        while True:
            query = dict(params)
            if token:
                query["continuationToken"] = token
            data, headers = self._get(url, query)
            items = data.get("value", []) if isinstance(data, dict) else []
            for item in items:
                yield item
                count += 1
                if count >= limit:
                    return
            token = headers.get("x-ms-continuationtoken")
            if not token or not items:
                return

    scope_hint = "Code (Read)"


class AzureDevOpsClient(_AzureHttp):
    """Git, Policy and Audit APIs of one repository."""

    def __init__(self, ref: RepoRef, token: str | None, timeout: int = 30, verify: bool = True):
        if not ref.api_base:
            raise ValueError("Not an Azure DevOps repository reference")
        super().__init__(token, timeout, verify)
        self.ref = ref
        self.project_url = f"{ref.api_base}/{ref.api_project}"
        self.repo_url = f"{self.project_url}/_apis/git/repositories/{ref.api_repo}"

    # ------------------------------------------------------------------ endpoints

    def repository(self) -> dict:
        data, _ = self._get(self.repo_url)
        return data

    def refs(self, limit: int = 20000) -> list[dict]:
        return list(self._paged_token(f"{self.repo_url}/refs", {"filter": "heads/", "$top": 1000}, limit))

    def pull_requests(self, limit: int, since: datetime | None = None, until: datetime | None = None,
                      time_range: str = "created") -> list[dict]:
        params: dict[str, Any] = {"searchCriteria.status": "all"}
        if since is not None:
            params["searchCriteria.minTime"] = _iso(since)
            params["searchCriteria.queryTimeRangeType"] = time_range  # created | closed
        if until is not None:
            params["searchCriteria.maxTime"] = _iso(until)
        return list(self._paged_skip(f"{self.repo_url}/pullrequests", params, limit))

    def pull_request(self, pr_id: int) -> dict:
        data, _ = self._get(f"{self.repo_url}/pullrequests/{pr_id}")
        return data

    def pull_request_threads(self, pr_id: int) -> list[dict]:
        """Comment threads of one pull request (descriptions of votes and pushes are 'system' comments)."""
        data, _ = self._get(f"{self.repo_url}/pullRequests/{int(pr_id)}/threads")
        return data.get("value", []) if isinstance(data, dict) else []

    def pushes(self, limit: int, since: datetime | None = None, until: datetime | None = None) -> list[dict]:
        params: dict[str, Any] = {"searchCriteria.includeRefUpdates": "true"}
        if since is not None:
            params["searchCriteria.fromDate"] = _iso(since)
        if until is not None:
            params["searchCriteria.toDate"] = _iso(until)
        return list(self._paged_skip(f"{self.repo_url}/pushes", params, limit))

    def commit_changes(self, sha: str) -> list[str]:
        data, _ = self._get(f"{self.repo_url}/commits/{sha}/changes", {"top": 500})
        paths = []
        for change in data.get("changes", []) if isinstance(data, dict) else []:
            item = change.get("item") or {}
            if item.get("isFolder"):
                continue
            path = item.get("path")
            if path:
                paths.append(path.lstrip("/"))
        return paths

    def policies(self, limit: int = 2000) -> list[dict]:
        return list(self._paged_token(f"{self.project_url}/_apis/policy/configurations", {"$top": 500}, limit))

    def audit_log(self, limit: int = 3000, since: datetime | None = None, until: datetime | None = None) -> list[dict]:
        if self.ref.host != "dev.azure.com" or not self.ref.organization:
            raise AzureApiError("Audit log is only available for Azure DevOps Services organizations.")
        url = f"https://auditservice.dev.azure.com/{self.ref.api_base.rsplit('/', 1)[-1]}/_apis/audit/auditlog"
        entries: list[dict] = []
        token = None
        while len(entries) < limit:
            params: dict[str, Any] = {"batchSize": 500, "api-version": "7.1-preview.1"}
            if since is not None:
                params["startTime"] = _iso(since)
            if until is not None:
                params["endTime"] = _iso(until)
            if token:
                params["continuationToken"] = token
            data, _ = self._get(url, params)
            batch = data.get("decoratedAuditLogEntries", []) if isinstance(data, dict) else []
            entries.extend(batch)
            token = data.get("continuationToken") if isinstance(data, dict) else None
            if not token or not batch or not data.get("hasMore", False):
                break
        return entries[:limit]


def _iso(value: datetime) -> str:
    """UTC timestamp for Azure DevOps query parameters."""
    value = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ---------------------------------------------------------------------------- catalog


def _project_row(item: dict) -> dict:
    return {
        "id": item.get("id"),
        "name": item.get("name") or "",
        "description": (item.get("description") or "")[:300],
        "visibility": item.get("visibility") or "private",
        "state": item.get("state") or "wellFormed",
        "last_update": item.get("lastUpdateTime"),
    }


def _repo_row(item: dict) -> dict:
    project = item.get("project") or {}
    default = item.get("defaultBranch") or ""
    return {
        "id": item.get("id"),
        "name": item.get("name") or "",
        "project": project.get("name") or "",
        "project_id": project.get("id"),
        "default_branch": default[len("refs/heads/"):] if default.startswith("refs/heads/") else default or None,
        "size": item.get("size"),
        "disabled": bool(item.get("isDisabled")),
        "maintenance": bool(item.get("isInMaintenance")),
        "fork": bool(item.get("isFork")),
        "web_url": item.get("webUrl"),
        # An empty repository has no default branch and size 0: nothing to scan yet.
        "empty": not default and not item.get("size"),
    }


class AzureCatalog(_AzureHttp):
    """Projects and repositories of one Azure DevOps Services organization."""

    scope_hint = "Project and Team (Read) and Code (Read)"

    def __init__(self, org: str, token: str | None, timeout: int = 30, verify: bool = True):
        if not valid_org(org):
            raise ValueError("Invalid Azure DevOps organization name.")
        super().__init__(token, timeout, verify)
        self.org = org
        self.base = f"https://dev.azure.com/{quote(org, safe='')}"

    def projects(self, limit: int = 5000) -> list[dict]:
        rows = [
            _project_row(item)
            for item in self._paged_token(f"{self.base}/_apis/projects", {"$top": 500, "stateFilter": "wellFormed"}, limit)
        ]
        return sorted(rows, key=lambda r: r["name"].lower())

    def repositories(self, project: str | None = None) -> list[dict]:
        """Repositories of one project, or of every project the user can read when ``project`` is None."""
        if project is None:
            url = f"{self.base}/_apis/git/repositories"
        else:
            if not valid_name(project):
                raise ValueError("Invalid project name.")
            url = f"{self.base}/{quote(project, safe='')}/_apis/git/repositories"
        data, _ = self._get(url)
        items = data.get("value", []) if isinstance(data, dict) else []
        rows = [_repo_row(item) for item in items if isinstance(item, dict)]
        return sorted(rows, key=lambda r: (r["project"].lower(), r["name"].lower()))


class _ProfileClient(_AzureHttp):
    scope_hint = "User Profile (Read)"


def discover_organizations(token: str | None, timeout: int = 30, verify: bool = True) -> list[str]:
    """Organizations the signed-in user belongs to."""
    if not token:
        raise AzureApiError("No Microsoft Entra sign-in is active.", 401)
    with _ProfileClient(token, timeout, verify) as client:
        profile, _ = client._get("https://app.vssps.visualstudio.com/_apis/profile/profiles/me")
        member = profile.get("id") if isinstance(profile, dict) else None
        if not member:
            raise AzureApiError("Could not identify the signed-in user.")
        data, _ = client._get("https://app.vssps.visualstudio.com/_apis/accounts", {"memberId": member})
    items = data.get("value", []) if isinstance(data, dict) else []
    names = {item.get("accountName") for item in items if isinstance(item, dict)}
    return sorted((n for n in names if valid_org(n)), key=str.lower)
