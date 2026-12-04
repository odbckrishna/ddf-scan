"""Minimal, read-only GitHub API clients.

* ``GitHubClient``: one repository - metadata, pull requests with reviews and comments (GraphQL),
  the repository activity log (pushes, force pushes, branch creations and deletions), branch
  protection and rulesets, the organization audit log and commit file lists (REST).
* ``GitHubCatalog``: the signed-in account, its organizations and their repositories.

Only GET requests and GraphQL *queries* are sent, and only to api.github.com. The GraphQL
helper refuses any document that is not a query, so nothing can be changed on GitHub.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime, timezone
from typing import Any, Iterator
from urllib.parse import quote, urlsplit

import httpx

from ddf_paw import __version__
from ddf_paw.repo_url import GITHUB_API, RepoRef, github_url_for, valid_github_owner, valid_github_repo

log = logging.getLogger(__name__)

API_VERSION = "2022-11-28"
_LINK_NEXT = re.compile(r'<([^>]+)>\s*;\s*rel="next"')
_SSO_URL = re.compile(r"url=(https://github\.com/\S+)")
_ONLY_QUERY = re.compile(r"^\s*(query|fragment)\b")


class GitHubApiError(RuntimeError):
    def __init__(self, message: str, status: int | None = None):
        super().__init__(message)
        self.status = status


class _GitHubHttp:
    """Shared read-only transport: auth, error mapping (rate limits, SAML SSO), Link-header paging."""

    scope_hint = "read access to the repository"

    def __init__(self, token: str | None, timeout: int = 30, verify: bool = True, api: str = GITHUB_API,
                 transport: httpx.BaseTransport | None = None):
        self.api = api.rstrip("/")
        self.token = token
        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": f"ddf-paw/{__version__}",
            "X-GitHub-Api-Version": API_VERSION,
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        self.http = httpx.Client(timeout=timeout, verify=verify, follow_redirects=False, headers=headers, transport=transport)

    def close(self) -> None:
        self.http.close()

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    # ------------------------------------------------------------------ transport

    def _check(self, resp: httpx.Response) -> None:
        status = resp.status_code
        if status < 300:
            return
        try:
            body = resp.json()
            detail = str(body.get("message") or "")[:200] if isinstance(body, dict) else ""
        except ValueError:
            detail = ""
        sso = resp.headers.get("x-github-sso", "")
        if sso.startswith("required"):
            m = _SSO_URL.search(sso)
            raise GitHubApiError(
                "This organization uses SAML single sign-on: authorize your GitHub sign-in for it"
                + (f" at {m.group(1)}" if m else " (GitHub > Settings > Applications, or `gh auth refresh`)") + ", then try again.",
                403,
            )
        if status in (403, 429) and (resp.headers.get("x-ratelimit-remaining") == "0" or "rate limit" in detail.lower()):
            reset = resp.headers.get("x-ratelimit-reset")
            when = ""
            if reset and reset.isdigit():
                when = " It resets at " + datetime.fromtimestamp(int(reset), timezone.utc).strftime("%H:%M UTC") + "."
            hint = "" if self.token else " Sign in to GitHub for a much higher limit."
            raise GitHubApiError(f"GitHub API rate limit reached.{when}{hint}", 429)
        if status == 401:
            raise GitHubApiError("GitHub refused the request (authentication). Sign in to GitHub again.", 401)
        if status < 400:
            raise GitHubApiError(f"GitHub answered with a redirect (HTTP {status}): the repository may have been renamed or moved.", status)
        if status == 403:
            raise GitHubApiError(f"GitHub refused the request: the signed-in account needs {self.scope_hint}"
                                 + (f" ({detail})." if detail else "."), 403)
        if status == 404:
            raise GitHubApiError("GitHub resource not found or not visible to the signed-in account"
                                 + (f" ({detail})." if detail else "."), 404)
        raise GitHubApiError(f"GitHub API error HTTP {status}" + (f": {detail}" if detail else ""), status)

    def _get(self, url: str, params: dict[str, Any] | None = None) -> tuple[Any, httpx.Headers]:
        if not url.startswith(self.api + "/"):
            raise GitHubApiError("Refusing to call a host other than the GitHub API.")
        try:
            resp = self.http.get(url, params=params)
            location = resp.headers.get("location", "")
            if resp.status_code in (301, 302, 307, 308) and location.startswith(self.api + "/"):
                resp = self.http.get(location)  # renamed or transferred repository: GitHub redirects to its new address
        except httpx.HTTPError as exc:
            raise GitHubApiError(f"Network error calling GitHub: {exc.__class__.__name__}") from exc
        self._check(resp)
        if "json" not in resp.headers.get("content-type", ""):
            raise GitHubApiError("GitHub returned a non-JSON response.", resp.status_code)
        return resp.json(), resp.headers

    def _paged(self, url: str, params: dict[str, Any], limit: int, key: str | None = None) -> Iterator[dict]:
        """Follow Link rel="next" (page numbers or cursors), staying on the API host."""
        count = 0
        next_url: str | None = url
        query: dict[str, Any] | None = {**params, "per_page": 100}
        while next_url and count < limit:
            data, headers = self._get(next_url, query)
            items = data.get(key, []) if key and isinstance(data, dict) else data
            if not isinstance(items, list):
                return
            for item in items:
                if isinstance(item, dict):
                    yield item
                    count += 1
                    if count >= limit:
                        return
            m = _LINK_NEXT.search(headers.get("link", ""))
            next_url, query = (m.group(1), None) if m and items else (None, None)
            if next_url and urlsplit(next_url).netloc != urlsplit(self.api).netloc:
                return

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict:
        if not _ONLY_QUERY.match(query) or re.search(r"\bmutation\b|\bsubscription\b", query):
            raise GitHubApiError("Only read-only GraphQL queries are allowed.")
        if not self.token:
            raise GitHubApiError("Pull requests and comments need a GitHub sign-in (the GitHub GraphQL API requires one).", 401)
        try:
            resp = self.http.post(f"{self.api}/graphql", json={"query": query, "variables": variables or {}})
        except httpx.HTTPError as exc:
            raise GitHubApiError(f"Network error calling GitHub: {exc.__class__.__name__}") from exc
        self._check(resp)
        try:
            body = resp.json()
        except ValueError as exc:
            raise GitHubApiError("GitHub returned a non-JSON response.", resp.status_code) from exc
        errors = body.get("errors") if isinstance(body, dict) else None
        data = body.get("data") if isinstance(body, dict) else None
        if errors and not data:
            first = errors[0] if isinstance(errors[0], dict) else {}
            kind = first.get("type")
            msg = str(first.get("message") or "GraphQL error")[:300]
            if kind == "NOT_FOUND":
                raise GitHubApiError(f"GitHub resource not found: {msg}", 404)
            if kind == "RATE_LIMITED":
                raise GitHubApiError("GitHub API rate limit reached.", 429)
            if kind in ("FORBIDDEN", "INSUFFICIENT_SCOPES"):
                raise GitHubApiError(f"GitHub refused the query: {msg}", 403)
            raise GitHubApiError(f"GitHub GraphQL error: {msg}")
        return data or {}


_ACTOR = "login"
_PR_FIELDS = f"""
  number title body state isDraft url createdAt updatedAt closedAt mergedAt
  author {{ {_ACTOR} }}
  mergedBy {{ {_ACTOR} }}
  headRefName baseRefName headRefOid baseRefOid
  headRepositoryOwner {{ login }}
  mergeCommit {{ oid }}
  reviews(first: 50) {{ nodes {{ author {{ {_ACTOR} }} state submittedAt }} }}
  reviewRequests(first: 20) {{ nodes {{ requestedReviewer {{ ... on User {{ login name }} ... on Team {{ slug name }} }} }} }}
"""
_PR_QUERY = f"""query($owner: String!, $name: String!, $first: Int!, $after: String, $order: IssueOrderField!) {{
  repository(owner: $owner, name: $name) {{
    pullRequests(first: $first, after: $after, orderBy: {{field: $order, direction: DESC}}) {{
      pageInfo {{ hasNextPage endCursor }}
      nodes {{ {_PR_FIELDS} }}
    }}
  }}
}}"""
_COMMENT = f"databaseId url body createdAt author {{ {_ACTOR} }}"
_COMMENTS_FRAGMENT = f"""fragment PrComments on PullRequest {{
  comments(first: 100) {{ nodes {{ {_COMMENT} }} }}
  reviews(first: 50) {{ nodes {{ databaseId url body submittedAt author {{ {_ACTOR} }} }} }}
  reviewThreads(first: 50) {{ nodes {{ path comments(first: 30) {{ nodes {{ {_COMMENT} }} }} }} }}
}}"""


def _iso(value: datetime) -> str:
    value = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class GitHubClient(_GitHubHttp):
    """One GitHub repository."""

    platform = "github"

    def __init__(self, ref: RepoRef, token: str | None, timeout: int = 30, verify: bool = True,
                 transport: httpx.BaseTransport | None = None):
        if ref.provider != "github" or not ref.organization:
            raise ValueError("Not a GitHub repository reference")
        super().__init__(token, timeout, verify, ref.api_base or GITHUB_API, transport)
        self.ref = ref
        self.owner, self.name = ref.organization, ref.repository
        self.repo_url = f"{self.api}/repos/{quote(self.owner, safe='')}/{quote(self.name, safe='')}"

    # ------------------------------------------------------------------ REST

    def repository(self) -> dict:
        data, _ = self._get(self.repo_url)
        return data if isinstance(data, dict) else {}

    def activity(self, limit: int, since: datetime | None = None) -> list[dict]:
        """Pushes, force pushes, branch creations/deletions and pull-request merges, newest first."""
        out = []
        for item in self._paged(f"{self.repo_url}/activity", {"direction": "desc"}, limit):
            when = _parse_time(item.get("timestamp"))
            if since is not None and when is not None and when < since:
                break
            out.append(item)
        return out

    def branch(self, branch: str) -> dict:
        data, _ = self._get(f"{self.repo_url}/branches/{quote(branch, safe='')}")
        return data if isinstance(data, dict) else {}

    def branch_protection(self, branch: str) -> dict | None:
        """Classic branch protection (needs admin rights to read). None when the branch has none."""
        try:
            data, _ = self._get(f"{self.repo_url}/branches/{quote(branch, safe='')}/protection")
        except GitHubApiError as exc:
            if exc.status == 404 and "not protected" in str(exc).lower():
                return None
            raise
        return data if isinstance(data, dict) else None

    def branch_rules(self, branch: str) -> list[dict]:
        """Active ruleset rules that apply to a branch (readable with read access)."""
        return list(self._paged(f"{self.repo_url}/rules/branches/{quote(branch, safe='')}", {}, 500))

    def audit_log(self, limit: int = 3000, since: datetime | None = None, until: datetime | None = None) -> list[dict]:
        """Organization audit log entries for this repository (GitHub Enterprise Cloud; organization owners)."""
        phrase = f"repo:{self.owner}/{self.name}"
        if since is not None:
            phrase += f" created:>={since.astimezone(timezone.utc):%Y-%m-%d}"
        url = f"{self.api}/orgs/{quote(self.owner, safe='')}/audit-log"
        entries = list(self._paged(url, {"phrase": phrase, "include": "web", "order": "desc"}, limit))
        if until is not None:
            cut = until.timestamp() * 1000
            entries = [e for e in entries if not isinstance(e.get("@timestamp"), (int, float)) or e["@timestamp"] <= cut]
        return entries

    def commit_changes(self, sha: str) -> list[str]:
        if not re.fullmatch(r"[0-9a-fA-F]{7,64}", sha or ""):
            return []
        data, _ = self._get(f"{self.repo_url}/commits/{sha}")
        files = data.get("files", []) if isinstance(data, dict) else []
        return [f["filename"] for f in files if isinstance(f, dict) and f.get("filename")]

    # ------------------------------------------------------------------ GraphQL

    def pull_requests(self, limit: int, since: datetime | None = None, page: int = 50) -> list[dict]:
        """Pull requests newest first, with reviews and requested reviewers. With `since`, every pull request
        updated since then (that includes all created or closed since then)."""
        out: list[dict] = []
        after = None
        order = "UPDATED_AT" if since is not None else "CREATED_AT"
        while len(out) < limit:
            data = self.graphql(_PR_QUERY, {"owner": self.owner, "name": self.name, "first": min(page, limit - len(out)),
                                            "after": after, "order": order})
            conn = ((data.get("repository") or {}).get("pullRequests")) or {}
            nodes = [n for n in conn.get("nodes") or [] if isinstance(n, dict)]
            for node in nodes:
                updated = _parse_time(node.get("updatedAt"))
                if since is not None and updated is not None and updated < since:
                    return out
                out.append(node)
            info = conn.get("pageInfo") or {}
            if not nodes or not info.get("hasNextPage"):
                break
            after = info.get("endCursor")
        return out[:limit]

    def pull_request_comments(self, numbers: list[int], batch: int = 10) -> dict[int, dict]:
        """Conversation comments, review bodies and review-thread comments of these pull requests."""
        out: dict[int, dict] = {}
        nums = [int(n) for n in numbers]
        for i in range(0, len(nums), batch):
            chunk = nums[i:i + batch]
            fields = "\n".join(f"p{n}: pullRequest(number: {n}) {{ ...PrComments }}" for n in chunk)
            query = (f"query($owner: String!, $name: String!) {{ repository(owner: $owner, name: $name) {{ {fields} }} }}\n"
                     + _COMMENTS_FRAGMENT)
            data = self.graphql(query, {"owner": self.owner, "name": self.name})
            repo = data.get("repository") or {}
            for n in chunk:
                if isinstance(repo.get(f"p{n}"), dict):
                    out[n] = repo[f"p{n}"]
        return out


# ---------------------------------------------------------------------------- catalog


def _repo_row(item: dict) -> dict:
    owner = (item.get("owner") or {}).get("login") or ""
    name = item.get("name") or ""
    size = item.get("size")
    empty = not size and bool(item.get("created_at")) and item.get("pushed_at") in (None, item.get("created_at"))
    return {
        "id": item.get("id"),
        "name": name,
        "project": "",
        "owner": owner,
        "default_branch": item.get("default_branch"),
        "size": size * 1024 if isinstance(size, int) else None,  # GitHub reports kilobytes
        "disabled": bool(item.get("disabled")),
        "archived": bool(item.get("archived")),
        "maintenance": False,
        "fork": bool(item.get("fork")),
        "visibility": item.get("visibility") or ("private" if item.get("private") else "public"),
        "web_url": item.get("html_url"),
        "description": (item.get("description") or "")[:300],
        "empty": empty,
        "scan_url": github_url_for(owner, name) if owner and name else None,
    }


class GitHubCatalog(_GitHubHttp):
    """The signed-in account, its organizations and repositories."""

    scope_hint = "read access (scopes repo and read:org)"

    def viewer(self) -> dict:
        if not self.token:
            raise GitHubApiError("Not signed in to GitHub.", 401)
        data, _ = self._get(f"{self.api}/user")
        return data if isinstance(data, dict) else {}

    def owners(self) -> list[dict]:
        """The signed-in user and the organizations it belongs to."""
        me = self.viewer()
        login = me.get("login")
        rows = [{"name": login, "kind": "user", "label": me.get("name") or login}] if valid_github_owner(login) else []
        for org in self._paged(f"{self.api}/user/orgs", {}, 1000):
            name = org.get("login")
            if valid_github_owner(name):
                rows.append({"name": name, "kind": "org", "label": name})
        return rows

    def repositories(self, owner: str, viewer: str | None = None) -> list[dict]:
        if not valid_github_owner(owner):
            raise ValueError("Invalid GitHub owner name.")
        enc = quote(owner, safe="")
        if viewer and viewer.lower() == owner.lower():
            items = self._paged(f"{self.api}/user/repos", {"affiliation": "owner", "sort": "full_name"}, 5000)
        else:
            try:
                items = list(self._paged(f"{self.api}/orgs/{enc}/repos", {"type": "all", "sort": "full_name"}, 5000))
            except GitHubApiError as exc:
                if exc.status != 404:
                    raise
                items = self._paged(f"{self.api}/users/{enc}/repos", {"type": "owner", "sort": "full_name"}, 5000)
        rows = [_repo_row(i) for i in items if isinstance(i, dict) and valid_github_repo(i.get("name"))]
        return sorted(rows, key=lambda r: r["name"].lower())


def account_login(token: str | None, timeout: int = 15, verify: bool = True) -> str | None:
    """The login of the account a token belongs to (for display), or None."""
    if not token:
        return None
    try:
        with GitHubCatalog(token, timeout, verify) as c:
            return c.viewer().get("login")
    except GitHubApiError:
        return None
