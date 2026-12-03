"""Repository names: Azure DevOps (org/project/repo) and GitHub (owner/name, the campaign's IOC space).

Pure string handling - no network. Azure DevOps names keep their case for display; lookup keys
are lower case.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import quote, unquote, urlsplit

# Azure DevOps organisation names: letters, digits, '-', '_', '.'; at most 50 characters.
ORG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,49}$")
_GH_NAME = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_GH_PREFIX = re.compile(r"^(?:https?://|git@|ssh://git@)?(?:www\.)?github\.com[/:]", re.I)


@dataclass(frozen=True)
class AdoName:
    org: str
    project: str
    repo: str

    @property
    def full(self) -> str:
        return f"{self.org}/{self.project}/{self.repo}"

    @property
    def key(self) -> str:
        return self.full.lower()

    @property
    def project_key(self) -> str:
        return f"{self.org}/{self.project}".lower()

    @property
    def web_url(self) -> str:
        return f"https://dev.azure.com/{quote(self.org, safe='')}/{quote(self.project, safe='')}/_git/{quote(self.repo, safe='')}"

    clone_url = web_url


def _clean(seg: str) -> str:
    return unquote(seg).strip()


def parse_ado(value: str | None) -> AdoName | None:
    """An Azure Repos URL (HTTPS or SSH, dev.azure.com or *.visualstudio.com) or 'org/project/repo'."""
    if not value:
        return None
    v = value.strip()
    # SSH: git@ssh.dev.azure.com:v3/org/project/repo  |  org@vs-ssh.visualstudio.com:v3/org/project/repo
    m = re.match(r"^(?:ssh://)?[^@\s]+@(?:ssh\.dev\.azure\.com|vs-ssh\.visualstudio\.com)[:/]v3/([^/]+)/([^/]+)/([^/?#]+?)/?$", v, re.I)
    if m:
        return _mk(*(_clean(x) for x in m.groups()))
    if "://" in v:
        parts = urlsplit(v)
        host = (parts.hostname or "").lower()
        segs = [s for s in parts.path.split("/") if s]
        if "_git" not in segs:
            return None
        i = segs.index("_git")
        if i + 1 >= len(segs):
            return None
        repo = segs[i + 1]
        repo = repo[:-4] if repo.lower().endswith(".git") else repo
        prefix = segs[:i]
        if host == "dev.azure.com":
            if len(prefix) == 2:
                org, project = prefix
            elif len(prefix) == 1:
                org, project = prefix[0], repo
            else:
                return None
        elif host.endswith(".visualstudio.com"):
            org = host.split(".")[0]
            rest = [p for p in prefix if p.lower() != "defaultcollection"]
            if len(rest) > 1:
                return None
            project = rest[0] if rest else repo
        else:
            return None
        return _mk(_clean(org), _clean(project), _clean(repo))
    segs = [s for s in v.strip("/").split("/") if s]
    if len(segs) == 3 and not _GH_PREFIX.match(v):
        return _mk(*(_clean(s) for s in segs))
    return None


def _mk(org: str, project: str, repo: str) -> AdoName | None:
    if not ORG_RE.match(org) or not project or not repo:
        return None
    if any(ord(ch) < 32 for ch in project + repo):
        return None
    return AdoName(org, project, repo)


def parse_project(value: str) -> tuple[str, str] | None:
    """'org/project' or https://dev.azure.com/org/project -> (org, project)."""
    v = value.strip()
    if "://" in v:
        parts = urlsplit(v)
        host = (parts.hostname or "").lower()
        segs = [_clean(s) for s in parts.path.split("/") if s]
        if host == "dev.azure.com" and len(segs) >= 2:
            org, project = segs[0], segs[1]
        elif host.endswith(".visualstudio.com") and segs:
            rest = [s for s in segs if s.lower() != "defaultcollection"]
            if not rest:
                return None
            org, project = host.split(".")[0], rest[0]
        else:
            return None
    else:
        segs = [_clean(s) for s in v.strip("/").split("/") if s]
        if len(segs) != 2:
            return None
        org, project = segs
    return (org, project) if ORG_RE.match(org) and project else None


def parse_org(value: str) -> str | None:
    v = value.strip().rstrip("/")
    if "://" in v:
        parts = urlsplit(v)
        host = (parts.hostname or "").lower()
        segs = [s for s in parts.path.split("/") if s]
        v = segs[0] if host == "dev.azure.com" and segs else (host.split(".")[0] if host.endswith(".visualstudio.com") else "")
    return v if ORG_RE.match(v or "") else None


def github_name(value: str | None) -> str | None:
    """'https://github.com/Owner/Repo.git', 'git@github.com:Owner/Repo' -> 'Owner/Repo' (None if not GitHub)."""
    if not value or not _GH_PREFIX.match(value.strip()):
        return None
    v = _GH_PREFIX.sub("", value.strip()).strip("/")
    v = re.sub(r"\.git$", "", v.split("?")[0].split("#")[0])
    parts = [p for p in v.split("/") if p]
    if len(parts) < 2:
        return None
    name = f"{parts[0]}/{parts[1]}"
    return name if _GH_NAME.match(name) else None


def normalize_key(value: str | None) -> str | None:
    """Lookup key for affected lists: Azure DevOps 'org/project/repo' or GitHub 'owner/name', lower case."""
    if not value:
        return None
    gh = github_name(value)
    if gh:
        return gh.lower()
    ado = parse_ado(value)
    if ado:
        return ado.key
    parts = [p for p in value.strip().strip("/").split("/") if p]
    if len(parts) == 2 and _GH_NAME.match("/".join(parts)):
        return "/".join(parts).lower()
    return None
