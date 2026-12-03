"""Parse and validate repository URLs.

Supports:
  * Azure DevOps Services   https://dev.azure.com/{org}/{project}/_git/{repo}
                            https://{org}@dev.azure.com/{org}/{project}/_git/{repo}
                            https://{org}.visualstudio.com/[DefaultCollection/]{project}/_git/{repo}
  * Azure DevOps Server     https://{server}/[tfs/]{collection}/{project}/_git/{repo}
  * Any other HTTPS git remote (GitHub, GitLab, Bitbucket, ...): git-only analysis.

The host allow-list and private-address check prevent the scanner from being used
to reach internal services (SSRF).
"""

from __future__ import annotations

import ipaddress
import os
import socket
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import unquote, urlsplit

from ddf_paw.config import Settings


class RepoUrlError(ValueError):
    """The URL is malformed or not allowed."""


@dataclass
class RepoRef:
    url: str
    clone_url: str
    host: str
    provider: str  # azure | generic | local
    repository: str
    organization: str | None = None
    project: str | None = None
    api_base: str | None = None  # collection URL for Azure DevOps
    api_project: str | None = None  # URL-encoded
    api_repo: str | None = None  # URL-encoded
    credentials_stripped: bool = False

    @property
    def display_name(self) -> str:
        if self.organization and self.project:
            return f"{self.organization}/{self.project}/{self.repository}"
        return self.repository

    def to_dict(self) -> dict:
        return {
            "url": self.url,
            "host": self.host,
            "provider": self.provider,
            "organization": self.organization,
            "project": self.project,
            "repository": self.repository,
            "display_name": self.display_name,
        }


_GENERIC_TWO_SEGMENT_HOSTS = {"github.com", "bitbucket.org"}


def parse_repo_url(raw: str, settings: Settings, check_host: bool = True) -> RepoRef:
    raw = (raw or "").strip()
    if not raw:
        raise RepoUrlError("Enter a repository URL.")
    if len(raw) > 2048:
        raise RepoUrlError("URL is too long.")
    if any(ord(ch) < 32 for ch in raw):
        raise RepoUrlError("URL contains control characters.")

    if settings.allow_local:
        local = _parse_local(raw)
        if local is not None:
            return local

    parts = urlsplit(raw)
    scheme = parts.scheme.lower()
    if scheme != "https":
        if scheme in {"ssh", "git", "file", "http"} or raw.startswith("git@"):
            raise RepoUrlError("Only https:// repository URLs are supported (SSH, git://, http:// and file:// are blocked).")
        raise RepoUrlError("Enter a full https:// repository URL, e.g. https://dev.azure.com/org/project/_git/repo")

    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise RepoUrlError("URL has no host.")
    try:
        port = parts.port
    except ValueError as exc:
        raise RepoUrlError("URL has an invalid port.") from exc
    netloc = host if port in (None, 443) else f"{host}:{port}"
    stripped = bool(parts.username or parts.password)

    segs = [s for s in parts.path.split("/") if s]
    if any(s in {".", ".."} for s in segs):
        raise RepoUrlError("URL path may not contain '.' or '..' segments.")

    if check_host:
        validate_host(host, settings)

    if "_git" in segs:
        ref = _parse_azure(host, netloc, segs)
    else:
        ref = _parse_generic(host, netloc, segs)
    ref.credentials_stripped = stripped
    return ref


def _parse_local(raw: str) -> RepoRef | None:
    candidate = raw[7:] if raw.startswith("file://") else raw
    if raw.startswith("file:///") and os.name == "nt":
        candidate = raw[8:]
    path = Path(candidate)
    try:
        is_dir = path.is_dir()
    except OSError:
        return None
    if not is_dir:
        return None
    resolved = path.resolve()
    return RepoRef(
        url=resolved.as_uri(),
        clone_url=str(resolved),
        host="local",
        provider="local",
        repository=resolved.name,
    )


def _parse_azure(host: str, netloc: str, segs: list[str]) -> RepoRef:
    i = segs.index("_git")
    if i + 1 >= len(segs):
        raise RepoUrlError("Azure Repos URL is missing the repository name after /_git/.")
    repo_enc = segs[i + 1]
    if repo_enc.lower().endswith(".git"):
        repo_enc = repo_enc[:-4]
    prefix = segs[:i]

    if host == "dev.azure.com":
        if len(prefix) == 2:
            org_enc, project_enc = prefix
        elif len(prefix) == 1:
            org_enc, project_enc = prefix[0], repo_enc
        else:
            raise RepoUrlError("Expected https://dev.azure.com/{organization}/{project}/_git/{repository}.")
        collection = f"https://dev.azure.com/{org_enc}"
    elif host.endswith(".visualstudio.com"):
        org_enc = host.split(".")[0]
        rest = [p for p in prefix if p.lower() != "defaultcollection"]
        has_dc = len(rest) != len(prefix)
        if len(rest) > 1:
            raise RepoUrlError("Expected https://{org}.visualstudio.com/{project}/_git/{repository}.")
        project_enc = rest[0] if rest else repo_enc
        collection = f"https://{netloc}" + ("/DefaultCollection" if has_dc else "")
    else:
        # Azure DevOps Server (on-premises): https://server/[tfs/]Collection/Project/_git/Repo
        if len(prefix) >= 2:
            project_enc, coll_segs = prefix[-1], prefix[:-1]
        elif len(prefix) == 1:
            project_enc, coll_segs = repo_enc, prefix
        else:
            raise RepoUrlError("Expected https://{server}/{collection}/{project}/_git/{repository}.")
        org_enc = coll_segs[-1]
        collection = f"https://{netloc}/" + "/".join(coll_segs)

    clone_url = f"{collection}/{project_enc}/_git/{repo_enc}"
    return RepoRef(
        url=clone_url,
        clone_url=clone_url,
        host=host,
        provider="azure",
        repository=unquote(repo_enc),
        organization=unquote(org_enc),
        project=unquote(project_enc),
        api_base=collection,
        api_project=project_enc,
        api_repo=repo_enc,
    )


def _parse_generic(host: str, netloc: str, segs: list[str]) -> RepoRef:
    if len(segs) < 2:
        raise RepoUrlError("URL does not look like a repository (expected https://host/owner/repo).")
    if host in _GENERIC_TWO_SEGMENT_HOSTS:
        segs = segs[:2]
    elif host == "gitlab.com" or "gitlab" in host:
        if "-" in segs:
            segs = segs[: segs.index("-")]
    path = "/".join(segs)
    if path.lower().endswith(".git"):
        path = path[:-4]
    clone_url = f"https://{netloc}/{path}.git"
    return RepoRef(
        url=f"https://{netloc}/{path}",
        clone_url=clone_url,
        host=host,
        provider="generic",
        repository=unquote(path),
        organization=unquote(segs[0]),
    )


def validate_host(host: str, settings: Settings) -> None:
    if not any(fnmatch(host, pattern) for pattern in settings.allowed_hosts):
        raise RepoUrlError(
            f"Host '{host}' is not allowed. Add it to DDF_ALLOWED_HOSTS to scan it."
        )
    if settings.allow_private_hosts:
        return
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise RepoUrlError(f"Cannot resolve host '{host}'.") from exc
    for info in infos:
        address = info[4][0]
        try:
            ip = ipaddress.ip_address(address.split("%")[0])
        except ValueError:
            continue
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast or ip.is_unspecified:
            raise RepoUrlError(
                f"Host '{host}' resolves to a private address ({ip}). "
                "Set DDF_ALLOW_PRIVATE_HOSTS=1 to scan on-premises Azure DevOps Server."
            )
