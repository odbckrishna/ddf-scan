"""Parse and validate repository URLs.

Supports:
  * Azure DevOps Services   https://dev.azure.com/{org}/{project}/_git/{repo}
                            https://{org}@dev.azure.com/{org}/{project}/_git/{repo}
                            https://{org}.visualstudio.com/[DefaultCollection/]{project}/_git/{repo}
  * Azure DevOps Server     https://{server}/[tfs/]{collection}/{project}/_git/{repo}
  * GitHub                  https://github.com/{owner}/{repo}[.git][/tree/...]
  * Any other HTTPS git remote (GitLab, Bitbucket, ...): git-only analysis.
  * A folder on this machine, when DDF_ALLOW_LOCAL is set: a git repository (every branch and
    its history) or any other folder (one snapshot of its files).

The host allow-list and private-address check prevent the scanner from being used
to reach internal services (SSRF).
"""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from dataclasses import dataclass
from fnmatch import fnmatch
from pathlib import Path
from urllib.parse import unquote, urlsplit
from urllib.request import url2pathname

from ddf_paw.config import Settings


class RepoUrlError(ValueError):
    """The URL is malformed or not allowed."""


@dataclass
class RepoRef:
    url: str
    clone_url: str
    host: str
    provider: str  # azure | github | generic | local (a git repository on disk) | folder (plain folder, snapshot)
    repository: str
    organization: str | None = None
    project: str | None = None
    api_base: str | None = None  # collection URL for Azure DevOps; REST API root for GitHub
    api_project: str | None = None  # URL-encoded
    api_repo: str | None = None  # URL-encoded
    credentials_stripped: bool = False
    path: str | None = None  # local folders only
    enclosing_repo: str | None = None  # folder inside a git work tree: that tree's top level

    @property
    def display_name(self) -> str:
        if self.organization and self.project:
            return f"{self.organization}/{self.project}/{self.repository}"
        if self.organization and (self.provider == "github" or self.host == GITHUB_HOST):
            return f"{self.organization}/{self.repository}"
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
            "path": self.path,
        }


_GENERIC_TWO_SEGMENT_HOSTS = {"bitbucket.org"}
GITHUB_HOST = "github.com"
GITHUB_API = "https://api.github.com"
# GitHub account (owner) names: letters, digits and single hyphens, at most 39 characters.
GITHUB_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}$")
# GitHub repository names: letters, digits, '.', '-', '_', at most 100 characters.
GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")


def valid_github_owner(name: str | None) -> bool:
    return bool(name) and bool(GITHUB_OWNER_RE.match(name))  # type: ignore[arg-type]


def valid_github_repo(name: str | None) -> bool:
    return bool(name) and bool(GITHUB_REPO_RE.match(name)) and name not in {".", ".."}  # type: ignore[operator]


def github_url_for(owner: str, repo: str) -> str:
    return f"https://{GITHUB_HOST}/{owner}/{repo}"


def parse_repo_url(raw: str, settings: Settings, check_host: bool = True) -> RepoRef:
    raw = (raw or "").strip()
    if not raw:
        raise RepoUrlError("Enter a repository URL.")
    if len(raw) > 2048:
        raise RepoUrlError("URL is too long.")
    if any(ord(ch) < 32 for ch in raw):
        raise RepoUrlError("URL contains control characters.")

    if settings.allow_local:
        local = _parse_local(raw, settings)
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
    elif host == GITHUB_HOST and port in (None, 443):
        ref = _parse_github(segs)
    else:
        ref = _parse_generic(host, netloc, segs)
    ref.credentials_stripped = stripped
    return ref


def _parse_local(raw: str, settings: Settings) -> RepoRef | None:
    """A path given where a URL is expected (command line, URL box): used only if it names a folder."""
    try:
        path = _local_path(raw)
        if path is None or not path.is_dir():
            return None
    except (OSError, RepoUrlError):
        return None
    return _local_ref(path, settings)


def parse_local_folder(raw: str, settings: Settings) -> RepoRef:
    """The home screen's "Local folder": a full path to a folder on the machine running DDF-Paw.

    Nothing in the folder is changed. A git repository is mirrored like a remote one; any other
    folder is recorded as one snapshot commit of its files (.gitignore honoured).
    """
    if not settings.allow_local:
        raise RepoUrlError(
            "Local folder scanning is turned off on this server. "
            "Start DDF-Paw with `uv run ddf-paw serve --allow-local` or set DDF_ALLOW_LOCAL=1."
        )
    raw = (raw or "").strip()
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'":  # "Copy as path" in Windows Explorer adds quotes
        raw = raw[1:-1].strip()
    if not raw:
        raise RepoUrlError("Enter the full path of a folder.")
    if len(raw) > 4096:
        raise RepoUrlError("Path is too long.")
    if any(ord(ch) < 32 for ch in raw):
        raise RepoUrlError("Path contains control characters.")
    path = _local_path(raw)
    if path is None or not path.is_absolute():
        example = r"C:\code\my-repo" if os.name == "nt" else "/home/me/code/my-repo"
        raise RepoUrlError(f"Enter the full path of a folder, e.g. {example}")
    _check_roots(Path(os.path.abspath(path)), settings)  # before touching the disk outside the roots
    try:
        if not path.exists():
            raise RepoUrlError(f"Folder not found: {path}")
        if not path.is_dir():
            raise RepoUrlError(f"Not a folder: {path}")
    except OSError as exc:
        raise RepoUrlError(f"Cannot open {path}: {exc.strerror or exc}") from exc
    return _local_ref(path, settings)


def _local_path(raw: str) -> Path | None:
    """Path for a typed folder or a file:// URL. Network (UNC) paths are refused: on Windows, opening
    one sends the server's credentials to whatever host the path names."""
    if raw.lower().startswith("file:"):
        parts = urlsplit(raw)
        if parts.netloc not in ("", "localhost"):
            raise RepoUrlError("Network (UNC) paths are not supported. Use a folder on a local disk.")
        raw = url2pathname(parts.path)  # also decodes %xx escapes
    if raw.startswith(("\\\\", "//")):
        raise RepoUrlError("Network (UNC) paths are not supported. Use a folder on a local disk.")
    if raw.startswith("~"):
        raw = os.path.expanduser(raw)
    return Path(raw)


def _check_roots(path: Path, settings: Settings) -> None:
    roots = settings.local_roots
    if not roots:
        return
    for root in roots:
        try:
            base = Path(os.path.abspath(os.path.expanduser(str(root))))
            real = base.resolve()
        except OSError:
            continue
        if any(path == b or path.is_relative_to(b) for b in (base, real)):
            return
    listed = ", ".join(str(r) for r in roots)
    raise RepoUrlError(f"{path} is outside the folders this server may scan ({listed}). Set DDF_LOCAL_ROOTS to change them.")


def git_layout(path: Path) -> str | None:
    """'worktree' for a folder with .git, 'bare' for a bare repository, otherwise None."""
    try:
        if (path / ".git").exists():
            return "worktree"
        if (path / "HEAD").is_file() and (path / "objects").is_dir() and (path / "refs").is_dir():
            return "bare"
    except OSError:
        return None
    return None


def _local_ref(path: Path, settings: Settings) -> RepoRef:
    try:
        resolved = path.resolve(strict=True)
    except (OSError, RuntimeError) as exc:
        raise RepoUrlError(f"Folder not found: {path}") from exc
    _check_roots(resolved, settings)  # again, after symbolic links and junctions are followed
    is_repo = git_layout(resolved) is not None
    enclosing = None
    if not is_repo:
        for parent in resolved.parents:
            if git_layout(parent) == "worktree":
                enclosing = str(parent)
                break
    return RepoRef(
        url=resolved.as_uri(),
        clone_url=str(resolved),
        host="local",
        provider="local" if is_repo else "folder",
        repository=resolved.name or str(resolved),
        path=str(resolved),
        enclosing_repo=enclosing,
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


def _parse_github(segs: list[str]) -> RepoRef:
    if len(segs) < 2:
        raise RepoUrlError("Expected https://github.com/{owner}/{repository}.")
    owner, repo = unquote(segs[0]), unquote(segs[1])
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not valid_github_owner(owner) or not valid_github_repo(repo):
        raise RepoUrlError("Expected https://github.com/{owner}/{repository} (owner and repository names as GitHub allows them).")
    url = github_url_for(owner, repo)
    return RepoRef(
        url=url,
        clone_url=f"{url}.git",
        host=GITHUB_HOST,
        provider="github",
        repository=repo,
        organization=owner,
        api_base=GITHUB_API,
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
