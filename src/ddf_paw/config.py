"""Runtime settings, read from environment variables (12-factor style)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

DEFAULT_ALLOWED_HOSTS = "dev.azure.com,*.visualstudio.com,github.com,gitlab.com,bitbucket.org"
DEFAULT_BRANCH_PREFIXES = "feature/,features/,feat/,bugfix/,bug/,fix/,hotfix/,release/,releases/,users/,user/,dev/,chore/,docs/,refactor/,test/,dependabot/,renovate/"


def _env(name: str, default: str | None = None) -> str | None:
    value = os.environ.get(name)
    if value is None or value.strip() == "":
        return default
    return value.strip()


def _env_bool(name: str, default: bool = False) -> bool:
    value = _env(name)
    if value is None:
        return default
    return value.lower() in {"1", "true", "yes", "on"}


def _env_int(name: str, default: int) -> int:
    value = _env(name)
    if value is None:
        return default
    try:
        return int(value)
    except ValueError:
        return default


def _env_list(name: str, default: str) -> list[str]:
    raw = _env(name, default) or ""
    return [item.strip() for item in raw.split(",") if item.strip()]


@dataclass
class Settings:
    host: str = "0.0.0.0"
    port: int = 8080
    data_dir: Path = field(default_factory=lambda: Path(".ddf_data"))

    # Access tokens are request-scoped and held only in server memory.
    azure_client_id: str | None = None
    azure_tenant_id: str = "organizations"
    azure_redirect_uri: str | None = None
    azure_token: str | None = None
    # Use the Azure CLI's sign-in (`az login`) of the account running DDF-Paw for every request that
    # has no browser sign-in. Off by default: every web user would act as that account.
    azure_cli: bool = False
    # GitHub: the browser's "Sign in with GitHub" (device flow of an OAuth app whose client ID is set
    # here), or the GitHub CLI's sign-in (`gh auth login`) of the account running DDF-Paw.
    github_client_id: str | None = None
    github_scopes: str = "repo read:org"
    github_token: str | None = None
    github_cli: bool = False
    git_token: str | None = None
    git_username: str = "x-access-token"

    # Network guard rails (SSRF protection): which hosts may be scanned.
    allowed_hosts: list[str] = field(default_factory=lambda: DEFAULT_ALLOWED_HOSTS.split(","))
    allow_private_hosts: bool = False
    # Local folders on the DDF-Paw machine (home-screen "Local folder"). Off by default: anyone who can
    # open the web UI could otherwise read any folder the server can. local_roots limits it further.
    allow_local: bool = False
    local_roots: list[Path] = field(default_factory=list)

    # Scan budgets.
    max_commits: int = 20000
    max_blob_bytes: int = 1_000_000
    max_scan_bytes: int = 300_000_000
    max_pushes: int = 5000
    max_prs: int = 3000
    max_pr_threads: int = 500  # pull requests whose comment threads are read (campaign-looking PRs first, then newest)
    max_branch_stats: int = 400
    max_api_lookups: int = 60
    stale_days: int = 90
    clone_timeout: int = 1800
    http_timeout: int = 30
    verify_tls: bool = True
    keep_clones: bool = False
    workers: int = 2

    # Web app.
    basic_auth: str | None = None
    # Azure DevOps organizations offered in the home-screen browser. When set, only these
    # organizations can be browsed and batch-scanned; when empty, they are discovered from SSO.
    azure_orgs: list[str] = field(default_factory=list)
    # GitHub organizations or users offered in the home-screen browser (same rules as azure_orgs).
    github_orgs: list[str] = field(default_factory=list)
    # Demo mode: adds the fictitious "acme-demo" organization on Azure DevOps and on GitHub (synthetic
    # repositories, no network).
    demo: bool = False

    # Detection.
    enabled_threat_packs: list[str] = field(default_factory=lambda: ["wfx_loot"])
    branch_prefixes: list[str] = field(default_factory=lambda: DEFAULT_BRANCH_PREFIXES.split(","))

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            host=_env("DDF_HOST", "0.0.0.0") or "0.0.0.0",
            port=_env_int("DDF_PORT", 8080),
            data_dir=Path(_env("DDF_DATA_DIR", ".ddf_data") or ".ddf_data"),
            azure_client_id=_env("DDF_AZURE_CLIENT_ID"),
            azure_tenant_id=_env("DDF_AZURE_TENANT_ID", "organizations") or "organizations",
            azure_redirect_uri=_env("DDF_AZURE_REDIRECT_URI"),
            azure_cli=_env_bool("DDF_AZURE_CLI"),
            github_client_id=_env("DDF_GITHUB_CLIENT_ID"),
            github_scopes=_env("DDF_GITHUB_SCOPES", "repo read:org") or "repo read:org",
            github_cli=_env_bool("DDF_GITHUB_CLI"),
            git_token=_env("DDF_GIT_TOKEN"),
            git_username=_env("DDF_GIT_USERNAME", "x-access-token") or "x-access-token",
            allowed_hosts=[h.lower() for h in _env_list("DDF_ALLOWED_HOSTS", DEFAULT_ALLOWED_HOSTS)],
            allow_private_hosts=_env_bool("DDF_ALLOW_PRIVATE_HOSTS"),
            allow_local=_env_bool("DDF_ALLOW_LOCAL"),
            local_roots=[Path(p) for p in _env_list("DDF_LOCAL_ROOTS", "")],
            max_commits=_env_int("DDF_MAX_COMMITS", 20000),
            max_blob_bytes=_env_int("DDF_MAX_BLOB_BYTES", 1_000_000),
            max_scan_bytes=_env_int("DDF_MAX_SCAN_BYTES", 300_000_000),
            max_pushes=_env_int("DDF_MAX_PUSHES", 5000),
            max_prs=_env_int("DDF_MAX_PRS", 3000),
            max_pr_threads=_env_int("DDF_MAX_PR_THREADS", 500),
            max_branch_stats=_env_int("DDF_MAX_BRANCH_STATS", 400),
            max_api_lookups=_env_int("DDF_MAX_API_LOOKUPS", 60),
            stale_days=_env_int("DDF_STALE_DAYS", 90),
            clone_timeout=_env_int("DDF_CLONE_TIMEOUT", 1800),
            http_timeout=_env_int("DDF_HTTP_TIMEOUT", 30),
            verify_tls=_env_bool("DDF_VERIFY_TLS", True),
            keep_clones=_env_bool("DDF_KEEP_CLONES"),
            workers=max(1, _env_int("DDF_WORKERS", 2)),
            basic_auth=_env("DDF_BASIC_AUTH"),
            azure_orgs=_env_list("DDF_AZURE_ORGS", ""),
            github_orgs=_env_list("DDF_GITHUB_ORGS", ""),
            demo=_env_bool("DDF_DEMO"),
            enabled_threat_packs=_env_list("DDF_THREAT_PACKS", "wfx_loot"),
            branch_prefixes=_env_list("DDF_BRANCH_PREFIXES", DEFAULT_BRANCH_PREFIXES),
        )

    @property
    def db_path(self) -> Path:
        return self.data_dir / "ddf_paw.sqlite3"

    @property
    def work_dir(self) -> Path:
        return self.data_dir / "work"
