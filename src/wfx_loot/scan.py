"""Scan orchestration: resolve targets, scan repositories in parallel, read logs, build the report.

Resumable: every finished repository is written to a state file in the output directory, so a run
stopped by a rate limit (or Ctrl+C) continues with `--resume` and skips what is already done.
"""

from __future__ import annotations

import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import shutil
import stat
import sys
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

import httpx

from ddf_paw.gitlocal import GitError

from wfx_loot import __version__, logs
from wfx_loot.ado import PREVIEW, AzureDevOpsClient, AzureError, NotAvailable, RateLimitExhausted, enc
from wfx_loot.adoscan import ApiOptions, RepoApiScanner, hook_target_is_bad, identity
from wfx_loot.gitscan import GitScanner, GitScanOptions, clone_azure, open_local
from wfx_loot.iocs import IOCs, load_affected_csv, load_iocs
from wfx_loot.mask import safe_evidence, scrub
from wfx_loot.models import Collector, Finding, iso, parse_time, sev_rank
from wfx_loot.names import AdoName, github_name, parse_ado, parse_org, parse_project
from wfx_loot.registry import RegistryClient, published_in_window
from wfx_loot.report import TargetResult, build_report, project_key
from wfx_loot.rules import ContentScanner

STATE_FILE = "wfx-loot.state.json"
ADO_WEB = "https://dev.azure.com"


@dataclass
class Target:
    name: str  # "org/project/repo" (Azure DevOps) or "local/<folder>"
    ado: AdoName | None  # Azure DevOps name (API + links); None for local clones without an Azure Repos origin
    local: Path | None = None
    url: str | None = None
    meta: dict = field(default_factory=dict)


@dataclass
class ScanConfig:
    since: datetime
    until: datetime
    out_dir: Path
    orgs: list[str] = field(default_factory=list)  # Azure DevOps organisations
    projects: list[str] = field(default_factory=list)  # "org/project" or project URLs
    repos: list[str] = field(default_factory=list)  # "org/project/repo" or Azure Repos URLs
    locals: list[str] = field(default_factory=list)  # "PATH" or "PATH=org/project/repo"
    token: str | None = None
    bearer: bool = False  # token is the pipeline job token (System.AccessToken), not a PAT
    workers: int = 4
    include_forks: bool = True
    include_disabled: bool = True
    match: list[str] = field(default_factory=list)  # fnmatch filters on org/project/repo
    skip: list[str] = field(default_factory=list)
    max_repos: int | None = None
    no_clone: bool = False
    deep_history: bool = False
    fetch_logs: bool = False
    registry_lookups: bool = False
    max_registry_lookups: int = 300
    affected_csv: str | None = None
    ioc_files: list[str] = field(default_factory=list)
    log_paths: list[str] = field(default_factory=list)  # "PATH" or "KIND:PATH"
    agent_cidrs: list[str] = field(default_factory=list)  # self-hosted agent / NAT egress ranges
    asn_db: str | None = None
    exclude: list[str] = field(default_factory=list)
    work_hours: tuple[int, int] = (7, 20)
    work_days: tuple[int, ...] = (0, 1, 2, 3, 4)
    tz_offset_minutes: int = 0
    admins: set[str] = field(default_factory=set)
    org_checks: bool = True
    resume: bool = False
    keep_clones: bool = False
    work_dir: str | None = None
    git_timeout: int = 1800
    max_wait: float = 900.0
    ado_transport: httpx.BaseTransport | None = None
    registry_transport: httpx.BaseTransport | None = None


Progress = Callable[[str], None]


def _quiet(_: str) -> None:
    pass


# ---------------------------------------------------------------------------- helpers


def _rmtree(path: Path) -> None:
    """Remove a clone; git marks pack files read-only on Windows."""

    def retry(func, p, _exc) -> None:
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    if not path.exists():
        return
    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)


def _slug(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]+", "_", name)[:120] + "-" + hashlib.sha1(name.encode()).hexdigest()[:8]


def _remote_urls(git_dir: Path) -> dict[str, str]:
    """remote name -> URL, read from the repository's config file (no git process, no includes)."""
    cfg = git_dir / "config"
    out: dict[str, str] = {}
    if not cfg.is_file():
        return out
    current = None
    for raw in cfg.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        m = re.match(r'^\[remote\s+"([^"]+)"\]$', line)
        if m:
            current = m.group(1)
            continue
        if line.startswith("["):
            current = None
            continue
        if current and re.match(r"(?i)^url\s*=", line):
            out[current] = line.split("=", 1)[1].strip()
    return out


def _git_dir(path: Path) -> Path:
    dot = path / ".git"
    if dot.is_file():
        text = dot.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("gitdir:"):
            t = Path(text[7:].strip())
            return t if t.is_absolute() else (path / t).resolve()
    return dot if dot.is_dir() else path


def _json_default(o: Any) -> Any:
    if isinstance(o, (set, tuple, frozenset)):
        return list(o)
    if isinstance(o, datetime):
        return iso(o)
    if isinstance(o, Path):
        return str(o)
    return str(o)


# ---------------------------------------------------------------------------- resume state


class StateStore:
    """Finished repositories, keyed by a fingerprint of everything that changes results."""

    def __init__(self, path: Path, key: str, resume: bool, progress: Progress):
        self.path = path
        self.key = key
        self.done: dict[str, dict] = {}
        self._lock = threading.Lock()
        if resume and path.is_file():
            try:
                doc = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                doc = {}
            if doc.get("key") == key:
                self.done = dict(doc.get("done") or {})
                progress(f"resume: {len(self.done)} repositories already scanned")
            else:
                progress("resume: state file belongs to a different scan (window, IOC set or options changed) - starting over")
        elif not resume and path.exists():
            path.unlink()

    def save(self, res: TargetResult) -> None:
        facts = {k: v for k, v in res.col.facts.items() if k != "affected_csv"}
        rec = {
            "name": res.name, "url": res.url, "source": res.source, "scanned_git": res.scanned_git, "scanned_api": res.scanned_api,
            "findings": [asdict(f) for f in res.col.findings], "covered": res.col.covered, "skipped": res.col.skipped,
            "facts": facts, "errors": res.col.errors,
        }
        rec = scrub(json.loads(json.dumps(rec, default=_json_default)))
        with self._lock:
            self.done[res.name] = rec
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps({"schema": 1, "key": self.key, "tool": __version__, "done": self.done}, default=_json_default), encoding="utf-8")
            os.replace(tmp, self.path)

    @staticmethod
    def restore(rec: dict) -> TargetResult:
        col = Collector(rec["name"])
        for f in rec.get("findings") or []:
            col.add(Finding(**f))
        col.covered = {k: list(v) for k, v in (rec.get("covered") or {}).items()}
        col.skipped = {k: list(v) for k, v in (rec.get("skipped") or {}).items()}
        col.facts = dict(rec.get("facts") or {})
        col.errors = list(rec.get("errors") or [])
        return TargetResult(rec["name"], rec.get("url"), rec.get("source") or "azure", col,
                            scanned_git=bool(rec.get("scanned_git")), scanned_api=bool(rec.get("scanned_api")), resumed=True)


# ---------------------------------------------------------------------------- scanner


class Scan:
    def __init__(self, cfg: ScanConfig, progress: Progress | None = None):
        self.cfg = cfg
        self.progress = progress or _quiet
        self.iocs: IOCs = load_iocs(cfg.ioc_files)
        self.affected_csv: dict[str, dict] = load_affected_csv(cfg.affected_csv) if cfg.affected_csv else {}
        self.errors: list[str] = []
        self.abort = threading.Event()
        self.ado: AzureDevOpsClient | None = None
        if cfg.orgs or cfg.projects or cfg.repos or cfg.token:
            self.ado = AzureDevOpsClient(cfg.token, bearer=cfg.bearer, transport=cfg.ado_transport, max_wait=cfg.max_wait)
        self.env = Collector(None)
        self._own_work = cfg.work_dir is None
        self.work = Path(cfg.work_dir) if cfg.work_dir else Path(tempfile.mkdtemp(prefix="wfx-loot-"))
        self.work.mkdir(parents=True, exist_ok=True)

    # ------------------------------------------------------------------ targets

    def _org_scope(self) -> list[str]:
        """Organisations whose organisation-level data (service hooks, audit log) is read."""
        out: list[str] = []
        for o in self.cfg.orgs:
            org = parse_org(o)
            if org and org.lower() not in {x.lower() for x in out}:
                out.append(org)
        for p in self.cfg.projects:
            pp = parse_project(p)
            if pp and pp[0].lower() not in {x.lower() for x in out}:
                out.append(pp[0])
        return out

    def _list(self, org: str, project: str | None, keep: Callable[[str], bool], targets: dict[str, Target]) -> None:
        assert self.ado is not None
        where = f"{org}/{project}" if project else org
        path = f"{enc(project)}/_apis/git/repositories" if project else "_apis/git/repositories"
        try:
            items = list(self.ado.values(self.ado.url(org, path), {"includeHidden": "true"}, optional=True))
        except NotAvailable as exc:
            why = "authentication required - set AZURE_DEVOPS_PAT" if exc.status == 401 else "not found or not visible to this token"
            self.errors.append(f"{where}: repository listing failed ({exc.status}: {why})")
            return
        except AzureError as exc:
            self.errors.append(f"{where}: repository listing failed: {exc}"[:300])
            return
        n = 0
        for it in items:
            proj = (it.get("project") or {}).get("name") or project
            if not proj or not it.get("name"):
                continue
            name = AdoName(org, proj, it["name"])
            if not keep(name.full):
                continue
            if it.get("isFork") and not self.cfg.include_forks:
                continue
            if it.get("isDisabled") and not self.cfg.include_disabled:
                continue
            targets.setdefault(name.key, Target(name.full, name, url=it.get("webUrl") or name.web_url, meta=it))
            n += 1
        self.progress(f"{where}: {n} repositories")

    def resolve_targets(self) -> list[Target]:
        cfg = self.cfg
        targets: dict[str, Target] = {}

        def keep(name: str) -> bool:
            low = name.lower()
            if cfg.match and not any(fnmatch.fnmatch(low, p.lower()) for p in cfg.match):
                return False
            return not any(fnmatch.fnmatch(low, p.lower()) for p in cfg.skip)

        for value in cfg.orgs:
            org = parse_org(value)
            if not org:
                self.errors.append(f"--org {value!r} is not an Azure DevOps organisation name or URL")
            elif self.ado is not None:
                self._list(org, None, keep, targets)
        for value in cfg.projects:
            pp = parse_project(value)
            if not pp:
                self.errors.append(f"--project {value!r} is not org/project or a dev.azure.com project URL")
            elif self.ado is not None:
                self._list(pp[0], pp[1], keep, targets)
        for value in cfg.repos:
            name = parse_ado(value)
            if not name:
                self.errors.append(f"--repo {value!r} is not org/project/repo or an Azure Repos URL")
                continue
            targets.setdefault(name.key, Target(name.full, name, url=name.web_url))
        for value in cfg.locals:
            path_s, _, given = value.rpartition("=") if "=" in value else (value, "", "")
            path = Path(path_s).expanduser()
            if not path.exists():
                self.errors.append(f"--local {path_s}: path does not exist")
                continue
            name = parse_ado(given) if given else None
            if given and not name:
                self.errors.append(f"--local {value!r}: {given!r} is not org/project/repo")
            if not name:
                remotes = _remote_urls(_git_dir(path.resolve()))
                name = parse_ado(remotes.get("origin") or "")
            key = name.key if name else f"local/{path.resolve().name}".lower()
            existing = targets.get(key)
            if existing:
                existing.local = path
            else:
                targets[key] = Target(name.full if name else f"local/{path.resolve().name}", name, local=path,
                                      url=name.web_url if name else None)
        out = sorted(targets.values(), key=lambda t: t.name.lower())
        if cfg.max_repos is not None and len(out) > cfg.max_repos:
            self.errors.append(f"{len(out) - cfg.max_repos} repositories not scanned (--max-repos {cfg.max_repos})")
            out = out[: cfg.max_repos]
        return out

    # ------------------------------------------------------------------ Module 1.1-1.4 (names, upstreams)

    def _local_remotes(self, t: Target, col: Collector) -> None:
        """Remotes of a local clone: GitHub remotes are upstreams (M1.1/1.2); other Azure Repos remotes on a list are M1.4."""
        if t.local is None:
            return
        remotes = _remote_urls(_git_dir(t.local.resolve()))
        ups = col.facts.setdefault("upstreams", [])
        for rname, url in remotes.items():
            gh = github_name(url)
            if gh:
                ups.append({"name": gh, "kind": "github", "url": safe_evidence(url, 200), "via": f"local remote '{rname}'"})
                continue
            ado = parse_ado(url)
            if not ado or (t.ado and ado.key == t.ado.key):
                continue
            hit = self.iocs.affected_entry(ado.key) or self.iocs.owner_entry(ado.key) or self.affected_csv.get(ado.key)
            if hit:
                col.add(Finding("M1.4", "high", f"Remote '{rname}' points at affected repository {ado.full}",
                                "This clone tracks (or mirrors) an affected repository; payload commits and pipeline files may have been pulled in.",
                                source="local git config", evidence=safe_evidence(url, 120)))
        col.facts.setdefault("upstream_sources", []).append(f"{len(remotes)} local remote(s)")
        col.cover("M1.4", f"local remotes ({len(remotes)})")

    def _name_checks(self, t: Target, col: Collector) -> None:
        iocs = self.iocs
        ups = col.facts.get("upstreams") or []
        sources = col.facts.get("upstream_sources")
        names: list[tuple[str, str, str | None]] = []  # (key, display, how it relates to this repository)
        if t.ado:
            names.append((t.ado.key, t.ado.full, None))
        for u in ups:
            names.append((u["name"].lower(), u["name"], f"{u.get('via') or 'upstream'}"))
        seen: set[str] = set()
        for key, label, via in names:
            if key in seen:
                continue
            seen.add(key)
            entry = iocs.affected_entry(key)
            if entry:
                vers = entry.get("versions") or []
                title = f"{t.name} is on the published affected list" if via is None else f"{t.name} mirrors affected repository {label}"
                col.add(Finding("M1.1", "critical", title,
                                (f"Upstream via {via}. " if via else "") + f"Evidence: {entry.get('evidence') or 'listed'}."
                                + (f" Payload versions: {', '.join(vers)}." if vers else ""),
                                source="iocs.yaml affected.repos", version=vers[-1] if len(vers) == 1 else None,
                                data={"versions": vers, "prs": entry.get("prs") or [], "upstream": label if via else None}))
            oe = iocs.owner_entry(key)
            if oe:
                col.add(Finding("M1.2", "critical", f"{'Mirrors' if via else 'Belongs to'} campaign-hit account {oe.get('owner')} ({label})",
                                f"{oe.get('note') or 'every repository of this account was hit'} - treat this repository as affected."
                                + (f" Upstream via {via}." if via else ""), source="iocs.yaml affected.owners"))
            elif not entry:
                pe = iocs.partial_owners.get(key.split("/")[0]) if key.count("/") == 1 else None
                if pe:
                    col.add(Finding("M1.2", "medium", f"Upstream {label} belongs to {key.split('/')[0]}, which has a partial public affected list",
                                    f"{pe.get('note') or 'some repositories of this owner were hit'}. Verify this repository with Modules 2-5.",
                                    source="iocs.yaml affected.partial_owners"))
        if sources:
            note = f"{len(ups)} upstream(s) from {', '.join(sources)}; seed list of {len(iocs.affected_repos)} repositories (IOC set {iocs.version})"
            col.cover("M1.1", note)
            col.cover("M1.2", f"{len(iocs.affected_owners)} campaign accounts")
        if self.cfg.affected_csv:
            hits = []
            for key, label, via in names:
                ce = self.affected_csv.get(key)
                if ce:
                    hits.append((label, via, ce))
            for label, via, ce in hits[:5]:
                vers = ce.get("versions") or []
                col.add(Finding("M1.3", "critical", f"{label} is listed in affected_repos.csv" + (f" (upstream via {via})" if via else ""),
                                f"{ce.get('evidence') or 'listed'}" + (f" (versions {', '.join(vers)})" if vers else ""),
                                source=f"affected_repos.csv ({Path(self.cfg.affected_csv).name})", data={"versions": vers}))
            col.cover("M1.3", f"{len(self.affected_csv)} rows" + ("" if t.ado or ups else " (no Azure DevOps name or upstream for this local clone)"))

    # ------------------------------------------------------------------ one repository

    def scan_target(self, t: Target) -> TargetResult | None:
        cfg = self.cfg
        col = Collector(t.name)
        col.facts["affected_csv"] = self.affected_csv
        source = "azure+local" if (t.local and t.ado and self.ado) else ("local" if t.local else "azure")
        res = TargetResult(t.name, t.url, source, col)
        api: RepoApiScanner | None = None
        pr_numbers: list[int] = []
        clone_dir: Path | None = None
        if self.ado is not None and t.ado is not None:
            api = RepoApiScanner(self.ado, t.ado, self.iocs, col, ApiOptions(
                since=cfg.since, until=cfg.until, fetch_logs=cfg.fetch_logs, work_hours=cfg.work_hours,
                work_days=cfg.work_days, tz_offset_minutes=cfg.tz_offset_minutes, admins=cfg.admins))
            try:
                info = api.pre_clone()
                pr_numbers = info.get("pr_numbers") or []
                res.scanned_api = True
                if col.facts.get("web_url"):
                    res.url = col.facts["web_url"]
            except RateLimitExhausted:
                raise
            except AzureError as exc:
                col.error(f"Azure DevOps API: {exc}"[:300])
                api = None
        self._local_remotes(t, col)
        self._name_checks(t, col)
        repo = None
        try:
            work_tree = None
            if t.local is not None:
                repo, work_tree = open_local(t.local, self.work / "_gitenv")
            elif col.facts.get("disabled"):
                col.error("repository is disabled in Azure DevOps: its content cannot be read")
            elif t.ado is not None and not cfg.no_clone:
                clone_dir = self.work / _slug(t.name)
                _rmtree(clone_dir)
                repo, notes = clone_azure(t.ado, clone_dir, cfg.token, pr_numbers, cfg.git_timeout, bearer=cfg.bearer, env_dir=self.work / "_gitenv")
                for n in notes:
                    col.error(n)
            if repo is not None:
                gopts = GitScanOptions(since=cfg.since, deep_history=cfg.deep_history, exclude=cfg.exclude, work_hours=cfg.work_hours,
                                       work_days=cfg.work_days, tz_offset_minutes=cfg.tz_offset_minutes, admins=cfg.admins,
                                       timeout=cfg.git_timeout)
                facts = GitScanner(repo, t.name, self.iocs, ContentScanner(self.iocs), col, gopts, work_tree=work_tree, ado=t.ado).run()
                col.facts.update(facts)
                res.scanned_git = True
        except GitError as exc:
            col.error(f"git: {exc}"[:400])
            repo = None if not res.scanned_git else repo
        try:
            if api is not None:
                # Before the clone is removed: force pushes are confirmed against the git history.
                api.post_git(col.facts.get("suspicious_commits") or [], repo)
        finally:
            if clone_dir is not None and not cfg.keep_clones:
                _rmtree(clone_dir)
        return res

    # ------------------------------------------------------------------ Module 6.4 (registry, opt-in)

    def registry_checks(self, results: list[TargetResult]) -> None:
        if not self.cfg.registry_lookups:
            return
        npm_products = [n for p in self.iocs.products if p.get("ecosystem") == "npm" for n in p.get("names") or []]
        product_repo = {n: p.get("repo") for p in self.iocs.products if p.get("ecosystem") == "npm" for n in p.get("names") or []}
        # Accounts tied to Module 1/2 hits in this scan. Only when there are any is every other npm
        # dependency looked up (bounded by --max-registry-lookups); campaign owners always count.
        actors = {f.actor.lower() for r in results for f in r.col.findings
                  if f.actor and f.check[:3] in ("M1.", "M2.") and sev_rank(f.severity) >= sev_rank("high")}
        implicated = actors | set(self.iocs.affected_owners) | set(self.iocs.partial_owners)
        reg = RegistryClient(max_lookups=self.cfg.max_registry_lookups, transport=self.cfg.registry_transport)
        try:
            for r in results:
                pkgs = [tuple(p) for p in r.col.facts.get("npm_packages") or []]
                if not r.scanned_git:
                    continue
                if not pkgs:
                    r.col.cover("M6.4", "no exact npm versions in lockfiles")
                    continue
                prod = [p for p in pkgs if any(fnmatch.fnmatch(p[0], pat) for pat in npm_products)]
                rest = [p for p in pkgs if p not in prod] if actors else []
                checked = missed = 0
                for name, version in prod + rest:
                    doc = reg.npm(name)
                    if doc is None:
                        missed += 1
                        continue
                    checked += 1
                    in_win, publisher, when = published_in_window(doc, version, self.cfg.since)
                    if not in_win:
                        continue
                    pat = next((pat for pat in npm_products if fnmatch.fnmatch(name, pat)), None)
                    pub = (publisher or "").lower()
                    if pat is not None:
                        r.col.add(Finding("M6.4", "high", f"npm {name}@{version} was published inside the window",
                                          f"Built from affected repository {product_repo.get(pat)}; published {when} by {publisher or 'unknown'}. "
                                          "Registry tokens were reachable in that pipeline - verify provenance or pin a version from before the window.",
                                          source="npm registry metadata", time=when, actor=publisher, data={"package": name, "version": version}))
                    elif pub and pub in implicated:
                        r.col.add(Finding("M6.4", "high", f"npm {name}@{version} published in the window by implicated account {publisher}",
                                          f"Published {when}. The publisher is tied to a Module 1/2 hit.", source="npm registry metadata",
                                          time=when, actor=publisher, data={"package": name, "version": version}))
                note = f"{checked} npm registry lookups"
                if missed:
                    note += f", {missed} not looked up (limit/unavailable)"
                if checked or not (prod or rest):
                    r.col.cover("M6.4", note if (prod or rest) else "no dependency built from an affected repository; no implicated maintainers")
                else:
                    r.col.skip("M6.4", "registry unreachable or lookup limit reached")
        finally:
            reg.close()

    # ------------------------------------------------------------------ cross-repository Module 1.4

    def fork_checks(self, results: list[TargetResult]) -> None:
        flagged = {r.name.lower() for r in results
                   if any(sev_rank(f.severity) >= sev_rank("high") and not f.check.startswith(("M8", "M1.4")) for f in r.col.findings)}
        for r in results:
            parent = str(r.col.facts.get("fork_parent") or "")
            if parent and parent.lower() in flagged and not any(f.check == "M1.4" for f in r.col.findings):
                r.col.add(Finding("M1.4", "high", f"Fork of flagged repository {parent}",
                                  "The parent repository has high-severity findings in this scan: payload commits and pipeline files may be shared.",
                                  source="Azure DevOps repository metadata"))

    # ------------------------------------------------------------------ organisation level (API)

    def org_checks(self, ctx: logs.LogContext, results: list[TargetResult]) -> None:
        if self.ado is None or not self.cfg.org_checks:
            return
        since = self.cfg.since
        by_project_id = {str(r.col.facts.get("project_id")): project_key(r.name) for r in results if r.col.facts.get("project_id")}
        for org in self._org_scope():
            mine = [r for r in results if r.name.lower().startswith(org.lower() + "/")]
            try:
                subs, status = self.ado.get_optional(self.ado.url(org, "_apis/hooks/subscriptions"))
                if subs is not None:
                    for h in subs.get("value") or []:
                        t = h.get("createdDate")
                        if not ctx.in_window(parse_time(t)):
                            continue
                        url = str((h.get("consumerInputs") or {}).get("url") or "")
                        target = safe_evidence(url, 80) if url else f"{h.get('consumerId')}/{h.get('consumerActionId')}"
                        proj = by_project_id.get(str((h.get("publisherInputs") or {}).get("projectId") or ""))
                        ctx.add(Finding("M9.7", "high" if url and hook_target_is_bad(url, self.iocs) else "medium",
                                        f"Service hook created in {org} -> {target}",
                                        f"Created {t} by {identity(h.get('createdBy'))}; event {h.get('eventType')} ({h.get('publisherId')}). "
                                        "Service hooks forward repository and pipeline events (and their payloads) to outside URLs.",
                                        source=f"Azure DevOps service hooks ({org})", time=t, actor=identity(h.get("createdBy"))), project=proj)
                    for r in mine:
                        r.col.cover("M9.7", f"{org}: service hook subscriptions")
                    self.env.cover("M9.7", f"{org}: service hook subscriptions")
                else:
                    why = f"{org}: service hooks not readable (HTTP {status}; needs Service Hooks read)"
                    for r in mine:
                        r.col.skip("M9.7", why)
                    self.env.skip("M9.7", why)
                self._audit_log(org, ctx, since)
            except RateLimitExhausted as exc:
                self.errors.append(f"{org}: organisation checks stopped - {exc}")
                return
            except AzureError as exc:
                self.errors.append(f"{org}: organisation checks failed - {exc}"[:300])

    def _audit_log(self, org: str, ctx: logs.LogContext, since: datetime) -> None:
        """Organisation audit log (auditservice.dev.azure.com), from 30 days before the window for an IP baseline."""
        assert self.ado is not None
        url = self.ado.url(org, "_apis/audit/auditlog", host="auditservice.dev.azure.com")
        params: dict[str, Any] = {"startTime": iso(since - timedelta(days=30)), "endTime": iso(self.cfg.until + timedelta(days=1)),
                                  "batchSize": 1000, "skipAggregation": "true"}
        recs: list[dict] = []
        try:
            while len(recs) < 50000:
                data = self.ado.get(url, params, api=PREVIEW["audit"], optional=True) or {}
                recs += data.get("decoratedAuditLogEntries") or []
                token = data.get("continuationToken")
                if not data.get("hasMore") or not token:
                    break
                params["continuationToken"] = token
        except NotAvailable as exc:
            self.env.skip("M9.8", f"{org}: audit log not readable (HTTP {exc.status}; needs the 'View audit log' permission and the Read Audit Log PAT scope)"
                                  " - export it from Organisation settings -> Auditing and pass --logs")
            return
        ctx.current_org = org
        try:
            logs.scan_records(recs, f"API {org} audit log", ctx, "ado-audit")
        finally:
            ctx.current_org = None
        self.progress(f"{org}: {len(recs)} audit-log events")

    # ------------------------------------------------------------------ logs

    def _agent_nets(self) -> list:
        nets = []
        for c in self.cfg.agent_cidrs:
            try:
                nets.append(ipaddress.ip_network(c.strip(), strict=False))
            except ValueError:
                self.errors.append(f"--agent-cidr {c!r} is not a CIDR")
        return nets

    def scan_logs(self, results: list[TargetResult]) -> None:
        flagged = {r.name.lower() for r in results
                   if any(sev_rank(f.severity) >= sev_rank("high") and not f.check.startswith("M8") for f in r.col.findings)}
        orgs = {o.lower() for o in self._org_scope()} | {r.name.split("/")[0].lower() for r in results if r.name.count("/") == 2 and not r.name.startswith("local/")}
        ctx = logs.LogContext(self.iocs, self.cfg.since, self.cfg.until, self.env,
                              repo_cols={r.name.lower(): r.col for r in results}, flagged=flagged, orgs=orgs,
                              runner_nets=self._agent_nets(), asn_db=logs.load_asn_db(self.cfg.asn_db) if self.cfg.asn_db else [])
        for spec in self.cfg.log_paths:
            kind = None
            m = re.match(r"^([a-z0-9-]+):(.+)$", spec)
            if m and m.group(1) in logs.KINDS:
                kind, spec = m.group(1), m.group(2)
            p = Path(spec).expanduser()
            files = sorted(x for x in p.rglob("*") if x.is_file()) if p.is_dir() else [p]
            if not files or not p.exists():
                self.errors.append(f"--logs {spec}: not found")
                continue
            for fpath in files:
                try:
                    k = logs.scan_log(fpath, ctx, kind)
                    self.progress(f"log {fpath.name}: {k}")
                except KeyError:
                    self.env.error(f"{fpath.name}: unrecognised log format (prefix the path with KIND:, one of {', '.join(logs.KINDS)})")
                except (OSError, ValueError, UnicodeError) as exc:
                    self.env.error(f"{fpath.name}: {exc}"[:200])
        self.org_checks(ctx, results)

    # ------------------------------------------------------------------ main

    def state_key(self, targets: list[Target]) -> str:
        cfg = self.cfg
        basis = json.dumps({
            "since": iso(cfg.since), "until": iso(cfg.until), "ioc": self.iocs.digest, "deep": cfg.deep_history,
            "no_clone": cfg.no_clone, "fetch_logs": cfg.fetch_logs, "exclude": cfg.exclude, "csv": cfg.affected_csv,
            "hours": cfg.work_hours, "days": cfg.work_days, "tz": cfg.tz_offset_minutes, "tool": __version__,
        }, sort_keys=True, default=_json_default)
        return hashlib.sha256(basis.encode()).hexdigest()[:24]

    def run(self) -> dict:
        cfg = self.cfg
        started = datetime.now(timezone.utc)
        cfg.out_dir.mkdir(parents=True, exist_ok=True)
        try:
            targets = self.resolve_targets()
            if not targets and not cfg.log_paths and not cfg.orgs and not cfg.projects:
                raise SystemExit("nothing to scan: give --org, --project, --repo, --local or --logs")
            store = StateStore(cfg.out_dir / STATE_FILE, self.state_key(targets), cfg.resume, self.progress)
            results: list[TargetResult] = []
            todo: list[Target] = []
            for t in targets:
                rec = store.done.get(t.name)
                if rec is not None:
                    r = StateStore.restore(rec)
                    r.col.facts["affected_csv"] = self.affected_csv
                    results.append(r)
                else:
                    todo.append(t)
            pending: list[str] = []
            lock = threading.Lock()
            total = len(targets)

            def work(t: Target) -> TargetResult | None:
                if self.abort.is_set():
                    return None
                t0 = time.monotonic()
                try:
                    res = self.scan_target(t)
                except RateLimitExhausted as exc:
                    self.abort.set()
                    with lock:
                        self.errors.append(f"Azure DevOps throttling ({exc}); stopped - rerun with --resume to continue")
                    return None
                except Exception as exc:  # one broken repository must not stop the scan
                    with lock:
                        self.errors.append(f"{t.name}: scan failed - {type(exc).__name__}: {exc}"[:300])
                    return None
                store.save(res)
                with lock:
                    n = len(results) + 1
                    sev = max((f.severity for f in res.col.findings), key=sev_rank, default=None)
                    self.progress(f"[{n}/{total}] {t.name}: {(sev or 'clean').upper()} ({len(res.col.findings)} findings, {time.monotonic() - t0:.1f}s)")
                return res

            with ThreadPoolExecutor(max_workers=max(1, cfg.workers), thread_name_prefix="wfx") as pool:
                futs = {pool.submit(work, t): t for t in todo}
                try:
                    for fut in as_completed(futs):
                        res = fut.result()
                        if res is None:
                            pending.append(futs[fut].name)
                        else:
                            with lock:
                                results.append(res)
                except KeyboardInterrupt:
                    self.abort.set()
                    for f in futs:
                        f.cancel()
                    self.errors.append("interrupted - rerun with --resume to continue")
                    raise
            if pending:
                self.errors.append(f"{len(pending)} repositories not completed: {', '.join(sorted(pending)[:20])}"
                                   + ("..." if len(pending) > 20 else ""))
            self.fork_checks(results)
            self.registry_checks(results)
            self.scan_logs(results)
            finished = datetime.now(timezone.utc)
            inputs = {
                "orgs": cfg.orgs, "projects": cfg.projects, "repos": cfg.repos,
                "locals": [s.split("=", 1)[-1] if "=" in s else Path(s).name for s in cfg.locals],
                "logs": [Path(s.split(":", 1)[-1] if re.match(r"^[a-z0-9-]+:", s) else s).name for s in cfg.log_paths],
                "affected_csv": Path(cfg.affected_csv).name if cfg.affected_csv else None, "ioc_files": [Path(x).name for x in cfg.ioc_files],
                "token": bool(cfg.token), "auth": ("job token" if cfg.bearer else "PAT") if cfg.token else None, "api": ADO_WEB,
                "clone": not cfg.no_clone, "deep_history": cfg.deep_history,
                "fetch_logs": cfg.fetch_logs, "registry_lookups": cfg.registry_lookups, "workers": cfg.workers,
                "resumed": sum(1 for r in results if r.resumed), "pending": sorted(pending),
            }
            return build_report(results, self.env, self.iocs, since=cfg.since, until=cfg.until, started=started,
                                finished=finished, inputs=inputs, errors=self.errors + self.env.errors)
        finally:
            if self.ado is not None:
                self.ado.close()
            if self._own_work and not cfg.keep_clones:
                _rmtree(self.work)


def run_scan(cfg: ScanConfig, progress: Progress | None = None) -> dict:
    return Scan(cfg, progress).run()


def default_until() -> datetime:
    return datetime.now(timezone.utc)


def parse_day(value: str, end: bool = False) -> datetime:
    t = parse_time(value)
    if t is None:
        raise ValueError(f"not a date/time: {value!r}")
    if end and re.fullmatch(r"\d{4}-\d{2}-\d{2}", value.strip()):
        t = t + timedelta(days=1) - timedelta(seconds=1)
    return t
