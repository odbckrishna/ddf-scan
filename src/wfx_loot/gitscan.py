"""Git analysis of one repository: refs, every commit on every ref, history blobs and the tree.

Read-only: objects are read with `git log`, `ls-tree`, `cat-file`; no checkout ever happens, hooks
and fsmonitor are disabled, and no repository code runs.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import subprocess
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterable
from urllib.parse import quote

from ddf_paw.gitlocal import GitError, GitRepo, _unquote, basic_auth_header, build_env

from wfx_loot import lockfiles
from wfx_loot.iocs import IOCs
from wfx_loot.mask import safe_evidence
from wfx_loot.models import Collector, Finding, iso, sev_rank
from wfx_loot.names import AdoName, parse_ado
from wfx_loot.rules import ContentScanner, Hit, analyze_pipeline, analyze_workflow, classify, is_pipeline_yaml, is_risky_path

ZERO = "0" * 40
_EXEC_CLASSES = ("workflow", "ci", "script", "manifest")


@dataclass
class CommitRec:
    sha: str
    parents: list[str]
    author: str
    author_email: str
    atime: int
    committer: str
    committer_email: str
    ctime: int
    subject: str
    changes: list[tuple[str, str, str, str]] = field(default_factory=list)  # (status, path, old_blob, new_blob)

    @property
    def when(self) -> datetime:
        return datetime.fromtimestamp(self.ctime, tz=timezone.utc)


@dataclass
class GitScanOptions:
    since: datetime
    deep_history: bool = False
    max_blobs: int = 60000
    max_blob_bytes: int = 2_000_000
    max_commits: int = 400000
    exclude: list[str] = field(default_factory=list)
    reflog: bool = False
    work_hours: tuple[int, int] = (7, 20)
    work_days: tuple[int, ...] = (0, 1, 2, 3, 4)
    tz_offset_minutes: int = 0
    admins: set[str] = field(default_factory=set)
    timeout: int = 1800


def with_config(env: dict[str, str], key: str, value: str) -> dict[str, str]:
    env = dict(env)
    n = int(env.get("GIT_CONFIG_COUNT", "0"))
    env[f"GIT_CONFIG_KEY_{n}"] = key
    env[f"GIT_CONFIG_VALUE_{n}"] = value
    env["GIT_CONFIG_COUNT"] = str(n + 1)
    return env


def open_local(path: Path, work_dir: Path) -> tuple[GitRepo, Path | None]:
    """Open a local clone (work tree or bare). Returns (repo, work_tree_or_None)."""
    path = path.resolve()
    dot = path / ".git"
    work_tree: Path | None = None
    if dot.is_dir():
        git_dir, work_tree = dot, path
    elif dot.is_file():
        text = dot.read_text(encoding="utf-8", errors="replace").strip()
        if not text.startswith("gitdir:"):
            raise GitError(f"{path}: .git file does not point to a git directory")
        target = Path(text[7:].strip())
        git_dir, work_tree = (target if target.is_absolute() else (path / target)).resolve(), path
    elif (path / "HEAD").is_file() and (path / "objects").is_dir():
        git_dir = path
    else:
        raise GitError(f"{path} is not a git repository")
    env = build_env(work_dir, None, allow_file=True)
    env = with_config(env, "safe.directory", git_dir.as_posix())
    if work_tree is not None:
        env = with_config(env, "safe.directory", work_tree.as_posix())
    return GitRepo(git_dir, env), work_tree


def clone_azure(name: AdoName, dest: Path, token: str | None, pr_numbers: Iterable[int], timeout: int,
                bearer: bool = True, env_dir: Path | None = None) -> tuple[GitRepo, list[str]]:
    """Bare clone of every branch and tag of an Azure Repos repository, plus the merge refs of the
    given pull requests (refs/pull/<id>/merge, which also carry commits of fork pull requests).

    The token travels in an http.extraHeader set through the environment, never in the URL or on
    the command line. Microsoft Entra and pipeline OAuth tokens use the Bearer scheme.
    """
    header = None
    if token:
        header = f"Bearer {token}" if bearer else basic_auth_header("", token)
    secrets = [x for x in (token, header.split(" ", 1)[1] if header else None) if x]
    env = build_env(env_dir or dest.parent / "_gitenv", header, allow_file=False)
    dest.mkdir(parents=True, exist_ok=True)
    init = subprocess.run(["git", "init", "--bare", "--quiet", str(dest)], env=env, capture_output=True, timeout=120)
    if init.returncode != 0:
        raise GitError(f"git init failed: {init.stderr.decode('utf-8', 'replace')[:300]}")
    repo = GitRepo(dest, env, secrets)
    repo.run("config", "remote.origin.url", name.clone_url)
    notes: list[str] = []

    def fetch(refspecs: list[str]) -> tuple[bool, str]:
        try:
            proc = subprocess.run(repo._cmd(["fetch", "--quiet", "--no-tags", "origin", *refspecs]), env=env, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, f"fetch timed out after {timeout}s"
        err = proc.stderr.decode("utf-8", "replace")
        for sec in secrets:
            err = err.replace(sec, "***")
        return proc.returncode == 0, err.strip()

    ok, err = fetch(["+refs/heads/*:refs/heads/*", "+refs/tags/*:refs/tags/*"])
    if not ok:
        low = err.lower()
        if any(x in low for x in ("not found", "403", "401", "authentication", "could not read", "tf401019", "tf400813")):
            raise GitError(f"clone refused (no access, or the repository does not exist): {err[:300]}")
        raise GitError(f"clone failed: {err[:400]}")
    prs = sorted({int(n) for n in pr_numbers})
    for i in range(0, len(prs), 40):
        batch = prs[i: i + 40]
        specs = [f"+refs/pull/{n}/merge:refs/pull/{n}/merge" for n in batch]
        ok, _ = fetch(specs)
        if not ok:
            for n, spec in zip(batch, specs):
                ok1, _ = fetch([spec])
                if not ok1:
                    notes.append(f"PR !{n} merge ref could not be fetched (completed/abandoned PRs have none)")
    head = repo.run("ls-remote", "--symref", "origin", "HEAD", check=False, timeout=120) or ""
    for line in head.splitlines():
        if line.startswith("ref: ") and line.endswith("\tHEAD"):
            repo.run("symbolic-ref", "HEAD", line[5:].split("\t")[0], check=False)
            break
    return repo, notes


# Merge commits created by pull requests: Azure Repos ("Merged PR 123: ...") and GitHub ("... (#123)").
_PR_MERGE = re.compile(r"^Merged PR \d+|\(#\d+\)\s*$|^Merge pull request #\d+")
_BOT = re.compile(r"\[bot\]|(^|[\s._-])bot($|[\s._@-])|build service", re.I)
_USES = re.compile(r"(?m)^\s*-?\s*uses:\s*[\"']?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?:/[^@\s\"']*)?@")
_FROM = re.compile(r"(?im)^\s*FROM\s+(?:--platform=\S+\s+)?([^\s:@]+)")
_IMAGE = re.compile(r"(?im)^\s*image:\s*[\"']?([^\s:@\"']+)")
_GH_URL = re.compile(r"(?:github\.com[/:]|github:)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?(?:[#/\s\"']|$)")


class GitScanner:
    def __init__(self, repo: GitRepo, full_name: str, iocs: IOCs, scanner: ContentScanner, col: Collector,
                 opts: GitScanOptions, work_tree: Path | None = None, ado: AdoName | None = None):
        self.repo = repo
        self.full_name = full_name
        self.iocs = iocs
        self.scanner = scanner
        self.col = col
        self.opts = opts
        self.work_tree = work_tree
        self.ado = ado
        self.web = ado.web_url if ado else None
        self.commits: list[CommitRec] = []
        self.by_sha: dict[str, CommitRec] = {}
        self.default_ref: str | None = None
        self.tree: dict[str, str] = {}  # path -> blob of the default branch
        self.suspicious: dict[str, dict] = {}
        self.versions: set[str] = set()
        self._dedupe: set[tuple] = set()
        self.since_ts = int(opts.since.timestamp())
        # Exact campaign indicators count as in-campaign from the precursor wave on (24 Oct 2026), even with a later --since.
        self.campaign_ts = int(min(opts.since, iocs.campaign_start).timestamp())

    # ------------------------------------------------------------------ helpers

    def _excluded(self, path: str) -> bool:
        return any(fnmatch.fnmatch(path, pat) for pat in self.opts.exclude)

    def _url(self, sha: str | None, path: str | None = None, line: int | None = None) -> str | None:
        """Azure Repos web links: commit, or file at a commit (GC) / branch (GB) with the line selected."""
        if not self.web or not sha:
            return None
        if path:
            version = f"GC{sha}" if re.fullmatch(r"[0-9a-f]{40}", sha) else f"GB{sha}"
            url = f"{self.web}?path={quote('/' + path, safe='/')}&version={quote(version, safe='')}"
            if line:
                url += f"&line={line}&lineEnd={line}&lineStartColumn=1&lineEndColumn=1000&lineStyle=plain&_a=contents"
            return url
        return f"{self.web}/commit/{sha}"

    def _branch(self) -> str | None:
        return self.default_ref.rsplit("/", 1)[-1] if self.default_ref else None

    def _mark(self, sha: str, reason: str, version: str | None = None) -> None:
        c = self.by_sha.get(sha)
        entry = self.suspicious.setdefault(sha, {
            "sha": sha, "reasons": [], "time": iso(c.when) if c else None, "ctime": c.ctime if c else None,
            "subject": c.subject if c else None, "author": c.author if c else None, "version": version,
        })
        if reason not in entry["reasons"]:
            entry["reasons"].append(reason)
        if version and not entry.get("version"):
            entry["version"] = version

    def _add(self, f: Finding, key: tuple | None = None) -> None:
        if key is not None:
            if key in self._dedupe:
                return
            self._dedupe.add(key)
        if f.version:
            self.versions.add(f.version)
        self.col.add(f)

    # ------------------------------------------------------------------ main

    def run(self) -> dict:
        refs = self._refs()
        self._default_branch(refs)
        self._walk()
        self._check_refs(refs)
        self._check_commits()
        self._check_sandwiches()
        self._check_direct_pushes()
        self._load_tree()
        self._scan_names()
        self._scan_blobs()
        if self.work_tree is not None:
            self._scan_work_tree()
        facts = self._tree_facts()
        self._dependencies(facts)
        facts.update({
            "default_ref": self.default_ref,
            "commits": len(self.commits),
            "suspicious_commits": sorted(self.suspicious.values(), key=lambda e: e.get("ctime") or 0),
            "versions": sorted(self.versions),
            "refs": len(refs),
        })
        return facts

    # ------------------------------------------------------------------ refs & commits

    def _refs(self) -> list[tuple[str, str]]:
        out = self.repo.run("for-each-ref", "--format=%(refname)%09%(objectname)", check=False) or ""
        refs = []
        for line in out.splitlines():
            name, _, sha = line.partition("\t")
            if name:
                refs.append((name, sha))
        return refs

    def _default_branch(self, refs: list[tuple[str, str]]) -> None:
        head = (self.repo.run("symbolic-ref", "-q", "HEAD", check=False) or "").strip()
        names = {r for r, _ in refs}
        if head and head in names:
            self.default_ref = head
            return
        for cand in ("refs/heads/main", "refs/heads/master", "refs/remotes/origin/main", "refs/remotes/origin/master"):
            if cand in names:
                self.default_ref = cand
                return
        heads = [r for r in names if r.startswith("refs/heads/")]
        self.default_ref = sorted(heads)[0] if heads else None

    def _walk(self) -> None:
        fmt = "%x1e%H%x1f%P%x1f%an%x1f%ae%x1f%at%x1f%cn%x1f%ce%x1f%ct%x1f%s"
        args = ["-c", "core.quotePath=false", "log", "--all", "--date-order", "--no-renames", "--raw", "--no-abbrev",
                f"--max-count={self.opts.max_commits}", f"--format={fmt}"]
        if self.opts.reflog:
            args.insert(4, "--reflog")
        out = self.repo.run(*args, check=False, timeout=self.opts.timeout) or ""
        for chunk in out.split("\x1e")[1:]:
            lines = chunk.split("\n")
            head = lines[0].split("\x1f")
            if len(head) < 9:
                continue
            rec = CommitRec(
                sha=head[0], parents=head[1].split() if head[1] else [], author=head[2], author_email=head[3],
                atime=int(head[4] or 0), committer=head[5], committer_email=head[6], ctime=int(head[7] or 0), subject=head[8],
            )
            for ln in lines[1:]:
                if not ln.startswith(":"):
                    continue
                meta, _, path = ln.partition("\t")
                bits = meta[1:].split()
                if len(bits) >= 5:
                    rec.changes.append((bits[4][0], _unquote(path), bits[2], bits[3]))
            self.commits.append(rec)
            self.by_sha[rec.sha] = rec
        if len(self.commits) >= self.opts.max_commits:
            self.col.error(f"history truncated at {self.opts.max_commits} commits")
        self.col.cover("M2.3", f"{len(self.commits)} commits on every ref")
        self.col.cover("M2.10")

    def _check_refs(self, refs: list[tuple[str, str]]) -> None:
        for name, sha in refs:
            if name.startswith("refs/pull/"):
                continue
            short = re.sub(r"^refs/(heads|remotes/[^/]+|tags)/", "", name)
            pat = self.iocs.branch_match(short)
            if pat:
                self._add(Finding(
                    "M2.2", "high", f"Campaign branch '{short}' exists", f"Ref {name} matches {pat}.",
                    ref=name, commit=sha, source="git refs", url=self._url(sha),
                ))
                self._mark(sha, f"tip of campaign branch {short}")
        self.col.cover("M2.2", "local refs")

    def _check_commits(self) -> None:
        strong = self.iocs.commit_messages - self.iocs.revert_messages
        for c in self.commits:
            if c.sha.lower() in self.iocs.payload_commits:
                e = self.iocs.payload_commits[c.sha.lower()]
                self._add(Finding(
                    "M2.10", "high", f"Known payload commit {c.sha[:12]}" + (f" ({e.get('version')})" if e.get("version") else ""),
                    f"Published campaign commit (seen in {e.get('repo')}).", commit=c.sha, time=iso(c.when), actor=c.author,
                    version=e.get("version"), source="git history", url=self._url(c.sha), evidence=safe_evidence(c.subject),
                ))
                self._mark(c.sha, "known payload commit", e.get("version"))
            self._probe_files(c)
            subj = c.subject.strip()
            if subj not in self.iocs.commit_messages:
                continue
            touches_exec = any(classify(p) in _EXEC_CLASSES or self._payload_name(p) for _, p, _, _ in c.changes)
            in_window = c.ctime >= self.campaign_ts - 86400
            if subj in strong:
                sev = "high" if (in_window or touches_exec) else "medium"
            elif in_window:  # 'ci: restore' / 'ci: cleanup' are also ordinary messages
                sev = "high" if touches_exec else "medium"
            else:
                sev = "info"
            touched = ", ".join(sorted({p for _, p, _, _ in c.changes})[:6]) or "(no file changes)"
            detail = f"Touches: {touched}"
            if not in_window:
                detail += ". Predates the campaign (commit dates can be forged - review if it touches CI files)."
            elif c.ctime < self.since_ts - 86400:
                detail += ". Dated in the precursor wave (24-29 Oct 2026), before the main window."
            self._add(Finding(
                "M2.3", sev, f"Campaign commit message '{subj}'", detail, commit=c.sha, time=iso(c.when), actor=c.author,
                source="git history", url=self._url(c.sha), evidence=safe_evidence(f"{c.sha[:12]} {c.subject}"),
            ))
            if sev in ("high", "critical") or (in_window and touches_exec):
                self._mark(c.sha, f"campaign commit message '{subj}'")

    def _probe_files(self, c: CommitRec) -> None:
        """The probe PR's file (docs/wfx-audit.md) or its exact blob anywhere in history: the probe was pushed here."""
        for status, path, _old, new in c.changes:
            if status == "D":
                continue
            exact = new.lower() in self.iocs.probe_blobs
            if not exact and path.lower().lstrip("/") not in self.iocs.probe_files:
                continue
            self._add(Finding(
                "M2.1", "high", f"Probe PR file {path} in commit {c.sha[:12]}" + (" (exact campaign content)" if exact else ""),
                f"The campaign's probe PR adds {path} on branch wfx-docs; {c.author} pushed it {iso(c.when)}. "
                "The account that pushed it is compromised even if no pipeline ran the payload.",
                path=path, commit=c.sha, time=iso(c.when), actor=c.author, source="git history", url=self._url(c.sha),
                evidence=safe_evidence(f"{c.sha[:12]} {c.subject}"), data={"blob": new, "exact": exact},
            ))
            self._mark(c.sha, f"probe PR file {path}")

    def _payload_name(self, path: str) -> bool:
        return any(rx.search(path) for rx in self.iocs.file_name_res)

    @staticmethod
    def _is_revert(p: CommitRec, c: CommitRec) -> tuple[bool, bool]:
        """(reverts, full) - c undoes p's changes exactly (full: every path of p)."""
        if not p.changes or not c.changes:
            return False, False
        pmap = {path: (old, new) for _, path, old, new in p.changes}
        for _, path, old, new in c.changes:
            if path not in pmap:
                return False, False
            pold, pnew = pmap[path]
            if old != pnew or new != pold:
                return False, False
        return True, len(c.changes) == len(pmap)

    def _check_sandwiches(self) -> None:
        for c in self.commits:
            if len(c.parents) != 1:
                continue
            p = self.by_sha.get(c.parents[0])
            if p is None or len(p.parents) > 1:
                continue
            dt = c.ctime - p.ctime
            if dt < 0:
                continue
            reverts, full = self._is_revert(p, c)
            if not reverts:
                continue
            paths = sorted({path for _, path, _, _ in p.changes})
            exec_payload = any(classify(x) in _EXEC_CLASSES or self._payload_name(x) for x in paths)
            campaign = c.subject.strip() in self.iocs.revert_messages
            if campaign and dt <= self.iocs.sandwich_window:
                sev = "critical" if exec_payload else "high"
                self._add(Finding(
                    "M2.4", sev, f"Sandwich commit: '{p.subject[:60]}' reverted by '{c.subject.strip()}' after {dt}s",
                    f"Payload commit {p.sha[:12]} changed {', '.join(paths[:6])}; {c.sha[:12]} restored the previous content "
                    f"({'full' if full else 'partial'} revert). A push of the payload commit triggers workflows before the revert.",
                    commit=p.sha, time=iso(p.when), actor=p.author, source="git history", url=self._url(p.sha),
                    evidence=safe_evidence(f"{p.sha[:12]} {p.subject} -> {c.sha[:12]} {c.subject}"),
                    data={"revert_commit": c.sha, "seconds": dt, "paths": paths[:20], "full": full},
                ))
                self._mark(p.sha, "sandwich payload commit")
                self._mark(c.sha, "sandwich revert commit")
            elif not campaign and dt <= self.iocs.quick_revert_window:
                self._add(Finding(
                    "M9.3", "medium" if exec_payload else "info",
                    f"Change reverted after {dt}s: '{p.subject[:60]}' -> '{c.subject[:60]}'",
                    f"{p.sha[:12]} changed {', '.join(paths[:6])} and {c.sha[:12]} undid it {dt}s later under a different message.",
                    commit=p.sha, time=iso(p.when), actor=p.author, source="git history", url=self._url(p.sha),
                    evidence=safe_evidence(f"{p.sha[:12]} {p.subject} -> {c.sha[:12]} {c.subject}"),
                    data={"revert_commit": c.sha, "seconds": dt, "paths": paths[:20]},
                ))
                if exec_payload:
                    self._mark(p.sha, "quick add->revert of CI/script files")
        self.col.cover("M2.4", "all history")
        self.col.cover("M9.3", "all history")

    def _off_hours(self, ts: int) -> bool:
        local = datetime.fromtimestamp(ts, tz=timezone.utc) + timedelta(minutes=self.opts.tz_offset_minutes)
        start, end = self.opts.work_hours
        return local.weekday() not in self.opts.work_days or not (start <= local.hour < end)

    def _check_direct_pushes(self) -> None:
        if not self.default_ref:
            return
        out = self.repo.run("rev-list", "--first-parent", f"--since={iso(self.opts.since)}", self.default_ref, check=False) or ""
        admins = {a.lower() for a in self.opts.admins}
        for sha in out.split():
            c = self.by_sha.get(sha)
            if c is None or len(c.parents) != 1:
                continue
            if _PR_MERGE.search(c.subject):
                continue
            who = {c.author.lower(), c.author_email.lower(), c.committer.lower(), c.committer_email.lower()}
            is_bot = bool(_BOT.search(c.author) or _BOT.search(c.committer) or "[bot]" in c.author_email or c.author_email.lower().startswith("build\\"))
            is_admin = bool(who & admins)
            if not (is_bot or is_admin) or not self._off_hours(c.ctime):
                continue
            self._add(Finding(
                "M9.6", "medium", f"{'Bot / build service' if is_bot else 'Admin'} direct push to {self.default_ref.split('/')[-1]} outside working hours",
                f"{c.sha[:12]} by {c.author} at {iso(c.when)} was not merged through a pull request.",
                commit=c.sha, time=iso(c.when), actor=c.author, source="git history (first-parent)", url=self._url(c.sha),
                evidence=safe_evidence(c.subject),
            ))
        self.col.cover("M9.6", "default-branch first-parent history")

    # ------------------------------------------------------------------ tree & blobs

    def _load_tree(self) -> None:
        if not self.default_ref:
            return
        out = self.repo.run("-c", "core.quotePath=false", "ls-tree", "-r", "-z", "--full-tree", self.default_ref, check=False) or ""
        for entry in out.split("\0"):
            if not entry:
                continue
            meta, _, path = entry.partition("\t")
            bits = meta.split()
            if len(bits) == 3 and bits[1] == "blob":
                self.tree[path] = bits[2]

    def _scan_names(self) -> None:
        added: dict[str, CommitRec] = {}
        removed: dict[str, CommitRec] = {}
        for c in reversed(self.commits):  # oldest first
            for status, path, _, _ in c.changes:
                if not self._payload_name(path):
                    continue
                if status == "D":
                    removed[path] = c
                else:
                    added.setdefault(path, c)
        for path in set(self.tree) | set(added):
            if not self._payload_name(path):
                continue
            c = added.get(path)
            present = path in self.tree
            for hit in self.scanner.name_hits(path):
                detail = []
                if c:
                    detail.append(f"added in {c.sha[:12]} at {iso(c.when)} by {c.author}")
                if path in removed:
                    detail.append(f"removed in {removed[path].sha[:12]}")
                detail.append("still present on the default branch" if present else "history only")
                self._add(Finding(
                    "M3.1", hit.severity, hit.title, "; ".join(detail), path=path, commit=c.sha if c else None,
                    time=iso(c.when) if c else None, actor=c.author if c else None, source="git tree" if present else "git history",
                    url=self._url(c.sha if c else None, path), tags=["in-tree" if present else "history-only"],
                ), key=("M3.1", path))
                if c:
                    self._mark(c.sha, f"added payload file {path}")
        self.col.cover("M3.1", "tree and full history")

    def _scan_blobs(self) -> None:
        first: dict[str, tuple[str, CommitRec | None]] = {}
        for c in reversed(self.commits):
            recent = c.ctime >= self.since_ts - 86400
            for status, path, _, new in c.changes:
                if status == "D" or new == ZERO or new in first or self._excluded(path):
                    continue
                if self.opts.deep_history or recent or is_risky_path(path) or self._payload_name(path):
                    first[new] = (path, c)
        tree_paths = {sha: path for path, sha in self.tree.items()}
        for sha, path in tree_paths.items():
            if sha not in first and not self._excluded(path):
                first[sha] = (path, None)
        shas = list(first)
        if len(shas) > self.opts.max_blobs:
            self.col.error(f"history blob scan capped at {self.opts.max_blobs} of {len(shas)} blobs (use --max-blobs)")
            tree_set = set(tree_paths)
            shas = sorted(shas, key=lambda s: (s not in tree_set, not is_risky_path(first[s][0])))[: self.opts.max_blobs]
        sizes = self.repo.blob_sizes(shas)
        wanted = [s for s in shas if sizes.get(s, 0) <= self.opts.max_blob_bytes]
        for sha, data in self.repo.read_blobs(wanted):
            path, c = first[sha]
            in_tree = sha in tree_paths
            if in_tree:
                path = tree_paths[sha]
            hits = self.scanner.scan(path, data)
            if c is not None and c.sha not in self.by_sha:
                c = None
            if lockfiles.is_dependency_file(path) and c is not None and c.ctime >= self.since_ts - 86400 and not in_tree:
                self._lockfile_history(path, data, c)
            for hit in hits:
                if hit.check == "M3.1":
                    continue  # reported by _scan_names with add/remove context
                self._emit_hit(hit, path, c, in_tree)
        for item in ("M2.8", "M3.2", "M3.3", "M3.4", "M3.5", "M3.6", "M3.7", "M3.8", "M3.9", "M4.1", "M4.2",
                     "M5.1", "M5.2", "M5.3", "M5.4", "M5.5", "M5.6", "M9.1", "M9.2"):
            self.col.cover(item, "tree + CI/script history" if not self.opts.deep_history else "tree + every blob in history")

    def _emit_hit(self, hit: Hit, path: str, c: CommitRec | None, in_tree: bool, source: str | None = None) -> None:
        key = (hit.check, hit.title, path)
        f = Finding(
            hit.check, hit.severity, hit.title, hit.detail, path=path, line=hit.line, commit=c.sha if c else None,
            time=iso(c.when) if c else None, actor=c.author if c else None, evidence=hit.evidence, version=hit.version,
            source=source or ("git tree" if in_tree else "git history"),
            url=self._url(c.sha if c else self._branch(), path, hit.line) if (c or in_tree) else None,
            tags=hit.tags + (["in-tree"] if in_tree else ["history-only"]), data=hit.data,
        )
        self._add(f, key=key)
        if c is not None and sev_rank(hit.severity) >= sev_rank("high") and hit.check.startswith(("M3", "M4", "M5")):
            self._mark(c.sha, hit.title, hit.version)

    def _scan_work_tree(self) -> None:
        root = self.work_tree
        assert root is not None
        tracked = set(self.tree)
        count = 0
        for dirpath, dirnames, filenames in os.walk(root):
            rel_dir = Path(dirpath).relative_to(root).as_posix()
            rel_dir = "" if rel_dir == "." else rel_dir
            dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "vendor", ".venv", "__pycache__")]
            for fn in filenames:
                rel = f"{rel_dir}/{fn}" if rel_dir else fn
                if self._excluded(rel):
                    continue
                untracked = rel not in tracked
                if not (untracked or is_risky_path(rel) or self._payload_name(rel)):
                    continue
                full = Path(dirpath) / fn
                try:
                    if full.is_symlink() or full.stat().st_size > self.opts.max_blob_bytes:
                        continue
                    data = full.read_bytes()
                except OSError:
                    continue
                count += 1
                if count > 20000:
                    self.col.error("working-tree scan capped at 20000 files")
                    return
                for hit in self.scanner.scan(rel, data):
                    hit.tags.append("working-tree")
                    if hit.check == "M3.1":
                        hit.detail = "present in the working tree" + (" (untracked)" if untracked else "")
                    self._emit_hit(hit, rel, None, False, source="working tree" + (" (untracked)" if untracked else ""))
        for rel in ("node_modules/.package-lock.json", "vendor/composer/installed.json"):
            p = root / rel
            if p.is_file():
                try:
                    pkgs = lockfiles.parse(rel, p.read_text(encoding="utf-8", errors="replace"))
                except OSError:
                    continue
                self._ioc_packages(pkgs, rel, None, installed=True)

    # ------------------------------------------------------------------ dependencies (Modules 1.5 and 6)

    def _blob_text(self, sha: str) -> str:
        for _, data in self.repo.read_blobs([sha]):
            return data.decode("utf-8", "replace")
        return ""

    def _ioc_packages(self, pkgs: list[lockfiles.Pkg], path: str, c: CommitRec | None, installed: bool = False, history: bool = False) -> None:
        for entry, pkg, exact in lockfiles.ioc_matches(pkgs, self.iocs.packages):
            eco = entry["ecosystem"].lower()
            check = "M6.1" if eco == "packagist" else ("M6.2" if eco == "go" else "M6.3")
            sev = entry["severity"]
            if not exact:
                sev = "medium" if sev in ("critical", "high") else sev
            where = "installed in the working tree" if installed else ("pinned in history" if history else ("declared" if not pkg.exact else "locked"))
            self._add(Finding(
                check, sev, f"{entry['name']} {pkg.version} {where}",
                (entry.get("note") or "") + ("" if exact else " Constraint could resolve to a compromised version - check the installed version."),
                path=path, commit=c.sha if c else None, time=iso(c.when) if c else None, source="dependency file",
                url=self._url(c.sha, path) if c else None, evidence=f"{pkg.name}@{pkg.version}", data={"ecosystem": eco},
            ), key=(check, entry["name"], pkg.version, path, bool(c)))

    def _lockfile_history(self, path: str, data: bytes, c: CommitRec) -> None:
        pkgs = lockfiles.parse(path, data.decode("utf-8", "replace"))
        self._ioc_packages(pkgs, path, c, history=True)

    def _dependencies(self, facts: dict) -> None:
        dep_files = [(p, s) for p, s in self.tree.items() if lockfiles.is_dependency_file(p) and not self._excluded(p)]
        all_pkgs: list[lockfiles.Pkg] = []
        parsed = []
        for path, sha in dep_files:
            text = self._blob_text(sha)
            pkgs = lockfiles.parse(path, text)
            parsed.append(path)
            all_pkgs.extend(pkgs)
            self._ioc_packages(pkgs, path, None)
            name = posixpath.basename(path).lower()
            if name in ("package-lock.json", "npm-shrinkwrap.json", "pnpm-lock.yaml"):
                self._new_install_scripts(path, pkgs)
        for item in ("M6.1", "M6.2", "M6.3"):
            self.col.cover(item, f"{len(parsed)} dependency files" if parsed else "no dependency files")
        self.col.cover("M6.5", "package-lock v2+/pnpm install-script flags vs window start")
        facts["npm_packages"] = sorted({(p.name, p.version) for p in all_pkgs if p.ecosystem == "npm" and p.exact})
        facts["packagist_packages"] = sorted({(p.name, p.version) for p in all_pkgs if p.ecosystem == "packagist" and p.exact})
        facts["dependency_files"] = parsed
        self._dependents(all_pkgs)

    def _new_install_scripts(self, path: str, pkgs: list[lockfiles.Pkg]) -> None:
        now = {(p.name, p.version) for p in pkgs if p.install_script}
        if not now or not self.default_ref:
            return
        old_commit = (self.repo.run("rev-list", "-1", f"--before={iso(self.opts.since)}", self.default_ref, "--", path, check=False) or "").strip()
        if not old_commit:
            created = self.repo.run("rev-list", "-1", self.default_ref, "--", path, check=False)
            if not created:
                return
            self._add(Finding(
                "M6.5", "info", f"{path} was created inside the window with {len(now)} install-script packages",
                "No version of this lockfile predates the window, so new install scripts cannot be isolated; review: "
                + ", ".join(f"{n}@{v}" for n, v in sorted(now)[:15]), path=path, source="dependency file",
            ), key=("M6.5", path))
            return
        old_text = self.repo.run("show", f"{old_commit}:{path}", check=False) or ""
        before = {p.name for p in lockfiles.parse(path, old_text) if p.install_script}
        new = sorted((n, v) for n, v in now if n not in before)
        if new:
            self._add(Finding(
                "M6.5", "medium", f"{len(new)} dependencies gained install scripts since {self.opts.since.date()}",
                "Lifecycle scripts run on every `npm install`; verify each: " + ", ".join(f"{n}@{v}" for n, v in new[:20]),
                path=path, source="dependency file", data={"packages": [f"{n}@{v}" for n, v in new[:100]]},
            ), key=("M6.5", path))

    def _affected(self, key: str) -> dict | None:
        """Affected-list entry for a GitHub 'owner/name' or Azure DevOps 'org/project/repo' key."""
        key = key.lower()
        if key == self.full_name.lower():
            return None
        e = self.iocs.affected_repos.get(key)
        if e:
            return e
        o = self.iocs.owner_entry(key)
        if o:
            return {"repo": key, "evidence": f"owned by campaign account {o.get('owner')}"}
        return (self.col.facts.get("affected_csv") or {}).get(key)

    def _resource_key(self, res: dict) -> str | None:
        """Key of a pipeline repository resource (type github / git / githubenterprise)."""
        name = res.get("name") or ""
        if res.get("type") in ("github", "githubenterprise"):
            parts = [x for x in name.split("/") if x]
            return f"{parts[0]}/{parts[1]}".lower() if len(parts) == 2 else None
        if res.get("type") == "git" and self.ado is not None:
            parts = [x for x in name.split("/") if x]
            if len(parts) == 1:
                return f"{self.ado.org}/{self.ado.project}/{parts[0]}".lower()
            if len(parts) == 2:
                return f"{self.ado.org}/{parts[0]}/{parts[1]}".lower()
        return None

    def _dependents(self, pkgs: list[lockfiles.Pkg]) -> None:
        pipeline_paths = set(self.col.facts.get("pipeline_yaml_paths") or [])
        for path, sha in self.tree.items():
            cls = classify(path)
            name = posixpath.basename(path).lower()
            if is_pipeline_yaml(path) or path in pipeline_paths:
                text = self._blob_text(sha)
                for res in analyze_pipeline(text).repo_resources:
                    key = self._resource_key(res)
                    e = self._affected(key) if key else None
                    if e:
                        pos = text.find(res.get("name") or "\0")
                        self._add(Finding(
                            "M1.5", "high", f"{path} pulls templates/code from affected repository {key}",
                            f"Repository resource '{res.get('alias')}' (type {res.get('type')}, ref {res.get('ref') or 'default branch'}). "
                            f"{e.get('evidence', '')}".strip(), path=path, source="git tree", url=self._url(self._branch(), path),
                            evidence=safe_evidence(f"name: {res.get('name')}"), line=text.count("\n", 0, pos) + 1 if pos >= 0 else None,
                        ), key=("M1.5", path, key))
                continue
            if cls == "workflow" or name in (".gitmodules", "go.mod", "package.json", "composer.json"):
                text = self._blob_text(sha)
                if name == ".gitmodules":
                    for m in re.finditer(r"(?im)^\s*url\s*=\s*(\S+)", text):
                        ado = parse_ado(m.group(1))
                        e = self._affected(ado.key) if ado else None
                        if e:
                            self._add(Finding(
                                "M1.5", "high", f"{path} includes affected repository {ado.full} as a submodule",
                                f"{e.get('evidence', '')}".strip(), path=path, source="git tree", evidence=safe_evidence(m.group(0)),
                                line=text.count("\n", 0, m.start()) + 1,
                            ), key=("M1.5", path, ado.key))
                rx = _USES if cls == "workflow" else _GH_URL
                if name == "go.mod":
                    rx = re.compile(r"github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
                for m in rx.finditer(text):
                    key = f"{m.group(1)}/{m.group(2).removesuffix('.git')}".lower()
                    e = self._affected(key)
                    if e:
                        what = "workflow runs an action from" if cls == "workflow" else "depends on"
                        self._add(Finding(
                            "M1.5", "high", f"{path} {what} affected repository {key}",
                            f"{e.get('evidence', '')}".strip(), path=path, source="git tree",
                            evidence=safe_evidence(m.group(0)), line=text.count("\n", 0, m.start()) + 1,
                        ), key=("M1.5", path, key))
            if name.startswith("dockerfile") or name.endswith((".dockerfile",)) or name in ("docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"):
                text = self._blob_text(sha)
                for m in list(_FROM.finditer(text)) + list(_IMAGE.finditer(text)):
                    image = m.group(1).lower()
                    for prod in self.iocs.products:
                        if prod.get("ecosystem") == "docker" and image in [n.lower() for n in prod.get("names") or []]:
                            self._add(Finding(
                                "M1.5", "medium", f"{path} uses image '{image}' built by affected repository {prod['repo']}",
                                "That pipeline's registry credentials were reachable by the payload; pin to a digest published before the window and verify provenance.",
                                path=path, source="git tree", evidence=safe_evidence(m.group(0)), line=text.count("\n", 0, m.start()) + 1,
                            ), key=("M1.5", path, image))
        npm = [p for p in pkgs if p.ecosystem == "npm"]
        for prod in self.iocs.products:
            if prod.get("ecosystem") != "npm":
                continue
            used = sorted({f"{p.name}@{p.version}" for p in npm for pat in prod.get("names") or [] if fnmatch.fnmatch(p.name, pat)})
            if used:
                self._add(Finding(
                    "M1.5", "medium", f"Uses npm packages built by affected repository {prod['repo']}",
                    "Release secrets of that repository were reachable by the payload; check that the versions you use were published before "
                    f"{self.opts.since.date()} or verified: {', '.join(used[:12])}",
                    source="dependency files", data={"packages": used[:100], "repo": prod["repo"]},
                ), key=("M1.5", "npm", prod["repo"]))
        self.col.cover("M1.5", "pipeline repository resources, workflows, submodules, go.mod, package/composer manifests, images")

    # ------------------------------------------------------------------ current-tree facts (Module 8, hardening)

    def _tree_facts(self) -> dict:
        """Default-branch facts for Module 8 and hardening: Azure Pipelines YAML first, GitHub
        workflows too (imported / mirrored repositories keep them, and they run if mirrored back)."""
        facts: dict = {
            "pipeline_files": {}, "variable_groups_referenced": set(), "connections_referenced": set(), "tasks": set(),
            "variables_referenced": set(), "persist_credentials": [], "access_token_pipelines": [], "oidc_pipelines": [],
            "oidc_tasks": set(), "unpinned_templates": set(), "repo_resources": [],
            "workflows": {}, "secrets_referenced": set(), "id_token_write": [], "write_all": [], "unpinned_actions": set(),
            "npm_install_with_scripts": [], "pr_target_head": [], "uses": set(), "has_package_json": False,
        }
        api_paths = set(self.col.facts.get("pipeline_yaml_paths") or [])
        for path, sha in self.tree.items():
            if posixpath.basename(path) == "package.json" and "node_modules/" not in path:
                facts["has_package_json"] = True
            cls = classify(path)
            if is_pipeline_yaml(path) or path in api_paths:
                info = analyze_pipeline(self._blob_text(sha), self.iocs)
                facts["pipeline_files"][path] = {
                    "registered": path in api_paths, "groups": sorted(info.groups), "connections": sorted(info.connections),
                    "tasks": sorted(set(info.tasks)), "persist_credentials": info.persist_credentials, "access_token": info.access_token,
                    "oidc_tasks": info.oidc_tasks, "parse_error": info.parse_error,
                }
                facts["variable_groups_referenced"].update(info.groups)
                facts["connections_referenced"].update(info.connections)
                facts["tasks"].update(info.tasks)
                facts["variables_referenced"].update(info.macros)
                facts["oidc_tasks"].update(info.oidc_tasks)
                facts["unpinned_templates"].update(info.unpinned_templates)
                facts["repo_resources"] += [dict(r, file=path) for r in info.repo_resources]
                if info.persist_credentials:
                    facts["persist_credentials"].append(path)
                if info.access_token:
                    facts["access_token_pipelines"].append(path)
                if info.oidc_tasks or info.spn_to_script:
                    facts["oidc_pipelines"].append(path)
                if info.npm_install_with_scripts:
                    facts["npm_install_with_scripts"].append(path)
                continue
            if cls != "workflow":
                continue
            info = analyze_workflow(self._blob_text(sha), self.iocs)
            facts["workflows"][path] = {
                "triggers": sorted(info.triggers), "secrets": sorted(info.secrets), "id_token_write": info.id_token_write,
                "write_all": info.write_all, "permissions_declared": info.has_permissions_top, "parse_error": info.parse_error,
            }
            facts["secrets_referenced"].update(info.secrets)
            facts["uses"].update(info.uses)
            if info.id_token_write:
                facts["id_token_write"].append(path)
            if info.write_all:
                facts["write_all"].append(path)
            facts["unpinned_actions"].update(u for u in info.unpinned if not u.lower().startswith(("actions/", "github/")))
            if info.npm_install_with_scripts:
                facts["npm_install_with_scripts"].append(path)
            if info.pr_target_head_checkout:
                facts["pr_target_head"].append(path)
        for k in ("variable_groups_referenced", "connections_referenced", "tasks", "variables_referenced", "oidc_tasks",
                  "unpinned_templates", "secrets_referenced", "unpinned_actions", "uses"):
            facts[k] = sorted(facts[k])
        n = len(facts["pipeline_files"])
        self.col.cover("M8.2", f"checkout persistCredentials / System.AccessToken in {n} pipeline file(s)")
        self.col.cover("M8.3", f"cloud-credential tasks in {n} pipeline file(s)")
        self.col.cover("M8.4", "variable groups, service connections and tasks referenced by pipelines")
        self.col.cover("M8.5")
        return facts
