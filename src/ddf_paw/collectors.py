"""Collect everything about a repository into a Snapshot.

Sources:
  * a hardened bare mirror clone (all branches, tags, full history)
  * the Azure DevOps REST API when the repository is on Azure DevOps (refs with creators,
    pull requests, the push log with ref updates, branch policies, audit log)
  * the GitHub API when the repository is on GitHub (pull requests with reviews and comments,
    the activity log, branch protection and rulesets, audit log): see collect_github.py
"""

from __future__ import annotations

import logging
import posixpath
import re
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from ddf_paw.azure import AzureApiError, AzureDevOpsClient
from ddf_paw.collect_github import GitHubSteps
from ddf_paw.config import Settings
from ddf_paw.github import GitHubApiError
from ddf_paw.content import scan_content
from ddf_paw.gitlocal import GitRepo, basic_auth_header, build_env, clone_mirror, snapshot_folder
from ddf_paw.models import (
    ZERO_SHA,
    AuditEvent,
    Branch,
    DeletedBranch,
    Policy,
    PrComment,
    PullRequest,
    RefUpdate,
    Reviewer,
    ScanWindow,
    Snapshot,
)
from ddf_paw.pathclass import branch_kind, is_security_sensitive
from ddf_paw.registry import CONTENT_RULES, MESSAGE_TERMS, PR_INTEREST
from ddf_paw.repo_url import RepoRef

log = logging.getLogger(__name__)

Progress = Callable[[str, float, str], None]


def _noop(stage: str, frac: float, msg: str) -> None:  # pragma: no cover
    pass


_FRACTION = re.compile(r"(\.\d{6})\d+")


def parse_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        text = _FRACTION.sub(r"\1", value.strip()).replace("Z", "+00:00")
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    if dt.year < 1971:
        return None
    return dt.astimezone(timezone.utc)


def _identity(obj: dict | None) -> tuple[str | None, str | None]:
    if not obj:
        return None, None
    return obj.get("displayName"), (obj.get("uniqueName") or obj.get("id"))


_MERGE_BRANCH = [
    re.compile(r"^Merge branch '([^']+)'"),
    re.compile(r"^Merge remote-tracking branch '(?:origin/)?([^']+)'"),
    re.compile(r"^Merge pull request #\d+ from [^/\s]+/(\S+)"),
]


def _comments(threads: list[dict]) -> list[PrComment]:
    out: list[PrComment] = []
    for t in threads:
        if not isinstance(t, dict) or t.get("isDeleted"):
            continue
        path = ((t.get("threadContext") or {}).get("filePath") or "").lstrip("/") or None
        for c in t.get("comments") or []:
            text = (c.get("content") or "") if isinstance(c, dict) else ""
            if not text or c.get("isDeleted"):
                continue
            out.append(PrComment(
                thread_id=int(t.get("id") or 0),
                comment_id=int(c.get("id") or 0),
                author=_identity(c.get("author"))[0],
                when=parse_dt(c.get("publishedDate") or c.get("lastUpdatedDate")),
                text=text[:50_000],
                kind=str(c.get("commentType") or "text"),
                path=path,
            ))
    return out


class Collector(GitHubSteps):
    def __init__(
        self,
        ref: RepoRef,
        settings: Settings,
        work_dir: Path,
        progress: Progress | None = None,
        azure_client: AzureDevOpsClient | None = None,
        window: ScanWindow | None = None,
        github_client=None,
    ):
        self.ref = ref
        self.settings = settings
        self.work_dir = work_dir
        self.progress = progress or _noop
        self.azure = azure_client
        self.github = github_client
        # A plain-folder snapshot has one synthetic commit dated now: a date range means nothing there.
        self.window = window if ref.provider != "folder" else None
        self.snap = Snapshot(repo=ref, window=self.window)
        self.git: GitRepo | None = None
        self._raw_refs: list[dict] = []
        self._azure_ref_creators: dict[str, tuple[str | None, bool]] = {}

    # ================================================================== entry

    def run(self) -> Snapshot:
        self._clone()
        self._git_basics()
        if self.github is not None or (self.azure is None and self.ref.provider == "github"):
            self._github_collect()
        else:
            self._azure_collect()
        self._derive_prs()
        self._derive_ref_updates()
        self._derive_branches()
        self._derive_deleted_branches()
        self._symlinks()
        self._content()
        self._stats()
        return self.snap

    # ================================================================== clone

    def _clone(self) -> None:
        s, ref = self.settings, self.ref
        secrets: list[str] = []
        header = None
        hint = "Set DDF_GIT_TOKEN to a token that can read it."
        if ref.provider == "azure":
            hint = "Sign in with Microsoft Entra ID (Code: Read) or set DDF_GIT_TOKEN."
            if s.azure_token:
                header = f"Bearer {s.azure_token}"
                secrets += [s.azure_token, header]
        elif ref.provider == "github":
            hint = "Sign in to GitHub (`gh auth login` with `serve --github-cli`, or Sign in with GitHub) with an account that can read it."
            token = s.github_token or s.git_token
            if token:
                header = basic_auth_header("x-access-token", token)
                secrets += [token, header]
        elif ref.provider == "generic" and s.git_token:
            header = basic_auth_header(s.git_username, s.git_token)
            secrets += [s.git_token, header]
        env = build_env(self.work_dir, header, allow_file=ref.provider == "local")
        if ref.provider == "folder":
            self.progress("clone", 0.05, "Reading the folder's files (read-only snapshot)")
            self.git, notes = snapshot_folder(Path(ref.clone_url), self.work_dir / "repo.git", env, s.clone_timeout)
            self.snap.gaps.append(
                "Not a git repository: one snapshot of the folder's current files was scanned (.gitignore honoured). "
                "History, branch and push checks have nothing to compare."
                + (f" The folder is inside the git repository {ref.enclosing_repo}; scan that folder for every branch and its history."
                   if ref.enclosing_repo else "")
            )
            self.snap.gaps.extend(notes)
            self.snap.capabilities.add("git")
            self.progress("clone", 1.0, "Folder snapshot complete")
            return
        if ref.provider == "local":
            self.progress("clone", 0.05, "Reading every branch and tag of the local repository (read-only)")
        else:
            self.progress("clone", 0.05, "Cloning a read-only mirror of every branch and tag")
        self.git = clone_mirror(ref.clone_url, self.work_dir / "repo.git", env, s.clone_timeout, secrets, auth_hint=hint)
        self.snap.capabilities.add("git")
        if ref.provider == "local" and self.azure is None and self.github is None:  # a folder on disk (the demo has its simulated API)
            self.snap.gaps.append("Local repository: committed history on every branch was scanned; uncommitted changes in the folder were not.")
        self.progress("clone", 1.0, "Mirror clone complete")

    # ================================================================== git

    def _git_basics(self) -> None:
        git, snap = self.git, self.snap
        assert git is not None
        self.progress("history", 0.05, "Reading refs")
        self._raw_refs = git.refs()
        head = git.head_ref()
        if head and head.startswith("refs/heads/"):
            snap.default_branch = head[len("refs/heads/"):]

        w = self.window
        self.progress("history", 0.2, "Reading full commit history" if w is None else
                      f"Reading history; file changes from {w.since:%d %b %Y} to {w.until:%d %b %Y} only")
        commits, truncated = git.log_all(self.settings.max_commits, w)
        snap.history_truncated = truncated
        for c in commits:
            snap.commits[c.sha] = c
            snap.commit_order.append(c.sha)
        if truncated:
            snap.gaps.append(f"History truncated to the newest {self.settings.max_commits:,} commits (DDF_MAX_COMMITS).")
        if MESSAGE_TERMS and commits:
            found = git.grep_messages(sorted(set(MESSAGE_TERMS)), self.settings.max_commits)
            snap.commit_messages = {sha: msg for sha, msg in found.items() if sha in snap.commits}
        if w is not None:
            snap.stats["commits_in_range"] = sum(1 for c in commits if w.contains(c.commit_time) or w.contains(c.author_time))
            self.progress("history", 1.0, f"{len(commits):,} commits loaded, {snap.stats['commits_in_range']:,} in the date range")
        else:
            self.progress("history", 1.0, f"{len(commits):,} commits loaded")

    def _set_default_reachable(self) -> None:
        snap = self.snap
        tip = None
        for r in self._raw_refs:
            if snap.default_branch and r["ref"] == f"refs/heads/{snap.default_branch}":
                tip = r["sha"]
        snap.head_sha = tip
        reach: set[str] = set()
        if tip:
            stack = [tip]
            while stack:
                sha = stack.pop()
                if sha in reach or sha not in snap.commits:
                    continue
                reach.add(sha)
                stack.extend(snap.commits[sha].parents)
        snap.default_reachable = reach

    # ================================================================== azure

    def _azure_collect(self) -> None:
        snap, s = self.snap, self.settings
        if self.azure is None and self.ref.provider == "azure":
            self.azure = AzureDevOpsClient(self.ref, s.azure_token, timeout=s.http_timeout, verify=s.verify_tls)
        if self.azure is None:
            self._set_default_reachable()
            return
        client = self.azure
        snap.platform = "azure"
        self.progress("api", 0.02, "Querying Azure DevOps repository metadata")
        try:
            meta = client.repository()
            snap.repo_meta.update(
                {
                    "id": meta.get("id"),
                    "name": meta.get("name"),
                    "default_branch": meta.get("defaultBranch"),
                    "size": meta.get("size"),
                    "is_disabled": meta.get("isDisabled"),
                    "is_fork": meta.get("isFork"),
                    "web_url": meta.get("webUrl"),
                    "project": (meta.get("project") or {}).get("name"),
                }
            )
            default = meta.get("defaultBranch") or ""
            if default.startswith("refs/heads/"):
                snap.default_branch = default[len("refs/heads/"):]
            snap.capabilities.add("azure")
        except AzureApiError as exc:
            snap.gaps.append(f"Azure DevOps API unavailable - pull request, push-log and policy checks skipped. {exc}")
            self._set_default_reachable()
            return
        self._set_default_reachable()

        steps = [
            ("refs", 0.15, "Reading branch creators", self._azure_refs),
            ("prs", 0.3, "Reading every pull request", self._azure_prs),
            ("pr_threads", 0.45, "Reading pull request comments", self._azure_threads),
            ("pushes", 0.6, "Reading the push log (branch creations, deletions, force pushes)", self._azure_pushes),
            ("policies", 0.8, "Reading branch policies", self._azure_policies),
            ("audit", 0.9, "Reading the audit log", self._azure_audit),
        ]
        for cap, frac, msg, fn in steps:
            if cap == "pr_threads" and ("prs" not in snap.capabilities or not hasattr(client, "pull_request_threads")
                                        or s.max_pr_threads <= 0):
                continue
            self.progress("api", frac, msg)
            try:
                fn(client)
                snap.capabilities.add(cap)
            except AzureApiError as exc:
                if cap == "audit":
                    snap.gaps.append("Audit log not available (needs the 'Read audit log' scope on Azure DevOps Services).")
                else:
                    what = {"prs": "pull requests", "pr_threads": "pull request comments"}.get(cap, cap)
                    snap.gaps.append(f"Could not read {what} from Azure DevOps: {exc}")
        self.progress("api", 1.0, "Azure DevOps data collected")

    def _azure_refs(self, client: AzureDevOpsClient) -> None:
        for r in client.refs():
            name = r.get("name", "")
            creator = _identity(r.get("creator"))[0]
            self._azure_ref_creators[name] = (creator, bool(r.get("isLocked")))

    def _azure_prs(self, client: AzureDevOpsClient) -> None:
        w = self.window
        if w is None:
            raw = client.pull_requests(self.settings.max_prs)
        else:
            # Created or closed in the range (two server-side queries; older servers ignore the filter,
            # so the result is filtered here too).
            seen: dict[int, dict] = {}
            for kind in ("created", "closed"):
                for item in client.pull_requests(self.settings.max_prs, since=w.since, until=w.until, time_range=kind):
                    seen.setdefault(int(item.get("pullRequestId", 0)), item)
            raw = [i for i in seen.values() if w.contains(parse_dt(i.get("creationDate"))) or w.contains(parse_dt(i.get("closedDate")))]
        lookups = 0
        for item in raw:
            status = (item.get("status") or "").lower()
            if status == "completed" and not item.get("closedBy") and lookups < self.settings.max_api_lookups:
                try:
                    item = {**item, **client.pull_request(item["pullRequestId"])}
                except AzureApiError:
                    pass
                lookups += 1
            self.snap.pull_requests.append(self._map_pr(item))
        if len(raw) >= self.settings.max_prs:
            self.snap.gaps.append(f"Only the newest {self.settings.max_prs:,} pull requests were analysed (DDF_MAX_PRS).")

    def _map_pr(self, raw: dict) -> PullRequest:
        author, author_unique = _identity(raw.get("createdBy"))
        opts = raw.get("completionOptions") or {}
        pr_id = int(raw.get("pullRequestId", 0))
        return PullRequest(
            id=pr_id,
            title=raw.get("title") or "",
            description=(raw.get("description") or "")[:20_000],
            status=(raw.get("status") or "").lower(),
            author=author,
            author_unique=author_unique,
            created=parse_dt(raw.get("creationDate")),
            closed=parse_dt(raw.get("closedDate")),
            source=raw.get("sourceRefName") or "",
            target=raw.get("targetRefName") or "",
            is_draft=bool(raw.get("isDraft")),
            reviewers=[
                Reviewer(
                    name=r.get("displayName") or "?",
                    unique=r.get("uniqueName") or r.get("id") or "",
                    vote=int(r.get("vote") or 0),
                    required=bool(r.get("isRequired")),
                    is_container=bool(r.get("isContainer")),
                )
                for r in raw.get("reviewers") or []
            ],
            merge_commit=(raw.get("lastMergeCommit") or {}).get("commitId"),
            source_commit=(raw.get("lastMergeSourceCommit") or {}).get("commitId"),
            target_commit=(raw.get("lastMergeTargetCommit") or {}).get("commitId"),
            bypass_policy=bool(opts.get("bypassPolicy")),
            bypass_reason=opts.get("bypassReason"),
            delete_source_branch=opts.get("deleteSourceBranch"),
            merge_strategy=opts.get("mergeStrategy"),
            closed_by=_identity(raw.get("closedBy"))[0],
            url=f"{self.ref.url}/pullrequest/{pr_id}",
        )

    def _azure_threads(self, client: AzureDevOpsClient) -> None:
        """Comment threads of the pull requests (campaign-looking ones first, then the newest), read in parallel."""
        prs = self.snap.pull_requests
        budget = max(0, self.settings.max_pr_threads)
        if not prs or not budget:
            return

        def interest(pr: PullRequest) -> bool:
            return any(fn(pr) for fn in PR_INTEREST)

        order = sorted(prs, key=lambda p: (not interest(p), -(p.created.timestamp() if p.created else 0), -p.id))[:budget]

        def fetch(pr: PullRequest) -> tuple[PullRequest, list[dict] | None, AzureApiError | None]:
            try:
                return pr, client.pull_request_threads(pr.id), None
            except AzureApiError as exc:
                return pr, None, exc

        errors: list[AzureApiError] = []
        with ThreadPoolExecutor(max_workers=min(8, len(order))) as pool:
            for pr, threads, exc in pool.map(fetch, order):
                if exc is not None:
                    errors.append(exc)
                    continue
                pr.comments = _comments(threads or [])
        if errors and len(errors) == len(order):
            raise errors[0]
        if errors:
            self.snap.gaps.append(f"Comments of {len(errors)} pull request(s) could not be read: {errors[0]}")
        if len(prs) > len(order):
            self.snap.gaps.append(f"Comments were read for {len(order):,} of {len(prs):,} pull requests (DDF_MAX_PR_THREADS); "
                                  "pull requests that look like campaign activity were read first.")

    def _azure_pushes(self, client: AzureDevOpsClient) -> None:
        w = self.window
        if w is None:
            pushes = client.pushes(self.settings.max_pushes)
        else:
            pushes = [p for p in client.pushes(self.settings.max_pushes, since=w.since, until=w.until) if w.contains(parse_dt(p.get("date")))]
        if len(pushes) >= self.settings.max_pushes:
            self.snap.gaps.append(f"Only the newest {self.settings.max_pushes:,} pushes were analysed (DDF_MAX_PUSHES).")
        updates = []
        for p in pushes:
            actor, unique = _identity(p.get("pushedBy"))
            when = parse_dt(p.get("date"))
            for ru in p.get("refUpdates") or []:
                old = (ru.get("oldObjectId") or ZERO_SHA).lower()
                new = (ru.get("newObjectId") or ZERO_SHA).lower()
                kind = "create" if old == ZERO_SHA else ("delete" if new == ZERO_SHA else "update")
                updates.append(RefUpdate(p.get("pushId"), when, actor, unique, ru.get("name") or "", old, new, kind))
        updates.sort(key=lambda u: (u.time or datetime.min.replace(tzinfo=timezone.utc), u.push_id or 0))
        self.snap.ref_updates = updates

    def _azure_policies(self, client: AzureDevOpsClient) -> None:
        for raw in client.policies():
            settings = raw.get("settings") or {}
            self.snap.policies.append(
                Policy(
                    id=raw.get("id"),
                    type_name=(raw.get("type") or {}).get("displayName") or "",
                    enabled=bool(raw.get("isEnabled")),
                    blocking=bool(raw.get("isBlocking")),
                    settings=settings,
                    scope=settings.get("scope") or [],
                    is_deleted=bool(raw.get("isDeleted")),
                )
            )

    def _azure_audit(self, client: AzureDevOpsClient) -> None:
        project = (self.ref.project or "").lower()
        w = self.window
        entries = client.audit_log() if w is None else client.audit_log(since=w.since, until=w.until)
        for e in entries:
            if w is not None and not w.contains(parse_dt(e.get("timestamp"))):
                continue
            action = e.get("actionId") or ""
            area = e.get("area") or action.split(".")[0]
            if area not in {"Git", "Policy", "Security", "Permissions"}:
                continue
            proj = (e.get("projectName") or "").lower()
            if proj and proj != project:
                continue
            self.snap.audit.append(
                AuditEvent(
                    time=parse_dt(e.get("timestamp")),
                    actor=e.get("actorDisplayName") or e.get("actorUPN"),
                    action=action,
                    details=e.get("details") or "",
                    area=area,
                )
            )

    # ================================================================== derivations

    def _derive_prs(self) -> None:
        snap, git = self.snap, self.git
        assert git is not None
        diffs = 0
        for pr in snap.pull_requests:
            files = None
            if pr.merge_commit and pr.merge_commit in snap.commits:
                c = snap.commits[pr.merge_commit]
                if not c.is_merge:
                    files = [f.path for f in c.files]
                elif diffs < self.settings.max_branch_stats:
                    files = git.changed_paths(c.parents[0], c.sha)
                    diffs += 1
            elif pr.status == "active" and pr.source_commit and pr.target_commit and diffs < self.settings.max_branch_stats:
                out = git.run("-c", "core.quotePath=false", "diff", "--name-only", "--no-renames", f"{pr.target_commit}...{pr.source_commit}", check=False)
                files = [line for line in out.splitlines() if line] or None
                diffs += 1
            pr.files = files

            flags = []
            if pr.status == "completed":
                if pr.bypass_policy:
                    flags.append("policy-bypass")
                if not pr.approvers:
                    flags.append("no-approval")
                elif all(r.unique == pr.author_unique for r in pr.approvers):
                    flags.append("self-approved")
                if pr.rejecters:
                    flags.append("merged-over-rejection")
                if pr.created and pr.closed and (pr.closed - pr.created).total_seconds() < 300:
                    flags.append("rubber-stamp")
            if files and any(is_security_sensitive(f) for f in files):
                flags.append("sensitive-files")
            if pr.status == "abandoned" and pr.source_commit in snap.default_reachable:
                flags.append("abandoned-but-merged")
            pr.flags = flags

    def _derive_ref_updates(self) -> None:
        snap, git = self.snap, self.git
        assert git is not None
        pending_exist = []
        for u in snap.ref_updates:
            if u.kind != "update":
                continue
            if u.new in snap.commits and u.old in snap.commits:
                if not self._is_ancestor_mem(u.old, u.new):
                    u.kind = "force"
            elif u.new in snap.commits and u.old not in snap.commits:
                if not snap.history_truncated:
                    u.kind = "force"
                else:
                    pending_exist.append(u)
        if pending_exist:
            existing = git.existing_objects({u.old for u in pending_exist})
            checks = 0
            for u in pending_exist:
                if u.old not in existing:
                    u.kind = "force"
                elif checks < 100:
                    checks += 1
                    if git.is_ancestor(u.old, u.new) is False:
                        u.kind = "force"

    def _generations(self) -> dict[str, int]:
        """Topological generation numbers (as in git's commit-graph) for exact ancestry pruning.
        `git log --date-order` never shows a parent before its children, so the reversed
        order visits parents first."""
        if getattr(self, "_gen", None) is None:
            gen: dict[str, int] = {}
            commits = self.snap.commits
            for sha in reversed(self.snap.commit_order):
                gen[sha] = 1 + max((gen.get(p, 0) for p in commits[sha].parents), default=0)
            self._gen = gen
        return self._gen

    def _is_ancestor_mem(self, old: str, new: str) -> bool:
        commits = self.snap.commits
        gen = self._generations()
        floor = gen.get(old, 0)
        seen = set()
        queue = deque([new])
        while queue:
            sha = queue.popleft()
            if sha == old:
                return True
            if sha in seen or sha not in commits or gen.get(sha, 0) <= floor:
                continue
            seen.add(sha)
            queue.extend(commits[sha].parents)
        return False

    def _derive_branches(self) -> None:
        snap, git, s = self.snap, self.git, self.settings
        assert git is not None
        default = snap.default_branch
        merged = git.merged_into(f"refs/heads/{default}") if default else set()
        creations: dict[str, RefUpdate] = {}
        for u in snap.ref_updates:
            if u.kind == "create" and u.is_branch:
                creations[u.short_ref] = u
        prs_by_source: dict[str, list[int]] = {}
        for pr in snap.pull_requests:
            prs_by_source.setdefault(pr.source, []).append(pr.id)

        stale_cutoff = snap.now - timedelta(days=s.stale_days)
        heads = [r for r in self._raw_refs if r["ref"].startswith("refs/heads/")]
        heads.sort(key=lambda r: r["time"] or datetime.min.replace(tzinfo=timezone.utc), reverse=True)
        for i, r in enumerate(heads):
            name = r["ref"][len("refs/heads/"):]
            creator, locked = self._azure_ref_creators.get(r["ref"], (None, False))
            created = creations.get(name)
            b = Branch(
                name=name,
                sha=r["sha"],
                kind=branch_kind(name, default),
                last_commit_time=r["time"],
                last_author=r["author"],
                is_default=name == default,
                creator=creator or (created.actor if created else None),
                created_at=created.time if created else None,
                merged=r["ref"] in merged and name != default,
                stale=bool(r["time"] and r["time"] < stale_cutoff),
                locked=locked,
                pr_ids=prs_by_source.get(r["ref"], []),
            )
            if default and not b.is_default:
                if i < s.max_branch_stats:
                    ab = git.ahead_behind(f"refs/heads/{default}", r["ref"])
                    if ab:
                        b.ahead, b.behind = ab
                else:
                    b.ahead = len(self._unique(r["sha"]))
            snap.branches.append(b)

        for r in self._raw_refs:
            if r["ref"].startswith("refs/tags/"):
                snap.tags.append({"name": r["ref"][len("refs/tags/"):], "sha": r["peeled"] or r["sha"], "annotated": r["type"] == "tag", "time": r["time"]})
        pr_refs = [r for r in self._raw_refs if r["ref"].startswith("refs/pull/")]
        if pr_refs:
            snap.stats["pr_refs"] = len(pr_refs)

    def _unique(self, sha: str, limit: int = 5000) -> list[str]:
        snap = self.snap
        out, seen, stack = [], set(), [sha]
        while stack and len(out) < limit:
            cur = stack.pop()
            if cur in seen or cur not in snap.commits or cur in snap.default_reachable:
                continue
            seen.add(cur)
            out.append(cur)
            stack.extend(snap.commits[cur].parents)
        return out

    def _derive_deleted_branches(self) -> None:
        snap = self.snap
        default = snap.default_branch
        prs_by_source: dict[str, list[PullRequest]] = {}
        for pr in snap.pull_requests:
            prs_by_source.setdefault(pr.source, []).append(pr)

        if snap.has("pushes"):
            open_creates: dict[str, RefUpdate] = {}
            lookups = 0
            for u in snap.ref_updates:
                if not u.is_branch:
                    continue
                if u.kind == "create":
                    open_creates[u.ref] = u
                    continue
                if u.kind != "delete":
                    continue
                created = open_creates.pop(u.ref, None)
                prs = prs_by_source.get(u.ref, [])
                via = None
                for pr in prs:
                    if pr.status == "completed" and pr.closed and u.time and abs((u.time - pr.closed).total_seconds()) <= 900:
                        via = pr.id
                merged = u.old in snap.default_reachable or any(pr.status == "completed" for pr in prs)
                lifetime = None
                if created and created.time and u.time:
                    lifetime = (u.time - created.time).total_seconds() / 3600
                d = DeletedBranch(
                    name=u.short_ref,
                    kind=branch_kind(u.short_ref, default),
                    last_sha=u.old,
                    source="push-log",
                    deleted_by=u.actor,
                    deleted_at=u.time,
                    created_by=created.actor if created else None,
                    created_at=created.time if created else None,
                    merged=merged,
                    via_pr=via,
                    pr_ids=[p.id for p in prs],
                    lifetime_hours=lifetime,
                )
                if lifetime is not None and lifetime <= 24 and not prs:
                    d.touched_paths = self._paths_for_commit(u.old, lookups < self.settings.max_api_lookups)
                    lookups += 1
                snap.deleted_branches.append(d)
            snap.deleted_branches.sort(key=lambda d: d.deleted_at or snap.now, reverse=True)
            return

        # No push log: infer deleted branches from merge commits.
        existing = {b.name for b in snap.branches}
        inferred: dict[str, DeletedBranch] = {}
        for sha in snap.commit_order:
            c = snap.commits[sha]
            if not c.is_merge:
                continue
            for rx in _MERGE_BRANCH:
                m = rx.match(c.subject)
                if m:
                    name = m.group(1).strip()
                    if name not in existing and name not in inferred and name != default:
                        inferred[name] = DeletedBranch(
                            name=name,
                            kind=branch_kind(name, default),
                            last_sha=c.parents[1] if len(c.parents) > 1 else None,
                            source="merge-message",
                            merged=True,
                            deleted_at=None,
                            created_at=None,
                            deleted_by=None,
                        )
                    break
        snap.deleted_branches = list(inferred.values())

    def _paths_for_commit(self, sha: str, allow_api: bool) -> list[str] | None:
        snap = self.snap
        if sha in snap.commits:
            return [f.path for f in snap.commits[sha].files]
        client = self.github if self.github is not None else self.azure
        if allow_api and client is not None:
            try:
                return client.commit_changes(sha)
            except (AzureApiError, GitHubApiError):
                return None
        return None

    def _symlinks(self) -> None:
        snap, git = self.snap, self.git
        assert git is not None
        links: dict[str, str] = {}
        for sha in snap.commit_order:
            for fc in snap.commits[sha].files:
                if fc.new_mode == "120000" and fc.status != "D":
                    links.setdefault(fc.new_blob, fc.path)
            if len(links) >= 500:
                break
        escaping = []
        for blob, data in git.read_blobs(list(links)):
            target = data.decode("utf-8", "replace").strip()
            path = links[blob]
            resolved = posixpath.normpath(posixpath.join(posixpath.dirname(path), target))
            if target.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", target) or resolved.startswith(".."):
                escaping.append({"path": path, "target": target})
        snap.repo_meta["symlinks_escaping"] = escaping

    def _content(self) -> None:
        snap, git, s = self.snap, self.git, self.settings
        assert git is not None
        trees: dict[str, dict[str, str]] = {}
        if snap.default_branch:
            trees[snap.default_branch] = git.tree_blobs(f"refs/heads/{snap.default_branch}")
        others = [b for b in snap.branches if not b.is_default]
        others.sort(key=lambda b: b.last_commit_time or snap.now, reverse=True)
        for b in others[:40]:
            trees[b.name] = git.tree_blobs(f"refs/heads/{b.name}")
        snap.repo_meta["default_paths"] = sorted(set(trees.get(snap.default_branch or "", {}).values()))
        enabled = set(s.enabled_threat_packs)
        rules = [r for r in CONTENT_RULES if r.threat is None or r.threat in enabled]

        def prog(frac: float, msg: str) -> None:
            self.progress("content", frac, msg)

        scan_content(snap, git, rules, s.max_blob_bytes, s.max_scan_bytes, trees, prog, window_only=self.window is not None)
        self.progress("content", 1.0, f"Scanned {snap.stats.get('blobs_scanned', 0):,} file versions")

    def _stats(self) -> None:
        snap = self.snap
        authors = {snap.commits[s].author_email.lower() for s in snap.commit_order}
        snap.stats.update(
            {
                "commits": len(snap.commit_order),
                "contributors": len(authors),
                "branches": len(snap.branches),
                "tags": len(snap.tags),
                "deleted_branches": len(snap.deleted_branches),
                "pull_requests": len(snap.pull_requests),
                "pushes": len({u.push_id for u in snap.ref_updates}),
                "ref_updates": len(snap.ref_updates),
                "policies": len(snap.policies),
            }
        )
