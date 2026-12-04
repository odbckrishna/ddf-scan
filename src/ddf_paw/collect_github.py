"""GitHub half of the collector: maps the GitHub API onto the same Snapshot the Azure DevOps API fills.

  GitHub                                        Snapshot (what the checks read)
  pull requests, reviews, review requests   ->  pull_requests (APPROVED = vote 10, CHANGES_REQUESTED = -10)
  conversation, review and thread comments  ->  PullRequest.comments
  repository activity log                   ->  ref_updates (push log: creations, deletions, force pushes)
  branch protection and ruleset rules       ->  policies (named like their Azure DevOps counterparts)
  organization audit log                    ->  audit (GitHub Enterprise Cloud)
"""

from __future__ import annotations

import bisect
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any

from ddf_paw.github import GitHubApiError, GitHubClient
from ddf_paw.models import ZERO_SHA, AuditEvent, Policy, PrComment, PullRequest, RefUpdate, Reviewer
from ddf_paw.registry import PR_INTEREST

if TYPE_CHECKING:  # pragma: no cover
    from ddf_paw.collectors import Collector

REVIEWERS = "Minimum number of reviewers"
GITHUB_MERGER = "noreply@github.com"  # committer of commits GitHub creates when it merges a pull request
_STATUS = {"OPEN": "active", "MERGED": "completed", "CLOSED": "abandoned"}
_VOTE = {"APPROVED": 10, "CHANGES_REQUESTED": -10}
_ACTIVITY_KIND = {"branch_creation": "create", "branch_deletion": "delete", "force_push": "force"}
_PR_MERGES = {"pr_merge", "merge_queue_merge"}
_BATCH = 10  # pull requests per comments query


def _parse(value: Any) -> datetime | None:
    from ddf_paw.collectors import parse_dt

    if isinstance(value, (int, float)) and value > 0:  # audit log: milliseconds since the epoch
        return datetime.fromtimestamp(value / 1000, timezone.utc)
    return parse_dt(value) if isinstance(value, str) else None


def _login(actor: Any) -> str | None:
    return actor.get("login") if isinstance(actor, dict) and actor.get("login") else None


def _nodes(conn: Any) -> list[dict]:
    return [n for n in ((conn or {}).get("nodes") or []) if isinstance(n, dict)] if isinstance(conn, dict) else []


def map_pull_request(node: dict) -> PullRequest:
    state = str(node.get("state") or "").upper()
    author = _login(node.get("author"))
    latest: dict[str, str] = {}
    for r in sorted(_nodes(node.get("reviews")), key=lambda r: r.get("submittedAt") or ""):
        who, verdict = _login(r.get("author")), str(r.get("state") or "").upper()
        if not who or verdict == "PENDING":
            continue
        if verdict in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            latest[who] = verdict  # GitHub counts each reviewer's latest decisive review
        else:
            latest.setdefault(who, verdict)
    reviewers = [Reviewer(name=who, unique=who, vote=_VOTE.get(v, 0)) for who, v in latest.items()]
    for req in _nodes(node.get("reviewRequests")):
        target = req.get("requestedReviewer") or {}
        if target.get("login") and target["login"] not in latest:
            reviewers.append(Reviewer(name=target["login"], unique=target["login"]))
        elif target.get("slug"):
            reviewers.append(Reviewer(name=target.get("name") or target["slug"], unique=f"team:{target['slug']}", is_container=True))
    merged = state == "MERGED"
    number = int(node.get("number") or 0)
    return PullRequest(
        id=number,
        title=node.get("title") or "",
        description=(node.get("body") or "")[:20_000],
        status=_STATUS.get(state, state.lower()),
        author=author,
        author_unique=author,
        created=_parse(node.get("createdAt")),
        closed=_parse(node.get("mergedAt") or node.get("closedAt")),
        source=f"refs/heads/{node['headRefName']}" if node.get("headRefName") else "",
        target=f"refs/heads/{node['baseRefName']}" if node.get("baseRefName") else "",
        is_draft=bool(node.get("isDraft")),
        reviewers=reviewers,
        merge_commit=((node.get("mergeCommit") or {}).get("oid") if merged else None),
        source_commit=node.get("headRefOid"),
        target_commit=node.get("baseRefOid"),
        closed_by=_login(node.get("mergedBy")) if merged else None,
        url=node.get("url"),
        prefix="#",
    )


def map_comments(data: dict) -> list[PrComment]:
    out: list[PrComment] = []

    def add(c: dict, thread: int, kind: str, path: str | None = None, when_key: str = "createdAt") -> None:
        text = c.get("body") or ""
        if text:
            cid = int(c.get("databaseId") or 0)
            out.append(PrComment(thread_id=thread or cid, comment_id=cid, author=_login(c.get("author")),
                                 when=_parse(c.get(when_key)), text=text[:50_000], kind=kind, path=path, url=c.get("url")))

    for c in _nodes(data.get("comments")):
        add(c, int(c.get("databaseId") or 0), "text")
    for r in _nodes(data.get("reviews")):
        add(r, int(r.get("databaseId") or 0), "review", when_key="submittedAt")
    for t in _nodes(data.get("reviewThreads")):
        comments = _nodes(t.get("comments"))
        first = int(comments[0].get("databaseId") or 0) if comments else 0
        for c in comments:
            add(c, first, "text", (t.get("path") or "").lstrip("/") or None)
    return out


def _policy(pid: str, type_name: str, branch: str, **settings: Any) -> Policy:
    return Policy(id=pid, type_name=type_name, enabled=True, blocking=True, settings=settings,
                  scope=[{"refName": f"refs/heads/{branch}", "matchKind": "exact"}])


def protection_policies(prot: dict, branch: str) -> list[Policy]:
    """Classic branch protection -> policies."""
    out = []
    admins = not bool((prot.get("enforce_admins") or {}).get("enabled"))
    reviews = prot.get("required_pull_request_reviews")
    if isinstance(reviews, dict):
        last_push = bool(reviews.get("require_last_push_approval"))
        out.append(_policy("protection:reviews", REVIEWERS, branch,
                           minimumApproverCount=int(reviews.get("required_approving_review_count") or 0),
                           creatorVoteCounts=False,  # GitHub never lets authors approve their own pull requests
                           allowDownvotes=False,  # "changes requested" blocks merging until dismissed
                           resetOnSourcePush=bool(reviews.get("dismiss_stale_reviews")),
                           requireVoteOnLastIteration=last_push, blockLastPusherVote=last_push,
                           requireCodeOwners=bool(reviews.get("require_code_owner_reviews")),
                           adminsCanBypass=admins, source="branch protection"))
    checks = prot.get("required_status_checks")
    if isinstance(checks, dict) and (checks.get("contexts") or checks.get("checks")):
        names = list(checks.get("contexts") or []) or [c.get("context") for c in checks.get("checks") or [] if isinstance(c, dict)]
        out.append(_policy("protection:checks", "Build", branch, requiredChecks=[n for n in names if n][:50],
                           strict=bool(checks.get("strict")), source="branch protection"))
    if (prot.get("required_conversation_resolution") or {}).get("enabled"):
        out.append(_policy("protection:conversations", "Comment requirements", branch, source="branch protection"))
    if (prot.get("required_signatures") or {}).get("enabled"):
        out.append(_policy("protection:signatures", "Require signed commits", branch, source="branch protection"))
    if prot.get("allow_force_pushes") is not None and not (prot.get("allow_force_pushes") or {}).get("enabled"):
        out.append(_policy("protection:force-push", "Block force pushes", branch, source="branch protection"))
    return out


def rule_policies(rules: list[dict], branch: str) -> list[Policy]:
    """Active ruleset rules for the branch -> policies."""
    out = []
    for i, rule in enumerate(rules):
        kind, params = rule.get("type"), rule.get("parameters") or {}
        src = f"ruleset {rule.get('ruleset_id')} ({rule.get('ruleset_source') or 'repository'})"
        pid = f"ruleset:{rule.get('ruleset_id')}:{kind}:{i}"
        if kind == "pull_request":
            last_push = bool(params.get("require_last_push_approval"))
            out.append(_policy(pid, REVIEWERS, branch, minimumApproverCount=int(params.get("required_approving_review_count") or 0),
                               creatorVoteCounts=False, allowDownvotes=False,
                               resetOnSourcePush=bool(params.get("dismiss_stale_reviews_on_push")),
                               requireVoteOnLastIteration=last_push, blockLastPusherVote=last_push,
                               requireCodeOwners=bool(params.get("require_code_owner_review")), source=src))
            if params.get("required_review_thread_resolution"):
                out.append(_policy(pid + ":threads", "Comment requirements", branch, source=src))
        elif kind == "required_status_checks":
            names = [c.get("context") for c in params.get("required_status_checks") or [] if isinstance(c, dict)]
            out.append(_policy(pid, "Build", branch, requiredChecks=[n for n in names if n][:50], source=src))
        elif kind == "required_signatures":
            out.append(_policy(pid, "Require signed commits", branch, source=src))
        elif kind == "non_fast_forward":
            out.append(_policy(pid, "Block force pushes", branch, source=src))
    return out


class GitHubSteps:
    """Mixed into Collector."""

    def _github_collect(self: "Collector") -> None:
        snap, s = self.snap, self.settings
        if self.github is None:
            self.github = GitHubClient(self.ref, s.github_token, timeout=s.http_timeout, verify=s.verify_tls)
        client = self.github
        snap.platform = "github"
        self._pr_merges: list[RefUpdate] = []
        self.progress("api", 0.02, "Querying GitHub repository metadata")
        try:
            meta = client.repository()
            size = meta.get("size")
            snap.repo_meta.update({
                "id": str(meta.get("id") or ""),
                "name": meta.get("name"),
                "default_branch": meta.get("default_branch"),
                "size": size * 1024 if isinstance(size, int) else None,
                "is_disabled": bool(meta.get("disabled")),
                "is_archived": bool(meta.get("archived")),
                "is_fork": bool(meta.get("fork")),
                "visibility": meta.get("visibility"),
                "web_url": meta.get("html_url"),
                "owner": (meta.get("owner") or {}).get("login"),
            })
            if meta.get("default_branch"):
                snap.default_branch = meta["default_branch"]
            snap.capabilities.add("github")
        except GitHubApiError as exc:
            snap.gaps.append(f"GitHub API unavailable - pull request, push-log and policy checks skipped. {exc}")
            self._set_default_reachable()
            return
        self._set_default_reachable()

        steps = [
            ("prs", 0.2, "Reading every pull request with its reviews", self._github_prs),
            ("pr_threads", 0.4, "Reading pull request comments", self._github_threads),
            ("pushes", 0.6, "Reading the activity log (pushes, force pushes, branch creations and deletions)", self._github_activity),
            ("policies", 0.8, "Reading branch protection and rulesets", self._github_policies),
            ("audit", 0.9, "Reading the organization audit log", self._github_audit),
        ]
        for cap, frac, msg, fn in steps:
            if cap == "pr_threads" and ("prs" not in snap.capabilities or s.max_pr_threads <= 0):
                continue
            self.progress("api", frac, msg)
            try:
                fn(client)
                snap.capabilities.add(cap)
            except GitHubApiError as exc:
                if cap == "audit":
                    snap.gaps.append("Audit log not available (GitHub Enterprise Cloud organizations only; needs an organization "
                                     f"owner's sign-in with the read:audit_log scope). {exc}")
                else:
                    what = {"prs": "pull requests", "pr_threads": "pull request comments", "pushes": "the activity log",
                            "policies": "branch protection"}.get(cap, cap)
                    snap.gaps.append(f"Could not read {what} from GitHub: {exc}")
        self._github_derive()
        self.progress("api", 1.0, "GitHub data collected")

    # ------------------------------------------------------------------ steps

    def _github_prs(self: "Collector", client: GitHubClient) -> None:
        w = self.window
        raw = client.pull_requests(self.settings.max_prs, since=w.since if w else None)
        prs = [map_pull_request(n) for n in raw]
        if w is not None:
            prs = [p for p in prs if w.contains(p.created) or w.contains(p.closed)]
        self.snap.pull_requests.extend(prs)
        if len(raw) >= self.settings.max_prs:
            self.snap.gaps.append(f"Only the newest {self.settings.max_prs:,} pull requests were analysed (DDF_MAX_PRS).")

    def _github_threads(self: "Collector", client: GitHubClient) -> None:
        prs = self.snap.pull_requests
        budget = max(0, self.settings.max_pr_threads)
        if not prs or not budget:
            return

        def interest(pr: PullRequest) -> bool:
            return any(fn(pr) for fn in PR_INTEREST)

        order = sorted(prs, key=lambda p: (not interest(p), -(p.created.timestamp() if p.created else 0), -p.id))[:budget]
        by_id = {p.id: p for p in order}
        chunks = [[p.id for p in order[i:i + _BATCH]] for i in range(0, len(order), _BATCH)]

        def fetch(chunk: list[int]) -> tuple[dict[int, dict] | None, GitHubApiError | None]:
            try:
                return client.pull_request_comments(chunk, batch=_BATCH), None
            except GitHubApiError as exc:
                return None, exc

        errors: list[GitHubApiError] = []
        failed = 0
        with ThreadPoolExecutor(max_workers=min(2, len(chunks))) as pool:  # GitHub asks clients not to hammer the API
            for chunk, (found, exc) in zip(chunks, pool.map(fetch, chunks)):
                if exc is not None:
                    errors.append(exc)
                    failed += len(chunk)
                    continue
                for number, data in (found or {}).items():
                    if number in by_id:
                        by_id[number].comments = map_comments(data)
        if errors and failed == len(order):
            raise errors[0]
        if errors:
            self.snap.gaps.append(f"Comments of {failed} pull request(s) could not be read: {errors[0]}")
        if len(prs) > len(order):
            self.snap.gaps.append(f"Comments were read for {len(order):,} of {len(prs):,} pull requests (DDF_MAX_PR_THREADS); "
                                  "pull requests that look like campaign activity were read first.")

    def _github_activity(self: "Collector", client: GitHubClient) -> None:
        w = self.window
        items = client.activity(self.settings.max_pushes, since=w.since if w else None)
        if len(items) >= self.settings.max_pushes:
            self.snap.gaps.append(f"Only the newest {self.settings.max_pushes:,} activity entries were analysed (DDF_MAX_PUSHES).")
        updates = []
        for a in items:
            when = _parse(a.get("timestamp"))
            if w is not None and not w.contains(when):
                continue
            old = (a.get("before") or ZERO_SHA).lower()
            new = (a.get("after") or ZERO_SHA).lower()
            kind = _ACTIVITY_KIND.get(a.get("activity_type") or "", "update")
            if kind == "update":
                kind = "create" if old == ZERO_SHA else ("delete" if new == ZERO_SHA else "update")
            actor = _login(a.get("actor"))
            u = RefUpdate(int(a.get("id") or 0) or None, when, actor, actor, a.get("ref") or "", old, new, kind)
            updates.append(u)
            if a.get("activity_type") in _PR_MERGES:
                self._pr_merges.append(u)
        updates.sort(key=lambda u: (u.time or datetime.min.replace(tzinfo=timezone.utc), u.push_id or 0))
        self.snap.ref_updates = updates

    def _github_policies(self: "Collector", client: GitHubClient) -> None:
        branch = self.snap.default_branch
        if not branch:
            raise GitHubApiError("the repository has no default branch.")
        info = client.branch(branch)
        try:
            rules = client.branch_rules(branch)
        except GitHubApiError as exc:
            if exc.status not in (403, 404):
                raise
            rules = []
        policies = rule_policies(rules, branch)
        prot = None
        if info.get("protected"):
            try:
                prot = client.branch_protection(branch)
            except GitHubApiError as exc:
                if exc.status not in (403, 404):
                    raise
                if not any(p.type_name == REVIEWERS for p in policies):
                    raise GitHubApiError(f"'{branch}' is protected, but only repository administrators can read its branch "
                                         "protection settings, so the branch policy checks were skipped.", 403) from exc
                prot = {"required_status_checks": (info.get("protection") or {}).get("required_status_checks")}
        if prot:
            policies = protection_policies(prot, branch) + policies
        self.snap.policies.extend(policies)

    def _github_audit(self: "Collector", client: GitHubClient) -> None:
        w = self.window
        entries = client.audit_log(since=w.since if w else None, until=w.until if w else None)
        keys = ("branch", "name", "visibility", "permission", "user", "team", "old_name", "ruleset_name", "reason")
        for e in entries:
            when = _parse(e.get("@timestamp") or e.get("created_at"))
            if w is not None and when is not None and not w.contains(when):
                continue
            action = str(e.get("action") or "")
            details = ", ".join(f"{k}={e[k]}" for k in keys if e.get(k) not in (None, ""))
            self.snap.audit.append(AuditEvent(time=when, actor=e.get("actor"), action=action,
                                              details=details[:300] or action, area=action.split(".")[0]))

    # ------------------------------------------------------------------ derived facts

    def _github_derive(self: "Collector") -> None:
        snap = self.snap
        default = snap.default_branch
        # 1. Commits a pull request merge put on the default branch (rebase merges re-create every commit).
        for u in getattr(self, "_pr_merges", []):
            if u.short_ref != default or u.new not in snap.commits:
                continue
            sha, n = u.new, 0
            while sha and sha != u.old and sha in snap.commits and n < 1000:
                snap.pr_landed.add(sha)
                parents = snap.commits[sha].parents
                sha, n = (parents[0] if parents else None), n + 1
        merged = sorted(p.closed for p in snap.pull_requests if p.status == "completed" and p.closed)
        if merged:
            for c in snap.commits.values():
                if c.committer_email.lower() != GITHUB_MERGER or c.sha not in snap.default_reachable:
                    continue
                i = bisect.bisect_left(merged, c.commit_time - timedelta(seconds=120))
                if i < len(merged) and merged[i] <= c.commit_time + timedelta(seconds=120):
                    snap.pr_landed.add(c.sha)
        # 2. Merges that overrode branch protection, from the audit log.
        overrides = [e for e in snap.audit if e.time and ("policy_override" in e.action or "bypass" in e.action.lower())]
        for pr in snap.pull_requests:
            if pr.status != "completed" or not pr.closed:
                continue
            target = pr.target.removeprefix("refs/heads/")
            for e in overrides:
                if abs((e.time - pr.closed).total_seconds()) <= 600 and (f"branch={target}" in e.details or "branch=" not in e.details):
                    pr.bypass_policy = True
                    pr.bypass_reason = f"{e.action} by {e.actor or 'unknown'}"
                    break
