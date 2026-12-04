"""Scan orchestration: collect -> run checks -> score -> report."""

from __future__ import annotations

import logging
import shutil
import time
import uuid
from collections import Counter, defaultdict
from datetime import timedelta
from pathlib import Path
from typing import Any, Callable

from ddf_paw import __version__
from ddf_paw.collectors import Collector
from ddf_paw.config import Settings
from ddf_paw.gitlocal import SNAPSHOT_AUTHOR
from ddf_paw.models import (
    SEVERITY_ORDER,
    SEVERITY_WEIGHT,
    CheckResult,
    Finding,
    Policy,
    ScanWindow,
    Severity,
    Snapshot,
    Status,
    jsonable,
    sev_max,
    sev_rank,
)
from ddf_paw.pathclass import branch_kind
from ddf_paw.registry import CHECKS, THREAT_PACKS, load_all
from ddf_paw.repo_url import RepoRef, parse_repo_url

log = logging.getLogger(__name__)

STAGES = [
    ("clone", "Cloning mirror", 28),
    ("history", "Reading history", 12),
    ("api", "Azure DevOps or GitHub API", 15),
    ("content", "Scanning content", 32),
    ("checks", "Running checks", 9),
    ("report", "Building report", 4),
]
MAX_FINDINGS_PER_CHECK = 100
CAPABILITY_LABELS = {
    "git": "git mirror",
    "azure": "Azure DevOps API",
    "github": "GitHub API",
    "prs": "pull request data ({api} API)",
    "pr_threads": "pull request comments ({api} API)",
    "pushes": "push log ({api} API)",
    "policies": "branch policies ({api} API)",
    "audit": "audit log ({audit})",
}
_AUDIT_SOURCE = {
    "azure": "Azure DevOps 'Read audit log' scope",
    "github": "GitHub Enterprise Cloud organization audit log, read:audit_log scope",
}


def capability_label(cap: str, platform: str | None) -> str:
    api = {"azure": "Azure DevOps", "github": "GitHub"}.get(platform or "", "Azure DevOps or GitHub")
    audit = _AUDIT_SOURCE.get(platform or "", "Azure DevOps or GitHub audit log")
    return CAPABILITY_LABELS.get(cap, cap).format(api=api, audit=audit)

SinkFn = Callable[[str, float, str], None]


class ProgressTracker:
    def __init__(self, sink: SinkFn | None):
        self.sink = sink
        self.total = sum(w for _, _, w in STAGES)
        self.offsets: dict[str, tuple[float, float]] = {}
        acc = 0.0
        for key, _, weight in STAGES:
            self.offsets[key] = (acc, weight)
            acc += weight
        self.last = 0.0

    def __call__(self, stage: str, frac: float, message: str) -> None:
        start, weight = self.offsets.get(stage, (0.0, 0.0))
        overall = min(0.999, (start + weight * max(0.0, min(1.0, frac))) / self.total)
        self.last = max(self.last, overall)
        if self.sink:
            self.sink(stage, self.last, message)


class CheckContext:
    def __init__(self, snap: Snapshot, settings: Settings):
        self.snap = snap
        self.settings = settings
        self.default_paths: set[str] = set(snap.repo_meta.get("default_paths", []))
        self._kinds = {b.name: b.kind for b in snap.branches}
        self._repo_id = (snap.repo_meta.get("id") or "").lower()

    def kind_of(self, name: str) -> str:
        return self._kinds.get(name) or branch_kind(name, self.snap.default_branch)

    def _scope_ok(self, scope: dict, ref: str | None) -> bool:
        rid = (scope.get("repositoryId") or "").lower()
        if rid and self._repo_id and rid != self._repo_id:
            return False
        name = scope.get("refName")
        if ref is None:
            return name is None
        if not name:
            return False
        if (scope.get("matchKind") or "exact").lower() == "prefix":
            return ref.startswith(name)
        return ref == name

    def default_policies(self, type_name: str) -> list[Policy]:
        ref = f"refs/heads/{self.snap.default_branch}"
        return [
            p for p in self.snap.policies
            if p.type_name.lower() == type_name.lower() and not p.is_deleted and any(self._scope_ok(s, ref) for s in p.scope)
        ]

    def repo_policies(self, type_name: str) -> list[Policy]:
        return [
            p for p in self.snap.policies
            if p.type_name.lower() == type_name.lower() and not p.is_deleted and any(self._scope_ok(s, None) for s in p.scope)
        ]

    def unique_commits(self, sha: str, limit: int = 3000) -> list[str]:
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


# ====================================================================== checks


def run_checks(snap: Snapshot, settings: Settings) -> list[CheckResult]:
    load_all()
    ctx = CheckContext(snap, settings)
    enabled_packs = set(settings.enabled_threat_packs)
    results: list[CheckResult] = []
    for spec in sorted(CHECKS.values(), key=lambda s: s.order):
        if spec.threat and spec.threat not in enabled_packs:
            continue
        missing = [r for r in spec.requires if r not in snap.capabilities]
        if missing:
            labels = ", ".join(capability_label(m, snap.platform) for m in missing)
            results.append(
                CheckResult(
                    id=spec.id, title=spec.title, category=spec.category, description=spec.description,
                    recommendation=spec.recommendation, status=Status.NA, severity=spec.severity,
                    summary=f"Not evaluated - requires {labels}.", threat=spec.threat, requires=list(spec.requires),
                )
            )
            continue
        try:
            outcome = spec.fn(snap, ctx)
        except Exception as exc:  # a broken check must never sink the scan
            log.exception("check %s failed", spec.id)
            results.append(
                CheckResult(
                    id=spec.id, title=spec.title, category=spec.category, description=spec.description,
                    recommendation=spec.recommendation, status=Status.NA, severity=spec.severity,
                    summary=f"Check errored: {exc.__class__.__name__}: {exc}", threat=spec.threat, requires=list(spec.requires),
                )
            )
            continue
        findings = sorted(outcome.findings, key=lambda f: (-sev_rank(f.severity), f.title))
        outside = 0
        if snap.window is not None:
            # Date range: dated findings must fall in it; undated ones describe the repository as it is now.
            inside = [f for f in findings if f.when is None or snap.window.contains(f.when)]
            outside = len(findings) - len(inside)
            findings = inside
        for f in findings:
            f.category = f.category or spec.category
            f.threat = f.threat or spec.threat
        worst = sev_max((f.severity for f in findings), default=Severity.INFO)
        summary = outcome.summary
        if outside:
            summary = (f"{summary} In the date range: {len(findings)} finding(s); "
                       f"{outside} dated outside it not shown.").strip()
        if outcome.status is not None and not (outside and outcome.status in (Status.FAIL, Status.WARN)):
            status = outcome.status
        elif any(sev_rank(f.severity) >= sev_rank(Severity.MEDIUM) for f in findings):
            status = Status.FAIL
        elif any(f.severity == Severity.LOW for f in findings):
            status = Status.WARN
        else:
            status = Status.PASS
        results.append(
            CheckResult(
                id=spec.id, title=spec.title, category=spec.category, description=spec.description,
                recommendation=spec.recommendation, status=status,
                severity=worst if findings else spec.severity, summary=summary,
                findings=findings[:MAX_FINDINGS_PER_CHECK], total_findings=len(findings),
                threat=spec.threat, requires=list(spec.requires), metrics=outcome.metrics,
            )
        )
    return results


def posture_score(results: list[CheckResult]) -> tuple[int, str]:
    penalty = 0.0
    for r in results:
        if r.status not in (Status.FAIL, Status.WARN) or not r.total_findings:
            continue
        w = SEVERITY_WEIGHT[r.severity]
        penalty += w + min(r.total_findings - 1, 4) * w / 4
    score = max(0, round(100 - penalty))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return score, grade


# ====================================================================== report


def build_report(snap: Snapshot, results: list[CheckResult], settings: Settings, started: float) -> dict[str, Any]:
    findings: list[Finding] = [f for r in results for f in r.findings]
    findings.sort(key=lambda f: (-sev_rank(f.severity), -(f.when.timestamp() if f.when else 0)))
    totals = Counter(f.severity.value for f in findings)
    score, grade = posture_score(results)

    top: list[Finding] = []
    per_check: Counter[str] = Counter()
    for f in findings:
        if f.severity in (Severity.INFO,) or per_check[f.check_id] >= 2:
            continue
        top.append(f)
        per_check[f.check_id] += 1
        if len(top) >= 10:
            break

    # charts ---------------------------------------------------------------
    by_cat: dict[str, Counter] = defaultdict(Counter)
    for f in findings:
        if f.severity != Severity.INFO:
            by_cat[f.category][f.severity.value] += 1
    by_category = sorted(
        ({"category": c, "total": sum(v.values()), **{s.value: v.get(s.value, 0) for s in SEVERITY_ORDER}} for c, v in by_cat.items()),
        key=lambda x: -x["total"],
    )
    actors: Counter[str] = Counter()
    for f in findings:
        if f.actor and f.severity != Severity.INFO:
            for a in str(f.actor).split(", ")[:3]:
                actors[a] += 1

    weekly: Counter[str] = Counter()
    latest = snap.commits[snap.commit_order[0]].commit_time if snap.commit_order else snap.now
    horizon = latest - timedelta(weeks=52)
    for sha in snap.commit_order:
        t = snap.commits[sha].commit_time
        if t < horizon:
            break
        monday = (t - timedelta(days=t.weekday())).date()
        weekly[monday.isoformat()] += 1
    activity = []
    if snap.commit_order:
        start = (horizon - timedelta(days=horizon.weekday())).date()
        end = (latest - timedelta(days=latest.weekday())).date()
        d = start
        while d <= end:
            activity.append({"week": d.isoformat(), "commits": weekly.get(d.isoformat(), 0)})
            d += timedelta(weeks=1)

    routine = {(d.name, d.deleted_at) for d in snap.deleted_branches if d.via_pr}
    events = [
        {"time": u.time, "kind": u.kind if u.is_branch else f"tag-{u.kind}", "ref": u.short_ref, "actor": u.actor}
        for u in snap.ref_updates
        if (u.kind in {"delete", "force"} or (u.is_tag and u.kind != "create"))
        and not (u.kind == "delete" and u.is_branch and (u.short_ref, u.time) in routine)
    ]
    events += [
        {"time": pr.closed, "kind": "bypass", "ref": f"PR !{pr.id}", "actor": pr.closed_by}
        for pr in snap.pull_requests if pr.bypass_policy and pr.closed
    ]
    events = [e for e in events if e["time"] and e["time"] >= horizon]

    kinds = Counter(b.kind for b in snap.branches)
    pr_status = Counter(p.status for p in snap.pull_requests)
    secrets = next((r.total_findings for r in results if r.id == "SE-001"), 0)

    packs = []
    for pid in settings.enabled_threat_packs:
        pack = THREAT_PACKS.get(pid)
        if not pack:
            continue
        pack_results = [r for r in results if r.threat == pid]
        techniques = sorted({m for r in pack_results for f in r.findings for m in f.mitre})
        packs.append(
            {
                "id": pack.id, "name": pack.name, "tagline": pack.tagline, "description": pack.description,
                "references": pack.references, "checks": [r.id for r in pack_results],
                "findings": sum(r.total_findings for r in pack_results), "techniques": techniques,
            }
        )

    checklist = []
    for r in results:
        item = jsonable(r)
        item["finding_ids"] = [f.id for f in r.findings]
        item.pop("findings", None)
        checklist.append(item)

    branches = [
        {
            **jsonable(b),
            "status": "default" if b.is_default else ("merged" if b.merged else ("stale" if b.stale else "active")),
        }
        for b in snap.branches[:3000]
    ]

    report = {
        "schema": 1,
        "tool": {"name": "ddf-paw", "version": __version__},
        "repo": {
            **snap.repo.to_dict(),
            "default_branch": snap.default_branch,
            "head": snap.head_sha,
            "meta": {k: v for k, v in snap.repo_meta.items() if k not in {"default_paths", "symlinks_escaping"}},
        },
        "scanned_at": snap.now,
        "scan": snap.window.to_dict() if snap.window is not None else {"mode": "deep"},
        "platform": snap.platform,
        "duration_s": round(time.time() - started, 1),
        "score": score,
        "grade": grade,
        "totals": {s.value: totals.get(s.value, 0) for s in SEVERITY_ORDER},
        "checks_summary": dict(Counter(r.status.value for r in results)),
        "capabilities": sorted(snap.capabilities),
        "gaps": snap.gaps,
        "stats": {
            **snap.stats,
            "branches_active": len(snap.branches),
            "branches_feature": sum(1 for b in snap.branches if b.kind in {"feature", "bugfix", "hotfix"}),
            "branches_stale": sum(1 for b in snap.branches if b.stale),
            "branches_deleted": len(snap.deleted_branches),
            "prs_total": len(snap.pull_requests),
            "prs_active": pr_status.get("active", 0),
            "prs_completed": pr_status.get("completed", 0),
            "prs_abandoned": pr_status.get("abandoned", 0),
            "prs_flagged": sum(1 for p in snap.pull_requests if p.flags),
            "secrets": secrets,
            "findings": len(findings),
        },
        "checklist": checklist,
        "findings": jsonable(findings),
        "top_anomalies": [f.id for f in top],
        "branches": branches,
        "deleted_branches": jsonable(snap.deleted_branches[:3000]),
        "pull_requests": jsonable(
            [
                {
                    "id": p.id, "title": p.title, "status": p.status, "author": p.author, "created": p.created, "closed": p.closed,
                    "source": p.source.replace("refs/heads/", ""), "target": p.target.replace("refs/heads/", ""),
                    "approvals": len(p.approvers), "rejections": len(p.rejecters),
                    "reviewers": [{"name": r.name, "vote": r.vote} for r in p.reviewers if not r.is_container],
                    "closed_by": p.closed_by, "bypass": p.bypass_policy, "merge_strategy": p.merge_strategy,
                    "flags": p.flags, "url": p.url, "files": len(p.files) if p.files is not None else None,
                }
                for p in sorted(snap.pull_requests, key=lambda p: -p.id)[:3000]
            ]
        ),
        "ref_events": jsonable(
            [
                {"time": u.time, "kind": u.kind, "ref": u.ref, "actor": u.actor, "old": u.old[:8], "new": u.new[:8], "push_id": u.push_id}
                for u in reversed(snap.ref_updates[-3000:])
            ]
        ),
        "charts": jsonable(
            {
                "by_category": by_category,
                "by_actor": [{"actor": a, "count": n} for a, n in actors.most_common(8)],
                "activity": activity,
                "events": sorted(events, key=lambda e: e["time"]),
                "branch_kinds": dict(kinds),
                "pr_status": dict(pr_status),
            }
        ),
        "threat_packs": packs,
    }
    return jsonable(report)


# ====================================================================== entry point


def run_scan(
    target: str | RepoRef,
    settings: Settings,
    progress: SinkFn | None = None,
    azure_client: Any = None,
    scan_id: str | None = None,
    window: ScanWindow | None = None,
    github_client: Any = None,
) -> dict[str, Any]:
    """Deep scan (window None): the whole history. Date range: only activity inside the window."""
    load_all()
    started = time.time()
    tracker = ProgressTracker(progress)
    ref = target if isinstance(target, RepoRef) else parse_repo_url(target, settings)
    scan_id = scan_id or uuid.uuid4().hex[:12]
    work = Path(settings.work_dir) / scan_id
    try:
        snap = Collector(ref, settings, work, tracker, azure_client, window, github_client=github_client).run()
        if window is not None and snap.window is None:
            snap.gaps.append("The date range does not apply to a plain folder (one snapshot of its current files): all files were scanned.")
        elif snap.window is not None:
            snap.gaps.insert(0, (
                f"Date-range scan: only activity from {_day(window.since)} to {_day(window.until)} was analysed - commits, the "
                "file versions they added, pull requests, pushes and audit events. Policy, branch and other current-state "
                "checks cover the repository as it is now. Run a deep scan to cover the whole history."))
        tracker("checks", 0.1, "Running validations and threat packs")
        results = run_checks(snap, settings)
        if ref.provider == "folder":  # the snapshot commit's author is DDF-Paw itself, not a person
            for f in (f for r in results for f in r.findings if f.actor == SNAPSHOT_AUTHOR):
                f.actor = None
        tracker("report", 0.5, "Scoring and building the report")
        report = build_report(snap, results, settings, started)
        report["id"] = scan_id
        return report
    finally:
        if not settings.keep_clones and work.exists():
            _force_rmtree(work)


def _day(value) -> str:
    return f"{value:%d %b %Y}".lstrip("0")


def _force_rmtree(path: Path) -> None:
    import os
    import stat
    import sys

    def retry(func, p, _exc):  # read-only pack files on Windows
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass

    if sys.version_info >= (3, 12):
        shutil.rmtree(path, onexc=retry)
    else:
        shutil.rmtree(path, onerror=retry)
