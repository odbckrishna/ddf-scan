"""Pull request governance checks (Azure DevOps or GitHub API data)."""

from __future__ import annotations

from collections import Counter

from ddf_paw.checks.common import aggregate, fmt_dt, plural, short
from ddf_paw.models import Finding, PullRequest, Severity, Snapshot, Status
from ddf_paw.pathclass import is_security_sensitive
from ddf_paw.registry import Outcome, check

CAT = "Pull requests"


def _completed(snap: Snapshot) -> list[PullRequest]:
    return [p for p in snap.pull_requests if p.status in {"completed", "merged"}]


def _targets_default(snap: Snapshot, pr: PullRequest) -> bool:
    return bool(snap.default_branch) and pr.target == f"refs/heads/{snap.default_branch}"


def _pr_finding(check_id: str, pr: PullRequest, title: str, sev: Severity, description: str, recommendation: str, **evidence) -> Finding:
    ev = {
        "pull_request": pr.label,
        "source": pr.source.replace("refs/heads/", ""),
        "target": pr.target.replace("refs/heads/", ""),
        "author": pr.author,
        "completed_by": pr.closed_by,
        "created": fmt_dt(pr.created),
        "closed": fmt_dt(pr.closed) if pr.closed else None,
        "approvals": ", ".join(f"{r.name} ({r.vote:+d})" for r in pr.reviewers if not r.is_container) or "none",
    }
    if pr.url:
        ev["url"] = pr.url
    ev.update({k: v for k, v in evidence.items() if v is not None})
    return Finding(
        check_id=check_id,
        title=title,
        severity=sev,
        category=CAT,
        description=description,
        location=f"PR {pr.label}",
        actor=pr.closed_by or pr.author,
        when=pr.closed or pr.created,
        evidence=ev,
        recommendation=recommendation,
    )


@check(
    "PR-001",
    "Pull request inventory",
    CAT,
    description="Every pull request is tracked: status, author, reviewers and votes, merge strategy, completion options.",
    recommendation="Use pull requests for every change that reaches a shared branch.",
    severity=Severity.INFO,
    requires=("prs",),
)
def inventory(snap: Snapshot, ctx) -> Outcome:
    st = Counter(p.status for p in snap.pull_requests)
    flagged = sum(1 for p in snap.pull_requests if p.flags)
    summary = (
        f"{plural(len(snap.pull_requests), 'pull request')} tracked: "
        + ", ".join(f"{n} {k}" for k, n in st.most_common())
        + f"; {flagged} carry governance flags."
    )
    return Outcome(summary=summary, status=Status.PASS, metrics={"status": dict(st)})


@check(
    "PR-002",
    "Branch policies bypassed on completion",
    CAT,
    description="Pull requests completed with 'Override branch policies and enable merge' (Azure DevOps bypassPolicy), or merged "
                "while the organization audit log records a branch-protection override (GitHub protected_branch.policy_override).",
    recommendation="Limit who may bypass branch policies or branch protection to a break-glass group and review every use.",
    severity=Severity.HIGH,
    requires=("prs",),
)
def bypassed(snap: Snapshot, ctx) -> Outcome:
    if snap.platform == "github" and not snap.has("audit"):
        return Outcome(status=Status.NA, summary="Not evaluated - GitHub records branch-protection overrides only in the organization "
                                                 "audit log (GitHub Enterprise Cloud, read:audit_log scope), which was not available.")
    findings = []
    for pr in _completed(snap):
        if not pr.bypass_policy:
            continue
        sev = Severity.CRITICAL if _targets_default(snap, pr) else Severity.HIGH
        findings.append(
            _pr_finding("PR-002", pr, f"PR {pr.label} completed with policy bypass", sev,
                        f"'{pr.title}' was merged by {pr.closed_by or 'unknown'} overriding branch policies.",
                        "Confirm the bypass was authorised and review the change post-hoc.",
                        bypass_reason=pr.bypass_reason or "(no reason given)")
        )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'PR')} merged with policy bypass." if findings else "No pull requests bypassed branch policies.")


@check(
    "PR-003",
    "Self-approved pull requests",
    CAT,
    description="Completed pull requests where the only approving vote came from the author.",
    recommendation="Azure DevOps: disable 'Allow requestors to approve their own changes' in the Minimum number of reviewers policy. "
                   "(GitHub never counts an author's own approval.)",
    severity=Severity.HIGH,
    requires=("prs",),
)
def self_approved(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for pr in _completed(snap):
        approvers = pr.approvers
        if approvers and all(r.unique and r.unique == pr.author_unique for r in approvers):
            findings.append(
                _pr_finding("PR-003", pr, f"PR {pr.label} approved only by its author", Severity.HIGH,
                            f"'{pr.title}' by {pr.author} was approved solely by the author and merged.",
                            "Re-review the change with an independent reviewer.")
            )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'self-approved PR')}." if findings else "No self-approved pull requests.")


@check(
    "PR-004",
    "Merged without any approval",
    CAT,
    description="Completed pull requests with no approving vote at all.",
    recommendation="Require at least one (ideally two) approvals: a blocking Minimum number of reviewers policy (Azure DevOps) or "
                   "'Require a pull request before merging' with required approvals (GitHub branch protection or ruleset).",
    severity=Severity.HIGH,
    requires=("prs",),
)
def no_approval(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for pr in _completed(snap):
        if pr.approvers:
            continue
        sev = Severity.HIGH if _targets_default(snap, pr) else Severity.MEDIUM
        findings.append(
            _pr_finding("PR-004", pr, f"PR {pr.label} merged with zero approvals", sev,
                        f"'{pr.title}' was merged into {pr.target.replace('refs/heads/', '')} without any approving review.",
                        "Review the change retroactively and enforce reviewer policies.")
        )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'PR')} merged without approval." if findings else "Every completed PR had at least one approval.")


@check(
    "PR-005",
    "Merged despite a rejection",
    CAT,
    description="Completed pull requests where a reviewer's vote was 'Rejected' (GitHub: 'Changes requested') at completion time.",
    recommendation="Azure DevOps: turn off 'Allow completion even if some reviewers vote to wait or reject'. GitHub: require approving "
                   "reviews in branch protection, so a 'Changes requested' review blocks merging until it is dismissed.",
    severity=Severity.HIGH,
    requires=("prs",),
)
def merged_over_rejection(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for pr in _completed(snap):
        if pr.rejecters:
            findings.append(
                _pr_finding("PR-005", pr, f"PR {pr.label} merged over a rejection", Severity.HIGH,
                            f"'{pr.title}' was merged although {', '.join(r.name for r in pr.rejecters)} rejected it.",
                            "Find out why the rejection was overridden.")
            )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'PR')} merged over a rejection." if findings else "No pull request was merged over a rejection.")


@check(
    "PR-006",
    "Rubber-stamp merges",
    CAT,
    description="Pull requests completed within 5 minutes of creation - too fast for a meaningful review.",
    recommendation="Coach reviewers; consider a minimum review time for sensitive paths.",
    severity=Severity.MEDIUM,
    requires=("prs",),
)
def quick_merges(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for pr in _completed(snap):
        if not pr.created or not pr.closed:
            continue
        minutes = (pr.closed - pr.created).total_seconds() / 60
        if minutes < 5 and "automation" not in (pr.source or ""):
            findings.append(
                _pr_finding("PR-006", pr, f"PR {pr.label} merged {minutes:.1f} min after creation", Severity.MEDIUM,
                            f"'{pr.title}' went from creation to merge in {minutes:.1f} minutes.",
                            "Check that the change received a real review.", minutes_open=round(minutes, 1))
            )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'PR')} merged in under 5 minutes." if findings else "No suspiciously fast merges.")


@check(
    "PR-007",
    "Sensitive files changed with weak review",
    CAT,
    description="Merged PRs touching pipelines, build scripts, dependency manifests, CODEOWNERS or git attributes with fewer than two independent approvals.",
    recommendation="Add required reviewers (security/platform team) for sensitive paths: path-filtered 'Automatically included reviewers' "
                   "policies (Azure DevOps) or CODEOWNERS with 'Require review from Code Owners' (GitHub).",
    severity=Severity.MEDIUM,
    requires=("prs",),
)
def sensitive_weak_review(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for pr in _completed(snap):
        if not pr.files:
            continue
        sensitive = [f for f in pr.files if is_security_sensitive(f)]
        if not sensitive:
            continue
        independent = [r for r in pr.approvers if r.unique != pr.author_unique]
        if len(independent) >= 2:
            continue
        sev = Severity.HIGH if not independent else Severity.MEDIUM
        findings.append(
            _pr_finding("PR-007", pr, f"PR {pr.label} changed sensitive files with {len(independent)} independent approval(s)", sev,
                        f"'{pr.title}' modified {len(sensitive)} security-sensitive file(s).",
                        "Have the owning team review these changes.", sensitive_files=", ".join(sensitive[:10]))
        )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'PR')} changed sensitive files with weak review." if findings else "Sensitive-file changes were reviewed by at least two people.")


@check(
    "PR-008",
    "Abandoned PRs whose changes landed anyway",
    CAT,
    description="Abandoned pull requests whose source commit is nevertheless reachable from the default branch - a sign the review was side-stepped.",
    recommendation="Investigate how the commits reached the default branch (direct push, another PR, cherry-pick).",
    severity=Severity.MEDIUM,
    requires=("prs",),
)
def abandoned_but_merged(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for pr in snap.pull_requests:
        if pr.status != "abandoned" or not pr.source_commit:
            continue
        if pr.source_commit in snap.default_reachable:
            findings.append(
                _pr_finding("PR-008", pr, f"Abandoned PR {pr.label} content reached the default branch", Severity.MEDIUM,
                            f"'{pr.title}' was abandoned, but its commit {short(pr.source_commit)} is part of {snap.default_branch}.",
                            "Confirm the code was reviewed through another route.", source_commit=short(pr.source_commit))
            )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'abandoned PR')} merged by other means." if findings else "No abandoned PR content found on the default branch.")


@check(
    "PR-009",
    "Long-running active pull requests",
    CAT,
    description="Active pull requests open for more than 30 days.",
    recommendation="Close or refresh stale pull requests; old approvals on long-running PRs are a review gap.",
    severity=Severity.LOW,
    requires=("prs",),
)
def long_running(snap: Snapshot, ctx) -> Outcome:
    items = []
    for pr in snap.pull_requests:
        if pr.status not in {"active", "open"} or not pr.created:
            continue
        age = (snap.now - pr.created).days
        if age > 30:
            items.append(f"{pr.label} '{pr.title}' by {pr.author} - {age} days")
    if not items:
        return Outcome(summary="No active pull requests older than 30 days.")
    f = aggregate("PR-009", f"{len(items)} pull requests open > 30 days", Severity.LOW, CAT, items,
                  "Long-lived pull requests drift from the target branch and accumulate stale approvals.",
                  "Close, rebase or re-review them.", "pull requests")
    return Outcome(findings=[f], summary=f"{plural(len(items), 'PR')} open for more than 30 days.")
