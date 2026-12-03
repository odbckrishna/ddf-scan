"""Azure DevOps branch policy posture and audit trail checks."""

from __future__ import annotations

import re

from ddf_paw.checks.common import fmt_dt, plural
from ddf_paw.models import Finding, Policy, Severity, Snapshot, Status
from ddf_paw.registry import Outcome, check

CAT = "Branch policies"
REVIEWERS = "Minimum number of reviewers"


def _policy_finding(check_id: str, title: str, sev: Severity, snap: Snapshot, description: str, recommendation: str, **evidence) -> Finding:
    return Finding(
        check_id=check_id,
        title=title,
        severity=sev,
        category=CAT,
        description=description,
        location=f"policy:{snap.default_branch}",
        evidence={k: v for k, v in evidence.items() if v is not None},
        recommendation=recommendation,
    )


def _reviewer_policies(ctx) -> list[Policy]:
    return [p for p in ctx.default_policies(REVIEWERS) if p.enabled]


@check(
    "PO-001",
    "Pull requests required on the default branch",
    CAT,
    description="A blocking 'Minimum number of reviewers' policy must protect the default branch, otherwise anyone with Contribute can push directly.",
    recommendation="Project settings > Repositories > Policies: add a blocking 'Require a minimum number of reviewers' policy on the default branch.",
    severity=Severity.CRITICAL,
    requires=("policies",),
)
def require_pr(snap: Snapshot, ctx) -> Outcome:
    pols = ctx.default_policies(REVIEWERS)
    active = [p for p in pols if p.enabled and p.blocking]
    if active:
        n = max(int(p.settings.get("minimumApproverCount", 0) or 0) for p in active)
        return Outcome(summary=f"Blocking reviewer policy present (minimum {n} approver(s)).", metrics={"min_reviewers": n})
    if pols:
        f = _policy_finding("PO-001", "Reviewer policy is disabled or optional", Severity.HIGH, snap,
                            f"A reviewer policy exists on {snap.default_branch} but it is disabled or not blocking.",
                            "Enable the policy and mark it Required.")
    else:
        f = _policy_finding("PO-001", f"No reviewer policy on '{snap.default_branch}'", Severity.CRITICAL, snap,
                            f"The default branch '{snap.default_branch}' has no minimum-reviewers policy: changes can be pushed directly without review.",
                            "Add a blocking minimum-reviewers policy (2 approvers recommended).")
    return Outcome(findings=[f], summary=f.title + ".")


@check(
    "PO-002",
    "Authors cannot approve their own changes",
    CAT,
    description="The reviewers policy must not count the requestor's own vote ('Allow requestors to approve their own changes' off).",
    recommendation="Turn off 'Allow requestors to approve their own changes' and turn on 'Prohibit the most recent pusher from approving their own changes'.",
    severity=Severity.HIGH,
    requires=("policies",),
)
def creator_vote(snap: Snapshot, ctx) -> Outcome:
    pols = _reviewer_policies(ctx)
    if not pols:
        return Outcome(summary="No reviewer policy to evaluate (see PO-001).", status=Status.NA)
    bad = [p for p in pols if p.settings.get("creatorVoteCounts")]
    pusher = [p for p in pols if not p.settings.get("blockLastPusherVote")]
    findings = []
    if bad:
        findings.append(_policy_finding("PO-002", "Requestors can approve their own pull requests", Severity.HIGH, snap,
                                        "creatorVoteCounts is enabled: an author's own approval satisfies the reviewer requirement.",
                                        "Disable 'Allow requestors to approve their own changes'."))
    if pusher:
        findings.append(_policy_finding("PO-002", "Last pusher can approve their own changes", Severity.MEDIUM, snap,
                                        "blockLastPusherVote is off: someone can push to another person's PR and approve it.",
                                        "Enable 'Prohibit the most recent pusher from approving their own changes'."))
    return Outcome(findings=findings, summary="; ".join(f.title for f in findings) + "." if findings else "Self-approval is prevented.")


@check(
    "PO-003",
    "Approvals reset when new changes are pushed",
    CAT,
    description="Votes must be reset (or a vote on the last iteration required) when the source branch changes, so approved PRs cannot be altered before merge.",
    recommendation="Enable 'When new changes are pushed: Reset all approval votes' or 'Require at least one approval on the last iteration'.",
    severity=Severity.MEDIUM,
    requires=("policies",),
)
def reset_votes(snap: Snapshot, ctx) -> Outcome:
    pols = _reviewer_policies(ctx)
    if not pols:
        return Outcome(summary="No reviewer policy to evaluate (see PO-001).", status=Status.NA)
    ok = any(p.settings.get("resetOnSourcePush") or p.settings.get("requireVoteOnLastIteration") for p in pols)
    if ok:
        return Outcome(summary="Approvals are reset or re-required after new pushes.")
    f = _policy_finding("PO-003", "Approvals survive new pushes", Severity.MEDIUM, snap,
                        "After approval, more commits can be pushed to the PR and merged without re-review.",
                        "Enable vote reset on new pushes.")
    return Outcome(findings=[f], summary=f.title + ".")


@check(
    "PO-004",
    "Rejections block completion; two reviewers required",
    CAT,
    description="A 'Rejected' vote should block completion, and two approvers are the recommended minimum for the default branch.",
    recommendation="Disable 'Allow completion even if some reviewers vote to wait or reject' and set minimum approvers to 2.",
    severity=Severity.MEDIUM,
    requires=("policies",),
)
def downvotes(snap: Snapshot, ctx) -> Outcome:
    pols = _reviewer_policies(ctx)
    if not pols:
        return Outcome(summary="No reviewer policy to evaluate (see PO-001).", status=Status.NA)
    findings = []
    if any(p.settings.get("allowDownvotes") for p in pols):
        findings.append(_policy_finding("PO-004", "Pull requests can complete over a rejection", Severity.MEDIUM, snap,
                                        "allowDownvotes is enabled.", "Disable 'Allow completion even if some reviewers vote to wait or reject'."))
    n = max(int(p.settings.get("minimumApproverCount", 0) or 0) for p in pols)
    if n < 2:
        findings.append(_policy_finding("PO-004", f"Only {n} approver required", Severity.LOW, snap,
                                        f"The default branch requires {n} approver(s); one compromised or careless reviewer is enough.",
                                        "Require two approvers.", minimum_approvers=n))
    return Outcome(findings=findings, summary="; ".join(f.title for f in findings) + "." if findings else f"{n} approvers required and rejections block completion.")


@check(
    "PO-005",
    "Build validation on pull requests",
    CAT,
    description="A blocking build validation policy ensures every PR compiles and passes tests/scanners before merge.",
    recommendation="Add a required Build validation policy on the default branch.",
    severity=Severity.MEDIUM,
    requires=("policies",),
)
def build_validation(snap: Snapshot, ctx) -> Outcome:
    pols = [p for p in ctx.default_policies("Build") if p.enabled]
    if any(p.blocking for p in pols):
        return Outcome(summary=f"{len(pols)} build validation polic{'y' if len(pols) == 1 else 'ies'} configured.")
    f = _policy_finding("PO-005", "No required build validation", Severity.MEDIUM, snap,
                        f"Pull requests into '{snap.default_branch}' are not validated by a required build.",
                        "Add a required build validation policy.")
    return Outcome(findings=[f], summary=f.title + ".")


@check(
    "PO-006",
    "Comment resolution, work items and author e-mail validation",
    CAT,
    description="Supporting policies: all comments resolved before merge, linked work items for traceability, and commit-author e-mail validation against spoofing.",
    recommendation="Enable 'Check for comment resolution', 'Check for linked work items' and the repository 'Commit author email validation' policy.",
    severity=Severity.LOW,
    requires=("policies",),
)
def supporting(snap: Snapshot, ctx) -> Outcome:
    missing = []
    for name, label in (("Comment requirements", "comment resolution"), ("Work item linking", "linked work items")):
        if not any(p.enabled for p in ctx.default_policies(name)):
            missing.append(label)
    if not any(p.enabled for p in ctx.repo_policies("Commit author email validation")):
        missing.append("commit author e-mail validation")
    if not missing:
        return Outcome(summary="Comment resolution, work item linking and author e-mail validation are enabled.")
    f = _policy_finding("PO-006", f"Missing supporting policies: {', '.join(missing)}", Severity.LOW, snap,
                        "These policies improve traceability and make identity spoofing harder.",
                        "Enable the missing policies.", missing=", ".join(missing))
    return Outcome(findings=[f], summary=f.title + ".")


_AUDIT_RULES = [
    (re.compile(r"PoliciesBypassed|Bypass", re.I), "Branch policy bypassed", Severity.HIGH),
    (re.compile(r"Policy.*(Removed|Deleted)|PolicyConfigRemoved", re.I), "Branch policy removed", Severity.HIGH),
    (re.compile(r"Policy.*(Modified|Updated)", re.I), "Branch policy modified", Severity.MEDIUM),
    (re.compile(r"Repository(Deleted|Destroyed)", re.I), "Repository deleted", Severity.HIGH),
    (re.compile(r"Repository.*(Disabled|Renamed)|DefaultBranchChanged", re.I), "Repository setting changed", Severity.MEDIUM),
    (re.compile(r"Permission|Security\.ModifyPermission|AccessControl", re.I), "Permissions changed", Severity.MEDIUM),
    (re.compile(r"Token\.PatCreate|Token\..*Create", re.I), "Personal access token created", Severity.LOW),
]


@check(
    "AU-001",
    "Audit trail: policy bypasses, removals and permission changes",
    "Audit",
    description="Azure DevOps audit events for this project: bypassed or removed policies, repository deletion and permission changes (requires the 'Read audit log' scope).",
    recommendation="Stream the audit log to your SIEM and alert on policy bypass and removal events.",
    severity=Severity.HIGH,
    requires=("audit",),
)
def audit_events(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for ev in snap.audit:
        for rx, label, sev in _AUDIT_RULES:
            if rx.search(ev.action):
                findings.append(
                    Finding(
                        check_id="AU-001",
                        title=f"{label}: {ev.action}",
                        severity=sev,
                        category="Audit",
                        description=f"{ev.actor or 'unknown'} - {ev.details[:300]} ({fmt_dt(ev.time)}).",
                        location=f"audit:{ev.action}:{ev.time.isoformat() if ev.time else ''}",
                        actor=ev.actor,
                        when=ev.time,
                        evidence={"action": ev.action, "area": ev.area},
                        recommendation="Confirm the change was authorised.",
                    )
                )
                break
        if len(findings) >= 80:
            break
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'audit event')} need review out of {len(snap.audit):,} for this project." if findings else f"No risky events in {len(snap.audit):,} audit entries.")
