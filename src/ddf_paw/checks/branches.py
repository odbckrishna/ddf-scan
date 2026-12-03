"""Branch lifecycle checks: inventory, deletions, rewrites, hygiene, look-alikes."""

from __future__ import annotations

import unicodedata
from collections import Counter

from ddf_paw.checks.common import aggregate, fmt_dt, plural, short
from ddf_paw.models import Finding, Severity, Snapshot, Status, sev_rank
from ddf_paw.registry import Outcome, check

CAT = "Branches"
PROTECTED_KINDS = {"default", "mainline", "release", "hotfix"}


@check(
    "BR-001",
    "Branch inventory & feature-branch tracking",
    CAT,
    description="Every branch is tracked with its type (feature, bugfix, hotfix, release, user), creator, last activity, merge state and pull requests.",
    recommendation="Keep the branch model small and predictable: short-lived feature branches merged through pull requests.",
    severity=Severity.INFO,
)
def branch_inventory(snap: Snapshot, ctx) -> Outcome:
    kinds = Counter(b.kind for b in snap.branches)
    feature = [b for b in snap.branches if b.kind in {"feature", "bugfix", "hotfix"}]
    merged = sum(1 for b in feature if b.merged)
    stale = sum(1 for b in snap.branches if b.stale)
    parts = ", ".join(f"{n} {k}" for k, n in kinds.most_common())
    summary = (
        f"{plural(len(snap.branches), 'active branch', 'es')} ({parts or 'none'}); "
        f"{len(feature)} feature/fix branches, {merged} already merged; {stale} stale; "
        f"{len(snap.deleted_branches)} deleted branches tracked."
    )
    return Outcome(summary=summary, status=Status.PASS, metrics={"kinds": dict(kinds)})


@check(
    "BR-002",
    "Deleted branches",
    CAT,
    description="Branch deletions are reconstructed from the push log (who, when, merged or not) or, without API access, inferred from merge history and pull-request refs.",
    recommendation="Investigate deletions of unmerged or long-lived branches; restrict 'Force push (rewrite history, delete branches)' permission to administrators.",
    severity=Severity.MEDIUM,
)
def deleted_branches(snap: Snapshot, ctx) -> Outcome:
    deleted = snap.deleted_branches
    if not deleted:
        src = "push log" if snap.has("pushes") else "merge history"
        return Outcome(summary=f"No deleted branches found in the {src}.")
    findings: list[Finding] = []
    via_pr = sum(1 for d in deleted if d.via_pr)
    for d in deleted:
        if d.source != "push-log":
            continue
        reasons = []
        sev = Severity.INFO
        if d.kind in PROTECTED_KINDS:
            reasons.append(f"protected-type branch ({d.kind}) deleted")
            sev = Severity.HIGH
        if d.merged is False and not d.via_pr:
            reasons.append("its last commit was never merged into the default branch")
            sev = max(sev, Severity.MEDIUM, key=sev_rank)
        if d.created_by and d.deleted_by and d.created_by != d.deleted_by and not d.via_pr:
            reasons.append(f"deleted by {d.deleted_by}, not by its creator {d.created_by}")
            sev = max(sev, Severity.LOW, key=sev_rank)
        if not reasons:
            continue
        findings.append(
            Finding(
                check_id="BR-002",
                title=f"Branch '{d.name}' deleted",
                severity=sev,
                category=CAT,
                description=f"'{d.name}' was deleted on {fmt_dt(d.deleted_at)}: " + "; ".join(reasons) + ".",
                location=f"refs/heads/{d.name}",
                actor=d.deleted_by,
                when=d.deleted_at,
                evidence={
                    "last_commit": short(d.last_sha),
                    "created_by": d.created_by,
                    "created_at": fmt_dt(d.created_at) if d.created_at else None,
                    "lifetime_hours": round(d.lifetime_hours, 1) if d.lifetime_hours is not None else None,
                    "pull_requests": d.pr_ids or None,
                },
                recommendation="Confirm the deletion was intended. Unmerged work can be restored from the commit id while it is still retained by the server.",
            )
        )
    inferred = sum(1 for d in deleted if d.source != "push-log")
    summary = f"{plural(len(deleted), 'deleted branch', 'es')} tracked ({via_pr} removed on PR completion"
    summary += f", {inferred} inferred from history)" if inferred else ")"
    summary += f"; {len(findings)} need review." if findings else "; none look anomalous."
    status = None if findings else Status.PASS
    return Outcome(findings=findings, summary=summary, status=status)


@check(
    "BR-003",
    "History rewrites or deletion of protected branches",
    CAT,
    description="Force pushes (non-fast-forward updates) and deletions targeting the default, mainline, release or hotfix branches.",
    recommendation="Deny 'Force push' on protected branches for everyone except a break-glass group; require pull requests via branch policy.",
    severity=Severity.CRITICAL,
    requires=("pushes",),
)
def protected_rewrites(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for u in snap.ref_updates:
        if not u.is_branch:
            continue
        kind = ctx.kind_of(u.short_ref)
        if kind not in PROTECTED_KINDS or u.kind not in {"force", "delete"}:
            continue
        sev = Severity.CRITICAL if kind in {"default", "mainline"} else Severity.HIGH
        verb = "force-pushed (history rewritten)" if u.kind == "force" else "deleted"
        findings.append(
            Finding(
                check_id="BR-003",
                title=f"{kind.title()} branch '{u.short_ref}' {verb.split(' ')[0]}",
                severity=sev,
                category=CAT,
                description=f"'{u.short_ref}' was {verb} by {u.actor or 'unknown'} on {fmt_dt(u.time)}.",
                location=f"{u.ref}@push{u.push_id}",
                actor=u.actor,
                when=u.time,
                evidence={"push_id": u.push_id, "old": short(u.old), "new": short(u.new)},
                recommendation="Verify no reviewed commits were dropped; compare the old and new commit ids and restore if needed.",
                mitre=["T1565.001"] if u.kind == "force" else ["T1485"],
            )
        )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'rewrite/deletion')} of protected branches." if findings else "No force pushes or deletions on protected branches.")


@check(
    "BR-004",
    "Force pushes on working branches",
    CAT,
    description="Non-fast-forward pushes to feature and other branches. Common after a rebase, but they also erase evidence.",
    recommendation="Allow force push only on personal (users/*) branches.",
    severity=Severity.LOW,
    requires=("pushes",),
)
def working_force_pushes(snap: Snapshot, ctx) -> Outcome:
    items = []
    for u in snap.ref_updates:
        if u.is_branch and u.kind == "force" and ctx.kind_of(u.short_ref) not in PROTECTED_KINDS:
            items.append(f"{u.short_ref} by {u.actor or 'unknown'} on {fmt_dt(u.time)}")
    if not items:
        return Outcome(summary="No force pushes on working branches.")
    f = aggregate("BR-004", f"{len(items)} force pushes on working branches", Severity.LOW, CAT, items,
                  "Branch history was rewritten on non-protected branches.",
                  "Review whether rewrites removed commits that were already reviewed.", "refs/heads/*")
    return Outcome(findings=[f], summary=f"{plural(len(items), 'force push', 'es')} on working branches.")


@check(
    "BR-005",
    "Tag tampering",
    CAT,
    description="Tags that were deleted or moved to a different commit after creation (release provenance).",
    recommendation="Protect release tags (deny Force push on refs/tags) and sign release tags.",
    severity=Severity.HIGH,
    requires=("pushes",),
)
def tag_tampering(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for u in snap.ref_updates:
        if not u.is_tag or u.kind == "create":
            continue
        sev = Severity.HIGH if u.kind in {"update", "force"} else Severity.MEDIUM
        verb = "moved to a different commit" if u.kind in {"update", "force"} else "deleted"
        findings.append(
            Finding(
                check_id="BR-005",
                title=f"Tag '{u.short_ref}' {verb}",
                severity=sev,
                category=CAT,
                description=f"Tag '{u.short_ref}' was {verb} by {u.actor or 'unknown'} on {fmt_dt(u.time)}.",
                location=f"{u.ref}@push{u.push_id}",
                actor=u.actor,
                when=u.time,
                evidence={"old": short(u.old), "new": short(u.new)},
                recommendation="Confirm released artifacts were built from the original commit.",
                mitre=["T1565.001"],
            )
        )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'tag')} deleted or moved." if findings else "No tag deletions or moves.")


@check(
    "BR-006",
    "Stale branches",
    CAT,
    description="Branches with no commits for longer than the stale threshold (DDF_STALE_DAYS, default 90).",
    recommendation="Delete or archive stale branches; they keep old (possibly vulnerable or secret-bearing) code reachable.",
    severity=Severity.LOW,
)
def stale_branches(snap: Snapshot, ctx) -> Outcome:
    stale = [b for b in snap.branches if b.stale and not b.is_default]
    if not stale:
        return Outcome(summary=f"No branches idle for more than {ctx.settings.stale_days} days.")
    items = [f"{b.name} (last commit {fmt_dt(b.last_commit_time)}, {b.last_author or 'unknown'})" for b in sorted(stale, key=lambda b: b.last_commit_time or snap.now)]
    sev = Severity.LOW
    f = aggregate("BR-006", f"{len(stale)} stale branches", sev, CAT, items,
                  f"{len(stale)} branches have had no commits for more than {ctx.settings.stale_days} days.",
                  "Delete merged stale branches; confirm ownership of unmerged ones.", "refs/heads/*")
    return Outcome(findings=[f], summary=f"{plural(len(stale), 'stale branch', 'es')}.")


@check(
    "BR-007",
    "Merged branches not cleaned up",
    CAT,
    description="Feature/fix branches already fully merged into the default branch that still exist.",
    recommendation="Enable 'Delete source branch after merging' in pull request completion options.",
    severity=Severity.LOW,
)
def merged_leftovers(snap: Snapshot, ctx) -> Outcome:
    left = [b for b in snap.branches if b.merged and not b.is_default and b.kind not in {"mainline", "release"} and (b.ahead or 0) == 0]
    if len(left) < 5:
        return Outcome(summary=f"{len(left)} merged branches left behind (threshold 5).", status=Status.PASS)
    f = aggregate("BR-007", f"{len(left)} merged branches still present", Severity.LOW, CAT, [b.name for b in left],
                  "Fully merged branches clutter the repository and hide real work in progress.",
                  "Delete them and turn on automatic source-branch deletion.", "refs/heads/*")
    return Outcome(findings=[f], summary=f"{plural(len(left), 'merged branch', 'es')} left behind.")


@check(
    "BR-008",
    "Branch naming convention",
    CAT,
    description="Branches outside the agreed prefixes (DDF_BRANCH_PREFIXES: feature/, bugfix/, hotfix/, release/, users/ ...).",
    recommendation="Enforce naming with branch security (deny Create Branch at the repository root, allow it under approved folders).",
    severity=Severity.LOW,
)
def naming(snap: Snapshot, ctx) -> Outcome:
    prefixes = tuple(p.lower() for p in ctx.settings.branch_prefixes)
    bad = [b.name for b in snap.branches if b.kind == "other" and not b.name.lower().startswith(prefixes)]
    if not bad:
        return Outcome(summary="All branches follow the naming convention.")
    f = aggregate("BR-008", f"{len(bad)} branches outside the naming convention", Severity.LOW, CAT, bad,
                  "These branches don't use an approved prefix, so ownership and purpose are unclear.",
                  "Rename them or restrict branch creation to approved folders.", "refs/heads/*")
    return Outcome(findings=[f], summary=f"{plural(len(bad), 'branch', 'es')} outside the convention.")


_CONFUSABLE = str.maketrans({
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i", "ӏ": "l", "ѕ": "s", "ԁ": "d", "ɡ": "g",
    "Α": "A", "Β": "B", "Ε": "E", "Μ": "M", "Ν": "N", "Ο": "O", "Ρ": "P", "Τ": "T", "Χ": "X", "ο": "o", "ν": "v",
    "0": "o", "1": "l", "|": "l",
})
_SUSPICIOUS_WORDS = ("exfil", "loot", "dump", "backdoor", "pwn", "hack", "payload", "shell", "steal", "creds", "keylog")


def _skeleton(name: str) -> str:
    return unicodedata.normalize("NFKC", name).translate(_CONFUSABLE).lower().strip(" ./-_")


@check(
    "BR-009",
    "Look-alike or suspicious branch names",
    CAT,
    description="Branch names that impersonate protected branches (homoglyphs, case variants, invisible characters) or use attacker vocabulary.",
    recommendation="Delete impersonating branches and restrict branch creation; homoglyph branches are used to trick reviewers and pipelines.",
    severity=Severity.HIGH,
)
def lookalikes(snap: Snapshot, ctx) -> Outcome:
    findings = []
    protected = {b.name for b in snap.branches if b.kind in {"default", "mainline", "release"}} | {snap.default_branch or "main", "main", "master"}
    skeletons = {_skeleton(p): p for p in protected}
    for b in snap.branches:
        if b.name in protected:
            continue
        reasons, sev = [], None
        non_ascii = any(ord(ch) > 127 for ch in b.name)
        invisible = any(unicodedata.category(ch) in {"Cf", "Zs", "Cc"} for ch in b.name)
        sk = _skeleton(b.name)
        if sk in skeletons:
            reasons.append(f"visually identical to '{skeletons[sk]}'")
            sev = Severity.HIGH
        elif b.name.lower() in {p.lower() for p in protected}:
            reasons.append("differs from a protected branch only by letter case")
            sev = Severity.MEDIUM
        if invisible:
            reasons.append("contains invisible/whitespace characters")
            sev = sev or Severity.MEDIUM
        elif non_ascii and sev is None:
            reasons.append("contains non-ASCII characters")
            sev = Severity.LOW
        hit = next((w for w in _SUSPICIOUS_WORDS if w in b.name.lower()), None)
        if hit:
            reasons.append(f"name contains '{hit}'")
            sev = sev or Severity.MEDIUM
        if not reasons:
            continue
        findings.append(
            Finding(
                check_id="BR-009",
                title=f"Suspicious branch name '{b.name}'",
                severity=sev,
                category=CAT,
                description=f"Branch '{b.name}' " + "; ".join(reasons) + ".",
                location=f"refs/heads/{b.name}",
                actor=b.creator or b.last_author,
                when=b.created_at or b.last_commit_time,
                evidence={"codepoints": " ".join(f"U+{ord(c):04X}" for c in b.name if ord(c) > 127) or None, "tip": short(b.sha)},
                recommendation="Verify who created it and why; delete it if it is not legitimate.",
                mitre=["T1036"],
            )
        )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'suspicious name')}." if findings else "No look-alike or suspicious branch names.")


@check(
    "BR-010",
    "Feature branches with work outside pull requests",
    CAT,
    description="Branches with commits not in the default branch, older than 7 days, that never had a pull request.",
    recommendation="Open a pull request or delete the branch; unreviewed long-lived branches are where risky changes hide.",
    severity=Severity.LOW,
    requires=("prs",),
)
def branches_without_pr(snap: Snapshot, ctx) -> Outcome:
    items = []
    for b in snap.branches:
        if b.kind in {"default", "mainline", "release"} or b.pr_ids or b.merged:
            continue
        if (b.ahead or 0) == 0:
            continue
        age = (snap.now - b.last_commit_time).days if b.last_commit_time else 0
        if age < 7:
            continue
        items.append(f"{b.name} (+{b.ahead} commits, last by {b.last_author or 'unknown'} {age}d ago)")
    if not items:
        return Outcome(summary="Every branch with unmerged work has a pull request (or is newer than 7 days).")
    f = aggregate("BR-010", f"{len(items)} branches with unreviewed work", Severity.LOW, CAT, items,
                  "These branches carry commits that never went through a pull request.",
                  "Ask owners to open a PR or delete the branch.", "refs/heads/*")
    return Outcome(findings=[f], summary=f"{plural(len(items), 'branch', 'es')} with work never proposed in a PR.")
