"""Commit history and push-integrity checks (local git analysis)."""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from ddf_paw.checks.common import aggregate, fmt_dt, outcome_from_hits, plural, short
from ddf_paw.models import Finding, Severity, Snapshot, Status
from ddf_paw.pathclass import EXECUTABLE_EXTENSIONS, extension, is_doc_or_test, is_pipeline
from ddf_paw.registry import ContentRule, Outcome, check, content_rule

CAT_PUSH = "Push integrity"
CAT_HIST = "Commit history"

_PR_SUBJECT = re.compile(r"^(Merged PR \d+|Merge pull request #\d+|Merge branch '.+' into|.*\(#\d+\)\s*$|.*\(!\d+\)\s*$|Merge .+ into )", re.I)


@check(
    "PU-001",
    "Direct commits to the default branch",
    CAT_PUSH,
    description="Commits on the default branch's first-parent line that did not arrive through a completed pull request.",
    recommendation="Require pull requests on the default branch so changes can only land through them: a blocking 'Minimum number of "
                   "reviewers' policy (Azure DevOps) or branch protection / a ruleset requiring a pull request (GitHub).",
    severity=Severity.HIGH,
)
def direct_commits(snap: Snapshot, ctx) -> Outcome:
    if not snap.default_branch or not snap.head_sha:
        return Outcome(summary="Default branch could not be determined.", status=Status.NA)
    authoritative = snap.has("prs")
    pr_commits = {p.merge_commit for p in snap.pull_requests if p.merge_commit}
    oldest_pr = min((p.created for p in snap.pull_requests if p.created), default=None)
    pushers = {}
    for u in snap.ref_updates:
        if u.short_ref == snap.default_branch and u.new:
            pushers[u.new] = u

    chain = []
    sha = snap.head_sha
    while sha and sha in snap.commits and len(chain) < 20000:
        chain.append(snap.commits[sha])
        parents = snap.commits[sha].parents
        sha = parents[0] if parents else None

    direct = []
    for c in chain:
        if not c.parents:
            continue  # root commit
        if authoritative:
            if oldest_pr and c.commit_time < oldest_pr:
                continue  # before the PR history we fetched
            if c.sha in pr_commits or c.sha in snap.pr_landed:
                continue
        else:
            if _PR_SUBJECT.match(c.subject):
                continue
        direct.append(c)

    if not direct:
        basis = "pull request merge commits" if authoritative else "merge-commit messages (heuristic)"
        return Outcome(summary=f"All {len(chain):,} first-parent commits on {snap.default_branch} map to {basis}.")

    findings = []
    for c in direct[:40]:
        touched_pipeline = [f.path for f in c.files if is_pipeline(f.path)]
        sev = Severity.CRITICAL if touched_pipeline else (Severity.HIGH if authoritative else Severity.MEDIUM)
        push = pushers.get(c.sha)
        findings.append(
            Finding(
                check_id="PU-001",
                title=f"Direct commit {short(c.sha)} on {snap.default_branch}" + (" changed pipeline definitions" if touched_pipeline else ""),
                severity=sev,
                category=CAT_PUSH,
                description=f"'{c.subject[:120]}' by {c.author} landed on {snap.default_branch} without a pull request"
                + (f" (pushed by {push.actor})" if push and push.actor else "") + ".",
                location=f"commit {c.sha}",
                actor=push.actor if push and push.actor else c.author,
                when=c.commit_time,
                evidence={
                    "commit": c.sha,
                    "author": f"{c.author} <{c.author_email}>",
                    "committer": f"{c.committer} <{c.committer_email}>",
                    "files_changed": len(c.files),
                    "pipeline_files": ", ".join(touched_pipeline) or None,
                    "basis": "authoritative (PR merge commits)" if authoritative else "heuristic (commit message)",
                },
                recommendation="Review the commit; enforce pull-request-only updates on the default branch.",
            )
        )
    summary = f"{plural(len(direct), 'commit')} reached {snap.default_branch} without a pull request"
    summary += "." if authoritative else f" (heuristic - connect the {snap.platform_name} API for certainty)."
    return Outcome(findings=findings, summary=summary, metrics={"direct_commits": len(direct)})


_SENSITIVE_FILES = [
    (re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)$", re.I), "SSH private key", Severity.CRITICAL),
    (re.compile(r"\.(pem|key|p12|pfx|jks|keystore|ppk|asc|gpg)$", re.I), "Private key / certificate store", Severity.HIGH),
    (re.compile(r"(^|/)\.env(\.[\w-]+)?$", re.I), "Environment file", Severity.HIGH),
    (re.compile(r"(^|/)(credentials|secrets?)\.(json|ya?ml|xml|txt|ini)$", re.I), "Credentials file", Severity.HIGH),
    (re.compile(r"(^|/)\.?kube/?config$|(^|/)kubeconfig[^/]*$", re.I), "Kubernetes config", Severity.HIGH),
    (re.compile(r"\.tfstate(\.backup)?$", re.I), "Terraform state (contains secrets)", Severity.HIGH),
    (re.compile(r"\.publishsettings$|\.azureProfile$|(^|/)msal_token_cache", re.I), "Azure credential artifact", Severity.HIGH),
    (re.compile(r"(^|/)\.(git-credentials|netrc|pgpass|htpasswd)$", re.I), "Credential store", Severity.CRITICAL),
    (re.compile(r"(^|/)\.npmrc$|(^|/)\.pypirc$|(^|/)nuget\.config$", re.I), "Package registry config (may hold tokens)", Severity.LOW),
    (re.compile(r"\.(kdbx|keychain|ovpn|rdp)$", re.I), "Password vault / remote access profile", Severity.HIGH),
    (re.compile(r"\.(sql|bak|dump|mdf)$", re.I), "Database dump/backup", Severity.MEDIUM),
]


@check(
    "CM-001",
    "Sensitive files committed",
    CAT_HIST,
    description="Key material, credential stores, environment files, state files and database dumps ever added to the repository (including later-deleted files).",
    recommendation="Rotate any credential the file contained, then purge it from history (git filter-repo) and add it to .gitignore.",
    severity=Severity.HIGH,
)
def sensitive_files(snap: Snapshot, ctx) -> Outcome:
    seen: dict[str, Finding] = {}
    live_paths = ctx.default_paths
    for sha in reversed(snap.commit_order):
        c = snap.commits[sha]
        for fc in c.files:
            if fc.status not in {"A", "M"} or fc.path in seen:
                continue
            for rx, label, sev in _SENSITIVE_FILES:
                if not rx.search(fc.path):
                    continue
                live = fc.path in live_paths
                if is_doc_or_test(fc.path):
                    sev = Severity.LOW if sev != Severity.CRITICAL else Severity.MEDIUM
                seen[fc.path] = Finding(
                    check_id="CM-001",
                    title=f"{label} committed: {fc.path.rsplit('/', 1)[-1]}",
                    severity=sev,
                    category=CAT_HIST,
                    description=f"{fc.path} was added in {short(c.sha)} by {c.author} on {fmt_dt(c.author_time)}"
                    + (" and is still on the default branch." if live else " and was later removed, but it remains in git history."),
                    location=fc.path,
                    actor=c.author,
                    when=c.author_time,
                    evidence={"commit": c.sha, "still_present": live},
                    recommendation="Rotate exposed credentials, then purge the file from history.",
                    mitre=["T1552.001"],
                )
                break
    findings = list(seen.values())
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'sensitive file')} found in history." if findings else "No sensitive file types were ever committed.")


@check(
    "CM-002",
    "Executables and binaries committed",
    CAT_HIST,
    description="Compiled executables, libraries and archives committed to source control (unverifiable, can hide malware).",
    recommendation="Build binaries in CI from source and publish them to an artifact feed instead of committing them.",
    severity=Severity.MEDIUM,
)
def binaries(snap: Snapshot, ctx) -> Outcome:
    items: dict[str, str] = {}
    for sha in reversed(snap.commit_order):
        c = snap.commits[sha]
        for fc in c.files:
            if fc.status != "A":
                continue
            ext = extension(fc.path)
            if ext in EXECUTABLE_EXTENSIONS and fc.path not in items:
                items[fc.path] = f"{fc.path} (added {short(c.sha)} by {c.author})"
    if not items:
        return Outcome(summary="No executables or compiled libraries committed.")
    f = aggregate("CM-002", f"{len(items)} executables/libraries committed", Severity.MEDIUM, CAT_HIST, list(items.values()),
                  "Binary executables in a repository cannot be reviewed and are a common malware carrier.",
                  "Remove them and produce binaries from source in CI.", "repository", )
    f.mitre = ["T1195.002"]
    return Outcome(findings=[f], summary=f"{plural(len(items), 'executable')} committed.")


@check(
    "CM-003",
    "Mass deletions",
    CAT_HIST,
    description="Single commits deleting 200+ files (possible sabotage or accidental wipe).",
    recommendation="Confirm the deletion was intentional and reviewed.",
    severity=Severity.MEDIUM,
)
def mass_deletions(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for sha in snap.commit_order:
        c = snap.commits[sha]
        deleted = sum(1 for f in c.files if f.status == "D")
        if deleted >= 200:
            findings.append(
                Finding(
                    check_id="CM-003",
                    title=f"Commit {short(c.sha)} deleted {deleted} files",
                    severity=Severity.MEDIUM,
                    category=CAT_HIST,
                    description=f"'{c.subject[:100]}' by {c.author} removed {deleted} files.",
                    location=f"commit {c.sha}",
                    actor=c.author,
                    when=c.commit_time,
                    evidence={"commit": c.sha, "files_deleted": deleted},
                    recommendation="Verify intent; restore if destructive.",
                    mitre=["T1485"],
                )
            )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'mass-deletion commit')}." if findings else "No mass-deletion commits.")


@check(
    "CM-004",
    "Timestamp anomalies",
    CAT_HIST,
    description="Commits dated in the future, before git existed, or committed before they were authored - signs of forged or replayed history.",
    recommendation="Investigate the commits; forged dates are used to hide when code was really introduced.",
    severity=Severity.MEDIUM,
)
def timestamps(snap: Snapshot, ctx) -> Outcome:
    findings = []
    epoch = datetime(2005, 4, 1, tzinfo=timezone.utc)
    future = snap.now + timedelta(days=1)
    for sha in snap.commit_order:
        c = snap.commits[sha]
        reason = None
        if c.author_time > future or c.commit_time > future:
            reason = "dated in the future"
        elif c.author_time < epoch:
            reason = "dated before git existed (2005)"
        elif c.commit_time < c.author_time - timedelta(days=1):
            reason = "committed before it was authored"
        if reason:
            findings.append(
                Finding(
                    check_id="CM-004",
                    title=f"Commit {short(c.sha)} {reason}",
                    severity=Severity.MEDIUM,
                    category=CAT_HIST,
                    description=f"'{c.subject[:100]}' by {c.author}: author date {fmt_dt(c.author_time)}, commit date {fmt_dt(c.commit_time)}.",
                    location=f"commit {c.sha}",
                    actor=c.author,
                    when=c.commit_time,
                    evidence={"commit": c.sha},
                    recommendation="Ask the author; check whether the content was introduced at a different time.",
                    mitre=["T1070.006"],
                )
            )
        if len(findings) >= 50:
            break
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'commit')} with impossible timestamps." if findings else "Commit timestamps are consistent.")


_GENERIC_EMAIL = re.compile(r"^(root|admin|administrator|user|test|ubuntu|vagrant|runner|builder?)@|@(localhost|example\.(com|org)|local|localdomain|\(none\))$|^[^@]+$", re.I)


@check(
    "CM-005",
    "Author identity anomalies",
    CAT_HIST,
    description="Commits from generic or unroutable identities (root@localhost ...) and e-mail addresses used under many different names (spoofing indicator). Git author fields are not authenticated.",
    recommendation="Enable the 'Commit author email validation' repository policy and sign commits.",
    severity=Severity.LOW,
)
def identities(snap: Snapshot, ctx) -> Outcome:
    generic: dict[str, int] = defaultdict(int)
    names_by_email: dict[str, set[str]] = defaultdict(set)
    for sha in snap.commit_order:
        c = snap.commits[sha]
        if not snap.in_window(c):
            continue
        names_by_email[c.author_email.lower()].add(c.author)
        if _GENERIC_EMAIL.search(c.author_email or ""):
            generic[f"{c.author} <{c.author_email}>"] += 1
    findings = []
    if generic:
        items = [f"{k} - {v} commits" for k, v in sorted(generic.items(), key=lambda kv: -kv[1])]
        findings.append(aggregate("CM-005", f"{len(generic)} generic/unroutable author identities", Severity.LOW, CAT_HIST, items,
                                  "Commits were authored with identities that cannot be tied to a person.",
                                  "Require corporate identities via the commit author email policy.", "authors"))
    multi = {e: n for e, n in names_by_email.items() if len(n) >= 3}
    if multi:
        items = [f"{e}: {', '.join(sorted(n)[:6])}" for e, n in multi.items()]
        findings.append(aggregate("CM-005", f"{len(multi)} e-mail addresses used under 3+ names", Severity.LOW, CAT_HIST, items,
                                  "The same e-mail appears under several display names - possible impersonation.",
                                  "Verify these identities.", "authors-multi"))
    return Outcome(findings=findings, summary="; ".join(f.title for f in findings) if findings else "No identity anomalies.")


# --- repository configuration abuse (content rules) ---------------------------------

content_rule(ContentRule(
    id="gitmodules-unsafe-url", check_id="CM-006", title="Submodule with unsafe URL",
    pattern=re.compile(r"(?im)^\s*url\s*=\s*((?:ext::|file:|http://|git://|ssh://|\.\./|/)\S*)"),
    severity=Severity.HIGH, include=("*.gitmodules",), mitre=("T1195.002",),
))
content_rule(ContentRule(
    id="gitmodules-path-traversal", check_id="CM-006", title="Submodule path traversal",
    pattern=re.compile(r"(?im)^\s*path\s*=\s*\S*\.\./"),
    severity=Severity.HIGH, include=("*.gitmodules",), mitre=("T1195.002",),
))
content_rule(ContentRule(
    id="gitattributes-custom-driver", check_id="CM-006", title="Custom filter/diff driver in .gitattributes",
    pattern=re.compile(r"(?im)^[^#\n]*\b(filter|diff|merge)=(?!lfs\b|binary\b|text\b|union\b|csharp\b|cpp\b|java\b|python\b|html\b|markdown\b|astextplain\b)[\w.-]+"),
    severity=Severity.MEDIUM, include=("*.gitattributes",), mitre=("T1059",),
))


@check(
    "CM-006",
    "Git configuration abuse",
    CAT_HIST,
    description="Submodules pointing to non-HTTPS/local/ext:: URLs or escaping the repository, and custom filter/diff drivers that execute commands on clone/checkout.",
    recommendation="Use HTTPS submodule URLs within your organization; remove custom drivers or document them.",
    severity=Severity.HIGH,
)
def git_config_abuse(snap: Snapshot, ctx) -> Outcome:
    out = outcome_from_hits(snap, "CM-006", CAT_HIST, "Review and remove the unsafe git configuration.", noun="unsafe git setting")
    for target in snap.repo_meta.get("symlinks_escaping", []):
        out.findings.append(
            Finding(
                check_id="CM-006",
                title="Symlink escaping the repository",
                severity=Severity.MEDIUM,
                category=CAT_HIST,
                description=f"Symlink {target['path']} points to {target['target']} - outside the working tree.",
                location=target["path"],
                evidence=target,
                recommendation="Remove the symlink; it can expose host files to build agents.",
                mitre=["T1083"],
            )
        )
    if out.findings and "No unsafe" in out.summary:
        out.summary = f"{plural(len(out.findings), 'unsafe git setting')} found."
    return out
