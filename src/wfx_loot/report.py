"""Cross-repository analysis, exposure mapping (Module 8), checklists, hardening and the playbook."""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from wfx_loot import __version__
from wfx_loot.checklist import HARDENING, ITEMS, MODULES
from wfx_loot.adoscan import burst
from wfx_loot.iocs import IOCs
from wfx_loot.mask import scrub
from wfx_loot.models import FAIL, NA, PASS, SEVERITIES, Collector, Finding, iso, max_sev, sev_rank

_NEEDS = {
    "api": "needs the Azure DevOps API (sign in with Microsoft Entra ID; see the README for setup)",
    "git": "repository content was not scanned (not cloned / no local path)",
    "logs": "no matching log export supplied (--logs / --cloudtrail / ...)",
    "registry": "registry lookups are off (opt-in --registry-lookups)",
    "csv": "no affected_repos.csv supplied (--affected-csv)",
    "none": "not evaluated",
}
_ITEM_ORDER = {item.id: i for i, item in enumerate(ITEMS)}


@dataclass
class TargetResult:
    name: str
    url: str | None
    source: str  # "azure" | "local" | "azure+local"
    col: Collector
    scanned_git: bool = False
    scanned_api: bool = False
    resumed: bool = False
    extra: dict = field(default_factory=dict)


def _verdict(findings: list[dict] | list[Finding]) -> str:
    sevs = [f["severity"] if isinstance(f, dict) else f.severity for f in findings]
    best = max_sev(*sevs) if sevs else None
    if best in ("critical", "high", "medium"):
        return best.upper()
    return "CLEAN"


def _counts(findings: list[Finding]) -> dict[str, int]:
    out = {s: 0 for s in SEVERITIES}
    for f in findings:
        out[f.severity] = out.get(f.severity, 0) + 1
    return out


def _sort(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-sev_rank(f.severity), _ITEM_ORDER.get(f.check, 999), f.title))


# ---------------------------------------------------------------------------- cross-repo + Module 8


def _org_burst(results: list[TargetResult], env: Collector, iocs: IOCs) -> None:
    prs = [p for r in results for p in (r.col.facts.get("docs_only_prs") or [])]
    if not prs:
        return
    found = burst(prs, iocs.probe_burst)
    if not found:
        return
    win, accounts = found
    repos = sorted({p["repo"] for p in win})
    if len(repos) < 2:
        return  # already reported per repository
    campaign = any(iocs.probe_pr_reason(p) for p in win)
    env.add(Finding(
        "M9.4", "high" if campaign else "medium",
        f"{len(win)} docs-only PRs from {len(accounts)} accounts across {len(repos)} repositories",
        "Organisation-wide probe burst: " + ", ".join(f"{p['repo']} !{p['number']} ({p['user']})" for p in win[:20]),
        source="Azure DevOps pull requests (org-wide)", time=win[0].get("created_at"), data={"repos": repos, "accounts": sorted(accounts)},
    ))
    env.cover("M9.4", "org-wide docs-only PR burst")


def _versions(r: TargetResult) -> set[str]:
    out = set(r.col.facts.get("versions") or [])
    for f in r.col.findings:
        if f.version:
            out.add(f.version)
        for v in (f.data or {}).get("versions") or []:
            out.add(v)
    return out


def _flagged(r: TargetResult) -> bool:
    return any(sev_rank(f.severity) >= sev_rank("high") and not f.check.startswith("M8") for f in r.col.findings)


def project_key(name: str) -> str | None:
    """'org/project/repo' -> 'org/project' (lower); None for other names."""
    parts = name.lower().split("/")
    return "/".join(parts[:2]) if len(parts) == 3 else None


def _cloud_trusts(r: TargetResult, env_facts: dict) -> list[dict]:
    """Cloud roles (AWS IAM authorization details) whose OIDC trust accepts this repository's pipelines."""
    proj = project_key(r.name)
    out = []
    for t in env_facts.get("aws_oidc_trusts") or []:
        subs = [str(x) for x in t.get("subs") or []]
        if "vstoken" in str(t.get("issuer")):
            if not proj:
                continue
            org = proj.split("/")[0]
            mine = [x for x in subs if x.lower().startswith(f"sc://{proj}/") or fnmatch.fnmatch(f"sc://{proj}/x", x.lower())
                    or fnmatch.fnmatch(f"sc://{org}/x/x", x.lower())]
        else:  # GitHub Actions trusts matter only for repositories mirrored from GitHub
            ups = [u["name"].lower() for u in r.col.facts.get("upstreams") or [] if u.get("kind") == "github"]
            if not ups:
                continue
            mine = [x for x in subs if any(x.lower().startswith(f"repo:{u}:") or fnmatch.fnmatch(f"repo:{u}:ref:refs/heads/main", x.lower()) for u in ups)]
        if t.get("unrestricted") or mine:
            out.append({"role": t["role"], "issuer": t.get("issuer"), "subs": mine or subs[:5], "unrestricted": t.get("unrestricted")})
    return out


def _exposure(r: TargetResult, iocs: IOCs, flagged: bool, env_facts: dict) -> dict:
    col, facts = r.col, r.col.facts
    api_rows = facts.get("api_secrets")
    rows: dict[str, dict] = {}
    for row in api_rows or []:
        rows[f"{row['kind']}:{row['scope']}:{row['name']}"] = row
    if api_rows is None:  # library not readable: fall back to what the pipeline YAML names
        for g in facts.get("variable_groups_referenced") or []:
            rows[f"secret:yaml:{g}"] = {"name": g, "scope": "variable group referenced by pipeline YAML", "kind": "secret"}
        for c in facts.get("connections_referenced") or []:
            if not str(c).startswith("$"):
                rows[f"secret:conn:{c}"] = {"name": c, "scope": "service connection referenced by pipeline YAML", "kind": "secret"}
    for n in facts.get("secrets_referenced") or []:
        if n != "GITHUB_TOKEN":
            rows.setdefault(f"secret:workflows:{n}", {"name": n, "scope": "referenced by GitHub workflows", "kind": "secret"})
    secrets = [row for row in rows.values() if row["kind"] == "secret"]
    variables = [row for row in rows.values() if row["kind"] == "variable"]
    classes: dict[str, list[str]] = {}
    for row in secrets:
        etype = str(row.get("type") or "").lower()
        if etype and iocs.credential_endpoint_types.get(etype):
            classes.setdefault(iocs.credential_endpoint_types[etype], []).append(row["name"])
            continue
        for cls in iocs.classify_secret(row["name"]):
            classes.setdefault(cls, []).append(row["name"])
    for task in facts.get("tasks") or []:
        cls = iocs.task_class(task)
        if cls:
            classes.setdefault(cls, []).append(f"(via {task})")
    for uses in facts.get("uses") or []:
        action = uses.split("@", 1)[0].lower()
        for key, cls in iocs.credential_actions.items():
            if action == key or action.startswith(key + "/"):
                classes.setdefault(cls, []).append(f"(via {uses.split('@')[0]})")
    trusts = _cloud_trusts(r, env_facts)

    covered_api = api_rows is not None
    if covered_api or r.scanned_git:
        note = ("Azure DevOps library: variable groups, secure files, service connections, pipeline variables (names only)" if covered_api
                else "names referenced by the pipeline YAML only (library not readable)")
        if covered_api:
            col.cover("M8.1", note)
        col.cover("M8.4", "secret names, service connection types and pipeline tasks")
    who = "Rotate - this repository is flagged" if flagged else "Inventory"
    if secrets:
        listing = ", ".join(f"{row['name']} ({row['scope']})" for row in sorted(secrets, key=lambda x: (x["scope"], x["name"]))[:40])
        col.add(Finding("M8.1", "high" if flagged else "info", f"{len(secrets)} secrets reachable by pipelines" + (" - rotate all" if flagged else ""),
                        f"{who}: {listing}", source="exposure mapping", data={"secrets": [x["name"] for x in secrets]}))
    if flagged:
        for cls, names in sorted(classes.items()):
            col.add(Finding("M8.4", "high", f"Rotate {cls} credentials", ", ".join(sorted(set(names))[:20]),
                            source="exposure mapping", data={"class": cls, "names": sorted(set(names))}))
    elif classes:
        col.add(Finding("M8.4", "info", f"Credential classes reachable: {', '.join(sorted(classes))}", "Inventory for rotation planning.",
                        source="exposure mapping"))

    # M8.2 job token reach
    job = facts.get("job_token")
    wide = facts.get("collection_scope_pipelines") or []
    persist = facts.get("persist_credentials") or []
    if job is not None and job.get("enforceJobAuthScope") is False:
        col.add(Finding("M8.2", "medium", "Job token can reach every project of the organisation",
                        "'Limit job authorization scope to current project' is off: System.AccessToken of every pipeline reads (and may push to) "
                        "repositories in other projects.", source="Azure DevOps pipeline settings"))
    if job is not None and job.get("enforceReferencedRepoScopedToken") is False:
        col.add(Finding("M8.2", "medium", "Job token is not limited to referenced repositories",
                        "'Protect access to repositories in YAML pipelines' is off: the token reaches every repository the build service can read.",
                        source="Azure DevOps pipeline settings"))
    if wide:
        col.add(Finding("M8.2", "medium", f"{len(wide)} pipeline(s) run with a project-collection-scoped job token",
                        "Pipelines: " + ", ".join(map(str, wide[:10])) + ". Their System.AccessToken reaches the whole organisation.",
                        source="Azure DevOps pipelines"))
    for path in persist:
        col.add(Finding("M8.2", "high" if flagged else "medium", f"{path} keeps the job token in .git/config (persistCredentials: true)",
                        "Every later step - and any payload - can read System.AccessToken from the checkout and push with it.",
                        path=path, source="git tree"))
    if job is None and r.scanned_git:
        col.cover("M8.2", "pipeline YAML only (project pipeline settings not readable)")

    # M8.3 workload identity / OIDC
    conns = facts.get("service_connections")
    wif = [c for c in conns or [] if "workloadidentity" in str(c.get("scheme", "")).lower() and c.get("reach") in ("all", "repo", "unknown")]
    oidc_files = facts.get("oidc_pipelines") or []
    if wif or oidc_files or trusts:
        sev = "high" if flagged else "info"
        detail = []
        if wif:
            detail.append("Workload identity service connections usable by these pipelines: "
                          + ", ".join(f"{c['name']} ({c['type']}, {'all pipelines' if c.get('reach') == 'all' else 'this repository' if c.get('reach') == 'repo' else 'authorisation unknown'})"
                                      for c in wif[:10]) + ".")
        if oidc_files:
            detail.append(f"Pipeline files with cloud-credential tasks: {', '.join(oidc_files[:10])}.")
        if trusts:
            detail.append("Cloud roles trusting these identities: " + ", ".join(t["role"] for t in trusts[:10]) + ".")
        if flagged:
            detail.append("A payload in this repository could mint cloud tokens through them.")
        col.add(Finding("M8.3", sev, "Pipelines can mint cloud tokens (workload identity / service connections)", " ".join(detail),
                        source="exposure mapping", data={"connections": [c["name"] for c in wif], "pipelines": oidc_files, "trusts": trusts}))
    versions = _versions(r)
    if versions & {"v1", "v2"} and "v5" in versions:
        col.add(Finding("M8.5", "critical", "Re-compromised: hit by " + "/".join(sorted(versions & {"v1", "v2"})) + " and again by v5",
                        "Secrets rotated after the first hit were stolen again by v5 - rotate again AFTER removing every payload and persistence path.",
                        source="campaign version correlation", data={"versions": sorted(versions)}))
    return {
        "secrets": sorted(secrets, key=lambda x: (x["scope"], x["name"])),
        "variables": sorted(variables, key=lambda x: (x["scope"], x["name"])),
        "classes": {k: sorted(set(v)) for k, v in sorted(classes.items())},
        "job_token": job,
        "collection_scope_pipelines": wide,
        "persist_credentials": persist,
        "service_connections": conns,
        "oidc_pipelines": oidc_files,
        "cloud_trusts": trusts,
        "versions": sorted(versions),
    }


# ---------------------------------------------------------------------------- checklist & hardening


def _cell(item, findings: list[Finding], covered: list[str] | None, skipped: list[str] | None, fallback_reason: str) -> dict:
    sev = max_sev(*[f.severity for f in findings]) if findings else None
    real = [f for f in findings if f.severity != "info"]
    if real:
        status = FAIL
        note = f"{len(real)} finding(s)" + (f"; {len(findings) - len(real)} informational" if len(findings) > len(real) else "")
    elif covered is not None:
        status = PASS
        note = "; ".join(covered[:3]) or "checked"
        if findings:
            note += f" ({len(findings)} informational)"
    else:
        status = NA
        note = "; ".join(skipped or []) or fallback_reason
    return {"id": item.id, "module": item.module, "title": item.title, "status": status, "severity": sev,
            "findings": len(findings), "note": note}


def _repo_checklist(r: TargetResult, env: Collector) -> list[dict]:
    rows = []
    by_item: dict[str, list[Finding]] = {}
    for f in r.col.findings:
        by_item.setdefault(f.check, []).append(f)
    proj = project_key(r.name)
    if proj:  # organisation-level events attributed to this repository's project (service connections, audit log)
        for f in env.findings:
            if (f.data or {}).get("attributed_project") == proj:
                by_item.setdefault(f.check, []).append(f)
    for item in ITEMS:
        fs = by_item.get(item.id, [])
        if item.scope == "env":
            covered = env.covered.get(item.id)
            if covered is not None:
                covered = [f"no events attributed to this repository or its project ({'; '.join(covered[:2])})"]
            row = _cell(item, fs, covered, env.skipped.get(item.id), _NEEDS[item.needs])
        else:
            covered = r.col.covered.get(item.id)
            fallback = _NEEDS["git"] if item.needs in ("git", "none") and not r.scanned_git else _NEEDS[item.needs]
            row = _cell(item, fs, covered, r.col.skipped.get(item.id), fallback)
        rows.append(row)
    return rows


def _env_checklist(env: Collector, results: list[TargetResult]) -> list[dict]:
    rows = []
    by_item: dict[str, list[Finding]] = {}
    for f in env.findings:
        by_item.setdefault(f.check, []).append(f)
    for r in results:  # log events attributed to scanned repositories also count here
        for f in r.col.findings:
            if (f.data or {}).get("attributed_repo"):
                by_item.setdefault(f.check, []).append(f)
    for item in ITEMS:
        if item.scope != "env" and item.id not in env.covered and item.id not in by_item:
            continue
        rows.append(_cell(item, by_item.get(item.id, []), env.covered.get(item.id), env.skipped.get(item.id), _NEEDS[item.needs]))
    return rows


def _hardening(r: TargetResult, env_facts: dict) -> list[dict]:
    f = r.col.facts
    api = f.get("hardening_api") or {}
    out = []

    def add(item_id: str, status: str, note: str) -> None:
        item = next(i for i in HARDENING if i.id == item_id)
        out.append({"id": item_id, "title": item.title, "status": status, "note": note})

    git = r.scanned_git
    for hid in ("H1", "H2", "H4"):
        if hid in api:
            add(hid, *api[hid])
        else:
            add(hid, NA, "branch policies not readable (needs the Azure DevOps API with Code read)")
    job = f.get("job_token")
    persist = f.get("persist_credentials") or []
    wide = f.get("collection_scope_pipelines") or []
    problems = []
    if job is not None and job.get("enforceJobAuthScope") is False:
        problems.append("job authorization scope is the whole organisation")
    if job is not None and job.get("enforceReferencedRepoScopedToken") is False:
        problems.append("repository access is not protected")
    if wide:
        problems.append(f"{len(wide)} pipeline(s) use a collection-scoped token")
    if persist:
        problems.append("persistCredentials in " + ", ".join(persist[:3]))
    if problems:
        add("H3", FAIL, "; ".join(problems))
    elif job is not None:
        add("H3", PASS, "token limited to the project and referenced repositories" + ("; no persistCredentials" if git else ""))
    else:
        add("H3", NA, "project pipeline settings not readable (needs Build read)" + ("; no persistCredentials in the YAML" if git and not persist else ""))
    conns = f.get("service_connections")
    if conns is None:
        add("H5", NA, "service connections not readable (needs Service Connections read)")
    else:
        open_all = [c["name"] for c in conns if c.get("reach") == "all"]
        secret_cloud = [c["name"] for c in conns if str(c.get("type", "")).lower() in ("azurerm", "aws", "googlecloudserviceendpoint")
                        and "workloadidentity" not in str(c.get("scheme", "")).lower() and c.get("reach") != "none"]
        if open_all or secret_cloud:
            bits = []
            if open_all:
                bits.append("open to all pipelines: " + ", ".join(open_all[:4]))
            if secret_cloud:
                bits.append("cloud connections with stored secrets: " + ", ".join(secret_cloud[:4]))
            add("H5", FAIL, "; ".join(bits))
        else:
            add("H5", PASS, f"{len(conns)} service connection(s): none open to all pipelines; cloud connections use workload identity")
    if not git:
        add("H6", NA, _NEEDS["git"])
    elif not f.get("has_package_json"):
        add("H6", PASS, "no npm project")
    elif f.get("npm_install_with_scripts"):
        add("H6", FAIL, "installs run lifecycle scripts in " + ", ".join(f["npm_install_with_scripts"][:3]))
    else:
        add("H6", PASS, "no npm/yarn/pnpm install without --ignore-scripts")
    if not git:
        add("H7", NA, _NEEDS["git"])
    elif f.get("unpinned_templates") or f.get("unpinned_actions"):
        bits = []
        if f.get("unpinned_templates"):
            bits.append(f"{len(f['unpinned_templates'])} template reference(s) on branches: " + ", ".join(f["unpinned_templates"][:3]))
        if f.get("unpinned_actions"):
            bits.append(f"{len(f['unpinned_actions'])} third-party action(s) on tags/branches: " + ", ".join(f["unpinned_actions"][:3]))
        add("H7", FAIL, "; ".join(bits))
    else:
        add("H7", PASS, "templates pinned to tags/commits; actions pinned by SHA")
    return out


HARDENING_GUIDE = [
    {"id": "H1", "title": "Required reviewers on pipeline files",
     "how": "Project settings -> Repositories -> Policies -> default branch: 'Automatically included reviewers' with your security group, "
            "Required, path filter `/azure-pipelines*.yml;/.azure-pipelines/*;/pipelines/*;/templates/*`."},
    {"id": "H2", "title": "No direct pushes - policy bypass included",
     "how": "Default branch policy 'Require a minimum number of reviewers' (blocking, 'Allow requestors to approve their own changes' off). "
            "Remove 'Bypass policies when pushing' / 'when completing pull requests' and 'Force push' from every group but a break-glass account."},
    {"id": "H3", "title": "Least-privilege job token",
     "how": "Organisation and project settings -> Pipelines -> Settings: turn on 'Limit job authorization scope to current project' (non-release and release) "
            "and 'Protect access to repositories in YAML pipelines'. Never set `persistCredentials: true` on checkout; map System.AccessToken only into the step that needs it."},
    {"id": "H4", "title": "Required checks bound to an identity",
     "how": "Use 'Build validation' policies, or status-check policies with 'Authorized identity' set, so a status posted with any pipeline's System.AccessToken cannot satisfy them."},
    {"id": "H5", "title": "Scoped service connections",
     "how": "Disable 'Grant access permission to all pipelines' on every service connection, variable group and secure file; add approvals and checks; "
            "convert Azure Resource Manager connections to workload identity federation and scope the federated credential to sc://<org>/<project>/<connection>."},
    {"id": "H6", "title": "npm ci --ignore-scripts",
     "how": "`npm ci --ignore-scripts` (then `npm rebuild <pkg>` for the few that need it); in Npm@1 use command: custom with customCommand: 'ci --ignore-scripts'; "
            "`pnpm install --frozen-lockfile --ignore-scripts`; `yarn install --immutable --mode=skip-build`."},
    {"id": "H7", "title": "Pin templates and actions",
     "how": "Reference template repositories with `ref: refs/tags/<version>` (resources.repositories) and protect those tags; pin any GitHub action by its full commit SHA."},
]


# ---------------------------------------------------------------------------- playbook


def _playbook(results: list[TargetResult], env: Collector) -> list[dict]:
    allf = [f for r in results for f in r.col.findings] + list(env.findings)

    def pick(*checks: str, min_sev: str = "medium") -> list[Finding]:
        return [f for f in allf if f.check in checks and sev_rank(f.severity) >= sev_rank(min_sev)]

    actors: dict[str, set[str]] = {}
    for f in pick("M2.1", "M2.2", "M2.3", "M2.4", "M2.5", "M9.6", "M9.8", "M7.5", min_sev="medium"):
        if f.actor and f.actor not in ("?",):
            actors.setdefault(f.actor, set()).add(f"{f.check} {f.repo or 'environment'}")
    step1 = [f"{a}: {', '.join(sorted(v)[:4])}" for a, v in sorted(actors.items())]
    for f in pick("M5.3", min_sev="high"):
        step1.append(f"Telegram bot {f.data.get('token_masked', '')} in {f.repo}:{f.path} - revoke via @BotFather if it is yours, report it otherwise")

    step2 = []
    ordered = sorted(results, key=lambda r: (not any(f.check == "M8.5" for f in r.col.findings), r.name))
    for r in ordered:
        if not r.extra.get("flagged"):
            continue
        exp = r.extra.get("exposure") or {}
        names = [s["name"] for s in exp.get("secrets") or []]
        tag = " [RE-COMPROMISED: rotate again after cleanup]" if any(f.check == "M8.5" for f in r.col.findings) else ""
        classes = ", ".join(exp.get("classes") or {}) or "unknown"
        step2.append(f"{r.name}{tag}: {len(names)} secret(s) ({classes}) - {', '.join(names[:12]) or 'names unavailable: list them in Pipelines -> Library and Service connections'}")

    step3 = [f"{f.title} ({f.source})" for f in pick("M7.1", "M7.2", "M7.3", "M7.4", "M7.5", "M7.6", "M7.7", "M9.7", min_sev="medium")]

    step4 = []
    for f in pick("M2.1", "M2.2", min_sev="high"):
        step4.append(f"{f.repo}: {f.title} - abandon/delete it" + (f" ({f.url})" if f.url else ""))
    for f in pick("M2.4", "M9.3", min_sev="medium"):
        rev = (f.data or {}).get("revert_commit", "")
        step4.append(f"{f.repo}: verify revert {rev[:12]} restored every file of {str(f.commit)[:12]} - `git diff {str(f.commit)[:12]}^ {rev[:12]}` must be empty")
    for f in pick("M3.1", min_sev="high"):
        if "in-tree" in f.tags:
            step4.append(f"{f.repo}: delete payload file {f.path} still present on the default branch")
    for f in pick("M2.7", "M2.8", min_sev="high"):
        step4.append(f"{f.repo}: capture evidence, then delete {f.title}")

    step5 = [f"{f.repo}: {f.title}" + (f" in {f.path}" if f.path else "") for f in pick("M6.1", "M6.2", "M6.3", "M6.4", min_sev="medium")]
    step5 += [f"{f.repo}: review {f.title}" for f in pick("M6.5", min_sev="medium")]

    def step(n: int, title: str, items: list[str], guidance: list[str]) -> dict:
        return {"step": n, "title": title, "status": "action" if items else "clear", "items": items[:200], "guidance": guidance}

    return [
        step(1, "Lock accounts", step1, [
            "Disable the accounts above (Organisation settings -> Users) and any account that opened probe PRs; revoke their PATs and SSH keys "
            "(Organisation settings -> Personal access tokens policies / the Tokens admin API) and their Entra sessions.",
            "Rotate credentials of compromised service accounts and build identities before re-enabling them; review 'Bypass policies' permissions they held.",
        ]),
        step(2, "Rotate every reachable secret", step2, [
            "Rotate pipeline secret variables, variable groups (and their Key Vault secrets), secure files and service connection credentials reachable by the flagged repositories; re-compromised repositories first, and only after steps 3-4.",
            "Revoke cloud keys, registry tokens (npm/PyPI/NuGet/Packagist/Docker), SSH/GPG keys, PATs and AI API keys at the source - not just the Azure DevOps copies.",
        ]),
        step(3, "Remove cloud persistence", step3, [
            "Delete IAM access keys/users and revert trust policies created in the window; remove wfx-ci-* federated credentials and unexpected sc:// subjects; revoke Azure CLI refresh tokens (revoke sessions).",
            "Review GCP service-account keys/token grants, Vault roles and Kubernetes service-account tokens used from agent or C2 addresses.",
        ]),
        step(4, "Abandon probe PRs, delete branches, verify reverts", step4, [
            "Abandon probe PRs and delete wfx-docs / chore/xxxxxxxx / ci-check-NNNN branches and docs/wfx-audit.md (the push log keeps the evidence); delete build-audit-* and 'Dependency Audit xxxx' pipelines; check no commit was merged on a faked status.",
            "For every sandwich commit confirm the revert is exact; delete loot artifacts after capturing evidence (never download loot on a workstation); "
            "pipeline caches expire after 7 days unused - change the Cache@2 key salt to stop restoring wfx- entries.",
        ]),
        step(5, "Remove bad package versions", step5, [
            "Remove digitalelvis/neuronai-studio 3.14.3 (treat any machine that installed it as compromised; pin 3.14.2 or earlier), move off onuragtas/docker-env (now onuragtas/redock) v1.0.278/v1.0.280/v1.0.282 and vkuznet/gocurl v0.0.0-20261111095532-8d5aad0cb0da.",
            "Rebuild and re-publish any package released between a malicious commit and its 'ci: cleanup' revert; regenerate lockfiles from known-good versions and install with lifecycle scripts disabled until reviewed (treat machines that ran npm install in the window as compromised).",
        ]),
    ]


# ---------------------------------------------------------------------------- report


def build_report(results: list[TargetResult], env: Collector, iocs: IOCs, *, since: datetime, until: datetime,
                 started: datetime, finished: datetime, inputs: dict, errors: list[str]) -> dict:
    _org_burst(results, env, iocs)
    for r in results:
        r.extra["flagged"] = _flagged(r)
    for r in results:
        r.extra["exposure"] = _exposure(r, iocs, r.extra["flagged"], env.facts)
        r.extra["flagged"] = _flagged(r) or any(f.check == "M8.5" for f in r.col.findings)

    repos = []
    all_findings: list[Finding] = []
    re_comp = []
    versions_seen: set[str] = set()
    for r in sorted(results, key=lambda x: x.name.lower()):
        fs = _sort(r.col.findings)
        all_findings += fs
        vers = set(r.extra["exposure"].get("versions") or [])
        versions_seen |= vers
        if any(f.check == "M8.5" for f in fs):
            re_comp.append(r.name)
        repos.append({
            "repo": r.name, "url": r.url, "source": r.source, "verdict": _verdict(fs), "flagged": r.extra["flagged"],
            "counts": _counts(fs), "versions": sorted(vers), "re_compromised": r.name in re_comp, "resumed": r.resumed,
            "checklist": _repo_checklist(r, env), "hardening": _hardening(r, env.facts), "exposure": r.extra["exposure"],
            "findings": [f.to_dict() for f in fs], "errors": r.col.errors,
            "facts": {k: r.col.facts.get(k) for k in ("default_branch", "default_ref", "commits", "refs", "prs_in_window", "pushes_in_window", "runs_in_window",
                                                     "deleted_runs", "disabled", "fork_parent", "upstreams", "pipeline_yaml_paths", "dependency_files")
                      if r.col.facts.get(k) is not None},
        })
    env_f = _sort(env.findings)
    all_findings += env_f
    counts = _counts(all_findings)
    camp = iocs.raw.get("campaign") or {}
    report = {
        "schema": "wfx-loot/report-1",
        "tool": {"name": "wfx-loot", "version": __version__, "read_only": True,
                 "guarantees": ["GET requests only", "never contacts Telegram or IOC hosts", "never uses discovered secrets", "secrets masked in every output"]},
        "campaign": {"id": camp.get("id"), "title": camp.get("title"), "window_start": iso(iocs.window_start),
                     "references": camp.get("references") or [], "ioc_version": iocs.version, "ioc_digest": iocs.digest},
        "scan": {"started": iso(started), "finished": iso(finished), "since": iso(since), "until": iso(until), "inputs": inputs},
        "summary": {
            "verdict": _verdict(all_findings), "counts": counts, "repos_scanned": len(results),
            "repos_flagged": sum(1 for r in repos if r["flagged"]), "re_compromised": re_comp, "versions": sorted(versions_seen),
            "environment_verdict": _verdict(env_f),
        },
        "modules": {str(k): v for k, v in MODULES.items()},
        "checklist_items": [{"id": i.id, "module": i.module, "title": i.title, "description": i.description, "scope": i.scope} for i in ITEMS],
        "repos": repos,
        "environment": {"verdict": _verdict(env_f), "counts": _counts(env_f), "checklist": _env_checklist(env, results),
                        "findings": [f.to_dict() for f in env_f], "sources": inputs.get("logs") or [], "errors": env.errors},
        "playbook": _playbook(results, env),
        "hardening_guide": HARDENING_GUIDE,
        "errors": errors,
    }
    return scrub(report)
