"""Azure DevOps API checks for one repository (Modules 1, 2, 8, 9 and hardening) - GET requests only.

Phase A (`pre_clone`) reads repository metadata, import requests, pull requests, the push log and the
pipeline definitions; phase B (`post_git`) uses what the git scan found (suspicious commits) to read
pipeline runs, statuses, artifacts, run summaries, the library (variable groups, secure files,
service connections), the job-token settings and the branch policies.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Callable

from wfx_loot.ado import PREVIEW, AzureDevOpsClient, AzureError, NotAvailable, RateLimitExhausted, enc
from wfx_loot.iocs import IOCs
from wfx_loot.mask import safe_evidence
from wfx_loot.models import Collector, Finding, iso, parse_time, sev_rank
from wfx_loot.names import AdoName, github_name, parse_ado
from wfx_loot.rules import classify, public_ipv4

ZERO = "0" * 40
_WHY = {401: "not authorised - sign in with Microsoft Entra ID", 403: "the signed-in identity lacks permission",
        404: "not found or not visible to this identity", 409: "not available", 410: "not available"}
_BUILD_AUDIT = re.compile(r"(^|/)build-audit-[a-z0-9]{6}\.ya?ml$", re.I)
_PR_REF = re.compile(r"^refs/pull/(\d+)/")
# Run number with a trailing revision counter: 20261115.3 -> ("20261115.", 3). Plain numbers are skipped.
_RUN_NUMBER = re.compile(r"^(.*\S[._-])(\d{1,6})$")
SUMMARY_TYPE = "DistributedTask.Core.Summary"

# Branch policy type ids (identical in every Azure DevOps organisation).
MIN_REVIEWERS = "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd"
REQUIRED_REVIEWERS = "fd2167ab-b0be-447a-8ec8-39368250530e"
BUILD_VALIDATION = "0609b952-1397-4640-95ec-e00a01b2c241"
STATUS_CHECK = "cbdc66da-9728-4af8-aada-9a5a32e4a226"


@dataclass
class ApiOptions:
    since: datetime
    until: datetime
    fetch_logs: bool = False
    max_prs: int = 1000
    max_pr_files: int = 150
    max_pushes: int = 5000
    max_builds: int = 5000
    max_artifact_builds: int = 200
    max_status_shas: int = 60
    max_log_runs: int = 15
    max_pr_threads: int = 200  # pull requests whose comment threads are read (probe / campaign-branch PRs first)
    work_hours: tuple[int, int] = (7, 20)
    work_days: tuple[int, ...] = (0, 1, 2, 3, 4)
    tz_offset_minutes: int = 0
    admins: set[str] = field(default_factory=set)


def _why(status: int) -> str:
    return f"Azure DevOps API {status}: {_WHY.get(status, 'not available')}"


def identity(obj: Any) -> str:
    if not isinstance(obj, dict):
        return "?"
    return str(obj.get("uniqueName") or obj.get("displayName") or obj.get("id") or "?")


def is_build_service(obj: Any) -> bool:
    """The pipeline job identity (System.AccessToken): '<Project> Build Service (<org>)' / 'Project Collection Build Service'."""
    if not isinstance(obj, dict):
        return False
    name = f"{obj.get('displayName') or ''} {obj.get('uniqueName') or ''}"
    return "build service" in name.lower() or str(obj.get("uniqueName") or "").lower().startswith("build\\")


def _is_bot(obj: Any) -> bool:
    name = f"{(obj or {}).get('displayName') or ''} {(obj or {}).get('uniqueName') or ''}".lower() if isinstance(obj, dict) else ""
    return bool(re.search(r"(^|[\s._@\[-])bot($|[\s._@\]-])", name)) or "[bot]" in name


def _short(ref: str | None) -> str:
    return re.sub(r"^refs/heads/", "", ref or "")


class RepoApiScanner:
    def __init__(self, ado: AzureDevOpsClient, name: AdoName, iocs: IOCs, col: Collector, opts: ApiOptions):
        self.ado = ado
        self.name = name
        self.iocs = iocs
        self.col = col
        self.opts = opts
        self.proj = ado.url(name.org, f"{enc(name.project)}/_apis")
        self.repo_url = f"{self.proj}/git/repositories/{enc(name.repo)}"
        self.web = name.web_url
        self.meta: dict = {}
        self.repo_id: str | None = None
        self.default_ref: str | None = None
        self.all_prs: list[dict] = []
        self.prs: list[dict] = []
        self.default_updates: list[dict] = []
        self.definitions: list[dict] = []
        self.builds: list[dict] = []
        self.suspicious_times: list[tuple[datetime, str]] = []

    # ------------------------------------------------------------------ utilities

    def _safe(self, items: list[str], fn: Callable[[], None]) -> None:
        try:
            fn()
        except RateLimitExhausted:
            raise
        except NotAvailable as exc:
            for it in items:
                self.col.skip(it, _why(exc.status))
        except AzureError as exc:
            if exc.status in _WHY:
                for it in items:
                    self.col.skip(it, _why(exc.status))
            else:
                self.col.error(str(exc)[:300])
                for it in items:
                    self.col.skip(it, f"API error {exc.status}")

    def _in_window(self, value: Any) -> bool:
        t = parse_time(value)
        return t is not None and self.opts.since <= t <= self.opts.until + timedelta(days=1)

    def _off_hours(self, t: datetime) -> bool:
        local = t + timedelta(minutes=self.opts.tz_offset_minutes)
        start, end = self.opts.work_hours
        return local.weekday() not in self.opts.work_days or not (start <= local.hour < end)

    def _pr_url(self, pr_id: Any) -> str:
        return f"{self.web}/pullrequest/{pr_id}"

    # ------------------------------------------------------------------ phase A (before cloning)

    def pre_clone(self) -> dict:
        self.meta = self.ado.get(self.repo_url, {"includeParent": "true"}) or {}
        self.repo_id = self.meta.get("id")
        if self.repo_id:
            self.repo_url = f"{self.proj}/git/repositories/{self.repo_id}"
        self.default_ref = self.meta.get("defaultBranch")
        f = self.col.facts
        f["repo_id"] = self.repo_id
        f["project_id"] = (self.meta.get("project") or {}).get("id")
        f["default_branch"] = _short(self.default_ref) or None
        f["web_url"] = self.meta.get("webUrl") or self.web
        f["disabled"] = bool(self.meta.get("isDisabled"))
        f["empty"] = not self.default_ref and not self.meta.get("size")
        self._fork()
        self._safe(["M1.1", "M1.2"], self._imports)
        self._safe(["M2.1", "M2.2", "M2.11", "M9.4"], self._pulls)
        if "M2.11" not in self.col.skipped:
            self._safe(["M2.11"], self._threads)
        self._safe(["M2.2", "M9.6"], self._pushes)
        self._safe(["M2.5", "M9.5"], self._definitions)
        probe = [p.get("pullRequestId") for p in self.prs if self._is_probe(p)]
        return {"default_branch": f["default_branch"], "pr_numbers": sorted({int(x) for x in probe if x is not None})}

    def _is_probe(self, pr: dict) -> bool:
        """Campaign probe PR: exact title or description, or a campaign source branch (wfx-docs, chore/xxxxxxxx)."""
        return bool(self.iocs.probe_pr_reason(pr) or self.iocs.branch_match(_short(pr.get("sourceRefName"))))

    def _fork(self) -> None:
        parent = self.meta.get("parentRepository") or {}
        if self.meta.get("isFork") and parent.get("name"):
            pproj = (parent.get("project") or {}).get("name") or self.name.project
            full = f"{self.name.org}/{pproj}/{parent['name']}"
            self.col.facts["fork_parent"] = full
            csv = self.col.facts.get("affected_csv") or {}
            if full.lower() in csv:
                self.col.add(Finding(
                    "M1.4", "high", f"Fork of affected repository {full}",
                    "The parent is listed in affected_repos.csv: payload commits and pipeline files may have been inherited.",
                    source="Azure DevOps repository metadata", url=parent.get("remoteUrl") or parent.get("url"),
                ))
        self.col.cover("M1.4", "Azure Repos fork parent")

    def _imports(self) -> None:
        data = self.ado.get(f"{self.repo_url}/importRequests", {"includeAbandoned": "true"}, api=PREVIEW["importrequests"], optional=True)
        ups = self.col.facts.setdefault("upstreams", [])
        n = 0
        for req in (data or {}).get("value") or []:
            url = (((req.get("parameters") or {}).get("gitSource") or {}).get("url")) or ""
            n += 1
            gh = github_name(url)
            ado = parse_ado(url)
            if gh or ado:
                ups.append({"name": gh or ado.full, "kind": "github" if gh else "azure", "url": url, "via": "import request",
                            "status": req.get("status")})
        self.col.facts["import_requests"] = n
        self.col.facts.setdefault("upstream_sources", []).append(f"{n} import request(s)")

    def _pulls(self) -> None:
        since = self.opts.since
        base = {"searchCriteria.status": "all"}
        try:
            prs = list(self.ado.skip_pages(f"{self.repo_url}/pullrequests",
                                           {**base, "searchCriteria.minTime": iso(since), "searchCriteria.queryTimeRangeType": "created"},
                                           limit=self.opts.max_prs))
        except AzureError as exc:
            if exc.status != 400:  # older servers do not know the time-range criteria
                raise
            prs = list(self.ado.skip_pages(f"{self.repo_url}/pullrequests", base, limit=self.opts.max_prs))
        self.all_prs = prs
        self.prs = [p for p in prs if self._in_window(p.get("creationDate"))]
        self.col.facts["prs_in_window"] = len(self.prs)
        for pr in self.prs:
            pid = pr.get("pullRequestId")
            title = (pr.get("title") or "").strip()
            user = identity(pr.get("createdBy"))
            src = _short(pr.get("sourceRefName"))
            fork = ((pr.get("forkSource") or {}).get("repository") or {}).get("name")
            head = (pr.get("lastMergeSourceCommit") or {}).get("commitId")
            created = parse_time(pr.get("creationDate"))
            why = self.iocs.probe_pr_reason(pr)
            if why:
                self.col.add(Finding(
                    "M2.1", "high", f"Probe PR !{pid} '{safe_evidence(title, 80)}'",
                    f"Campaign {why}; opened by {user} from {('fork ' + fork + ':') if fork else ''}{src} (status {pr.get('status')}). "
                    "The account that opened it is compromised even if no pipeline ran the payload.",
                    source="Azure DevOps pull requests", url=self._pr_url(pid), time=pr.get("creationDate"), actor=user,
                    ref=pr.get("sourceRefName"), commit=head, data={"number": pid, "status": pr.get("status")},
                ))
                if created:
                    self.suspicious_times.append((created, f"probe PR !{pid}"))
            pat = self.iocs.branch_match(src)
            if pat:
                self.col.add(Finding(
                    "M2.2", "high", f"PR !{pid} comes from campaign branch '{src}'",
                    f"Source {src} matches {pat}; opened by {user}.", source="Azure DevOps pull requests", url=self._pr_url(pid),
                    time=pr.get("creationDate"), actor=user, ref=pr.get("sourceRefName"), commit=head,
                ))
                if created:
                    self.suspicious_times.append((created, f"campaign branch PR !{pid}"))
            opts = pr.get("completionOptions") or {}
            if pr.get("status") == "completed" and opts.get("bypassPolicy"):
                closer = identity(pr.get("closedBy")) if pr.get("closedBy") else user
                self.col.add(Finding(
                    "M9.6", "medium", f"PR !{pid} completed with branch-policy bypass by {closer}",
                    f"Reason: {safe_evidence(str(opts.get('bypassReason') or 'none given'), 120)}. Policies did not gate this merge.",
                    source="Azure DevOps pull requests", url=self._pr_url(pid), time=pr.get("closedDate"), actor=closer,
                    commit=(pr.get("lastMergeCommit") or {}).get("commitId"),
                ))
        self.col.cover("M2.1", f"{len(self.prs)} PRs since {since.date()} (every status)")
        self.col.cover("M2.2", "PR source branches")

    def _threads(self) -> None:
        """M2.11: campaign indicators in PR descriptions (every PR in the window) and comment threads
        (probe / campaign-branch PRs first, then the newest, up to max_pr_threads)."""
        described = 0
        for pr in self.prs:
            text = f"{pr.get('title') or ''}\n{pr.get('description') or ''}"
            if pr.get("description"):
                described += 1
            self._text_finding(pr, text, "description", pr.get("createdBy"), pr.get("creationDate"), self._pr_url(pr.get("pullRequestId")))

        def newest(pr: dict) -> float:
            t = parse_time(pr.get("creationDate"))
            return -(t.timestamp() if t else 0.0)

        todo = sorted(self.prs, key=lambda p: (not self._is_probe(p), newest(p)))[: max(0, self.opts.max_pr_threads)]
        read = comments = 0
        for pr in todo:
            pid = pr.get("pullRequestId")
            data, status = self.ado.get_optional(f"{self.repo_url}/pullRequests/{pid}/threads")
            if data is None:
                if status == 404:
                    continue  # PR gone or no threads
                raise NotAvailable(status, "pull request threads", str(pid))
            read += 1
            for t in data.get("value") or []:
                if t.get("isDeleted"):
                    continue
                url = f"{self._pr_url(pid)}?discussionId={t.get('id')}"
                path = ((t.get("threadContext") or {}).get("filePath") or "").lstrip("/")
                for c in t.get("comments") or []:
                    if c.get("isDeleted") or not c.get("content"):
                        continue
                    comments += 1
                    self._text_finding(pr, str(c["content"]), f"comment on {path}" if path else "comment", c.get("author"),
                                       c.get("publishedDate"), url, thread=t.get("id"))
        note = f"{len(self.prs)} PR descriptions ({described} non-empty); {comments} comments in {read} PR(s)"
        if len(self.prs) > len(todo):
            note += f" (newest {len(todo)} of {len(self.prs)} PRs; probe PRs first)"
        self.col.cover("M2.11", note)

    def _text_finding(self, pr: dict, text: str, where: str, who: Any, when: Any, url: str, thread: Any = None) -> None:
        hits = self.iocs.text_indicators(text)
        if not hits:
            return
        pid = pr.get("pullRequestId")
        sev = max((h.severity for h in hits), key=sev_rank)
        labels = [h.label for h in hits]
        h = hits[0]
        self.col.add(Finding(
            "M2.11", sev, f"PR !{pid} {where}: {labels[0]}" + (f" (+{len(labels) - 1} more)" if len(labels) > 1 else ""),
            f"Campaign indicators in the {where} of PR !{pid} '{safe_evidence(pr.get('title') or '', 80)}': {'; '.join(labels[:8])}.",
            source="Azure DevOps pull request comments" if thread is not None else "Azure DevOps pull requests",
            url=url, time=when, actor=identity(who) if who else None, ref=pr.get("sourceRefName"),
            evidence=safe_evidence(text[max(0, h.start - 120): h.end], 200),  # never what follows: after a loot marker comes loot
            data={"number": pid, "thread": thread, "indicators": labels},
        ))

    def _pushes(self) -> None:
        params = {"searchCriteria.includeRefUpdates": "true", "searchCriteria.fromDate": iso(self.opts.since - timedelta(days=1))}
        pushes = list(self.ado.skip_pages(f"{self.repo_url}/pushes", params, limit=self.opts.max_pushes, page=500))
        default = self.default_ref
        n_deleted = 0
        for p in pushes:
            t = parse_time(p.get("date"))
            who = p.get("pushedBy") or {}
            for ru in p.get("refUpdates") or []:
                ref = ru.get("name") or ""
                old, new = ru.get("oldObjectId") or ZERO, ru.get("newObjectId") or ZERO
                short = _short(ref)
                created, deleted = old == ZERO, new == ZERO
                n_deleted += deleted
                pat = self.iocs.branch_match(short) if ref.startswith("refs/heads/") else None
                if pat:
                    what = "created" if created else ("deleted" if deleted else "updated")
                    self.col.add(Finding(
                        "M2.2", "high", f"Campaign branch '{short}' {what}",
                        f"{identity(who)} {what} {ref} at {p.get('date')} (push {p.get('pushId')}; the push log survives branch deletion).",
                        source="Azure DevOps push log", ref=ref, time=p.get("date"), actor=identity(who), commit=new if not deleted else old,
                    ))
                    if t:
                        self.suspicious_times.append((t, f"campaign branch {short} {what}"))
                if default and ref == default and not created and not deleted and t and self._in_window(p.get("date")):
                    self.default_updates.append({"time": t, "who": who, "old": old, "new": new, "push": p.get("pushId"), "date": p.get("date")})
        self.col.facts["pushes_in_window"] = len(pushes)
        self.col.facts["deleted_refs"] = n_deleted
        self.col.cover("M2.2", "push log (created/deleted branches)")

    def _definitions(self) -> None:
        if not self.repo_id:
            raise NotAvailable(404, "repository id unknown", self.repo_url)
        defs = list(self.ado.values(f"{self.proj}/build/definitions",
                                    {"repositoryId": self.repo_id, "repositoryType": "TfsGit", "includeAllProperties": "true"}, limit=1000))
        self.definitions = defs
        f = self.col.facts
        f["pipelines"] = [{"id": d.get("id"), "name": d.get("name"), "yaml": (d.get("process") or {}).get("yamlFilename")} for d in defs]
        f["pipeline_yaml_paths"] = sorted({str((d.get("process") or {}).get("yamlFilename") or "").lstrip("/") for d in defs} - {""})
        f["collection_scope_pipelines"] = [d.get("name") for d in defs if str(d.get("jobAuthorizationScope", "")).lower() in ("projectcollection", "1")]
        rows = []
        for d in defs:
            for vname, v in (d.get("variables") or {}).items():
                if isinstance(v, dict):
                    rows.append({"name": vname, "scope": f"pipeline {d.get('name')}", "kind": "secret" if v.get("isSecret") else "variable"})
            for trig in d.get("triggers") or []:
                forks = trig.get("forks") or {}
                if str(trig.get("triggerType", "")).lower() == "pullrequest" and forks.get("enabled") and (
                        forks.get("allowSecrets") or forks.get("allowFullAccessToken")):
                    what = " and ".join(x for x, on in (("secrets", forks.get("allowSecrets")), ("a full-access job token", forks.get("allowFullAccessToken"))) if on)
                    self.col.add(Finding(
                        "M9.5", "high", f"Pipeline '{d.get('name')}' gives {what} to pull-request builds from forks",
                        "Anyone who can open a fork PR runs code with this pipeline's secrets - the probe-PR entry point.",
                        source="Azure DevOps pipeline triggers", url=((d.get("_links") or {}).get("web") or {}).get("href"),
                    ))
        f["definition_secrets"] = rows
        self.col.cover("M9.5", f"fork PR settings of {len(defs)} pipeline(s)")

    # ------------------------------------------------------------------ phase B (after git analysis)

    def post_git(self, suspicious_commits: list[dict], git: Any = None) -> None:
        sus_shas = [c["sha"] for c in suspicious_commits][: self.opts.max_status_shas]
        for c in suspicious_commits:
            t = parse_time(c.get("time"))
            if t:
                self.suspicious_times.append((t, f"suspicious commit {c['sha'][:12]}"))
        probe = [p for p in self.prs if self._is_probe(p)]
        probe_ids = {str(p.get("pullRequestId")) for p in probe}
        probe_heads = {(p.get("lastMergeSourceCommit") or {}).get("commitId") for p in probe} - {None}
        self._safe(["M9.6"], lambda: self._default_pushes(git))
        self._safe(["M2.5"], lambda: self._builds(set(sus_shas), probe_ids, probe_heads))
        self._safe(["M2.6"], lambda: self._statuses(sus_shas + sorted(probe_heads), probe))
        self._safe(["M2.7"], lambda: self._artifacts(set(sus_shas) | probe_heads, probe_ids))
        self._safe(["M2.9"], lambda: self._summaries(set(sus_shas) | probe_heads, probe_ids))
        self._safe(["M9.4"], self._probe_bursts)
        self._safe(["M8.1", "M8.3"], self._library)
        self._safe(["M8.2"], self._token_scope)
        self._safe(["H1", "H2", "H4"], self._policies)

    # -- Module 9.6: force pushes and direct pushes to the default branch

    def _default_pushes(self, git: Any) -> None:
        if not self.default_ref:
            return
        merged = {(p.get("lastMergeCommit") or {}).get("commitId") for p in self.all_prs if p.get("status") == "completed"}
        admins = {a.lower() for a in self.opts.admins}
        branch = _short(self.default_ref)
        present = git.existing_objects([u["old"] for u in self.default_updates]) if git is not None and self.default_updates else set()
        for u in self.default_updates:
            who = u["who"]
            name = identity(who)
            force = None
            if git is not None:
                if u["old"] not in present:
                    force = "the previous tip is no longer reachable from any branch"
                elif git.is_ancestor(u["old"], u["new"]) is False:
                    force = "the new tip does not contain the previous one"
            if force:
                self.col.add(Finding(
                    "M9.6", "medium", f"Force push to {branch} by {name}",
                    f"History of the default branch was rewritten at {u['date']} ({u['old'][:12]} -> {u['new'][:12]}): {force}.",
                    source="Azure DevOps push log + git", ref=self.default_ref, time=u["date"], actor=name, commit=u["new"],
                ))
                continue
            if u["new"] in merged or any(x.check == "M9.6" and x.commit == u["new"] for x in self.col.findings):
                continue  # merged through a PR, or already reported from the git history
            kind = "Build service" if is_build_service(who) else ("Bot" if _is_bot(who) else ("Admin" if {name.lower(), str(who.get("displayName", "")).lower()} & admins else None))
            if kind and self._off_hours(u["time"]):
                self.col.add(Finding(
                    "M9.6", "medium", f"{kind} {name} pushed directly to {branch} outside working hours",
                    f"Push {u['push']} at {u['date']} ({u['old'][:12]} -> {u['new'][:12]}) did not come through a pull request.",
                    source="Azure DevOps push log", ref=self.default_ref, time=u["date"], actor=name, commit=u["new"],
                ))
        note = f"push log of {branch} ({len(self.default_updates)} update(s))"
        self.col.cover("M9.6", note + ("" if git is not None else "; force pushes need the git history"))

    # -- Module 2.5: pipeline runs, deleted runs, payload pipelines

    def _builds(self, sus_shas: set[str], probe_ids: set[str], probe_heads: set[str]) -> None:
        if not self.repo_id:
            raise NotAvailable(404, "repository id unknown", self.repo_url)
        # From the precursor wave on, so runs of precursor commits are found; uncorrelated deletions and gaps
        # before --since are not reported.
        start = min(self.opts.since, self.iocs.campaign_start)
        params = {"repositoryId": self.repo_id, "repositoryType": "TfsGit", "minTime": iso(start),
                  "maxTime": iso(self.opts.until + timedelta(days=1)), "queryOrder": "queueTimeAscending",
                  "deletedFilter": "includeDeleted", "$top": 1000}
        builds = list(self.ado.values(f"{self.proj}/build/builds", params, limit=self.opts.max_builds))
        self.builds = builds
        visible: dict[Any, int] = {}
        for b in builds:
            if not b.get("deleted"):
                did = (b.get("definition") or {}).get("id")
                visible[did] = visible.get(did, 0) + 1
        for d in self.payload_definitions():
            path = str((d.get("process") or {}).get("yamlFilename") or "").lstrip("/")
            n = visible.get(d.get("id"), 0)
            what = path if _BUILD_AUDIT.search(path) else f"'{d.get('name')}'"
            self.col.add(Finding(
                "M2.5", "critical" if n else "high", f"Payload pipeline registered: {what}",
                f"Pipeline '{d.get('name')}' ({path or 'no YAML path'}) created {d.get('createdDate')} by {identity(d.get('authoredBy'))}; "
                f"{n} run(s) still visible" + ("" if n else " - runs were deleted or never shown") + ".",
                path=path or None, source="Azure DevOps pipelines", url=((d.get("_links") or {}).get("web") or {}).get("href"),
                time=d.get("createdDate"), actor=identity(d.get("authoredBy")),
            ))
            t = parse_time(d.get("createdDate"))
            if t:
                self.suspicious_times.append((t, f"payload pipeline {what}"))
        deleted = []
        for b in builds:
            sha = b.get("sourceVersion")
            pr = str((b.get("triggerInfo") or {}).get("pr.number") or "")
            m = _PR_REF.match(b.get("sourceBranch") or "")
            pr = pr or (m.group(1) if m else "")
            name = (b.get("definition") or {}).get("name")
            who = identity(b.get("requestedFor") or b.get("requestedBy"))
            web = ((b.get("_links") or {}).get("web") or {}).get("href")
            if sha in sus_shas:
                self.col.add(Finding(
                    "M2.5", "critical", f"Pipeline '{name}' ran on suspicious commit {sha[:12]}",
                    f"Run {b.get('buildNumber')} ({b.get('reason')}, {b.get('result') or b.get('status')}) - the payload executed with this pipeline's secrets.",
                    commit=sha, source="Azure DevOps pipeline runs", url=web, time=b.get("queueTime"), actor=who,
                    data={"build_id": b.get("id"), "pipeline": name},
                ))
            elif pr in probe_ids or (sha and sha in probe_heads):
                self.col.add(Finding(
                    "M2.5", "high", f"Probe PR !{pr or '?'} triggered pipeline '{name}'",
                    f"Run {b.get('buildNumber')} ({b.get('reason')}) built the probe PR.", commit=sha,
                    source="Azure DevOps pipeline runs", url=web, time=b.get("queueTime"), actor=who,
                ))
            if b.get("deleted"):
                deleted.append(b)
        windows = sorted(self.suspicious_times, key=lambda x: x[0])
        for b in deleted:
            q = parse_time(b.get("queueTime")) or parse_time(b.get("deletedDate"))
            near = [why for t, why in windows if q and q - timedelta(minutes=10) <= t <= q + timedelta(hours=1)]
            near = near or ([f"suspicious commit {b['sourceVersion'][:12]}"] if b.get("sourceVersion") in sus_shas else [])
            if not near and q is not None and q < self.opts.since:
                continue  # precursor-period deletion with nothing to tie it to the campaign
            name = (b.get("definition") or {}).get("name")
            self.col.add(Finding(
                "M2.5", "critical" if near else "medium",
                f"Run {b.get('buildNumber')} of '{name}' deleted by {identity(b.get('deletedBy'))}",
                (f"Deleted {b.get('deletedDate')}; it was queued right after: {'; '.join(near[:4])}. Deleting the run hides the payload's execution and logs."
                 if near else f"Deleted {b.get('deletedDate')} ({b.get('deletedReason') or 'no reason given'}). No suspicious commit correlates."),
                commit=b.get("sourceVersion"), source="Azure DevOps pipeline runs (deleted)", time=b.get("deletedDate") or b.get("queueTime"),
                actor=identity(b.get("deletedBy")), data={"build_id": b.get("id"), "pipeline": name, "correlated": near[:10]},
            ))
        gaps = self._run_gaps(builds, sus_shas, windows)
        in_window = [b for b in builds if (parse_time(b.get("queueTime")) or self.opts.since) >= self.opts.since]
        self.col.facts["runs_in_window"] = sum(1 for b in in_window if not b.get("deleted"))
        self.col.facts["deleted_runs"] = sum(1 for b in in_window if b.get("deleted"))
        self.col.facts["run_number_gaps"] = gaps
        self.col.cover("M2.5", f"{len(builds)} runs of {len(self.definitions)} pipeline(s), deleted runs and run-number gaps included")

    def payload_definitions(self) -> list[dict]:
        """Pipelines registered for the payload: build-audit-xxxxxx.yml or named 'Dependency Audit xxxx'."""
        return [d for d in self.definitions
                if _BUILD_AUDIT.search(str((d.get("process") or {}).get("yamlFilename") or "")) or self.iocs.pipeline_name_match(d.get("name"))]

    def _run_gaps(self, builds: list[dict], sus_shas: set[str], windows: list[tuple[datetime, str]]) -> int:
        """Deleted-and-purged runs leave holes in a pipeline's run numbers ($(Rev:r) in 20261115.3): the Azure DevOps form of
        the 'missing run_number' check. Runs still listed as deleted fill their own number, so only purged runs show here."""
        groups: dict[tuple, list[tuple[int, dict]]] = {}
        for b in builds:
            m = _RUN_NUMBER.match(str(b.get("buildNumber") or ""))
            if m:
                groups.setdefault(((b.get("definition") or {}).get("id"), m.group(1)), []).append((int(m.group(2)), b))
        found = 0
        for (_did, prefix), runs in groups.items():
            runs.sort(key=lambda x: x[0])
            for (r1, b1), (r2, b2) in zip(runs, runs[1:]):
                missing = r2 - r1 - 1
                if missing < self.iocs.run_gap_min_missing:
                    continue
                t1, t2 = parse_time(b1.get("queueTime")), parse_time(b2.get("queueTime"))
                near = [why for t, why in windows if t1 and t2 and t1 - timedelta(minutes=10) <= t <= t2]
                near += [f"suspicious commit {s[:12]}" for s in dict.fromkeys((b1.get("sourceVersion"), b2.get("sourceVersion"))) if s in sus_shas]
                if not near and (t2 is None or t2 < self.opts.since):
                    continue
                name = (b1.get("definition") or {}).get("name")
                gone = f"{prefix}{r1 + 1}" + (f" to {prefix}{r2 - 1}" if missing > 1 else "")
                found += 1
                self.col.add(Finding(
                    "M2.5", "critical" if near else "medium", f"Run-number gap in '{name}': {gone} missing",
                    f"Runs {b1.get('buildNumber')} ({b1.get('queueTime')}) and {b2.get('buildNumber')} ({b2.get('queueTime')}) exist, but {missing} run(s) "
                    "between them are gone - deleted and purged, or removed by a retention policy. "
                    + (f"Suspicious activity in that interval: {'; '.join(near[:4])}." if near else "Nothing suspicious correlates; check the audit log."),
                    commit=b2.get("sourceVersion"), source="Azure DevOps pipeline runs (run numbers)", time=b1.get("queueTime"),
                    url=((b2.get("_links") or {}).get("web") or {}).get("href"),
                    data={"pipeline": name, "missing": missing, "between": [b1.get("buildNumber"), b2.get("buildNumber")], "correlated": near[:10]},
                ))
        return found

    def _interesting_builds(self, shas: set[str], probe_ids: set[str]) -> list[dict]:
        payload = {d.get("id") for d in self.payload_definitions()}

        def hot(b: dict) -> bool:
            pr = str((b.get("triggerInfo") or {}).get("pr.number") or "")
            return b.get("sourceVersion") in shas or pr in probe_ids or (b.get("definition") or {}).get("id") in payload
        return [b for b in self.builds if hot(b) and not b.get("deleted")]

    # -- Module 2.6 - 2.9

    def _statuses(self, shas: list[str], probe: list[dict]) -> None:
        seen = set()
        targets = [(f"{self.repo_url}/commits/{s}/statuses", s, None) for s in shas if s]
        targets += [(f"{self.repo_url}/pullRequests/{p.get('pullRequestId')}/statuses", (p.get("lastMergeSourceCommit") or {}).get("commitId"),
                     p.get("pullRequestId")) for p in probe]
        for url, sha, pr in targets:
            if url in seen:
                continue
            seen.add(url)
            data, status = self.ado.get_optional(url)
            if data is None:
                if status == 404:
                    continue
                raise NotAvailable(status, "statuses", url)
            for st in data.get("value") or []:
                ctx = st.get("context") or {}
                label = "/".join(x for x in (ctx.get("genre"), ctx.get("name")) if x) or "status"
                where = f"PR !{pr}" if pr else f"commit {str(sha)[:12]}"
                desc = str(st.get("description") or "").strip()
                if desc.lower() in self.iocs.status_descriptions:
                    self.col.add(Finding(
                        "M2.6", "critical", f"Status '{label}' with the campaign description '{safe_evidence(desc, 40)}' on {where}",
                        f"State {st.get('state')}, created {st.get('creationDate')} by {identity(st.get('createdBy'))}: the payload writes this status.",
                        commit=sha, source="Azure DevOps statuses", time=st.get("creationDate"),
                        url=st.get("targetUrl") or (self._pr_url(pr) if pr else f"{self.web}/commit/{sha}"), evidence=safe_evidence(desc),
                    ))
                elif str(st.get("state", "")).lower() == "succeeded" and is_build_service(st.get("createdBy")):
                    self.col.add(Finding(
                        "M2.6", "high", f"'succeeded' status '{label}' set by the build service on {where}",
                        f"Created {st.get('creationDate')} by {identity(st.get('createdBy'))}: a pipeline job token forged a passing check.",
                        commit=sha, source="Azure DevOps statuses", time=st.get("creationDate"),
                        url=st.get("targetUrl") or (self._pr_url(pr) if pr else f"{self.web}/commit/{sha}"),
                        evidence=safe_evidence(st.get("description") or ""),
                    ))
        self.col.cover("M2.6", f"{len(seen)} suspicious commits / probe PRs")

    def _artifacts(self, shas: set[str], probe_ids: set[str]) -> None:
        hot = self._interesting_builds(shas, probe_ids)
        rest = [b for b in reversed(self.builds) if not b.get("deleted") and b not in hot]
        todo = (hot + rest)[: self.opts.max_artifact_builds]
        for b in todo:
            data, status = self.ado.get_optional(f"{self.proj}/build/builds/{b.get('id')}/artifacts")
            if data is None:
                if status == 404:
                    continue
                raise NotAvailable(status, "artifacts", str(b.get("id")))
            for a in data.get("value") or []:
                name = a.get("name") or ""
                if any(rx.search(name) for rx in self.iocs.artifact_res):
                    self.col.add(Finding(
                        "M2.7", "critical", f"Loot artifact '{name}' on run {b.get('buildNumber')}",
                        f"Pipeline '{(b.get('definition') or {}).get('name')}', commit {str(b.get('sourceVersion') or '')[:12]}. "
                        "Holds the harvested secrets - do not download it on a workstation; delete it after evidence capture.",
                        commit=b.get("sourceVersion"), source="Azure DevOps build artifacts", time=b.get("finishTime") or b.get("queueTime"),
                        url=((b.get("_links") or {}).get("web") or {}).get("href"), data={"build_id": b.get("id"), "artifact": name},
                    ))
        skipped = max(0, len(hot) + len(rest) - len(todo))
        self.col.cover("M2.7", f"artifacts of {len(todo)} run(s)" + (f" ({skipped} older runs not read)" if skipped else ""))

    def _summaries(self, shas: set[str], probe_ids: set[str]) -> None:
        markers = self.iocs.summary_markers or ["<!--WFX-BEGIN-->"]
        runs = self._interesting_builds(shas, probe_ids)[: self.opts.max_log_runs]
        read = 0
        for b in runs:
            data, status = self.ado.get_optional(f"{self.proj}/build/builds/{b.get('id')}/attachments/{SUMMARY_TYPE}")
            if data is None and status != 404:
                raise NotAvailable(status, "run summaries", str(b.get("id")))
            for att in (data or {}).get("value") or []:
                href = (((att.get("_links") or {}).get("self") or {}).get("href")) or ""
                text = self._text(href)
                if text is None:
                    continue
                read += 1
                for mk in markers:
                    if mk in text:
                        self.col.add(Finding(
                            "M2.9", "critical", f"Run summary of run {b.get('buildNumber')} contains {mk}",
                            "The payload uploaded its loot summary with ##vso[task.uploadsummary].", commit=b.get("sourceVersion"),
                            source="Azure DevOps run summary", url=((b.get("_links") or {}).get("web") or {}).get("href"),
                            time=b.get("finishTime"),
                        ))
        note = f"{read} run summaries of {len(runs)} run(s) on suspicious commits / probe PRs / payload pipelines"
        if self.opts.fetch_logs:
            note += self._logs(runs)
        self.col.cover("M2.9", note)

    def _text(self, href: str) -> str | None:
        if not href.startswith("https://dev.azure.com/"):
            return None
        return self.ado.get_text(href)

    def _logs(self, runs: list[dict]) -> str:
        markers = self.iocs.summary_markers or ["<!--WFX-BEGIN-->"]
        cache = [re.compile(rf"(?i)\bkey\b[^\n]{{0,80}}?{re.escape(p)}") for p in self.iocs.cache_prefixes or ["wfx-"]]
        stealer = [(mk, re.compile(rf"(?<![A-Za-z0-9_]){re.escape(mk)}")) for mk in self.iocs.log_markers]
        scanned = 0
        for b in runs:
            data, _ = self.ado.get_optional(f"{self.proj}/build/builds/{b.get('id')}/logs")
            web = ((b.get("_links") or {}).get("web") or {}).get("href")
            sha = b.get("sourceVersion")
            for lg in ((data or {}).get("value") or [])[:200]:
                text = self.ado.get_text(f"{self.proj}/build/builds/{b.get('id')}/logs/{lg.get('id')}")
                if not text:
                    continue
                scanned += 1
                where = f"run {b.get('buildNumber')}, log {lg.get('id')}"
                for mk in markers:
                    if mk in text:
                        self.col.add(Finding("M2.9", "critical", f"{mk} in the log of {where}", "Loot summary written to the job output.",
                                             commit=sha, source="pipeline logs", url=web))
                for ep in self.iocs.endpoints:
                    if ep.regex.search(text):
                        self.col.add(Finding("M4.1", "critical", f"Log of {where} contacted {ep.defanged}",
                                             "The payload ran and reached its C2.", commit=sha, source="pipeline logs", url=web, version=ep.version))
                for cid in self.iocs.tg_chat_ids:
                    if cid in text:
                        self.col.add(Finding("M5.1", "critical", f"Log of {where} references chat {cid}", "Telegram exfiltration from the agent.",
                                             commit=sha, source="pipeline logs", url=web))
                if any(rx.search(text) for rx in cache):
                    self.col.add(Finding("M2.8", "critical", f"wfx- cache key used in {where}", "The run saved or restored a campaign cache entry.",
                                         commit=sha, source="pipeline logs", url=web))
                hits = [mk for mk, rx in stealer if rx.search(text)]
                if hits:
                    self.col.add(Finding(
                        "M2.5", "critical", f"Stealer output in the log of {where}: {', '.join(hits[:4])}",
                        "The payload's progress lines (memory scan, cloud token attempts, archive size, delivery) are in this job log: "
                        "it executed on the agent with this pipeline's secrets.",
                        commit=sha, source="pipeline logs", url=web, data={"markers": hits},
                    ))
                del text
        return f"; {scanned} pipeline log(s) read in memory, never stored"

    # -- Module 9.4 docs-only probe PR bursts

    def _probe_bursts(self) -> None:
        cfg = self.iocs.probe_burst
        docs_only = []
        for pr in self.prs[: self.opts.max_pr_files]:
            pid = pr.get("pullRequestId")
            its, status = self.ado.get_optional(f"{self.repo_url}/pullRequests/{pid}/iterations")
            if its is None:
                if status == 404:
                    continue
                raise NotAvailable(status, "iterations", str(pid))
            ids = [i.get("id") for i in its.get("value") or [] if i.get("id") is not None]
            if not ids:
                continue
            ch, _ = self.ado.get_optional(f"{self.repo_url}/pullRequests/{pid}/iterations/{max(ids)}/changes", {"$top": 500, "$compareTo": 0})
            names = [str((e.get("item") or {}).get("path") or "").lstrip("/") for e in (ch or {}).get("changeEntries") or []
                     if not (e.get("item") or {}).get("isFolder")]
            names = [n for n in names if n]
            if names and all(classify(n) == "doc" or n.lower().endswith((".md", ".txt", ".rst")) for n in names):
                docs_only.append({"number": pid, "user": identity(pr.get("createdBy")), "created_at": pr.get("creationDate"),
                                  "title": pr.get("title"), "description": pr.get("description"), "url": self._pr_url(pid),
                                  "repo": self.name.full})
            probe_files = sorted(n for n in names if n.lower() in self.iocs.probe_files)
            if probe_files:
                user = identity(pr.get("createdBy"))
                self.col.add(Finding(
                    "M2.1", "high", f"PR !{pid} adds the probe file {probe_files[0]}",
                    f"Opened by {user} from {_short(pr.get('sourceRefName'))} (status {pr.get('status')}): the campaign's probe PR content. "
                    "The account that opened it is compromised even if no pipeline ran the payload.",
                    source="Azure DevOps pull requests", url=self._pr_url(pid), time=pr.get("creationDate"), actor=user,
                    ref=pr.get("sourceRefName"), path=probe_files[0], data={"number": pid},
                ))
        self.col.facts["docs_only_prs"] = docs_only
        found = burst(docs_only, cfg)
        if found:
            prs, accounts = found
            campaign = any(self.iocs.probe_pr_reason(p) for p in prs)
            self.col.add(Finding(
                "M9.4", "high" if campaign else "medium", f"{len(prs)} docs-only PRs from {len(accounts)} accounts within {cfg['hours']}h",
                "Probe pattern: harmless-looking documentation PRs test whether privileged pipelines run for outsiders. PRs: "
                + ", ".join(f"!{p['number']} ({p['user']})" for p in prs[:15]),
                source="Azure DevOps pull requests", time=prs[0].get("created_at"),
                data={"prs": [p["number"] for p in prs], "accounts": sorted(accounts)},
            ))
        self.col.cover("M9.4", f"{len(docs_only)} docs-only PRs among {len(self.prs)} in the window")

    # -- Module 8: library, service connections, job token

    def _reach(self, rtype: str, rid: Any) -> str:
        """'all' (open to every pipeline) | 'repo' (one of this repository's pipelines) | 'none' | 'unknown'."""
        data, _ = self.ado.cached(f"{self.proj}/pipelines/pipelinePermissions/{rtype}/{enc(str(rid))}", api=PREVIEW["pipelinepermissions"])
        if data is None:
            return "unknown"
        if (data.get("allPipelines") or {}).get("authorized"):
            return "all"
        mine = {d.get("id") for d in self.definitions}
        if any(p.get("authorized") and p.get("id") in mine for p in data.get("pipelines") or []):
            return "repo"
        return "none"

    def _library(self) -> None:
        groups, s1 = self.ado.cached(f"{self.proj}/distributedtask/variablegroups", api=PREVIEW["variablegroups"])
        files, s2 = self.ado.cached(f"{self.proj}/distributedtask/securefiles", api=PREVIEW["securefiles"])
        eps, s3 = self.ado.cached(f"{self.proj}/serviceendpoint/endpoints", api=PREVIEW["serviceendpoint"])
        if groups is None and files is None and eps is None:
            raise NotAvailable(s1 or s2 or s3, "library", self.proj)
        rows: list[dict] = []
        reach_note = {"all": "all pipelines", "repo": "authorised for this repository's pipelines", "unknown": "authorisation not readable"}
        for g in ((groups or {}).get("value") or [])[:300]:
            reach = self._reach("variablegroup", g.get("id"))
            if reach == "none":
                continue
            kv = str(g.get("type", "")).lower() == "azurekeyvault"
            for vname, v in (g.get("variables") or {}).items():
                secret = kv or bool((v or {}).get("isSecret"))
                rows.append({"name": vname, "scope": f"variable group {g.get('name')}" + (" (Key Vault)" if kv else ""), "kind": "secret" if secret else "variable",
                             "reach": reach_note[reach]})
        for sf in ((files or {}).get("value") or [])[:300]:
            reach = self._reach("securefile", sf.get("id"))
            if reach != "none":
                rows.append({"name": sf.get("name"), "scope": "secure file", "kind": "secret", "reach": reach_note[reach]})
        conns = []
        for e in ((eps or {}).get("value") or [])[:300]:
            reach = self._reach("endpoint", e.get("id"))
            auth = e.get("authorization") or {}
            params = auth.get("parameters") or {}
            conns.append({
                "name": e.get("name"), "type": str(e.get("type") or ""), "scheme": str(auth.get("scheme") or ""), "reach": reach,
                "subject": params.get("workloadIdentityFederationSubject"), "issuer": params.get("workloadIdentityFederationIssuer"),
                "shared": bool(e.get("isShared")),
            })
            if reach != "none":
                rows.append({"name": e.get("name"), "scope": f"service connection ({e.get('type')}, {auth.get('scheme') or '?'})", "kind": "secret",
                             "type": str(e.get("type") or ""), "reach": reach_note[reach]})
        rows += self.col.facts.get("definition_secrets") or []
        self.col.facts["api_secrets"] = rows
        self.col.facts["service_connections"] = conns if eps is not None else None
        missing = [n for n, d in (("variable groups", groups), ("secure files", files), ("service connections", eps)) if d is None]
        note = f"{sum(1 for r in rows if r['kind'] == 'secret')} secrets, {sum(1 for r in rows if r['kind'] == 'variable')} variables (names only)"
        self.col.cover("M8.1", note + (f"; not readable: {', '.join(missing)}" if missing else ""))
        if eps is not None:
            self.col.cover("M8.3", f"{len(conns)} service connection(s)")

    def _token_scope(self) -> None:
        gs, status = self.ado.cached(f"{self.proj}/build/generalsettings", api=PREVIEW["generalsettings"])
        if gs is None:
            raise NotAvailable(status, "pipeline settings", self.proj)
        self.col.facts["job_token"] = {k: gs.get(k) for k in ("enforceJobAuthScope", "enforceJobAuthScopeForReleases",
                                                             "enforceReferencedRepoScopedToken", "enforceSettableVar") if k in gs}
        self.col.cover("M8.2", "project pipeline settings (job authorisation scope)")

    # -- hardening: branch policies

    def _policies(self) -> None:
        if not self.default_ref:
            return
        pols, status = self.ado.cached(f"{self.proj}/policy/configurations", {"$top": 1000})
        if pols is None:
            raise NotAvailable(status, "branch policies", self.proj)
        branch = _short(self.default_ref)
        mine = [p for p in pols.get("value") or [] if p.get("isEnabled") and not p.get("isDeleted") and self._applies(p)]

        def of(type_id: str) -> list[dict]:
            return [p for p in mine if str((p.get("type") or {}).get("id", "")).lower() == type_id]

        hard = self.col.facts.setdefault("hardening_api", {})
        pipeline_paths = self.col.facts.get("pipeline_yaml_paths") or []
        req = [p for p in of(REQUIRED_REVIEWERS) if p.get("isBlocking") and _covers_paths(p, pipeline_paths or ["azure-pipelines.yml"])]
        hard["H1"] = ("pass", f"required reviewers on pipeline files ({len(req)} policy)") if req else (
            "fail", f"no blocking required-reviewer policy on {branch} covers the pipeline YAML")
        mins = [p for p in of(MIN_REVIEWERS) if p.get("isBlocking") and int((p.get("settings") or {}).get("minimumApproverCount") or 0) >= 1]
        good = [p for p in mins if not (p.get("settings") or {}).get("creatorVoteCounts")]
        if good:
            hard["H2"] = ("pass", f"{branch}: pull request with {max(int(p['settings'].get('minimumApproverCount', 1)) for p in good)}+ approver(s) required; "
                                  "the author's vote does not count (check that nobody holds 'Bypass policies when pushing')")
        elif mins:
            hard["H2"] = ("fail", "the author's own vote satisfies the reviewer policy (creatorVoteCounts)")
        else:
            hard["H2"] = ("fail", f"no blocking minimum-reviewers policy on {branch}: direct pushes are possible")
        status_pols = [p for p in of(STATUS_CHECK) if p.get("isBlocking")]
        loose = [p for p in status_pols if not (p.get("settings") or {}).get("authorId")]
        builds = [p for p in of(BUILD_VALIDATION) if p.get("isBlocking")]
        if loose:
            names = ", ".join("/".join(x for x in ((p.get("settings") or {}).get("statusGenre"), (p.get("settings") or {}).get("statusName")) if x) for p in loose[:4])
            hard["H4"] = ("fail", f"status check(s) accept any author: {names}")
        elif status_pols or builds:
            hard["H4"] = ("pass", f"{len(builds)} build validation, {len(status_pols)} status check(s) bound to an identity")
        else:
            hard["H4"] = ("fail", f"no required build validation or status check on {branch}")

    def _applies(self, p: dict) -> bool:
        for sc in (p.get("settings") or {}).get("scope") or [{}]:
            rid = sc.get("repositoryId")
            if rid and rid != self.repo_id:
                continue
            ref = sc.get("refName")
            kind = str(sc.get("matchKind") or "exact").lower()
            if not ref or (kind == "exact" and ref == self.default_ref) or (kind == "prefix" and str(self.default_ref).startswith(ref)):
                return True
        return False


def _covers_paths(policy: dict, paths: list[str]) -> bool:
    pats = (policy.get("settings") or {}).get("filenamePatterns") or []
    if not pats:
        return True  # applies to every file
    for path in paths:
        full = "/" + path.lstrip("/")
        included = False
        for pat in pats:
            neg = pat.startswith("!")
            pat = pat[1:] if neg else pat
            hit = fnmatch.fnmatch(full, pat if pat.startswith(("/", "*")) else "*/" + pat) or fnmatch.fnmatch(full.rsplit("/", 1)[-1], pat)
            if hit:
                included = not neg
        if included:
            return True
    return False


def burst(prs: list[dict], cfg: dict) -> tuple[list[dict], set[str]] | None:
    """Largest window of `hours` holding >= min_prs PRs from >= min_accounts distinct accounts."""
    rows = sorted((p for p in prs if parse_time(p.get("created_at"))), key=lambda p: parse_time(p["created_at"]))
    best = None
    span = timedelta(hours=float(cfg.get("hours", 72)))
    for i, p in enumerate(rows):
        t0 = parse_time(p["created_at"])
        win = [q for q in rows[i:] if parse_time(q["created_at"]) - t0 <= span]
        accounts = {q.get("user") for q in win if q.get("user")}
        if len(win) >= int(cfg.get("min_prs", 3)) and len(accounts) >= int(cfg.get("min_accounts", 3)):
            if best is None or len(win) > len(best[0]):
                best = (win, accounts)
    return best


def hook_target_is_bad(url: str, iocs: IOCs) -> bool:
    host = (re.match(r"^[a-z]+://([^/:?#]+)", url or "", re.I) or [None, ""])[1].lower()
    return bool(public_ipv4(host)) or iocs.endpoint_for_ip(host) is not None or any(host == d or host.endswith("." + d) for d in iocs.tg_domains)
