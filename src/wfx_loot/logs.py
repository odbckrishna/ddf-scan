"""Exported-log analysis: CloudTrail / IAM, Entra, GCP, Vault, Kubernetes, Azure DevOps audit log, egress.

Cloud logs are attributed to Azure DevOps projects through workload identity federation subjects
(sc://<org>/<project>/<service connection>, issuer vstoken.dev.azure.com) and, for GitHub Actions
identities that still reach your clouds, to GitHub repositories (repo:<owner>/<name>).

Files are read locally (plain, .gz, JSON array, {"Records": [...]}, {"value": [...]}, JSON lines or CSV);
nothing is fetched. The file type is detected from its records unless given as KIND:PATH.
"""

from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote

from wfx_loot.iocs import IOCs
from wfx_loot.mask import mask_secret, safe_evidence
from wfx_loot.models import Collector, Finding, iso, parse_time

KINDS = (
    "cloudtrail", "iam-credential-report", "iam-auth-details", "entra-audit", "entra-signin", "entra-fic",
    "gcp-audit", "vault-audit", "k8s-audit", "ado-audit", "egress",
)
KIND_ITEMS = {
    "cloudtrail": ["M7.1", "M7.2", "M7.3"],
    "iam-credential-report": ["M7.1"],
    "iam-auth-details": ["M7.2"],
    "entra-audit": ["M7.4"],
    "entra-fic": ["M7.4"],
    "entra-signin": ["M7.5"],
    "gcp-audit": ["M7.6"],
    "vault-audit": ["M7.7"],
    "k8s-audit": ["M7.7"],
    "ado-audit": ["M9.8", "M9.7"],
    "egress": ["M4.3", "M5.7"],
}
_REPO_SUB = re.compile(r"repo:([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)(?=:|$|[\"'\s,])")
# Azure DevOps workload identity federation subject: sc://<org>/<project>/<service connection>
# (project and connection names may contain spaces).
_SC_SUB = re.compile(r"sc://([A-Za-z0-9][A-Za-z0-9._-]{0,49})/([^/\"',\r\n]+)/([^/\"',\r\n]+)")
_IPV4 = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_TS = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?")
# arn:aws:sts::123:assumed-role/<role>/<session>
_ARN_SESSION = re.compile(r":assumed-role/([^/\s\"]+)/([^/\s\"]+)")


@dataclass(frozen=True)
class Subject:
    """Who minted an OIDC token: an Azure DevOps service connection or a GitHub repository."""
    kind: str  # "azure" | "github"
    key: str  # "org/project" (lower) | "owner/name" (lower)
    label: str  # display: "org/project (connection)" | "owner/name"
    connection: str | None = None


def parse_subject(text: str | None) -> Subject | None:
    if not text:
        return None
    m = _SC_SUB.search(text)
    if m:
        org, project, conn = (unquote(x).strip() for x in m.groups())
        return Subject("azure", f"{org}/{project}".lower(), f"{org}/{project} (service connection {conn})", conn)
    m = _REPO_SUB.search(text)
    if m:
        return Subject("github", m.group(1).lower(), m.group(1))
    return None


def _issuer_label(issuer: str) -> str:
    return "Azure DevOps" if "vstoken" in issuer else ("GitHub Actions" if "githubusercontent" in issuer else issuer)


@dataclass
class LogContext:
    iocs: IOCs
    since: datetime
    until: datetime
    env: Collector
    repo_cols: dict[str, Collector] = field(default_factory=dict)  # lower org/project/repo -> collector
    flagged: set[str] = field(default_factory=set)  # lower org/project/repo with HIGH+ findings
    orgs: set[str] = field(default_factory=set)  # lower Azure DevOps organisations in scope
    runner_nets: list[Any] = field(default_factory=list)  # agent address space (--agent-cidr)
    asn_db: list[tuple[Any, str]] = field(default_factory=list)
    current_org: str | None = None  # organisation of the audit log being read

    @property
    def flagged_projects(self) -> set[str]:
        return {"/".join(k.split("/")[:2]) for k in self.flagged if k.count("/") == 2}

    @property
    def projects(self) -> set[str]:
        return {"/".join(k.split("/")[:2]) for k in self.repo_cols if k.count("/") == 2}

    def in_window(self, t: datetime | None) -> bool:
        return t is not None and self.since <= t

    def ip_class(self, ip: str | None) -> str | None:
        """'ioc' | 'telegram' | 'runner' | None"""
        if not ip:
            return None
        ip = ip.split("%")[0].strip("[]")
        if self.iocs.endpoint_for_ip(ip):
            return "ioc"
        if self.iocs.ip_in_telegram(ip):
            return "telegram"
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if any(addr.version == n.version and addr in n for n in self.runner_nets):
            return "runner"
        return None

    def asn(self, ip: str) -> str | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, asn in self.asn_db:
            if addr.version == net.version and addr in net:
                return asn
        return None

    def oidc_severity(self, sub: Subject | None, ip: str | None) -> tuple[str, str]:
        if self.ip_class(ip) == "ioc":
            return "critical", "from a campaign C2 address"
        if sub is None:
            return "info", "subject not recorded"
        if sub.kind == "azure":
            org = sub.key.split("/")[0]
            if sub.key in self.flagged_projects:
                return "high", "a repository of this project is flagged by this scan"
            if self.orgs and org not in self.orgs:
                return "high", "service connection of an organisation outside this scan (trust too broad?)"
            return "info", "inventory - project in scope and not flagged"
        if sub.key in self.flagged or self.iocs.affected_entry(sub.key) or self.iocs.owner_entry(sub.key):
            return "high", "GitHub repository on the affected list"
        return "medium", "GitHub Actions identity - confirm this repository is yours"

    def add(self, f: Finding, repo: str | None = None, project: str | None = None) -> None:
        """Attach to a scanned repository when one matches, else to the environment (with the
        project recorded so repository checklists of that project show it)."""
        if repo:
            f.data.setdefault("attributed_repo", repo)
            col = self.repo_cols.get(repo.lower())
            if col is not None:
                f.repo = col.target
                col.add(f)
                return
        if project:
            f.data.setdefault("attributed_project", project.lower())
        f.repo = None
        self.env.add(f)

    def add_sub(self, f: Finding, sub: Subject | None) -> None:
        if sub is None:
            self.add(f)
        elif sub.kind == "azure":
            self.add(f, project=sub.key)
        else:
            self.add(f, repo=sub.key)


# ---------------------------------------------------------------------------- reading


def _open_text(path: Path) -> str:
    raw = path.read_bytes()
    if raw[:2] == b"\x1f\x8b":
        raw = gzip.decompress(raw)
    return raw.decode("utf-8-sig", "replace")


def iter_records(text: str) -> Iterator[dict]:
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            doc = json.loads(stripped)
        except ValueError:
            doc = None
        if doc is not None:
            if isinstance(doc, list):
                yield from (r for r in doc if isinstance(r, dict))
                return
            if isinstance(doc, dict):
                for key in ("Records", "value", "records", "entries", "logs", "items", "events"):
                    if isinstance(doc.get(key), list):
                        yield from (r for r in doc[key] if isinstance(r, dict))
                        return
                yield doc
                return
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("{"):
                try:
                    rec = json.loads(line)
                except ValueError:
                    continue
                if isinstance(rec, dict):
                    yield rec


def detect_kind(text: str) -> str:
    head = text.lstrip()[:4096]
    first_line = head.splitlines()[0].lower() if head else ""
    if first_line.startswith("user,arn,user_creation_time"):
        return "iam-credential-report"
    if head.startswith("{") or head.startswith("["):
        if '"RoleDetailList"' in head or '"UserDetailList"' in head:
            return "iam-auth-details"
        for rec in iter_records(text):
            keys = set(rec)
            if {"eventName", "eventSource"} <= keys:
                return "cloudtrail"
            if "activityDisplayName" in keys:
                return "entra-audit"
            if "appId" in keys and ("userPrincipalName" in keys or "ipAddress" in keys):
                return "entra-signin"
            if {"issuer", "subject"} <= keys and ("audiences" in keys or "name" in keys):
                return "entra-fic"
            if "protoPayload" in keys:
                return "gcp-audit"
            if isinstance(rec.get("request"), dict) and "path" in rec["request"] and rec.get("type") in ("request", "response"):
                return "vault-audit"
            if "objectRef" in keys or ("verb" in keys and "auditID" in keys):
                return "k8s-audit"
            low = {k.lower() for k in keys}
            if "actionid" in low and ({"timestamp", "actorupn", "actordisplayname", "ipaddress"} & low):
                return "ado-audit"
            break
    if "actionid" in first_line.replace('"', "").replace(" ", "").split(","):
        return "ado-audit"
    return "egress"


def _csv_rows(text: str) -> Iterator[dict]:
    yield from csv.DictReader(io.StringIO(text))


def scan_log(path: Path, ctx: LogContext, kind: str | None = None) -> str:
    text = _open_text(path)
    kind = kind or detect_kind(text)
    handler = _HANDLERS[kind]
    handler(text, path.name, ctx)
    for item in KIND_ITEMS[kind]:
        ctx.env.cover(item, f"{kind}: {path.name}")
    return kind


def scan_records(records: list[dict], name: str, ctx: LogContext, kind: str) -> None:
    """Records already in memory (e.g. an organisation audit log read through the API)."""
    _HANDLERS[kind](json.dumps(records), name, ctx)
    for item in KIND_ITEMS[kind]:
        ctx.env.cover(item, f"{kind}: {name}")


# ---------------------------------------------------------------------------- AWS


def _policy(doc: Any) -> dict | None:
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        s = doc
        if "%7B" in s or "%22" in s:
            s = unquote(s)
        try:
            v = json.loads(s)
            return v if isinstance(v, dict) else None
        except ValueError:
            return None
    return None


def _wildcard_principal(policy: dict | None) -> bool:
    if not policy:
        return False
    stmts = policy.get("Statement")
    stmts = stmts if isinstance(stmts, list) else [stmts]
    for st in stmts:
        if not isinstance(st, dict) or st.get("Effect", "Allow") != "Allow":
            continue
        pr = st.get("Principal")
        if pr == "*":
            return True
        if isinstance(pr, dict):
            aws = pr.get("AWS")
            vals = aws if isinstance(aws, list) else [aws]
            if "*" in vals:
                return True
    return False


def _oidc_trusts(policy: dict | None, issuers: list[str]) -> list[tuple[str, list[str]]] | None:
    """None if the policy trusts none of the pipeline OIDC issuers; else (issuer, allowed sub patterns)
    per statement ([] = no sub condition: unrestricted)."""
    if not policy:
        return None
    out = []
    stmts = policy.get("Statement")
    stmts = stmts if isinstance(stmts, list) else [stmts]
    for st in stmts:
        if not isinstance(st, dict):
            continue
        fed = (st.get("Principal") or {}).get("Federated") if isinstance(st.get("Principal"), dict) else None
        feds = fed if isinstance(fed, list) else [fed]
        issuer = next((i for i in issuers for f in feds if isinstance(f, str) and i in f.lower()), None)
        if issuer is None:
            continue
        subs: list[str] = []
        for cond in (st.get("Condition") or {}).values():
            if isinstance(cond, dict):
                for k, v in cond.items():
                    if k.endswith(":sub"):
                        subs += v if isinstance(v, list) else [v]
        out.append((issuer, [str(x) for x in subs]))
    return out or None


def _ct_actor(rec: dict, issuers: list[str]) -> tuple[str, bool]:
    ui = rec.get("userIdentity") or {}
    arn = ui.get("arn") or ui.get("principalId") or ui.get("userName") or ui.get("type") or "?"
    fed = str((((ui.get("sessionContext") or {}).get("webIdFederationData") or {}).get("federatedProvider") or "")) + str(ui.get("identityProvider") or "")
    return str(arn), any(i in fed.lower() for i in issuers)


def _cloudtrail(text: str, name: str, ctx: LogContext) -> None:
    issuers = ctx.iocs.oidc_issuers
    persist = set((ctx.iocs.cloud.get("aws") or {}).get("persistence_events") or [])
    oidc: dict[tuple, dict] = {}
    sessions: dict[tuple, dict] = {}
    for rec in iter_records(text):
        ev = rec.get("eventName")
        t = parse_time(rec.get("eventTime"))
        if not ev or not ctx.in_window(t):
            continue
        ip = rec.get("sourceIPAddress")
        actor, from_ci = _ct_actor(rec, issuers)
        rp = rec.get("requestParameters") or {}
        resp = rec.get("responseElements") or {}
        failed = rec.get("errorCode")
        ipc = ctx.ip_class(ip)
        # Sessions the payload opens with stolen credentials are named wfx-<pid>: the AssumeRole* call that opens one,
        # and every later call made by assumed-role/<role>/wfx-<pid>.
        arn = _ARN_SESSION.search(str((rec.get("userIdentity") or {}).get("arn") or ""))
        opened = str(rp.get("roleSessionName") or "") if ev.startswith("AssumeRole") else ""
        sess = opened or (arn.group(2) if arn else "")
        wfx_session = bool(sess) and any(rx.search(sess) for rx in ctx.iocs.aws_session_res)
        if wfx_session:
            role = str(rp.get("roleArn") or "").rsplit("/", 1)[-1] if opened else arn.group(1)
            s = sessions.setdefault((sess, role), {"first": t, "events": set(), "ips": set()})
            s["first"] = min(s["first"], t)
            s["events"].add(ev)
            if ip:
                s["ips"].add(ip)
            from_ci = True  # severity: treat like a pipeline-token session
        if ev == "AssumeRoleWithWebIdentity":
            blob = json.dumps(rec).lower()
            issuer = next((i for i in issuers if i in blob), None)
            if issuer is None:
                continue
            sub = (parse_subject(str(resp.get("subjectFromWebIdentityToken") or "")) or parse_subject(json.dumps(rec.get("userIdentity") or {}))
                   or parse_subject(json.dumps(rec)))
            role = rp.get("roleArn") or "?"
            key = (sub, issuer, role, ip if ipc == "ioc" else None)
            a = oidc.setdefault(key, {"count": 0, "first": t, "last": t, "ip": ip, "failed": 0})
            a["count"] += 1
            a["failed"] += 1 if failed else 0
            a["first"], a["last"] = min(a["first"], t), max(a["last"], t)
            continue
        if ev not in persist:
            continue
        policy = _policy(rp.get("policyDocument") or rp.get("assumeRolePolicyDocument"))
        wildcard = _wildcard_principal(policy)
        if ev == "CreateAccessKey":
            user = rp.get("userName") or ((resp.get("accessKey") or {}).get("userName")) or "(caller)"
            key_id = (resp.get("accessKey") or {}).get("accessKeyId")
            sev = "critical" if (from_ci or ipc in ("ioc", "telegram")) else "high"
            ctx.add(Finding(
                "M7.1", sev, f"CreateAccessKey for IAM user {user}" + (" (failed)" if failed else ""),
                f"By {actor} from {ip}" + (" - a pipeline OIDC session" if from_ci else "") + (f"; key {mask_secret(key_id)}" if key_id else "")
                + ". Long-lived keys outlive the stolen CI credentials.",
                source=f"CloudTrail {name}", time=iso(t), actor=actor, data={"ip": ip, "event": ev},
            ))
        elif ev in ("UpdateAssumeRolePolicy", "CreateRole") and (wildcard or ev == "UpdateAssumeRolePolicy"):
            sev = "critical" if wildcard else "high"
            ctx.add(Finding(
                "M7.2", sev, f"{ev} on role {rp.get('roleName')}" + (" with Principal AWS '*'" if wildcard else ""),
                f"By {actor} from {ip}." + (" Any AWS account can now assume this role." if wildcard else " Review the new trust policy."),
                source=f"CloudTrail {name}", time=iso(t), actor=actor, evidence=safe_evidence(json.dumps(policy)[:400]) if policy else None,
            ))
        else:
            sev = "high" if (from_ci or ipc == "ioc") else "medium"
            item = "M7.2" if "Role" in ev or "OpenIDConnect" in ev else "M7.1"
            ctx.add(Finding(
                item, sev, f"{ev} {rp.get('userName') or rp.get('roleName') or rp.get('url') or ''}".strip(),
                f"IAM persistence-type change by {actor} from {ip}" + (" (pipeline OIDC session)" if from_ci else "") + ".",
                source=f"CloudTrail {name}", time=iso(t), actor=actor,
            ))
    for (sess, role), s in sessions.items():
        ctx.add(Finding(
            "M7.3", "critical", f"AWS role session '{safe_evidence(sess, 40)}' on role {role or '?'} - campaign session naming",
            f"Events {', '.join(sorted(s['events'])[:8])} from {', '.join(sorted(s['ips'])[:4]) or 'unknown IPs'}, first {iso(s['first'])}. "
            "The wfx payload names the AWS sessions it opens with stolen pipeline credentials wfx-<pid>.",
            source=f"CloudTrail {name}", time=iso(s["first"]), data={"session": sess, "role": role, "events": sorted(s["events"])},
        ))
    for (sub, issuer, role, _), a in oidc.items():
        sev, why = ctx.oidc_severity(sub, a["ip"])
        ctx.add_sub(Finding(
            "M7.3", sev, f"{_issuer_label(issuer)} OIDC {'from ' + sub.label if sub else '(unknown subject)'} assumed {role.split('/')[-1]}",
            f"{a['count']} AssumeRoleWithWebIdentity call(s) {iso(a['first'])} - {iso(a['last'])}" + (f", {a['failed']} failed" if a["failed"] else "") + f"; {why}.",
            source=f"CloudTrail {name}", time=iso(a["first"]), data={"role": role, "count": a["count"], "issuer": issuer},
        ), sub)


def _credential_report(text: str, name: str, ctx: LogContext) -> None:
    for row in _csv_rows(text):
        user = row.get("user")
        created = parse_time(row.get("user_creation_time"))
        if ctx.in_window(created) and user != "<root_account>":
            ctx.add(Finding("M7.1", "medium", f"IAM user {user} created {iso(created)}", "Confirm it was created by your team.",
                            source=f"IAM credential report {name}", time=iso(created)))
        for n in ("1", "2"):
            if str(row.get(f"access_key_{n}_active", "")).lower() != "true":
                continue
            rot = parse_time(row.get(f"access_key_{n}_last_rotated"))
            if ctx.in_window(rot):
                ctx.add(Finding(
                    "M7.1", "medium", f"Active access key {n} of {user} created {iso(rot)}",
                    "Created on/after the window start: confirm it is your own rotation and not attacker persistence.",
                    source=f"IAM credential report {name}", time=iso(rot),
                ))


def _auth_details(text: str, name: str, ctx: LogContext) -> None:
    doc = json.loads(text)
    trusts = ctx.env.facts.setdefault("aws_oidc_trusts", [])
    for role in doc.get("RoleDetailList") or []:
        policy = _policy(role.get("AssumeRolePolicyDocument"))
        created = parse_time(role.get("CreateDate"))
        rname = role.get("RoleName") or role.get("Arn")
        if _wildcard_principal(policy):
            ctx.add(Finding(
                "M7.2", "critical" if ctx.in_window(created) else "high", f"Role {rname} trusts Principal AWS '*'",
                f"Created {iso(created)}. Any AWS principal can attempt to assume it - a classic persistence backdoor.",
                source=f"IAM authorization details {name}", time=iso(created),
            ))
        stmts = _oidc_trusts(policy, ctx.iocs.oidc_issuers)
        if stmts is None:
            continue
        for issuer in sorted({i for i, _ in stmts}):
            subs = sorted({x for i, st in stmts if i == issuer for x in st})
            unrestricted = any(not st for i, st in stmts if i == issuer)
            trusts.append({"role": rname, "issuer": issuer, "subs": subs, "unrestricted": unrestricted})
            label = _issuer_label(issuer)
            if unrestricted:
                ctx.add(Finding(
                    "M7.2", "high", f"Role {rname} trusts {label} OIDC without a 'sub' condition",
                    ("Every service connection of the organisation can mint a token this role accepts." if "vstoken" in issuer
                     else "Any repository on GitHub can mint a token this role accepts."),
                    source=f"IAM authorization details {name}",
                ))
            for pattern in subs:
                sub = parse_subject(pattern)
                if sub is None or "*" in sub.key:
                    continue
                hot = sub.key in ctx.flagged_projects if sub.kind == "azure" else (sub.key in ctx.flagged or bool(ctx.iocs.affected_entry(sub.key)))
                if hot:
                    ctx.add_sub(Finding(
                        "M7.3", "high", f"Role {rname} trusts flagged {'project' if sub.kind == 'azure' else 'repository'} {sub.label}",
                        f"Trust condition {pattern}: a payload in that pipeline could assume the role. Review CloudTrail for its sessions.",
                        source=f"IAM authorization details {name}",
                    ), sub)


# ---------------------------------------------------------------------------- Entra


def _fic_names(blob: str) -> list[str]:
    return re.findall(r'(?i)\\?"name\\?"\s*:\s*\\?"([^"\\]+)', blob)


def _entra_audit(text: str, name: str, ctx: LogContext) -> None:
    pats = [re.compile(p) for p in (ctx.iocs.cloud.get("entra") or {}).get("fic_name_patterns") or ["^wfx-ci-"]]
    for rec in iter_records(text):
        t = parse_time(rec.get("activityDateTime"))
        if not ctx.in_window(t):
            continue
        blob = json.dumps(rec)
        if "ederated" not in blob:
            continue
        who = ((rec.get("initiatedBy") or {}).get("user") or {}).get("userPrincipalName") or ((rec.get("initiatedBy") or {}).get("app") or {}).get("displayName")
        app = ", ".join(str(r.get("displayName")) for r in rec.get("targetResources") or [] if r.get("displayName"))
        names = [n for n in _fic_names(blob) if n]
        bad = [n for n in names if any(p.search(n) for p in pats)]
        sub = parse_subject(blob.replace('\\"', '"'))
        issuer = next((i for i in ctx.iocs.oidc_issuers if i in blob.lower()), None)
        if bad:
            ctx.add_sub(Finding(
                "M7.4", "critical", f"Federated credential {bad[0]} added to {app or 'an application'}",
                f"'{rec.get('activityDisplayName')}' by {who}. A wfx-ci-* federated credential lets a pipeline sign in as this app indefinitely.",
                source=f"Entra audit {name}", time=iso(t), actor=who,
            ), sub)
        elif issuer:
            sev, why = ctx.oidc_severity(sub, None)
            ctx.add_sub(Finding(
                "M7.4", "medium" if sev == "info" else sev, f"{_issuer_label(issuer)} federated credential changed on {app or 'an application'}",
                f"'{rec.get('activityDisplayName')}' by {who}" + (f", subject {sub.label}" if sub else "") + f" - confirm it is expected ({why}).",
                source=f"Entra audit {name}", time=iso(t), actor=who,
            ), sub)


def _entra_fic(text: str, name: str, ctx: LogContext) -> None:
    pats = [re.compile(p) for p in (ctx.iocs.cloud.get("entra") or {}).get("fic_name_patterns") or ["^wfx-ci-"]]
    for rec in iter_records(text):
        fname = str(rec.get("name") or "")
        subject = str(rec.get("subject") or "")
        sub = parse_subject(subject)
        issuer = str(rec.get("issuer") or "").lower()
        if any(p.search(fname) for p in pats):
            ctx.add_sub(Finding("M7.4", "critical", f"Federated credential {fname} exists",
                                f"Issuer {rec.get('issuer')}, subject {subject}. Remove it and review the app's sign-ins.",
                                source=f"Entra federated credentials {name}"), sub)
        elif sub and any(i in issuer for i in ctx.iocs.oidc_issuers):
            sev, why = ctx.oidc_severity(sub, None)
            if sev != "info":
                ctx.add_sub(Finding("M7.4", sev, f"Federated credential {fname} trusts {sub.label}", f"Subject {subject}; {why}.",
                                    source=f"Entra federated credentials {name}"), sub)


def _entra_signin(text: str, name: str, ctx: LogContext) -> None:
    cli = (ctx.iocs.cloud.get("entra") or {}).get("azure_cli_app_id", "04b07795-8ddb-461a-bbee-02f9e1bf7b46")
    rows = [r for r in iter_records(text) if str(r.get("appId", "")).lower() == cli]
    baseline: dict[str, set[str]] = defaultdict(set)
    for r in rows:
        t = parse_time(r.get("createdDateTime"))
        if t is not None and t < ctx.since:
            baseline[str(r.get("userPrincipalName"))].add(str(r.get("ipAddress")))
    agg: dict[tuple, dict] = {}
    for r in rows:
        t = parse_time(r.get("createdDateTime"))
        if not ctx.in_window(t) or r.get("isInteractive") is True:
            continue
        user, ip = str(r.get("userPrincipalName")), str(r.get("ipAddress"))
        cls = ctx.ip_class(ip)
        new = ip not in baseline.get(user, set())
        if not (cls or new):
            continue
        a = agg.setdefault((user, ip), {"n": 0, "first": t, "cls": cls, "new": new, "loc": r.get("location")})
        a["n"] += 1
        a["first"] = min(a["first"], t)
    for (user, ip), a in agg.items():
        sev = "critical" if a["cls"] == "ioc" else "high"
        why = {"ioc": "a campaign C2 address", "telegram": "a Telegram range", "runner": "a CI runner range"}.get(a["cls"], "an IP never seen for this user before the window")
        ctx.add(Finding(
            "M7.5", sev, f"Azure CLI refresh token for {user} used from {safe_evidence(ip)}",
            f"{a['n']} non-interactive Azure CLI sign-in(s) from {why}" + ("" if baseline.get(user) else " (no pre-window baseline in this export)")
            + ". Stolen ~/.azure token caches are replayed this way; revoke the user's sessions.",
            source=f"Entra sign-ins {name}", time=iso(a["first"]), actor=user,
        ))


# ---------------------------------------------------------------------------- GCP, Vault, Kubernetes


def _gcp(text: str, name: str, ctx: LogContext) -> None:
    methods = (ctx.iocs.cloud.get("gcp") or {}).get("token_methods") or ["GenerateAccessToken"]
    agg: dict[tuple, dict] = {}
    for rec in iter_records(text):
        pp = rec.get("protoPayload") or {}
        method = str(pp.get("methodName") or "")
        if not any(method.endswith(m) for m in methods):
            continue
        t = parse_time(rec.get("timestamp") or rec.get("receiveTimestamp"))
        if not ctx.in_window(t):
            continue
        ai = pp.get("authenticationInfo") or {}
        principal = str(ai.get("principalSubject") or ai.get("principalEmail") or "")
        blob = json.dumps(pp)
        if "workloadIdentityPools" not in blob and not any(i in blob.lower() for i in ctx.iocs.oidc_issuers):
            continue
        sub = parse_subject(principal) or parse_subject(blob)
        ip = (pp.get("requestMetadata") or {}).get("callerIp")
        sa = pp.get("resourceName") or (rec.get("resource") or {}).get("labels", {}).get("email_id") or "?"
        a = agg.setdefault((sub, sa, method.split(".")[-1]), {"n": 0, "first": t, "ip": ip})
        a["n"] += 1
        a["first"] = min(a["first"], t)
        if ctx.ip_class(ip) == "ioc":
            a["ip"] = ip
    for (sub, sa, method), a in agg.items():
        sev, why = ctx.oidc_severity(sub, a["ip"])
        who = ("Azure DevOps" if sub.kind == "azure" else "GitHub Actions") + f" OIDC from {sub.label}" if sub else "Pipeline OIDC"
        ctx.add_sub(Finding(
            "M7.6", sev, f"{who} called {method} for {str(sa).split('/')[-1]}",
            f"{a['n']} call(s) since {iso(a['first'])}; {why}.", source=f"GCP audit {name}", time=iso(a["first"]),
        ), sub)


def _vault(text: str, name: str, ctx: LogContext) -> None:
    pats = [re.compile(p) for p in (ctx.iocs.cloud.get("vault") or {}).get("login_paths") or [r"^auth/[^/]+/login"]]
    agg: dict[tuple, dict] = {}
    for rec in iter_records(text):
        if rec.get("type") != "response":
            continue
        req = rec.get("request") or {}
        path = str(req.get("path") or "")
        if not any(p.search(path) for p in pats):
            continue
        t = parse_time(rec.get("time"))
        if not ctx.in_window(t):
            continue
        ip = req.get("remote_address")
        cls = ctx.ip_class(ip)
        meta = ((rec.get("auth") or {}).get("metadata") or {})
        sub = parse_subject(str(meta.get("sub") or "")) or (parse_subject("repo:" + str(meta["repository"])) if meta.get("repository") else None)
        flagged = bool(sub and ctx.oidc_severity(sub, None)[0] == "high")
        if not (cls or flagged):
            continue
        a = agg.setdefault((path, ip, sub), {"n": 0, "first": t, "cls": cls, "role": meta.get("role"), "flagged": flagged})
        a["n"] += 1
        a["first"] = min(a["first"], t)
    for (path, ip, sub), a in agg.items():
        sev = "critical" if a["cls"] == "ioc" else ("high" if a["flagged"] else "medium")
        ctx.add_sub(Finding(
            "M7.7", sev, f"Vault login {path} from {safe_evidence(str(ip))}" + (f" ({sub.label})" if sub else ""),
            f"{a['n']} login(s) since {iso(a['first'])} from {a['cls'] or 'a flagged pipeline identity'}; role {a['role'] or '?'}.",
            source=f"Vault audit {name}", time=iso(a["first"]),
        ), sub)


def _k8s(text: str, name: str, ctx: LogContext) -> None:
    resources = set((ctx.iocs.cloud.get("kubernetes") or {}).get("token_resources") or ["tokenreviews"])
    agg: dict[tuple, dict] = {}
    for rec in iter_records(text):
        if rec.get("verb") != "create":
            continue
        ref = rec.get("objectRef") or {}
        res = ref.get("resource", "") + ("/" + ref["subresource"] if ref.get("subresource") else "")
        if res not in resources:
            continue
        t = parse_time(rec.get("requestReceivedTimestamp") or rec.get("stageTimestamp"))
        if not ctx.in_window(t):
            continue
        ips = rec.get("sourceIPs") or []
        hit = [(ip, ctx.ip_class(ip)) for ip in ips if ctx.ip_class(ip)]
        if not hit:
            continue
        ip, cls = hit[0]
        user = (rec.get("user") or {}).get("username")
        a = agg.setdefault((res, ip, user), {"n": 0, "first": t, "cls": cls})
        a["n"] += 1
        a["first"] = min(a["first"], t)
    for (res, ip, user), a in agg.items():
        ctx.add(Finding(
            "M7.7", "critical" if a["cls"] == "ioc" else "medium", f"Kubernetes {res} create from {safe_evidence(ip)} by {user}",
            f"{a['n']} call(s) since {iso(a['first'])} from {a['cls']} address space: a stolen kubeconfig/service-account token in use?",
            source=f"Kubernetes audit {name}", time=iso(a["first"]), actor=user,
        ))


# ---------------------------------------------------------------------------- Azure DevOps audit log

# actionId patterns (Azure DevOps auditing events; matched case-insensitively).
_RUN_DELETED = re.compile(r"(?i)^(?:pipelines|build|release)\.\w*(?:run|build|release)\w*delete")
_PIPELINE_DELETED = re.compile(r"(?i)^(?:pipelines|release)\.\w*pipelinedeleted$")
_ACCESS_PATH = re.compile(
    r"(?i)^(?:token\.(?:pat|ssh)createevent|extension\.(?:installed|enabled)|library\.serviceconnection(?:created|createdformultipleprojects|shared\w*)|"
    r"library\.agentpool\w*created|pipelines\.resourceauthorizedforallpipelines|serviceendpoint\.\w*created|\w*hooks?\.\w*(?:created|subscriptioncreated)|"
    r"auditlog\.stream(?:created|deleted|disabled)|git\.repositoryforked)$")
_BYPASS = re.compile(r"(?i)^(?:git\.refupdatepoliciesbypassed|policy\.policyconfig(?:removed|modified)|git\.repositorydefaultbranchchanged)$")


def _ci(rec: dict) -> dict:
    """Case-insensitive view: the REST API uses camelCase, UI exports PascalCase."""
    return {str(k).lower(): v for k, v in rec.items()}


def _data(value: Any) -> dict:
    if isinstance(value, dict):
        return {str(k).lower(): v for k, v in value.items()}
    if isinstance(value, str) and value.strip().startswith("{"):
        try:
            v = json.loads(value)
            return {str(k).lower(): x for k, x in v.items()} if isinstance(v, dict) else {}
        except ValueError:
            return {}
    return {}


def _ado_audit(text: str, name: str, ctx: LogContext) -> None:
    head = text.lstrip()[:1]
    rows = [_ci(r) for r in (iter_records(text) if head in "{[" else _csv_rows(text))]
    org = (ctx.current_org or (next(iter(ctx.orgs)) if len(ctx.orgs) == 1 else None) or "").lower()
    token_rows = []
    for r in rows:
        t = parse_time(r.get("timestamp"))
        action = str(r.get("actionid") or "")
        actor = str(r.get("actorupn") or r.get("actordisplayname") or r.get("actoruserid") or "?")
        project = str(r.get("projectname") or "") or None
        data = _data(r.get("data"))
        repo_name = data.get("reponame") or data.get("repositoryname") or data.get("repository")
        details = safe_evidence(str(r.get("details") or ""), 200)
        ip = str(r.get("ipaddress") or "") or None
        proj_key = f"{org}/{project}" if org and project else None
        repo_key = f"{org}/{project}/{repo_name}" if org and project and isinstance(repo_name, str) and repo_name else None
        where = f" in {project}" + (f"/{repo_name}" if repo_key else "") if project else ""
        ipc = ctx.ip_class(ip)
        if ctx.in_window(t) and action:
            src = f"Azure DevOps audit log {name}"
            if _RUN_DELETED.search(action):
                ctx.add(Finding("M2.5", "high", f"{actor} deleted a pipeline run{where}",
                                f"Audit event {action} at {iso(t)}: {details or 'run deletion hides payload execution and logs.'}",
                                source=src, time=iso(t), actor=actor, data={"ip": ip}), repo=repo_key, project=proj_key)
            elif _PIPELINE_DELETED.search(action):
                ctx.add(Finding("M2.5", "medium", f"{actor} deleted a pipeline{where}", f"Audit event {action} at {iso(t)}: {details}",
                                source=src, time=iso(t), actor=actor), repo=repo_key, project=proj_key)
            elif _ACCESS_PATH.search(action):
                sev = "critical" if ipc == "ioc" else ("high" if ipc in ("telegram", "runner") else "medium")
                ctx.add(Finding("M9.7", sev, f"{action} by {actor}{where}",
                                (details + " " if details else "") + "New access path created inside the window - confirm it is expected."
                                + (f" Made from {ipc} address {safe_evidence(ip)}." if ipc else ""),
                                source=src, time=iso(t), actor=actor, data={"ip": ip}), repo=repo_key, project=proj_key)
            elif _BYPASS.search(action):
                ctx.add(Finding("M9.6", "medium", f"{action} by {actor}{where}",
                                (details + " " if details else "") + "Branch policies were bypassed or weakened.",
                                source=src, time=iso(t), actor=actor), repo=repo_key, project=proj_key)
        mech = str(r.get("authenticationmechanism") or "")
        kind = "PAT" if re.search(r"(?i)\bpat\b|personalaccesstoken", mech) else ("SSH key" if re.search(r"(?i)\bssh\b", mech) else None)
        if kind and ip and t:
            token_rows.append((t, actor, ip, kind))
    baseline: dict[str, set[str]] = defaultdict(set)
    base_asn: dict[str, set[str]] = defaultdict(set)
    for t, actor, ip, _ in token_rows:
        if t < ctx.since:
            baseline[actor].add(ip)
            a = ctx.asn(ip)
            if a:
                base_asn[actor].add(a)
    agg: dict[tuple, dict] = {}
    for t, actor, ip, kind in token_rows:
        if not ctx.in_window(t) or ip in baseline.get(actor, set()):
            continue
        a = agg.setdefault((actor, ip, kind), {"n": 0, "first": t})
        a["n"] += 1
        a["first"] = min(a["first"], t)
    for (actor, ip, kind), a in agg.items():
        cls = ctx.ip_class(ip)
        asn = ctx.asn(ip)
        new_asn = asn is not None and asn not in base_asn.get(actor, set())
        if cls == "ioc":
            sev = "critical"
        elif cls in ("runner", "telegram") or new_asn or not ctx.asn_db:
            sev = "medium"
        else:
            sev = "info"
        ctx.add(Finding(
            "M9.8", sev, f"{kind} of {actor} used from new IP {safe_evidence(ip)}" + (f" ({asn})" if asn else ""),
            f"{a['n']} audited event(s) since {iso(a['first'])}; " + ("no pre-window baseline for this actor; " if not baseline.get(actor) else "")
            + ("new ASN; " if new_asn else "") + ("an agent address - a stolen token replayed from a pipeline? " if cls == "runner" else "")
            + "Revoke the token if this location is not yours.",
            source=f"Azure DevOps audit log {name}", time=iso(a["first"]), actor=actor,
        ))


# ---------------------------------------------------------------------------- egress


def _egress(text: str, name: str, ctx: LogContext) -> None:
    iocs = ctx.iocs
    ports = iocs.generic_ports or [iocs.generic_port]
    # The separator before the port already rules out a longer number (18080); 1.2.3.4:8080 must match.
    port_rx = re.compile(r"[:\s,=\"'](" + "|".join(str(p) for p in ports) + r")(?!\d)")
    agg: dict[tuple, dict] = {}

    def bump(key: tuple, sev: str, title: str, detail: str, line: str, t: datetime | None) -> None:
        a = agg.setdefault(key, {"n": 0, "sev": sev, "title": title, "detail": detail, "line": line, "first": t})
        a["n"] += 1
        if t and (a["first"] is None or t < a["first"]):
            a["first"] = t

    tg_hosts = [d for d in iocs.tg_domains if "." in d]
    for line in text.splitlines():
        if not line.strip():
            continue
        m = _TS.search(line)
        t = parse_time(m.group(0)) if m else None
        low = line.lower()
        for ep in iocs.endpoints:
            if ep.regex.search(line):
                bump(("c2", ep.ip), "critical", f"Agent egress to campaign C2 {ep.defanged}" + (f" ({ep.version})" if ep.version else ""),
                     "A host in these logs connected to a wfx exfiltration endpoint: the payload ran there.", line, t)
        if iocs.exfil_path in low and re.search(r"\bpost\b", low):
            bump(("exfil",), "critical", f"POST to {iocs.exfil_path}", "Upload matching the campaign's exfiltration request.", line, t)
        ips = _IPV4.findall(line)
        pm = port_rx.search(line)
        if pm:
            port = pm.group(1)
            for ip in ips:
                if iocs.endpoint_for_ip(ip):
                    continue
                try:
                    pub = ipaddress.ip_address(ip).is_global
                except ValueError:
                    pub = False
                if pub and (f"{ip}:{port}" in line or re.search(rf"\b{port}\b", line)):
                    bump(("raw8080", ip), "medium", f"Egress to raw IP {safe_evidence(ip)} on port {port}",
                         f"Generic wfx exfil shape (raw IP, port {'/'.join(map(str, ports))}). Verify the destination.", line, t)
                    break
        for cid in iocs.tg_chat_ids:
            if cid in line:
                bump(("tgchat", cid), "critical", f"Campaign Telegram chat {cid} in egress", "Traffic addressed to the campaign's chat.", line, t)
        tg_host = next((h for h in tg_hosts if h in low), None)
        tg_ip = next((ip for ip in ips if iocs.ip_in_telegram(ip)), None)
        if tg_host or tg_ip:
            send = re.search(r"/send(document|message|photo)", low)
            bump(("tg", tg_host or tg_ip, bool(send)), "critical" if send and "senddocument" in low else "high",
                 f"Egress to Telegram ({safe_evidence(tg_host or tg_ip)})" + (f" - {send.group(0)}" if send else ""),
                 "Build agents have no business talking to Telegram; the campaign ships loot to Telegram bots.", line, t)
    for key, a in agg.items():
        item = "M5.1" if key[0] == "tgchat" else ("M5.7" if key[0] == "tg" else "M4.3")
        ctx.add(Finding(
            item, a["sev"], a["title"], f"{a['detail']} {a['n']} matching line(s).", source=f"egress log {name}",
            time=iso(a["first"]), evidence=safe_evidence(a["line"]),
        ))


_HANDLERS = {
    "cloudtrail": _cloudtrail,
    "iam-credential-report": _credential_report,
    "iam-auth-details": _auth_details,
    "entra-audit": _entra_audit,
    "entra-fic": _entra_fic,
    "entra-signin": _entra_signin,
    "gcp-audit": _gcp,
    "vault-audit": _vault,
    "k8s-audit": _k8s,
    "ado-audit": _ado_audit,
    "egress": _egress,
}


def load_asn_db(path: str | Path) -> list[tuple[Any, str]]:
    out = []
    for row in csv.reader(io.StringIO(Path(path).read_text(encoding="utf-8"))):
        if not row or row[0].startswith("#"):
            continue
        try:
            net = ipaddress.ip_network(row[0].strip(), strict=False)
        except ValueError:
            continue
        out.append((net, row[1].strip() if len(row) > 1 else "?"))
    return out
