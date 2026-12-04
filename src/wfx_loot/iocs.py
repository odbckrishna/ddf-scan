"""Load, merge, validate and compile the IOC database (iocs.yaml)."""

from __future__ import annotations

import csv
import hashlib
import io
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from importlib import resources
from pathlib import Path
from typing import Any

import yaml

from wfx_loot.mask import refang
from wfx_loot.models import parse_time
from wfx_loot.names import normalize_key


class IOCError(ValueError):
    pass


def _merge(base: Any, extra: Any) -> Any:
    if isinstance(base, dict) and isinstance(extra, dict):
        out = dict(base)
        for k, v in extra.items():
            out[k] = _merge(base[k], v) if k in base else v
        return out
    if isinstance(base, list) and isinstance(extra, list):
        out = list(base)
        seen = {json.dumps(x, sort_keys=True, default=str) for x in base}
        for x in extra:
            key = json.dumps(x, sort_keys=True, default=str)
            if key not in seen:
                seen.add(key)
                out.append(x)
        return out
    return extra


def _compile(pattern: str, what: str, flags: int = 0) -> re.Pattern:
    try:
        return re.compile(pattern, flags)
    except re.error as exc:
        raise IOCError(f"invalid regular expression for {what}: {pattern!r} ({exc})") from exc


def normalize_repo(value: str) -> str | None:
    """Lookup key for a repository: Azure DevOps 'org/project/repo' (any Azure Repos URL form) or a
    GitHub 'owner/name' (github.com URLs, owner/name) - lower case."""
    return normalize_key(value)


@dataclass
class Endpoint:
    ip: str
    port: int | None
    path: str | None
    version: str | None
    defanged: str
    regex: re.Pattern


@dataclass(frozen=True)
class Keyword:
    value: str
    severity: str
    note: str
    regex: re.Pattern


@dataclass(frozen=True)
class TextHit:
    """A campaign indicator in free text: a pull-request description or comment, a commit message."""

    item: str  # the wfx-loot checklist item the indicator belongs to
    severity: str  # critical | high | medium
    label: str  # what matched; defanged, never a secret
    start: int
    end: int


def _unanchor(pattern: str) -> str:
    """'(^|/)\\.ci-[a-z0-9]{6}\\.sh$' -> '\\.ci-[a-z0-9]{6}\\.sh': a path/name pattern usable inside running text."""
    for prefix in ("(^|/)", "(?:^|/)", "^"):
        if pattern.startswith(prefix):
            pattern = pattern[len(prefix):]
            break
    return pattern[:-1] if pattern.endswith("$") and not pattern.endswith("\\$") else pattern


@dataclass
class IOCs:
    raw: dict
    version: str
    digest: str
    window_start: datetime
    affected_repos: dict[str, dict] = field(default_factory=dict)
    affected_owners: dict[str, dict] = field(default_factory=dict)
    partial_owners: dict[str, dict] = field(default_factory=dict)
    products: list[dict] = field(default_factory=list)
    payload_commits: dict[str, dict] = field(default_factory=dict)
    pr_titles: set[str] = field(default_factory=set)
    branch_res: list[re.Pattern] = field(default_factory=list)
    commit_messages: set[str] = field(default_factory=set)
    revert_messages: set[str] = field(default_factory=set)
    sandwich_window: int = 60
    quick_revert_window: int = 180
    artifact_res: list[re.Pattern] = field(default_factory=list)
    cache_prefixes: list[str] = field(default_factory=list)
    summary_markers: list[str] = field(default_factory=list)
    step_names: list[str] = field(default_factory=list)
    probe_burst: dict = field(default_factory=dict)
    search_start: datetime | None = None  # precursor wave: exact indicators count as in-campaign from here
    pr_bodies: set[str] = field(default_factory=set)
    probe_files: set[str] = field(default_factory=set)
    probe_blobs: set[str] = field(default_factory=set)
    step_name_res: list[re.Pattern] = field(default_factory=list)
    pipeline_name_res: list[re.Pattern] = field(default_factory=list)
    status_descriptions: set[str] = field(default_factory=set)
    log_markers: list[str] = field(default_factory=list)
    run_gap_min_missing: int = 1
    string_res: list[re.Pattern] = field(default_factory=list)
    generic_ports: list[int] = field(default_factory=lambda: [8080])
    tg_campaign_bot_ids: set[str] = field(default_factory=set)
    aws_session_res: list[re.Pattern] = field(default_factory=list)
    file_name_res: list[re.Pattern] = field(default_factory=list)
    sha256s: dict[str, str] = field(default_factory=dict)
    build_ids: dict[str, str] = field(default_factory=dict)
    strings: list[str] = field(default_factory=list)
    runtime_tokens: list[str] = field(default_factory=list)
    lifecycle_hooks: list[str] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    generic_port: int = 8080
    exfil_path: str = "/exfil"
    tg_chat_ids: list[str] = field(default_factory=list)
    tg_domains: list[str] = field(default_factory=list)
    tg_methods: list[str] = field(default_factory=list)
    tg_bot_token_re: re.Pattern | None = None
    tg_chat_id_re: re.Pattern | None = None
    tg_proximity: int = 600
    tg_env_names: list[str] = field(default_factory=list)
    tg_networks: list[Any] = field(default_factory=list)
    tg_allowed_bot_ids: set[str] = field(default_factory=set)
    packages: list[dict] = field(default_factory=list)
    cloud: dict = field(default_factory=dict)
    credential_classes: list[tuple[str, re.Pattern]] = field(default_factory=list)
    credential_actions: dict[str, str] = field(default_factory=dict)
    credential_tasks: dict[str, str] = field(default_factory=dict)
    credential_endpoint_types: dict[str, str] = field(default_factory=dict)
    oidc_issuers: list[str] = field(default_factory=list)
    versions: dict[str, dict] = field(default_factory=dict)
    fic_name_res: list[re.Pattern] = field(default_factory=list)
    git_notes: dict[str, str] = field(default_factory=dict)  # branch pattern / commit subject -> what it is
    keywords: list[Keyword] = field(default_factory=list)  # watch-list words (git.keywords)
    _text_rules: list | None = field(default=None, repr=False, compare=False)

    # ------------------------------------------------------------------ helpers

    def text_indicators(self, text: str, limit: int = 20) -> list[TextHit]:
        """Campaign indicators in free text - pull-request descriptions and comment threads, commit messages:
        the loot marker, payload build IDs and strings, C2 endpoints, the campaign Telegram chat and bot,
        payload and probe file names, wfx-loot-<run id> artifacts, wfx- cache keys and wfx-ci-* federated
        credentials. One hit per distinct indicator, in text order."""
        if not text:
            return []
        if self._text_rules is None:
            self._text_rules = _text_rules(self)
        hits: dict[str, TextHit] = {}
        for item, sev, rx, label in self._text_rules:
            for m in rx.finditer(text):
                lab = label(m) if callable(label) else label
                if lab not in hits:
                    hits[lab] = TextHit(item, sev, lab, m.start(), m.end())
                if len(hits) >= limit:
                    break
        return sorted(hits.values(), key=lambda h: h.start)[:limit]

    def keyword_hits(self, text: str | None) -> list[TextHit]:
        """Watch-list words (git.keywords) in a branch name, commit message, author or PR text: case-insensitive,
        anywhere in the text; one hit per word, at its first occurrence."""
        hits = []
        for kw in self.keywords if text else ():
            m = kw.regex.search(text)
            if m:
                hits.append(TextHit("keyword", kw.severity, f"watch-list word '{kw.value}'", m.start(), m.end()))
        return sorted(hits, key=lambda h: h.start)

    def commit_subject(self, subject: str) -> str | None:
        """'payload' for a campaign payload subject ('ci: refresh build cache'), 'revert' for a clean-up subject
        ('ci: restore', 'ci: cleanup' - also ordinary messages), None otherwise. Exact first line, like the campaign."""
        s = (subject or "").strip()
        if s in self.revert_messages:
            return "revert"
        return "payload" if s in self.commit_messages else None

    def affected_entry(self, full_name: str) -> dict | None:
        return self.affected_repos.get(full_name.lower())

    def owner_entry(self, full_name: str) -> dict | None:
        """Owner-wide entries: a GitHub owner ('owner') or an Azure DevOps project ('org/project')."""
        parts = full_name.lower().split("/")
        if len(parts) == 3:
            return self.affected_owners.get(f"{parts[0]}/{parts[1]}")
        return self.affected_owners.get(parts[0])

    @property
    def campaign_start(self) -> datetime:
        """Earliest date exact indicators count as campaign activity (precursor wave)."""
        return self.search_start or self.window_start

    def probe_pr_reason(self, pr: dict) -> str | None:
        """Why an Azure DevOps PR (or GitHub-shaped dict) is a campaign probe PR: exact title or body, else None."""
        title = str(pr.get("title") or "").strip()
        if title in self.pr_titles:
            return f"title '{title}'"
        body = str(pr.get("description") or pr.get("body") or "").strip()
        if body and body in self.pr_bodies:
            return f"description '{body}'"
        return None

    def pipeline_name_match(self, name: str | None) -> str | None:
        """'Dependency Audit x9k2' -> the matching pattern."""
        value = str(name or "").strip()
        return next((rx.pattern for rx in self.pipeline_name_res if value and rx.search(value)), None)

    def task_class(self, task: str) -> str | None:
        """AzureCLI@2 -> cloud-azure (credential_tasks)."""
        return self.credential_tasks.get(task.split("@", 1)[0].strip().lower())

    def branch_match(self, name: str) -> str | None:
        short = re.sub(r"^refs/(heads|remotes/[^/]+|pull)/", "", name)
        for rx in self.branch_res:
            if rx.search(short):
                return rx.pattern
        return None

    def ip_in_telegram(self, ip: str) -> bool:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr.version == net.version and addr in net for net in self.tg_networks)

    def endpoint_for_ip(self, ip: str) -> Endpoint | None:
        for ep in self.endpoints:
            if ep.ip == ip:
                return ep
        return None

    def classify_secret(self, name: str) -> list[str]:
        classes = [cls for cls, rx in self.credential_classes if cls != "generic" and rx.search(name)]
        if not classes:
            classes = ["generic"]
        return classes


def _default_text() -> str:
    return resources.files("wfx_loot").joinpath("iocs.yaml").read_text(encoding="utf-8")


def load_iocs(extra_files: list[str | Path] | None = None, base_text: str | None = None) -> IOCs:
    text = base_text if base_text is not None else _default_text()
    try:
        raw = yaml.safe_load(text) or {}
    except yaml.YAMLError as exc:
        raise IOCError(f"iocs.yaml is not valid YAML: {exc}") from exc
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    for extra in extra_files or []:
        p = Path(extra)
        try:
            etext = p.read_text(encoding="utf-8")
            data = yaml.safe_load(etext) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise IOCError(f"cannot load IOC file {p}: {exc}") from exc
        if not isinstance(data, dict):
            raise IOCError(f"IOC file {p} must contain a mapping")
        raw = _merge(raw, data)
        digest = hashlib.sha256((digest + etext).encode("utf-8")).hexdigest()
    return compile_iocs(raw, digest)


def compile_iocs(raw: dict, digest: str = "") -> IOCs:
    camp = raw.get("campaign") or {}
    window = parse_time(camp.get("window_start") or "2026-11-10T00:00:00Z")
    if window is None:
        raise IOCError("campaign.window_start is not a valid timestamp")
    ioc = IOCs(raw=raw, version=str(raw.get("version") or "unversioned"), digest=digest[:16], window_start=window)
    search = parse_time(camp.get("search_start")) if camp.get("search_start") else window
    if search is None:
        raise IOCError("campaign.search_start is not a valid timestamp")
    ioc.search_start = min(search, window)
    ioc.versions = dict(raw.get("versions") or {})

    aff = raw.get("affected") or {}
    for e in aff.get("repos") or []:
        key = normalize_repo(e.get("repo", ""))
        if key:
            ioc.affected_repos[key] = dict(e)
    for e in aff.get("owners") or []:
        if e.get("owner"):
            ioc.affected_owners[e["owner"].lower()] = dict(e)
    for e in aff.get("partial_owners") or []:
        if e.get("owner"):
            ioc.partial_owners[e["owner"].lower()] = dict(e)
    ioc.products = [dict(p) for p in aff.get("products") or []]
    for e in aff.get("payload_commits") or []:
        if e.get("sha"):
            ioc.payload_commits[str(e["sha"]).lower()] = dict(e)

    g = raw.get("git") or {}
    ioc.pr_titles = {t.strip() for t in g.get("pr_titles") or []}
    ioc.branch_res = [_compile(p, "git.branch_patterns") for p in g.get("branch_patterns") or []]
    ioc.commit_messages = {m.strip() for m in g.get("commit_messages") or []}
    ioc.revert_messages = {m.strip() for m in g.get("revert_messages") or []}
    ioc.git_notes = {str(k).strip(): str(v) for k, v in (g.get("notes") or {}).items()}
    for e in g.get("keywords") or []:
        e = e if isinstance(e, dict) else {"value": e}
        value = str(e.get("value") or "").strip()
        sev = str(e.get("severity") or "high").strip().lower()
        if not value:
            raise IOCError("git.keywords entries need a value")
        if sev not in ("critical", "high", "medium", "low", "info"):
            raise IOCError(f"git.keywords {value!r}: unknown severity {sev!r}")
        ioc.keywords.append(Keyword(value, sev, str(e.get("note") or ""), re.compile(re.escape(value), re.IGNORECASE)))
    ioc.sandwich_window = int(g.get("sandwich_window_seconds", 60))
    ioc.quick_revert_window = int(g.get("quick_revert_window_seconds", 180))
    ioc.artifact_res = [_compile(p, "git.artifact_patterns") for p in g.get("artifact_patterns") or []]
    ioc.cache_prefixes = list(g.get("cache_key_prefixes") or [])
    ioc.summary_markers = list(g.get("step_summary_markers") or [])
    ioc.step_names = list(g.get("step_names") or [])
    ioc.probe_burst = {"min_prs": 3, "min_accounts": 3, "hours": 72, **(g.get("probe_burst") or {})}
    ioc.pr_bodies = {b.strip() for b in g.get("pr_bodies") or [] if str(b).strip()}
    ioc.probe_files = {str(p).strip().lstrip("/").lower() for p in g.get("probe_files") or [] if str(p).strip()}
    for b in g.get("probe_blobs") or []:
        b = str(b).strip().lower()
        if not re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", b):
            raise IOCError(f"git.probe_blobs entry is not a git object id: {b!r}")
        ioc.probe_blobs.add(b)
    ioc.step_name_res = [_compile(p, "git.step_name_patterns") for p in g.get("step_name_patterns") or []]
    ioc.pipeline_name_res = [_compile(p, "git.pipeline_name_patterns") for p in g.get("pipeline_name_patterns") or []]
    ioc.status_descriptions = {str(d).strip().lower() for d in g.get("status_descriptions") or [] if str(d).strip()}
    ioc.log_markers = [str(m) for m in g.get("log_markers") or [] if str(m)]
    ioc.run_gap_min_missing = max(1, int(g.get("run_gap_min_missing", 1)))

    f = raw.get("files") or {}
    ioc.file_name_res = [_compile(p, "files.name_patterns") for p in f.get("name_patterns") or []]
    for e in f.get("sha256") or []:
        h = str(e.get("sha256") if isinstance(e, dict) else e).lower()
        if not re.fullmatch(r"[0-9a-f]{64}", h):
            raise IOCError(f"files.sha256 entry is not a SHA-256: {h!r}")
        ioc.sha256s[h] = (e.get("note") if isinstance(e, dict) else None) or "payload"
    ioc.build_ids = {str(k): str(v) for k, v in (f.get("build_ids") or {}).items()}
    ioc.strings = [str(s) for s in f.get("strings") or []]
    ioc.string_res = [_compile(p, "files.string_patterns") for p in f.get("string_patterns") or []]
    ioc.runtime_tokens = [str(s) for s in f.get("runtime_tokens") or []]
    ioc.lifecycle_hooks = [str(s) for s in f.get("lifecycle_hooks") or ["preinstall", "install", "postinstall"]]

    n = raw.get("network") or {}
    for e in n.get("endpoints") or []:
        ip = refang(str(e.get("value", "")))
        try:
            ipaddress.ip_address(ip)
        except ValueError as exc:
            raise IOCError(f"network.endpoints value is not an IP address: {e.get('value')!r}") from exc
        port = e.get("port")
        ip_rx = re.escape(ip)
        if e.get("port_required") and port:
            rx = _compile(rf"(?<![\d.]){ip_rx}:{int(port)}(?!\d)", "network endpoint")
        else:
            rx = _compile(rf"(?<![\d.]){ip_rx}(?![\d])", "network endpoint")
        ioc.endpoints.append(Endpoint(ip=ip, port=port, path=e.get("path"), version=e.get("version"), defanged=str(e.get("value")), regex=rx))
    gen = n.get("generic") or {}
    ports = gen.get("raw_ip_ports") or [gen.get("raw_ip_port", 8080)]
    try:
        ioc.generic_ports = sorted({int(p) for p in ports})
    except (TypeError, ValueError) as exc:
        raise IOCError(f"network.generic.raw_ip_ports must be port numbers: {ports!r}") from exc
    ioc.generic_port = ioc.generic_ports[0]
    ioc.exfil_path = str(gen.get("exfil_path", "/exfil"))

    t = raw.get("telegram") or {}
    ioc.tg_chat_ids = [str(c) for c in t.get("chat_ids") or []]
    ioc.tg_domains = [refang(str(d)).lower() for d in t.get("domains") or []]
    ioc.tg_methods = [str(m) for m in t.get("api_methods") or []]
    ioc.tg_bot_token_re = _compile(t.get("bot_token_pattern") or r"(?<![0-9])[0-9]{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])", "telegram.bot_token_pattern")
    ioc.tg_chat_id_re = _compile(t.get("chat_id_pattern") or r"-100[0-9]{10}", "telegram.chat_id_pattern")
    ioc.tg_proximity = int(t.get("chat_id_proximity_chars", 600))
    ioc.tg_env_names = [str(x) for x in t.get("env_names") or []]
    for c in t.get("cidrs") or []:
        try:
            ioc.tg_networks.append(ipaddress.ip_network(str(c), strict=False))
        except ValueError as exc:
            raise IOCError(f"telegram.cidrs entry is not a network: {c!r}") from exc
    ioc.tg_allowed_bot_ids = {str(x) for x in t.get("allowed_bot_ids") or []}
    ioc.tg_campaign_bot_ids = {str(x) for x in t.get("campaign_bot_ids") or []}
    bad = sorted(b for b in ioc.tg_campaign_bot_ids if not b.isdigit())
    if bad:
        raise IOCError(f"telegram.campaign_bot_ids must be numeric bot ids: {bad!r}")

    for p in raw.get("packages") or []:
        if not p.get("ecosystem") or not p.get("name"):
            raise IOCError("packages entries need ecosystem and name")
        sev = str(p.get("severity", "high")).lower()
        if sev not in ("critical", "high", "medium", "info"):
            raise IOCError(f"package {p['name']}: unknown severity {sev!r}")
        ioc.packages.append({**p, "severity": sev, "versions": [str(v) for v in p.get("versions") or []]})

    ioc.cloud = dict(raw.get("cloud") or {})
    ioc.aws_session_res = [_compile(p, "cloud.aws.session_name_patterns")
                           for p in (ioc.cloud.get("aws") or {}).get("session_name_patterns") or []]
    for cls, pats in (raw.get("credential_classes") or {}).items():
        ioc.credential_classes.append((cls, _compile("|".join(f"(?:{p})" for p in pats), f"credential_classes.{cls}", re.I)))
    ioc.credential_actions = {k.lower(): v for k, v in (raw.get("credential_actions") or {}).items()}
    ioc.credential_tasks = {str(k).lower(): str(v) for k, v in (raw.get("credential_tasks") or {}).items()}
    ioc.credential_endpoint_types = {str(k).lower(): str(v) for k, v in (raw.get("credential_endpoint_types") or {}).items()}
    issuers = ioc.cloud.get("oidc_issuers") or []
    if ioc.cloud.get("github_oidc_issuer"):  # older IOC files
        issuers = list(issuers) + [ioc.cloud["github_oidc_issuer"]]
    ioc.oidc_issuers = [str(i).lower().removeprefix("https://").rstrip("/") for i in issuers] or ["vstoken.dev.azure.com"]
    ioc.fic_name_res = [_compile(p, "cloud.entra.fic_name_patterns")
                        for p in (ioc.cloud.get("entra") or {}).get("fic_name_patterns") or ["^wfx-ci-"]]
    return ioc


def _text_rules(ioc: IOCs) -> list[tuple[str, str, re.Pattern, Any]]:
    """(checklist item, severity, regex, label or label(match)) for IOCs.text_indicators."""
    rules: list[tuple[str, str, re.Pattern, Any]] = []

    def add(item: str, sev: str, pattern: str, label: Any, what: str) -> None:
        rules.append((item, sev, _compile(pattern, what), label))

    for mk in ioc.summary_markers:
        add("M2.9", "critical", re.escape(mk), f"loot summary marker {mk}", "git.step_summary_markers")
    for bid, ver in ioc.build_ids.items():
        add("M3.3", "critical", rf"(?<![0-9A-Fa-f]){re.escape(bid)}(?![0-9A-Fa-f])", f"payload build ID {bid} ({ver})", "files.build_ids")
    for ep in ioc.endpoints:
        rules.append(("M4.1", "critical", ep.regex, f"C2 endpoint {ep.defanged}" + (f" ({ep.version})" if ep.version else "")))
    for cid in ioc.tg_chat_ids:
        add("M5.1", "critical", rf"(?<!\d){re.escape(cid)}(?!\d)", f"campaign Telegram chat {cid}", "telegram.chat_ids")
    if ioc.tg_campaign_bot_ids:
        bots = "|".join(map(re.escape, sorted(ioc.tg_campaign_bot_ids)))
        add("M5.3", "critical", rf"(?<!\d)({bots}):[A-Za-z0-9_-]{{20,}}", lambda m: f"campaign Telegram bot token {m.group(1)}:****",
            "telegram.campaign_bot_ids")
    for s in ioc.strings:
        add("M3.4", "high", rf"(?<![A-Za-z0-9_]){re.escape(s)}(?![A-Za-z0-9_])", f"payload string {s}", "files.strings")
    for rx in ioc.string_res:
        rules.append(("M3.4", "high", rx, lambda m: f"payload string {m.group(0)[:40]}"))
    for rx in ioc.file_name_res:
        add("M3.1", "high", rf"(?<![\w-])(?:{_unanchor(rx.pattern)})(?![\w-])", lambda m: f"payload file {m.group(0)}", "files.name_patterns")
    for p in sorted(ioc.probe_files):
        add("M2.1", "high", rf"(?i)(?<![\w.-]){re.escape(p)}(?![\w-])", f"probe PR file {p}", "git.probe_files")
    for rx in ioc.artifact_res:
        add("M2.7", "high", rf"(?<![\w.-])(?:{_unanchor(rx.pattern)})(?![\w-])", lambda m: f"loot artifact {m.group(0)}", "git.artifact_patterns")
    if ioc.cache_prefixes:
        prefixes = "|".join(map(re.escape, ioc.cache_prefixes))
        add("M2.8", "medium", rf"(?i)\b(?:cache[ _-]?key|restore[ _-]?keys?|key)\s*[:=]\s*[\"'`]?((?:{prefixes})[^\s\"'`|,;]*)",
            lambda m: f"campaign cache key {m.group(1)[:60]}", "git.cache_key_prefixes")
    for rx in ioc.fic_name_res:
        tail = "" if rx.pattern.endswith("$") else r"[\w.-]*"
        add("M7.4", "high", rf"(?<![\w.-])(?:{_unanchor(rx.pattern)}){tail}", lambda m: f"federated credential {m.group(0)[:60]}",
            "cloud.entra.fic_name_patterns")
    return rules


def load_affected_csv(path: str | Path) -> dict[str, dict]:
    """affected_repos.csv: a `repo` (or full_name/repository/url) column holding an Azure DevOps
    org/project/repo, an Azure Repos URL or a GitHub owner/name; or org+project+repo / owner+name
    columns; optional version/note columns. Headerless files use the first column."""
    text = Path(path).read_text(encoding="utf-8-sig")
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return {}
    out: dict[str, dict] = {}
    sniff = lines[0].lower()
    has_header = any(h in sniff for h in ("repo", "full_name", "owner", "url", "name", "org", "project"))
    if has_header:
        reader = csv.DictReader(io.StringIO("\n".join(lines)))
        for row in reader:
            row = {(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}
            value = row.get("repo") or row.get("full_name") or row.get("repository") or row.get("url") or ""
            if not value and (row.get("org") or row.get("organization")) and row.get("project") and (row.get("name") or row.get("repository_name")):
                value = f"{row.get('org') or row.get('organization')}/{row['project']}/{row.get('name') or row.get('repository_name')}"
            if not value and row.get("owner") and row.get("name"):
                value = f"{row['owner']}/{row['name']}"
            key = normalize_repo(value)
            if key:
                versions = [v.strip() for v in re.split(r"[;,| ]+", row.get("version", "") or row.get("versions", "")) if v.strip()]
                out[key] = {"repo": key, "versions": versions, "evidence": row.get("note") or row.get("evidence") or "listed in affected_repos.csv"}
    else:
        for row in csv.reader(io.StringIO("\n".join(lines))):
            if row:
                key = normalize_repo(row[0])
                if key:
                    out[key] = {"repo": key, "versions": [], "evidence": "listed in affected_repos.csv"}
    return out
