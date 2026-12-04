"""Content rules (Modules 3, 4, 5 and the text heuristics of Module 9) and workflow analysis.

`ContentScanner.scan(path, data)` is pure: bytes in, hits out. It is shared by the git history
scanner, the working-tree scanner, the job-log scanner and DDF-Paw's WFX Loot threat pack.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import posixpath
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

from wfx_loot.iocs import IOCs, _unanchor
from wfx_loot.mask import mask_secret, safe_evidence
from wfx_loot.models import sev_rank

# ---------------------------------------------------------------------------- path classes

_WORKFLOW = re.compile(r"(^|/)\.github/workflows/[^/]+\.ya?ml$", re.I)
_ACTION = re.compile(r"(^|/)action\.ya?ml$", re.I)
# Azure Pipelines YAML by convention (the API adds every pipeline's real yamlFilename on top).
_ADO_PIPELINE = re.compile(
    r"(^|/)(azure-pipelines[^/]*\.ya?ml|\.azure-pipelines/.+\.ya?ml|\.azuredevops/.+\.ya?ml|\.?pipelines/.+\.ya?ml|"
    r"[^/]+\.pipeline\.ya?ml|build-audit-[a-z0-9]{6}\.ya?ml)$",
    re.I,
)
_CI = re.compile(
    r"(^|/)(\.gitlab-ci\.ya?ml|Jenkinsfile|bitbucket-pipelines\.ya?ml|\.travis\.ya?ml|"
    r"\.drone\.ya?ml|\.circleci/config\.ya?ml|\.buildkite/[^/]+\.ya?ml|cloudbuild\.ya?ml|\.woodpecker\.ya?ml)$",
    re.I,
)


def is_pipeline_yaml(path: str) -> bool:
    return bool(_ADO_PIPELINE.search(path.replace("\\", "/")))


_SCRIPT_EXT = {".sh", ".bash", ".zsh", ".ksh", ".ps1", ".psm1", ".bat", ".cmd"}
_SCRIPT_NAMES = {"makefile", "gnumakefile", "dockerfile", "containerfile", "justfile", "taskfile.yml", "rakefile"}
_TOOLING_DIRS = (".github/", "scripts/", "script/", "bin/", "ci/", ".ci/", "tools/", "build/", ".husky/", "hack/")
_TOOLING_EXT = {".js", ".mjs", ".cjs", ".ts", ".py", ".rb", ".pl", ".php"}
_LOCKFILES = {
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "go.sum",
    "cargo.lock", "poetry.lock", "gemfile.lock", "pipfile.lock", "uv.lock", ".package-lock.json", "installed.json",
}
_MANIFESTS = {"package.json", "composer.json"}
_DOC_EXT = {".md", ".markdown", ".rst", ".txt", ".adoc", ".asciidoc", ".rtf", ".org"}
_CODE_EXT = {
    ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".py", ".go", ".php", ".rb", ".java", ".kt", ".cs", ".rs",
    ".c", ".cc", ".cpp", ".h", ".swift", ".scala", ".pl", ".lua", ".vue", ".svelte", ".dart", ".groovy",
    ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".conf", ".env", ".properties", ".xml", ".tf", ".hcl",
}


def classify(path: str) -> str:
    p = path.replace("\\", "/")
    low = p.lower()
    name = posixpath.basename(low)
    ext = posixpath.splitext(name)[1]
    if _WORKFLOW.search(p) or (_ACTION.search(p) and (low.count("/") == 0 or ".github/" in low)):
        return "workflow"
    if _ADO_PIPELINE.search(p) or _CI.search(p):
        return "ci"
    if name in _LOCKFILES:
        return "lockfile"
    if name in _MANIFESTS:
        return "manifest"
    if ext in _SCRIPT_EXT or name in _SCRIPT_NAMES or name.startswith("dockerfile") or name.endswith(".dockerfile"):
        return "script"
    if (low.startswith(_TOOLING_DIRS) or any(f"/{d}" in low for d in _TOOLING_DIRS)) and ext in _TOOLING_EXT:
        return "script"
    if ext in _DOC_EXT or low.startswith("docs/") or "/docs/" in low or name in {"license", "changelog", "readme", "authors", "notice"}:
        return "doc"
    if ext in _CODE_EXT:
        return "code"
    return "other"


def _group(cls: str) -> str:
    if cls in ("workflow", "ci", "script", "manifest"):
        return "exec"
    if cls in ("code", "doc", "lockfile"):
        return cls
    return "other"


def is_risky_path(path: str) -> bool:
    """Paths whose every historical version is scanned (payload carriers)."""
    cls = classify(path)
    if cls in ("workflow", "ci", "script", "manifest", "lockfile"):
        return True
    low = path.lower()
    return low.endswith((".yml", ".yaml")) or posixpath.basename(low).startswith(".ci-")


@dataclass
class Hit:
    check: str
    severity: str
    title: str
    detail: str = ""
    line: int | None = None
    evidence: str = ""
    version: str | None = None
    tags: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _line_text(text: str, pos: int) -> str:
    start = text.rfind("\n", 0, pos) + 1
    end = text.find("\n", pos)
    return text[start: end if end != -1 else len(text)]


_PRIVATE_V4 = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "0.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10")]


def public_ipv4(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return addr.version == 4 and not any(addr in n for n in _PRIVATE_V4)


# Severity per path group: exec (workflow/ci/script/manifest), code, doc, lockfile, other.
_STRONG = {"exec": "high", "code": "high", "doc": "medium", "other": "high", "lockfile": None}
_EXEC_ONLY_HIGH = {"exec": "high", "code": None, "doc": None, "other": None, "lockfile": None}

_RAW_IP_PORT = r"(?:https?://)?((?:\d{1,3}\.){3}\d{1,3}):{port}(?!\d)"
# A name:/displayName: line of a workflow or pipeline YAML (value without quotes or a trailing comment).
_NAME_LINE = re.compile(r"(?im)^[ \t]*-?[ \t]*(?:name|displayName)[ \t]*:[ \t]*[\"']?([^\"'\r\n#]+?)[\"']?[ \t]*(?:#[^\r\n]*)?$")
_UPLOAD_HINT = re.compile(r"(?i)(-X\s*POST|--data-binary|--data\b|-d\s|--upload-file|-T\s|-F\s|--form|\.tar\.gz|\.tgz|gzip|Content-Encoding)")
_NET_HINT = re.compile(r"(?i)\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|nc|ncat|fetch\(|axios|requests\.post|http\.request|https?://)")
_PROC_MEM = re.compile(r"/proc/[^/\s\"'`]+/(?:mem|maps)\b")
_ARCHIVE = [
    re.compile(r"\b(?:env|printenv|set|export\s+-p)\s*\|\s*(?:gzip|base64|xz|bzip2|zstd|openssl|gpg)\b"),
    re.compile(r"/proc/(?:self|\d+|\$\$|\$\{?\w+\}?)/environ"),
    re.compile(r"(?i)JSON\.stringify\(\s*process\.env\s*\)"),
    re.compile(r"(?i)\[System\.Environment\]::GetEnvironmentVariables|Get-ChildItem\s+env:\s*\|"),
    re.compile(
        r"\btar\s+(?:-{0,2}[A-Za-z]*z[A-Za-z]*\s+|-{0,2}[A-Za-z]*c[A-Za-z]*\s+)+[^\n]*?"
        r"(?:\$HOME|\$\{HOME\}|~/\.aws|~/\.kube|~/\.config/gcloud|~/\.ssh|~/\.docker|~/\.azure|/root/|\.aws/credentials|"
        r"\.kube/config|\.config/gcloud|~(?:/)?(?=\s|$))"
    ),
]
_PULL_HEAD = re.compile(r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/|pull_request\.head\.repo|github\.event\.number")
_SHA_PIN = re.compile(r"@[0-9a-f]{40}$")


class ContentScanner:
    def __init__(self, iocs: IOCs, max_bytes: int = 2_000_000):
        self.iocs = iocs
        self.max_bytes = max_bytes
        self.name_res = iocs.file_name_res
        self._ci_ref = re.compile(r"(?<![\w.-])\.ci-[a-z0-9]{6}\.sh\b")
        self._build = [
            (bid, ver, re.compile(rf"(?<![0-9A-Fa-f]){re.escape(bid)}(?![0-9A-Fa-f])"))
            for bid, ver in iocs.build_ids.items()
        ]
        self._strings = [(s, re.compile(rf"(?<![A-Za-z0-9_]){re.escape(s)}(?![A-Za-z0-9_])")) for s in iocs.strings]
        self._tojson = re.compile(r"(?i)\b(?:toJSON|convertToJson)\(\s*(secrets|vars|variables)\s*\)")
        self._runtime = re.compile(r"(?<![\w.])(" + "|".join(map(re.escape, iocs.runtime_tokens or ["ACTIONS_RUNTIME_TOKEN"])) + r")(?![\w])")
        self._spn = re.compile(r"(?im)^\s*addSpnToEnvironment\s*:\s*['\"]?true\b")
        self._expose = re.compile(r"(?i)(echo|printf|>>|base64|setOutput|exportVariable|GITHUB_OUTPUT|GITHUB_ENV|process\.stdout|console\.log|curl|wget|"
                                  r"##vso\[task\.setvariable|Write-Host|Write-Output|Invoke-WebRequest|Invoke-RestMethod)")
        prefixes = "|".join(map(re.escape, iocs.cache_prefixes or ["wfx-"]))
        self._cache_key = re.compile(rf"(?im)^\s*(?:-\s*)?(?:key|restoreKeys|restore-keys)\s*:[^\n]*?(?<![\w-])[\"']?((?:{prefixes})[^\s\"'|]*)")
        # Artifact named wfx-loot-<run id>: the concrete name or the pipeline expression that builds it.
        run_id = (r"[0-9]+|\$\((?:Build\.BuildId|Build\.BuildNumber|System\.JobId)\)|\$\{\{\s*github\.run_id\s*\}\}|"
                  r"\$\{?(?:BUILD_BUILDID|GITHUB_RUN_ID)\}?")
        self._artifact = re.compile(rf"(?<![\w.-])wfx-loot-(?:{run_id})(?![\w-])")
        fic = "|".join(f"(?:{_unanchor(rx.pattern)})" for rx in iocs.fic_name_res) or r"wfx-ci-"
        self._fic = re.compile(rf"(?<![\w.-])(?:{fic})[\w.-]*")
        ports = "|".join(str(p) for p in (iocs.generic_ports or [iocs.generic_port]))
        self._raw_ip = re.compile(_RAW_IP_PORT.replace("{port}", f"({ports})"))
        self._exfil = re.compile(rf"(?i)(?:https?://|\$\{{?\w+\}}?|[\w.-]+:\d+|['\"`])[^\s\"'`<>]*{re.escape(iocs.exfil_path)}(?![\w-])")
        self._chat_ids = [(c, re.compile(rf"(?<![\d]){re.escape(c)}(?!\d)")) for c in iocs.tg_chat_ids]
        doms = [re.escape(d) for d in iocs.tg_domains if d not in ("t.me", "telegram.me")]
        self._tg_api = re.compile(r"(?i)(?<![\w.-])(?:" + "|".join(doms or ["api\\.telegram\\.org"]) + r")\b")
        self._tg_link = re.compile(r"(?i)(?<![\w.-])(?:t|telegram)\.me/")
        methods = "|".join(map(re.escape, iocs.tg_methods or ["sendDocument"]))
        self._tg_method = re.compile(rf"/bot[^/\s\"'`]{{0,90}}/({methods})\b")
        self._tg_env = re.compile(r"\b(" + "|".join(map(re.escape, iocs.tg_env_names or ["TG_TOKEN"])) + r")\b")
        self._tg_any = re.compile(
            r"(?i)telegram|(?<![\w.-])t\.me/|/bot[^/\s]{0,90}/send|" + "|".join(map(re.escape, iocs.tg_env_names or ["TG_TOKEN"]))
        )
        self._multipart = re.compile(
            r"(?i)(?:-F|--form)\s*[\"']?document=@|(?:-F|--form)\s*[\"']?\w+=@[^\s\"']*\.(?:tar\.gz|tgz|gz|zip|7z)\b|"
            r"FormData\(\)[\s\S]{0,200}?\.append\(\s*[\"']document[\"']"
        )
        self._steps = [(s, re.compile(rf"(?im)^\s*-?\s*(?:name|displayName):\s*[\"']?{re.escape(s)}[\"']?\s*$")) for s in iocs.step_names]

    # ------------------------------------------------------------------ public

    def name_hits(self, path: str) -> list[Hit]:
        hits = []
        for rx in self.name_res:
            if rx.search(path.replace("\\", "/")):
                hits.append(Hit("M3.1", "high", f"Payload file name: {posixpath.basename(path)}", f"Path matches {rx.pattern}", evidence=path))
                break
        return hits

    def hash_hits(self, data: bytes) -> list[Hit]:
        h = hashlib.sha256(data).hexdigest()
        if h in self.iocs.sha256s:
            return [Hit("M3.2", "high", "File matches the payload SHA-256", f"sha256 {h} ({self.iocs.sha256s[h]})", evidence=h, data={"sha256": h})]
        return []

    def scan(self, path: str, data: bytes) -> list[Hit]:
        """Name, hash and content rules for one file version."""
        hits = self.name_hits(path) + self.hash_hits(data)
        if len(data) > self.max_bytes or b"\0" in data[:8000]:
            return hits
        text = data.decode("utf-8", "replace")
        cls = classify(path)
        grp = _group(cls)
        hits += self._regex_rules(path, text, cls, grp)
        if posixpath.basename(path.lower()) == "package.json":
            hits += self._package_json(text)
        if cls == "workflow":
            hits += analyze_workflow(text, self.iocs).hits
        elif cls == "ci" and is_pipeline_yaml(path):
            hits += analyze_pipeline(text, self.iocs).hits
        return hits

    # ------------------------------------------------------------------ rules

    def _emit(self, hits, check, sev_map, grp, title, text, m, detail="", version=None, tags=None, evidence=None, sev=None):
        severity = sev or sev_map.get(grp)
        if not severity:
            return
        pos = m.start() if hasattr(m, "start") else int(m)
        hits.append(
            Hit(check, severity, title, detail, _line_of(text, pos), safe_evidence(evidence or _line_text(text, pos)), version, tags or [])
        )

    def _regex_rules(self, path: str, text: str, cls: str, grp: str) -> list[Hit]:
        hits: list[Hit] = []
        own_name = bool(re.search(r"(^|/)\.ci-[a-z0-9]{6}\.sh$", path))

        for bid, ver, rx in self._build:
            m = rx.search(text)
            if m:
                self._emit(hits, "M3.3", _STRONG, grp, f"Payload build ID {bid} ({ver})", text, m, version=ver)
        for s, rx in self._strings:
            m = rx.search(text)
            if m:
                self._emit(hits, "M3.4", _STRONG, grp, f"Payload string {s}", text, m)
        for rx in self.iocs.string_res:
            m = rx.search(text)
            if m:
                self._emit(hits, "M3.4", _STRONG, grp, f"Payload string {m.group(0)[:40]}", text, m)

        m = self._tojson.search(text)
        if m:
            what = {"secrets": "secret", "vars": "variable", "variables": "variable"}.get(m.group(1).lower(), m.group(1))
            self._emit(hits, "M3.5", {"exec": "high", "code": "medium", "other": "medium"}, grp,
                       f"{m.group(0).split('(')[0]}({m.group(1)}) serialises every {what} at once", text, m)

        best = None
        for m in self._runtime.finditer(text) if grp == "exec" else ():
            ado = "accesstoken" in m.group(1).lower()
            exposed = bool(self._expose.search(_line_text(text, m.start())))
            # Mapping System.AccessToken into a step is common and legitimate; sending or printing it is not.
            sev = "high" if (m.group(1) == "ACTIONS_RUNTIME_TOKEN" or exposed) else ("info" if ado else "medium")
            if best is None or sev_rank(sev) > sev_rank(best[0]):
                best = (sev, m, ado)
            if sev == "high":
                break
        if best:
            sev, m, ado = best
            self._emit(hits, "M3.6", _EXEC_ONLY_HIGH, grp, f"{m.group(1)} handed to CI code" if ado else f"{m.group(1)} read by CI code", text, m,
                       detail=("The job token (System.AccessToken) can push code, set statuses and read every repository the build service can reach."
                               if ado else "Runtime/OIDC request tokens let a step act as the agent (caches, artifacts, cloud OIDC)."), sev=sev)
        m = self._spn.search(text)
        if m and grp == "exec":
            self._emit(hits, "M3.6", _EXEC_ONLY_HIGH, grp, "Service-principal credentials exposed to a script (addSpnToEnvironment)", text, m,
                       detail="servicePrincipalKey / idToken become environment variables of the inline script.", sev="medium")

        if grp == "exec":
            m = self._cache_key.search(text)
            if m:
                self._emit(hits, "M2.8", _EXEC_ONLY_HIGH, grp, f"Pipeline cache key '{m.group(1)}'", text, m,
                           detail="A Cache@2 / actions/cache key with the campaign prefix: the cache was used to stage loot.")
        m = self._artifact.search(text)
        if m:
            self._emit(hits, "M2.7", {"exec": "high", "code": "high", "other": "medium"}, grp, f"Publishes loot artifact '{m.group(0)}'", text, m,
                       detail="The campaign uploads the harvested secrets as a pipeline artifact named wfx-loot-<run id>.")
        m = self._fic.search(text)
        if m:
            self._emit(hits, "M7.4", {"exec": "high", "code": "high", "other": "medium"}, grp, f"Federated credential name '{m.group(0)[:60]}'", text, m,
                       detail="The campaign persists by adding Entra federated identity credentials named wfx-ci-*.")

        if not own_name and posixpath.basename(path.lower()) != "package.json":
            m = self._ci_ref.search(text)
            if m:
                self._emit(hits, "M3.7", _STRONG, grp, f"Invokes payload script {m.group(0)}", text, m,
                           detail="Appended line / hook that runs a .ci-xxxxxx.sh payload.")

        for m in _PROC_MEM.finditer(text):
            window = text[max(0, m.start() - 600): m.end() + 600]
            worker = re.search(r"\b(Agent\.Worker|Runner\.Worker)\b", window)
            if worker:
                self._emit(hits, "M3.8", {"exec": "high", "code": "high", "doc": "medium", "other": "high"}, grp,
                           f"Reads {worker.group(1)} process memory", text, m,
                           detail="Memory scraping of the pipeline agent's worker process to recover masked secrets.")
            else:
                self._emit(hits, "M3.8", {"exec": "medium"}, grp, f"Reads {m.group(0)}", text, m)
            break

        for s, rx in self._steps:
            if cls in ("workflow", "ci"):
                m = rx.search(text)
                if m:
                    self._emit(hits, "M3.9", _EXEC_ONLY_HIGH, grp, f"Injected step name '{s}'", text, m)
        if cls in ("workflow", "ci") and (self.iocs.step_name_res or self.iocs.pipeline_name_res):
            seen_kind: set[str] = set()
            for m in _NAME_LINE.finditer(text):
                value = m.group(1).strip()
                if value in self.iocs.step_names:
                    continue  # reported above by exact name
                for kind, label, res in (("step", "Injected step name", self.iocs.step_name_res),
                                         ("pipeline", "Campaign workflow / pipeline name", self.iocs.pipeline_name_res)):
                    if kind not in seen_kind and any(rx.search(value) for rx in res):
                        seen_kind.add(kind)
                        self._emit(hits, "M3.9", _EXEC_ONLY_HIGH, grp, f"{label} '{value[:60]}'", text, m)

        # Module 4
        for ep in self.iocs.endpoints:
            m = ep.regex.search(text)
            if m:
                self._emit(hits, "M4.1", _STRONG, grp, f"Campaign C2 endpoint {ep.defanged}" + (f" ({ep.version})" if ep.version else ""),
                           text, m, version=ep.version)
        for m in self._raw_ip.finditer(text):
            if not public_ipv4(m.group(1)) or self.iocs.endpoint_for_ip(m.group(1)):
                continue
            line = _line_text(text, m.start())
            sev = "high" if _UPLOAD_HINT.search(line) else "medium"
            self._emit(hits, "M4.2", {"exec": "medium", "other": "medium"}, grp, f"Raw IP on port {m.group(2)}", text, m, sev=sev if grp in ("exec", "other") else None)
            break
        m = self._exfil.search(text)
        if m:
            self._emit(hits, "M4.2", {"exec": "high", "code": "high", "other": "high", "doc": "medium"}, grp,
                       f"Upload to an {self.iocs.exfil_path} endpoint", text, m)

        # Module 5
        for cid, rx in self._chat_ids:
            m = rx.search(text)
            if m:
                self._emit(hits, "M5.1", _STRONG, grp, f"Campaign Telegram chat ID {cid}", text, m)
        m = self._tg_api.search(text) or self._tg_method.search(text)
        if m:
            self._emit(hits, "M5.2", {"exec": "high", "code": "medium", "other": "medium"}, grp, "Telegram Bot API call", text, m)
        else:
            m = self._tg_link.search(text)
            if m:
                self._emit(hits, "M5.2", {"exec": "high"}, grp, "Telegram link in CI code", text, m)
        if grp != "lockfile" and self.iocs.tg_bot_token_re is not None:
            # One finding per bot, campaign bots first (their tokens may follow an unrelated one in the same file).
            found: dict[str, re.Match] = {}
            for m in self.iocs.tg_bot_token_re.finditer(text):
                found.setdefault(m.group(0).split(":", 1)[0], m)
                if len(found) >= 20:
                    break
            order = sorted(found, key=lambda b: (b not in self.iocs.tg_campaign_bot_ids, found[b].start()))
            for bot_id in order[:5]:
                m = found[bot_id]
                token = m.group(0)
                campaign = bot_id in self.iocs.tg_campaign_bot_ids
                known = bot_id in self.iocs.tg_allowed_bot_ids and not campaign
                line = _line_text(text, m.start())
                hits.append(Hit(
                    "M5.3", "critical" if campaign else ("info" if known else "high"),
                    f"Telegram bot token {mask_secret(token)}"
                    + (" (campaign bot)" if campaign else " (allow-listed bot)" if known else " (unknown bot)"),
                    ("A bot the wfx campaign ships loot to: whoever committed this token is part of the campaign or ran its payload."
                     if campaign else "Bot tokens let anyone read and send as the bot; revoke it with @BotFather if it is yours."),
                    _line_of(text, m.start()), safe_evidence(line),
                    data={"bot_id": bot_id, "token_masked": mask_secret(token), "campaign_bot": campaign},
                ))
                if not campaign:
                    break  # unknown / allow-listed bots: the first one is enough
        if self.iocs.tg_chat_id_re is not None:
            for m in self.iocs.tg_chat_id_re.finditer(text):
                if m.group(0) in self.iocs.tg_chat_ids:
                    continue
                window = text[max(0, m.start() - self.iocs.tg_proximity): m.end() + self.iocs.tg_proximity]
                if self._tg_any.search(window):
                    self._emit(hits, "M5.4", {"exec": "high", "code": "medium", "other": "medium"}, grp,
                               "Telegram chat ID next to a Telegram call", text, m)
                    break
        if cls in ("workflow", "ci", "script", "manifest"):
            m = self._tg_env.search(text)
            if m:
                self._emit(hits, "M5.5", {"exec": "medium"}, grp, f"Telegram credential variable {m.group(1)}", text, m)
        m = self._multipart.search(text)
        if m:
            self._emit(hits, "M5.6", {"exec": "high", "code": "high", "other": "high"}, grp, "Multipart document upload", text, m,
                       detail="Pattern used to ship the loot tarball to a Telegram chat.")

        # Module 9 text heuristics
        if grp == "exec":
            for rx in _ARCHIVE:
                m = rx.search(text)
                if m:
                    sev = "high" if _NET_HINT.search(text) and ("curl" in text or "wget" in text or "http" in text) else "medium"
                    self._emit(hits, "M9.2", {"exec": sev}, grp, "Environment / credential archiving", text, m,
                               detail="Collecting the environment or credential directories is how CI secrets get bundled for exfiltration.")
                    break
        return hits

    def _package_json(self, text: str) -> list[Hit]:
        hits: list[Hit] = []
        try:
            doc = json.loads(text)
        except ValueError:
            m = self._ci_ref.search(text)
            if m:
                hits.append(Hit("M3.7", "high", f"package.json runs payload script {m.group(0)}", "", _line_of(text, m.start()), safe_evidence(_line_text(text, m.start()))))
            return hits
        scripts = doc.get("scripts") if isinstance(doc, dict) else None
        if not isinstance(scripts, dict):
            return hits
        for name, cmd in scripts.items():
            if not isinstance(cmd, str):
                continue
            m = self._ci_ref.search(cmd)
            if m:
                pos = text.find(json.dumps(name))
                hook = name in self.iocs.lifecycle_hooks
                hits.append(Hit(
                    "M3.7", "high",
                    f"package.json {'lifecycle hook' if hook else 'script'} '{name}' runs {m.group(0)}",
                    "npm runs lifecycle hooks automatically on install - the v2+ persistence/execution path.",
                    _line_of(text, pos) if pos >= 0 else None, safe_evidence(f'"{name}": "{cmd}"'),
                    data={"hook": name},
                ))
        return hits


# ---------------------------------------------------------------------------- workflows


@dataclass
class WorkflowInfo:
    hits: list[Hit] = field(default_factory=list)
    secrets: set[str] = field(default_factory=set)
    variables: set[str] = field(default_factory=set)
    triggers: set[str] = field(default_factory=set)
    permissions: list[Any] = field(default_factory=list)  # every permissions block (top + jobs)
    has_permissions_top: bool = False
    write_all: bool = False
    id_token_write: bool = False
    uses: list[str] = field(default_factory=list)
    unpinned: list[str] = field(default_factory=list)
    npm_install_with_scripts: bool = False
    pr_target_head_checkout: bool = False
    environments: set[str] = field(default_factory=set)
    parse_error: str | None = None


_SECRET_REF = re.compile(r"secrets\.([A-Za-z_][A-Za-z0-9_]*)|secrets\[\s*['\"]([^'\"]+)['\"]\s*\]")
_VAR_REF = re.compile(r"vars\.([A-Za-z_][A-Za-z0-9_]*)")
_NPM_INSTALL = re.compile(r"\b(npm\s+(?:ci|install|i)\b|yarn(?:\s+install)?(?:\s|$)|pnpm\s+(?:install|i)\b)")


def _walk_strings(node: Any):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            if isinstance(k, str):
                yield k
            yield from _walk_strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_strings(v)


def _perm_flags(block: Any) -> tuple[bool, bool]:
    """(write_all, id_token_write) for one permissions block."""
    if isinstance(block, str):
        return block.strip() == "write-all", block.strip() == "write-all"
    if isinstance(block, dict):
        return False, str(block.get("id-token", "")).strip() == "write"
    return False, False


def analyze_workflow(text: str, iocs: IOCs | None = None) -> WorkflowInfo:
    info = WorkflowInfo()
    for m in _SECRET_REF.finditer(text):
        name = m.group(1) or m.group(2)
        if name and name != "GITHUB_TOKEN":
            info.secrets.add(name)
        elif name == "GITHUB_TOKEN":
            info.secrets.add("GITHUB_TOKEN")
    info.variables.update(m.group(1) for m in _VAR_REF.finditer(text))
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        info.parse_error = str(exc).splitlines()[0][:200]
        return info
    if not isinstance(doc, dict):
        return info
    on = doc.get("on", doc.get(True))
    if isinstance(on, str):
        info.triggers.add(on)
    elif isinstance(on, list):
        info.triggers.update(str(x) for x in on)
    elif isinstance(on, dict):
        info.triggers.update(str(k) for k in on)

    if "permissions" in doc:
        info.has_permissions_top = True
        info.permissions.append(doc["permissions"])
    jobs = doc.get("jobs") if isinstance(doc.get("jobs"), dict) else {}
    if not jobs and isinstance(doc.get("runs"), dict):  # composite action.yml
        jobs = {"action": {"steps": doc["runs"].get("steps") or []}}
    env_blocks: list[tuple[str, Any]] = [("workflow env", doc.get("env"))]
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        if "permissions" in job:
            info.permissions.append(job["permissions"])
        envname = job.get("environment")
        if isinstance(envname, dict):
            envname = envname.get("name")
        if isinstance(envname, str):
            info.environments.add(envname)
        env_blocks.append((f"job {job_name} env", job.get("env")))
        if isinstance(job.get("uses"), str):
            info.uses.append(job["uses"].strip())
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            env_blocks.append((f"step '{step.get('name') or step.get('uses') or step.get('id') or '?'}' env", step.get("env")))
            env_blocks.append((f"step '{step.get('name') or step.get('uses') or '?'}' inputs", step.get("with")))
            uses = step.get("uses")
            if isinstance(uses, str):
                uses = uses.strip()
                info.uses.append(uses)
                if uses.lower().startswith("actions/checkout@") and "pull_request_target" in info.triggers:
                    ref = str((step.get("with") or {}).get("ref", "")) + str((step.get("with") or {}).get("repository", ""))
                    if _PULL_HEAD.search(ref) or "merge" in ref:
                        info.pr_target_head_checkout = True
            run = step.get("run")
            if isinstance(run, str):
                if "pull_request_target" in info.triggers and re.search(r"(git\s+(fetch|checkout|pull)|gh\s+pr\s+checkout)", run) and (
                    _PULL_HEAD.search(run) or "gh pr checkout" in run
                ):
                    info.pr_target_head_checkout = True
                for m in _NPM_INSTALL.finditer(run):
                    tail = run[m.start(): run.find("\n", m.start()) if "\n" in run[m.start():] else len(run)]
                    if "--ignore-scripts" not in tail:
                        info.npm_install_with_scripts = True
    for block in info.permissions:
        wa, idt = _perm_flags(block)
        info.write_all = info.write_all or wa
        info.id_token_write = info.id_token_write or idt
    for u in info.uses:
        if u.startswith("./") or u.startswith("docker://"):
            continue
        if not _SHA_PIN.search(u):
            info.unpinned.append(u)

    # M9.1 secrets funnelled into one variable / input.
    for where, block in env_blocks:
        if not isinstance(block, dict):
            continue
        for key, value in block.items():
            if not isinstance(value, str):
                continue
            refs = {m.group(1) or m.group(2) for m in _SECRET_REF.finditer(value)}
            if len(refs) >= 3:
                pos = text.find(str(key))
                info.hits.append(Hit(
                    "M9.1", "medium", f"{len(refs)} secrets funnelled into {key}",
                    f"{where} concatenates {', '.join(sorted(refs)[:8])} into one value - the shape used to smuggle secrets out in one piece.",
                    _line_of(text, pos) if pos >= 0 else None, safe_evidence(f"{key}: {value}"),
                ))
    if info.pr_target_head_checkout:
        m = re.search(r"pull_request_target", text)
        info.hits.append(Hit(
            "M9.5", "medium", "pull_request_target workflow checks out the PR head",
            "Runs untrusted fork code with the base repository's secrets and write token (the probe-PR entry point).",
            _line_of(text, m.start()) if m else None, safe_evidence(_line_text(text, m.start()) if m else "pull_request_target"),
        ))
    return info


# ---------------------------------------------------------------------------- Azure Pipelines YAML


@dataclass
class PipelineInfo:
    hits: list[Hit] = field(default_factory=list)
    groups: set[str] = field(default_factory=set)          # variable groups linked by the YAML
    connections: set[str] = field(default_factory=set)     # service connections named in task inputs / resources
    tasks: list[str] = field(default_factory=list)         # task references, e.g. AzureCLI@2
    macros: set[str] = field(default_factory=set)          # $(name) references that are not predefined variables
    persist_credentials: bool = False                      # checkout keeps the job token in .git/config
    access_token: bool = False                             # System.AccessToken mapped into a step
    npm_install_with_scripts: bool = False
    oidc_tasks: list[str] = field(default_factory=list)    # tasks that mint cloud credentials from a service connection
    spn_to_script: bool = False                            # addSpnToEnvironment: true
    repo_resources: list[dict] = field(default_factory=list)  # resources.repositories: {alias, type, name, ref, endpoint}
    unpinned_templates: list[str] = field(default_factory=list)
    parse_error: str | None = None


_MACRO = re.compile(r"\$\(\s*([A-Za-z_][A-Za-z0-9_.\-]*)\s*\)")
_PREDEFINED = re.compile(r"(?i)^(agent|build|system|pipeline|environment|release|resources|tf|common|checks|strategy)\.")
_SCRIPT_KEYS = ("script", "bash", "powershell", "pwsh")
_CONNECTION_KEYS = {
    "azuresubscription", "connectedservicename", "connectedservicenamearm", "azureresourcemanagerconnection", "awscredentials",
    "kubernetesserviceconnection", "kubernetesserviceendpoint", "containerregistry", "dockerregistryserviceconnection",
    "dockerregistryendpoint", "externalfeedcredentials", "externalendpoint", "externalendpoints", "serviceconnection",
    "sshendpoint", "githubconnection", "endpoint", "publishendpoint", "pythonuploadserviceconnection",
    "backendservicearm", "environmentservicenameazurerm", "backendserviceaws", "environmentservicenameaws", "backendservicegcp",
    "environmentservicenamegcp", "gcpserviceconnection", "azurecontainerregistry", "acrserviceconnection",
}
_CLOUD_KEYS = {"azuresubscription", "connectedservicenamearm", "azureresourcemanagerconnection", "awscredentials", "backendservicearm",
               "environmentservicenameazurerm", "backendserviceaws", "environmentservicenameaws", "backendservicegcp",
               "environmentservicenamegcp", "gcpserviceconnection"}
_NPM_TASK = re.compile(r"(?i)^npm@\d+$")


def _task_inputs(step: dict) -> dict:
    inputs = step.get("inputs")
    return inputs if isinstance(inputs, dict) else {}


def _walk_dicts(node: Any):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk_dicts(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk_dicts(v)


def analyze_pipeline(text: str, iocs: IOCs | None = None) -> PipelineInfo:
    """Azure Pipelines YAML: what a payload in this pipeline could reach (Module 8) and M9 shapes."""
    info = PipelineInfo()
    info.macros = {m.group(1) for m in _MACRO.finditer(text) if not _PREDEFINED.match(m.group(1))}
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        info.parse_error = str(exc).splitlines()[0][:200]
        return info
    if not isinstance(doc, dict):
        return info

    res = doc.get("resources") if isinstance(doc.get("resources"), dict) else {}
    aliases: dict[str, dict] = {}
    for r in res.get("repositories") or []:
        if not isinstance(r, dict):
            continue
        entry = {"alias": str(r.get("repository") or ""), "type": str(r.get("type") or "git").lower(), "name": str(r.get("name") or ""),
                 "ref": str(r.get("ref") or ""), "endpoint": str(r.get("endpoint") or "")}
        info.repo_resources.append(entry)
        aliases[entry["alias"]] = entry
        if entry["endpoint"]:
            info.connections.add(entry["endpoint"])
    for c in res.get("containers") or []:
        if isinstance(c, dict) and c.get("endpoint"):
            info.connections.add(str(c["endpoint"]))

    env_blocks: list[tuple[str, Any]] = []
    for node in _walk_dicts(doc):
        # variable groups: variables: [- group: name]
        vars_ = node.get("variables")
        if isinstance(vars_, list):
            for v in vars_:
                if isinstance(v, dict) and isinstance(v.get("group"), str):
                    info.groups.add(v["group"])
        tpl = node.get("template")
        if isinstance(tpl, str) and "@" in tpl:
            alias = tpl.rsplit("@", 1)[1].strip()
            if alias and alias != "self":
                ref = (aliases.get(alias) or {}).get("ref", "")
                if not (ref.startswith("refs/tags/") or re.fullmatch(r"[0-9a-f]{40}", ref)):
                    info.unpinned_templates.append(f"{tpl} ({ref or 'default branch'})")
        name = node.get("displayName") or node.get("name")
        if "checkout" in node:
            if str(node.get("persistCredentials", "")).strip().lower() == "true":
                info.persist_credentials = True
            continue
        task = node.get("task")
        if isinstance(task, str):
            task = task.strip()
            info.tasks.append(task)
            inputs = _task_inputs(node)
            low_inputs = {str(k).lower(): v for k, v in inputs.items()}
            for key, value in low_inputs.items():
                if key in _CONNECTION_KEYS and isinstance(value, (str, int)) and str(value).strip():
                    info.connections.add(str(value).strip())
                    if key in _CLOUD_KEYS:
                        info.oidc_tasks.append(f"{task} ({str(value).strip()})")
            if str(low_inputs.get("addspntoenvironment", "")).strip().lower() == "true":
                info.spn_to_script = True
            if _NPM_TASK.match(task):
                cmd = str(low_inputs.get("command") or "install").lower()
                custom = str(low_inputs.get("customcommand") or "")
                if cmd in ("install", "ci") or (cmd == "custom" and _NPM_INSTALL.search("npm " + custom) and "--ignore-scripts" not in custom):
                    info.npm_install_with_scripts = True
            label = f"task {name or task}"
            env_blocks.append((f"{label} inputs", inputs))
            env_blocks.append((f"{label} env", node.get("env")))
            body = low_inputs.get("inlinescript") or low_inputs.get("script")
            if isinstance(body, str):
                _scan_script(body, info)
        else:
            for key in _SCRIPT_KEYS:
                body = node.get(key)
                if isinstance(body, str):
                    _scan_script(body, info)
                    env_blocks.append((f"{key} step '{name or '?'}' env", node.get("env")))
                    break
        env = node.get("env")
        if isinstance(env, dict) and any(re.search(r"(?i)\$\(\s*System\.AccessToken\s*\)", str(v)) for v in env.values()):
            info.access_token = True

    # M9.1: several secret macros funnelled into one value.
    seen: set[int] = set()
    for where, block in env_blocks:
        if not isinstance(block, dict) or id(block) in seen:
            continue
        seen.add(id(block))
        for key, value in block.items():
            if not isinstance(value, str):
                continue
            refs = {m.group(1) for m in _MACRO.finditer(value) if not _PREDEFINED.match(m.group(1))}
            if len(refs) >= 3:
                pos = text.find(str(key))
                info.hits.append(Hit(
                    "M9.1", "medium", f"{len(refs)} variables funnelled into {key}",
                    f"{where} concatenates {', '.join(sorted(refs)[:8])} into one value - the shape used to smuggle secrets out in one piece.",
                    _line_of(text, pos) if pos >= 0 else None, safe_evidence(f"{key}: {value}"),
                ))
    return info


def _scan_script(body: str, info: PipelineInfo) -> None:
    for m in _NPM_INSTALL.finditer(body):
        end = body.find("\n", m.start())
        tail = body[m.start(): end if end != -1 else len(body)]
        if "--ignore-scripts" not in tail and "--mode=skip-build" not in tail:
            info.npm_install_with_scripts = True
    if re.search(r"(?i)\bSYSTEM_ACCESSTOKEN\b|\$\(\s*System\.AccessToken\s*\)", body):
        info.access_token = True
