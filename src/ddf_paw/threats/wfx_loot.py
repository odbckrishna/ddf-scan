"""WFX Loot threat pack: credential harvesting ("loot") and exfiltration through the repository and its CI/CD.

Content rules look for tooling and code that collects secrets/tokens and ships them
out (webhooks, paste sites, tunnels, mirrors, cloud storage), obfuscated payloads,
download-and-execute cradles, reverse shells and miners. Behavioural checks look at
push/branch activity for the patterns such attacks leave behind - most notably the
"poisoned pipeline execution" pattern: a short-lived branch that edits a pipeline
definition, runs with the pipeline's secrets, and is deleted without a pull request.

All detection runs locally; nothing is sent to any external service.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import timedelta

from ddf_paw.checks.common import fmt_dt, outcome_from_hits, plural, short
from ddf_paw.models import Finding, Severity, Snapshot
from ddf_paw.pathclass import LOCKFILE_GLOBS, PIPELINE_GLOBS, SCRIPT_GLOBS, is_pipeline, is_security_sensitive, matches
from ddf_paw.registry import ContentRule, Outcome, ThreatPack, check, content_rule, threat_pack

PACK = "wfx_loot"
CAT = "Threat: WFX Loot"

threat_pack(
    ThreatPack(
        id=PACK,
        name="WFX Loot",
        tagline="Credential harvesting & exfiltration via repositories and pipelines",
        description=(
            "Detects code and repository activity used to loot secrets and data: exfiltration endpoints, "
            "credential and token harvesting, pipeline token abuse and log-masking bypasses, obfuscated "
            "payloads, download-and-execute cradles, reverse shells, cryptominers, repository mirroring/staging, "
            "offensive tooling, poisoned-pipeline-execution branches and anti-forensic cleanup."
        ),
        references=[
            "MITRE ATT&CK T1552, T1528, T1567, T1027, T1105, T1059, T1496, T1560, T1070",
            "OWASP Top 10 CI/CD Security Risks: CICD-SEC-4 Poisoned Pipeline Execution, CICD-SEC-6 Insufficient Credential Hygiene",
        ],
    )
)

_CODE = SCRIPT_GLOBS + PIPELINE_GLOBS
_NOT_DATA = LOCKFILE_GLOBS + ("*.md", "*.rst", "*.html", "*.css", "*.csv", "*.resx", "*.xlf")


def _rule(id: str, check_id: str, title: str, pattern: str, sev: Severity, mitre: tuple[str, ...], include=_CODE, exclude=_NOT_DATA, escalate=PIPELINE_GLOBS, allow: str | None = None) -> None:
    content_rule(
        ContentRule(
            id=f"wfx.{id}",
            check_id=check_id,
            title=title,
            pattern=re.compile(pattern),
            severity=sev,
            include=include,
            exclude=exclude,
            escalate=escalate,
            allow_line=re.compile(allow) if allow else None,
            mitre=mitre,
            threat=PACK,
        )
    )


# ---------------------------------------------------------------- WFX-001 exfiltration endpoints
_rule("exfil-endpoint", "WFX-001", "Exfiltration endpoint referenced",
      r"(?i)\b(discord(?:app)?\.com/api/webhooks/\d+|api\.telegram\.org/bot|pastebin\.com/api|paste\.ee|hastebin\.com|transfer\.sh|"
      r"webhook\.site|requestbin\.(?:com|net)|en[a-z0-9]+\.m\.pipedream\.net|[a-z0-9-]+\.ngrok(?:-free)?\.(?:io|app|dev)|"
      r"[a-z0-9]+\.(?:interact\.sh|oast\.(?:pro|live|site|online|fun|me))|burpcollaborator\.net|hookbin\.com|"
      r"anonfiles\.com|file\.io/|0x0\.st|tmpfiles\.org|temp\.sh|bashupload\.com|oshi\.at|gofile\.io|catbox\.moe|dpaste\.(?:com|org)|"
      r"trycloudflare\.com|serveo\.net|localhost\.run|pinggy\.io)",
      Severity.HIGH, ("T1567", "T1041"))

# ---------------------------------------------------------------- WFX-002 credential harvesting
_rule("cred-files", "WFX-002", "Reads local credential stores",
      r"(?i)(~|\$HOME|\$env:USERPROFILE|%USERPROFILE%)[/\\]+\.(?:ssh[/\\]+id_\w+|aws[/\\]+credentials|azure[/\\]+(?:accessTokens\.json|msal_token_cache[\w.]*)|"
      r"kube[/\\]+config|git-credentials|docker[/\\]+config\.json|config[/\\]+gcloud|npmrc|netrc|pypirc)",
      Severity.HIGH, ("T1552.001",))
_rule("cloud-token-theft", "WFX-002", "Requests cloud access tokens / instance metadata",
      r"(?i)(169\.254\.169\.254|metadata/identity/oauth2/token|\$IDENTITY_ENDPOINT|az\s+account\s+get-access-token|Get-AzAccessToken|"
      r"az\s+keyvault\s+secret\s+(?:show|list|download)|Get-AzKeyVaultSecret)",
      Severity.MEDIUM, ("T1552.005", "T1528"))
_rule("os-cred-dump", "WFX-002", "OS credential dumping",
      r"(?i)(sekurlsa::|lsadump::|mimikatz|lazagne|procdump[^\n]{0,40}lsass|comsvcs(?:\.dll)?[^\n]{0,40}MiniDump|/etc/shadow|"
      r"reg(?:\.exe)?\s+save\s+hklm\\(?:sam|security|system)|ntds\.dit|Login Data|Local State[^\n]{0,40}os_crypt|SharpDPAPI|Rubeus)",
      Severity.CRITICAL, ("T1003", "T1555"))

# ---------------------------------------------------------------- WFX-003 secrets sent off-box
_rule("env-dump-network", "WFX-003", "Environment/secrets dumped to the network",
      r"(?i)(?:printenv|\benv\b|\bset\b|Get-ChildItem\s+env:|gci\s+env:|\[Environment\]::GetEnvironmentVariables\(\)|os\.environ|process\.env)"
      r"[^\n]{0,80}\|\s*(?:curl|wget|nc|ncat|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|base64|openssl)",
      Severity.CRITICAL, ("T1552.007", "T1041"))
_rule("token-to-network", "WFX-003", "Pipeline/cloud token sent in an outbound request",
      r"(?i)\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|requests\.(?:get|post)|fetch|http\.request)\b[^\n]{0,300}"
      r"\$[({]?\s*(?:System\.AccessToken|SYSTEM_ACCESSTOKEN|AZURE_DEVOPS_EXT_PAT|ARM_CLIENT_SECRET|AZURE_CLIENT_SECRET|GITHUB_TOKEN|NPM_TOKEN|AWS_SECRET_ACCESS_KEY|env:SYSTEM_ACCESSTOKEN)",
      Severity.HIGH, ("T1528", "T1041"),
      allow=r"(?i)dev\.azure\.com|visualstudio\.com|System\.(?:Team)?(?:Foundation)?CollectionUri|SYSTEM_COLLECTIONURI|api\.github\.com|registry\.npmjs\.org|pkgs\.dev\.azure\.com")

# ---------------------------------------------------------------- WFX-004 pipeline token exposure / masking bypass
_rule("mask-bypass", "WFX-004", "Secret re-encoded to bypass log masking",
      r"(?i)(?:echo|Write-(?:Host|Output)|print)[^\n]{0,80}\$\(?(?:System\.AccessToken|[\w.]*(?:secret|password|token|key|pat)[\w.]*)\)?[^\n]{0,60}\|\s*(?:base64|rev|xxd|od\b|sed\s+'s/./|tr\b)",
      Severity.CRITICAL, ("T1528", "T1027"), include=_CODE)
_rule("secret-echo", "WFX-004", "Pipeline secret written to logs",
      r"(?i)(?:echo|Write-(?:Host|Output))\s+[^\n]{0,80}\$\((?:System\.AccessToken|[\w.]*(?:Secret|Password|Pwd|Token|ApiKey|ClientSecret|PAT))\)",
      Severity.HIGH, ("T1552",), include=PIPELINE_GLOBS + ("*.sh", "*.ps1"), escalate=())
_rule("persist-credentials", "WFX-004", "Checkout persists the pipeline token (persistCredentials: true)",
      r"(?im)^\s*persistCredentials:\s*true\b", Severity.MEDIUM, ("T1528",), include=PIPELINE_GLOBS, escalate=())
_rule("setvariable-not-secret", "WFX-004", "Secret-looking variable set without issecret",
      r"(?i)##vso\[task\.setvariable\s+variable=[^;\]]*(?:secret|password|token|key|pat)[^\]]*\](?![^\n]*issecret=true)",
      Severity.LOW, ("T1552",), include=_CODE, escalate=())

# ---------------------------------------------------------------- WFX-005 obfuscation
_rule("decode-exec", "WFX-005", "Decoding and executing an obfuscated payload",
      r"(?i)(?:\bFromBase64String\b[^\n]{0,120}(?:Invoke-Expression|\biex\b|\[ScriptBlock\]::Create|Assembly\]::Load)|"
      r"(?:Invoke-Expression|\biex\b)[^\n]{0,120}FromBase64String|"
      r"base64\s+(?:-d|--decode)[^\n]{0,40}\|\s*(?:ba|z|da)?sh\b|"
      r"\beval\s*\(\s*(?:atob|Buffer\.from|base64\.b64decode|zlib\.decompress|unescape|String\.fromCharCode)|"
      r"\bexec\s*\(\s*(?:base64\.b64decode|zlib\.decompress|marshal\.loads|codecs\.decode|bytes\.fromhex)|"
      r"powershell(?:\.exe)?\s+[^\n]{0,60}-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{40,})",
      Severity.HIGH, ("T1027", "T1140"))
_rule("long-base64", "WFX-005", "Large embedded base64 blob in a script",
      r"[A-Za-z0-9+/]{400,}={0,2}", Severity.LOW, ("T1027",),
      include=("*.sh", "*.ps1", "*.psm1", "*.bat", "*.cmd", "*.py", "*.js", "*.ts") + PIPELINE_GLOBS,
      exclude=_NOT_DATA + ("*.json",), allow=r"data:[a-z]+/[a-z0-9.+-]+;base64,")

# ---------------------------------------------------------------- WFX-006 download & execute
_rule("curl-pipe-shell", "WFX-006", "Remote script piped into a shell",
      r"(?i)\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", Severity.MEDIUM, ("T1105", "T1059.004"))
_rule("ps-cradle", "WFX-006", "PowerShell download cradle / LOLBin download",
      r"(?i)(?:IEX\s*\(?\s*\(?\s*New-Object\s+(?:System\.)?Net\.WebClient\)?\.Download(?:String|File)|"
      r"(?:Invoke-Expression|\biex\b)[^\n]{0,80}(?:DownloadString|Invoke-WebRequest|\biwr\b|\birm\b|Invoke-RestMethod)|"
      r"(?:\biwr\b|\birm\b|Invoke-WebRequest|Invoke-RestMethod)[^\n]{0,200}\|\s*(?:iex|Invoke-Expression)\b|"
      r"certutil(?:\.exe)?\s+[^\n]{0,20}-urlcache|bitsadmin(?:\.exe)?\s+/transfer|mshta(?:\.exe)?\s+https?:|regsvr32(?:\.exe)?\s+[^\n]{0,30}/i:https?:)",
      Severity.HIGH, ("T1105", "T1059.001", "T1218"))

# ---------------------------------------------------------------- WFX-007 reverse shells / C2
_rule("reverse-shell", "WFX-007", "Reverse shell / interactive C2 channel",
      r"(?i)(?:/dev/tcp/[\w.\-]+/\d+|bash\s+-i\s*>&|\bnc(?:at)?\s+(?:-\w+\s+)*-e\s+/bin/|\bnc(?:at)?\s+[^\n]{0,60}-e\s+(?:/bin/)?(?:ba)?sh|"
      r"socat\s+[^\n]{0,80}exec:|Net\.Sockets\.TCPClient\s*\(\s*['\"][\d.]+['\"]|pty\.spawn\(\s*['\"]/bin/(?:ba)?sh|"
      r"import\s+socket\s*,\s*subprocess|mkfifo\s+/tmp/\w+[^\n]{0,60}\bnc\b)",
      Severity.CRITICAL, ("T1059", "T1071"))

# ---------------------------------------------------------------- WFX-008 crypto mining
_rule("miner", "WFX-008", "Cryptocurrency miner",
      r"(?i)(?:stratum\+(?:tcp|ssl)://|\bxmrig\b|minergate|nicehash\.com|cryptonight|--donate-level|coinhive|moneroocean|supportxmr)",
      Severity.HIGH, ("T1496",))

# ---------------------------------------------------------------- WFX-009 staging & mirroring
_rule("repo-mirror", "WFX-009", "Repository mirrored or bundled to another location",
      r"(?i)(?:git\s+push\s+[^\n]{0,120}--mirror|git\s+push\s+--mirror|git\s+bundle\s+create|git\s+remote\s+add\s+\S+\s+https?://(?![^\s]*(?:dev\.azure\.com|visualstudio\.com)))",
      Severity.MEDIUM, ("T1567.001", "T1560"))
_rule("cloud-staging", "WFX-009", "Bulk copy to external cloud storage",
      r"(?i)(?:\brclone\s+(?:copy|sync|move)\b|azcopy\s+(?:copy|sync)[^\n]{0,200}\?[^\s'\"]*sig=|aws\s+s3\s+(?:cp|sync)\s+[^\n]{0,200}--recursive|gsutil\s+-m\s+(?:cp|rsync))",
      Severity.MEDIUM, ("T1537", "T1567.002"))
_rule("archive-and-send", "WFX-009", "Archive created and sent off-box",
      r"(?i)\b(?:tar|zip|7z|Compress-Archive)\b[^\n]{0,160}(?:&&|;|\|)\s*(?:curl|wget|scp|rsync|Invoke-WebRequest|Invoke-RestMethod)\b",
      Severity.HIGH, ("T1560", "T1041"))


# =============================================================== content-backed checks

def _content_check(check_id: str, title: str, description: str, recommendation: str, severity: Severity, noun: str) -> None:
    @check(check_id, title, CAT, description=description, recommendation=recommendation, severity=severity, threat=PACK)
    def _fn(snap: Snapshot, ctx, _cid=check_id) -> Outcome:
        return outcome_from_hits(snap, _cid, CAT, recommendation, noun=noun)


_content_check("WFX-001", "Exfiltration endpoints", "References to webhook, paste, file-drop and tunnelling services commonly used to exfiltrate looted data (Discord/Telegram webhooks, webhook.site, ngrok, transfer.sh, OAST domains ...).",
               "Remove the endpoint; if it ran in CI, rotate every secret available to that pipeline and review its run logs.", Severity.HIGH, "exfiltration endpoint")
_content_check("WFX-002", "Credential harvesting", "Code that reads local credential stores (SSH keys, cloud CLI caches, kubeconfig), requests managed-identity/metadata tokens, pulls Key Vault secrets in bulk or dumps OS credentials.",
               "Confirm the code has a legitimate purpose; otherwise treat the build agent and its identities as compromised.", Severity.HIGH, "harvesting indicator")
_content_check("WFX-003", "Secrets shipped off-box", "Environment variables, pipeline tokens or cloud secrets sent in outbound requests to non-Azure DevOps hosts.",
               "Remove the step and rotate the exposed tokens; restrict job authorization scope to the current project.", Severity.CRITICAL, "exfiltration step")
_content_check("WFX-004", "Pipeline token exposure & log-masking bypass", "System.AccessToken or secrets echoed, re-encoded (base64/rev) to defeat log masking, persisted in the checkout, or set as non-secret variables.",
               "Never print secrets; set persistCredentials: false; mark variables issecret=true; limit job token scope.", Severity.HIGH, "token exposure")
_content_check("WFX-005", "Obfuscated payloads", "Decode-and-execute constructs (FromBase64String + IEX, base64 -d | sh, eval(atob ...), powershell -enc) and large embedded base64 blobs in scripts.",
               "Decode and review the payload in an isolated environment; remove it if not legitimate.", Severity.HIGH, "obfuscation indicator")
_content_check("WFX-006", "Download-and-execute cradles", "Remote scripts piped into shells, PowerShell download cradles and LOLBin downloaders (certutil, bitsadmin, mshta, regsvr32).",
               "Pin and verify downloads (checksums/signatures) or vendor the tool; remove LOLBin downloads.", Severity.HIGH, "cradle")
_content_check("WFX-007", "Reverse shells & C2", "Reverse shells and interactive command channels (/dev/tcp, nc -e, socat exec, TCPClient shells).",
               "Treat as an active compromise: isolate agents that ran it, rotate credentials, investigate the author.", Severity.CRITICAL, "reverse shell")
_content_check("WFX-008", "Cryptominers", "Mining pools, miner binaries and miner flags (resource hijacking of build agents).",
               "Remove and investigate how the miner was introduced.", Severity.HIGH, "miner indicator")
_content_check("WFX-009", "Repository mirroring & data staging", "Pushing --mirror or bundling the repository, rclone/azcopy/s3 bulk copies and archive-then-upload sequences.",
               "Verify the destination is owned by your organization; otherwise rotate secrets and review what was copied.", Severity.HIGH, "staging indicator")


# =============================================================== WFX-015 the "wfx" campaign (IOCs from wfx_loot/iocs.yaml)
#
# The same indicator database the wfx-loot CLI uses, so one IOC update (or a --iocs file for the
# CLI) covers both. The campaign was first seen in GitHub Actions; Azure Repos often mirror or import
# those projects, and the payload runs just as well in Azure Pipelines.

_WFX_REC = ("Treat every pipeline that ran this code as compromised: remove the payload and its persistence, rotate every secret "
            "the pipeline could read, and run `uv run wfx-loot scan --repo <org>/<project>/<repo>` (Microsoft Entra sign-in or the pipeline OAuth token) "
            "for the full campaign checklist: pipeline runs, artifacts, run summaries, service connections and the audit log.")
# IOC lists (like wfx_loot's own iocs.yaml) and documentation would match by design.
_WFX_EXCLUDE = _NOT_DATA + ("*iocs.yaml", "*iocs.yml", "*.ioc", "*.ioc.*")


def _campaign_rules():
    from wfx_loot.iocs import load_iocs

    iocs = load_iocs()

    def alt(values) -> str:
        return "|".join(re.escape(str(v)) for v in values)

    def rule(rid: str, title: str, pattern: str, sev: Severity, include=(), mitre=("T1195.002", "T1552")) -> None:
        _rule(f"campaign-{rid}", "WFX-015", title, pattern, sev, mitre, include=include, exclude=_WFX_EXCLUDE, escalate=PIPELINE_GLOBS)

    if iocs.build_ids:
        rule("build-id", "wfx payload build ID", rf"(?<![0-9A-Fa-f])(?:{alt(iocs.build_ids)})(?![0-9A-Fa-f])", Severity.CRITICAL)
    if iocs.strings:
        rule("string", "wfx payload string", rf"(?<![A-Za-z0-9_])(?:{alt(iocs.strings)})(?![A-Za-z0-9_])", Severity.HIGH)
    if iocs.endpoints:
        rule("c2", "wfx C2 endpoint", "|".join(f"(?:{ep.regex.pattern})" for ep in iocs.endpoints), Severity.CRITICAL, mitre=("T1041", "T1567"))
    if iocs.tg_chat_ids:
        rule("tg-chat", "wfx Telegram chat ID", rf"(?<!\d)(?:{alt(iocs.tg_chat_ids)})(?!\d)", Severity.CRITICAL, mitre=("T1567",))
    if iocs.string_res:
        rule("string-pattern", "wfx payload variable", "|".join(f"(?:{rx.pattern})" for rx in iocs.string_res), Severity.HIGH)
    if iocs.tg_campaign_bot_ids:
        rule("tg-bot", "wfx campaign Telegram bot token", rf"(?<!\d)(?:{alt(sorted(iocs.tg_campaign_bot_ids))}):[A-Za-z0-9_-]{{20,}}",
             Severity.CRITICAL, mitre=("T1567",))
    names = [re.escape(s) for s in iocs.step_names]
    # Anchored value patterns ('^Restore cache [A-Za-z0-9]{4}$') embedded in a name:/displayName: line.
    names += [rx.pattern.removeprefix("^").removesuffix("$") for rx in iocs.step_name_res + iocs.pipeline_name_res]
    if names:
        rule("step", "wfx injected step or workflow name", rf"(?im)^\s*-?\s*(?:name|displayName):\s*[\"']?(?:{'|'.join(names)})[\"']?\s*$",
             Severity.HIGH, include=PIPELINE_GLOBS + ("*.github/workflows/*",))
    rule("ci-script", "Runs a .ci-xxxxxx.sh payload script", r"(?<![\w./-])\.ci-[a-z0-9]{6}\.sh\b", Severity.HIGH)
    if iocs.summary_markers:
        rule("summary", "wfx loot summary marker", alt(iocs.summary_markers), Severity.HIGH)
    return iocs.file_name_res


_WFX_NAMES = _campaign_rules()


@check(
    "WFX-015",
    "'wfx' CI secret-stealer campaign",
    CAT,
    description="Indicators of the wfx CI-secret-stealer campaign (Nov 2026): payload build IDs and strings, C2 endpoints, the campaign "
                "Telegram chat, injected step names, .ci-xxxxxx.sh payload scripts, loot summary markers and payload file names - on any branch, "
                "including deleted files.",
    recommendation=_WFX_REC,
    severity=Severity.CRITICAL,
    threat=PACK,
)
def wfx_campaign(snap: Snapshot, ctx) -> Outcome:
    out = outcome_from_hits(snap, "WFX-015", CAT, _WFX_REC, noun="campaign indicator")
    files: dict[str, Finding] = {}
    for sha in reversed(snap.commit_order):
        c = snap.commits[sha]
        for fc in c.files:
            if fc.status != "A" or fc.path in files or not any(rx.search(fc.path) for rx in _WFX_NAMES):
                continue
            files[fc.path] = Finding(
                check_id="WFX-015",
                title=f"wfx payload file: {fc.path.rsplit('/', 1)[-1]}",
                severity=Severity.CRITICAL,
                category=CAT,
                description=f"{fc.path} was added by {c.author} in {short(c.sha)} on {fmt_dt(c.author_time)}.",
                location=fc.path,
                actor=c.author,
                when=c.author_time,
                evidence={"commit": c.sha, "still_present": fc.path in ctx.default_paths},
                recommendation=_WFX_REC,
                threat=PACK,
                mitre=["T1195.002", "T1552"],
            )
    if not files:
        return out
    findings = list(out.findings) + list(files.values())
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'campaign indicator')} found, including {plural(len(files), 'payload file')}.")


# =============================================================== path-based

_TOOL_FILES = re.compile(
    r"(?i)(^|/)(mimikatz|lazagne|rubeus|seatbelt|sharphound|bloodhound|nanodump|pypykatz|safetykatz|winpeas|linpeas|chisel|ligolo|"
    r"rclone\.conf|ngrok\.ya?ml|[^/]*\.kdbx|ntds\.dit|sam\.hive|system\.hive|[^/]*loot[^/]*|[^/]*exfil[^/]*|creds?\.(txt|csv|json)|"
    r"passwords?\.(txt|csv|xlsx?|json)|[^/]*\.pcapng?)$"
)


@check(
    "WFX-010",
    "Offensive tooling and loot files",
    CAT,
    description="Files named after credential-theft/recon tools or that look like collected loot (password lists, hives, captures, rclone/ngrok configs) - ever committed on any branch.",
    recommendation="Remove the files, purge them from history and investigate the committer.",
    severity=Severity.HIGH,
    threat=PACK,
)
def tool_files(snap: Snapshot, ctx) -> Outcome:
    seen: dict[str, Finding] = {}
    for sha in reversed(snap.commit_order):
        c = snap.commits[sha]
        for fc in c.files:
            if fc.status != "A" or fc.path in seen or not _TOOL_FILES.search(fc.path):
                continue
            seen[fc.path] = Finding(
                check_id="WFX-010",
                title=f"Suspicious file committed: {fc.path.rsplit('/', 1)[-1]}",
                severity=Severity.HIGH,
                category=CAT,
                description=f"{fc.path} was added by {c.author} in {short(c.sha)} on {fmt_dt(c.author_time)}.",
                location=fc.path,
                actor=c.author,
                when=c.author_time,
                evidence={"commit": c.sha, "still_present": fc.path in ctx.default_paths},
                recommendation="Remove, purge from history and investigate.",
                threat=PACK,
                mitre=["T1588.002", "T1074"],
            )
    findings = list(seen.values())
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'suspicious file')} committed." if findings else "No offensive tooling or loot files found.")


# =============================================================== behavioural

@check(
    "WFX-011",
    "Poisoned pipeline execution: short-lived branches",
    CAT,
    description="Branches created and deleted within 24 hours without a pull request - the footprint of running a modified pipeline with the project's secrets and then removing the evidence. Escalated when the deleted branch changed pipeline files.",
    recommendation="Review pipeline runs for these branches; restrict CI triggers to protected branches and require approvals for service connections/variable groups.",
    severity=Severity.HIGH,
    requires=("pushes",),
    threat=PACK,
)
def ppe_branches(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for d in snap.deleted_branches:
        if d.source != "push-log" or d.lifetime_hours is None or d.lifetime_hours > 24 or d.pr_ids:
            continue
        pipeline_paths = [p for p in (d.touched_paths or []) if is_pipeline(p)]
        if pipeline_paths:
            sev, why = Severity.CRITICAL, f"changed pipeline definitions ({', '.join(pipeline_paths[:3])})"
        elif d.touched_paths is None:
            sev, why = (Severity.HIGH if d.lifetime_hours <= 2 else Severity.MEDIUM), "changed files unknown (commit no longer retrievable)"
        elif any(is_security_sensitive(p) for p in d.touched_paths):
            sev, why = Severity.MEDIUM, "changed build/security-sensitive files"
        else:
            continue
        same_actor = d.created_by and d.created_by == d.deleted_by
        findings.append(
            Finding(
                check_id="WFX-011",
                title=f"Short-lived branch '{d.name}' ({d.lifetime_hours:.1f} h, no PR)",
                severity=sev,
                category=CAT,
                description=f"'{d.name}' was created by {d.created_by or 'unknown'} on {fmt_dt(d.created_at)} and deleted by {d.deleted_by or 'unknown'} "
                f"{d.lifetime_hours:.1f} h later without a pull request; it {why}.",
                location=f"refs/heads/{d.name}@{short(d.last_sha)}",
                actor=d.deleted_by or d.created_by,
                when=d.deleted_at,
                evidence={"last_commit": d.last_sha, "same_actor_created_and_deleted": bool(same_actor), "touched_files": ", ".join((d.touched_paths or [])[:15]) or None},
                recommendation="Check pipeline runs triggered by this branch and which secrets/service connections they could reach.",
                threat=PACK,
                mitre=["T1195.002", "T1070"],
            )
        )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'short-lived branch', 'es')} match the PPE pattern." if findings else "No short-lived, PR-less branches touching sensitive files.")


@check(
    "WFX-012",
    "Pipeline definitions changed outside review",
    CAT,
    description="Unmerged branches whose own commits modify pipeline definitions and that have no pull request. If CI triggers on all branches, such a branch runs attacker-controlled steps with pipeline secrets.",
    recommendation="Limit CI triggers to protected branches, protect variable groups/service connections with approvals, and review these branches.",
    severity=Severity.HIGH,
    threat=PACK,
)
def pipeline_outside_review(snap: Snapshot, ctx) -> Outcome:
    findings = []
    for b in snap.branches:
        if b.kind in {"default", "mainline"} or b.merged or (snap.has("prs") and b.pr_ids):
            continue
        changed = []
        authors = set()
        for sha in ctx.unique_commits(b.sha):
            c = snap.commits[sha]
            for fc in c.files:
                if is_pipeline(fc.path):
                    changed.append(fc.path)
                    authors.add(c.author)
        if not changed:
            continue
        sev = Severity.HIGH if snap.has("prs") else Severity.MEDIUM
        findings.append(
            Finding(
                check_id="WFX-012",
                title=f"Branch '{b.name}' modifies pipelines without a PR",
                severity=sev,
                category=CAT,
                description=f"Unmerged commits on '{b.name}' by {', '.join(sorted(authors))} change {', '.join(sorted(set(changed))[:5])}.",
                location=f"refs/heads/{b.name}",
                actor=", ".join(sorted(authors)),
                when=b.last_commit_time,
                evidence={"pipeline_files": ", ".join(sorted(set(changed))), "tip": short(b.sha)},
                recommendation="Review the pipeline diff and the runs it triggered.",
                threat=PACK,
                mitre=["T1195.002"],
            )
        )
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'branch', 'es')} change pipelines outside review." if findings else "No unreviewed pipeline changes on open branches.")


@check(
    "WFX-013",
    "New identities touching CI/CD and security-sensitive files",
    CAT,
    description="Authors whose first commit in this repository is within the last 30 days of activity and who modified pipelines, build scripts, dependency manifests or git attributes.",
    recommendation="Verify the identity and review their sensitive changes.",
    severity=Severity.MEDIUM,
    threat=PACK,
)
def new_identities(snap: Snapshot, ctx) -> Outcome:
    if not snap.commit_order:
        return Outcome(summary="No commits.")
    latest = snap.commits[snap.commit_order[0]].commit_time
    first: dict[str, object] = {}
    for sha in reversed(snap.commit_order):
        c = snap.commits[sha]
        first.setdefault(c.author_email.lower(), c.author_time)
    if len(first) < 3:
        return Outcome(summary="Too few contributors to establish a baseline.")
    window = latest - timedelta(days=30)
    touched: dict[str, set[str]] = defaultdict(set)
    names: dict[str, str] = {}
    for sha in snap.commit_order:
        c = snap.commits[sha]
        email = c.author_email.lower()
        if first[email] < window:
            continue
        for fc in c.files:
            if is_security_sensitive(fc.path):
                touched[email].add(fc.path)
                names[email] = c.author
    findings = [
        Finding(
            check_id="WFX-013",
            title=f"New contributor {names[e]} changed sensitive files",
            severity=Severity.MEDIUM,
            category=CAT,
            description=f"{names[e]} <{e}> first committed on {fmt_dt(first[e])} and changed {', '.join(sorted(paths)[:5])}.",
            location=f"author:{e}",
            actor=names[e],
            when=first[e],
            evidence={"files": ", ".join(sorted(paths)[:20])},
            recommendation="Verify the identity and review these changes.",
            threat=PACK,
            mitre=["T1078"],
        )
        for e, paths in touched.items()
    ]
    noun = "new identity" if len(findings) == 1 else "new identities"
    return Outcome(findings=findings, summary=f"{len(findings)} {noun} touched sensitive files." if findings else "No new identities touching sensitive files.")


@check(
    "WFX-014",
    "Anti-forensic cleanup: bulk ref deletion",
    CAT,
    description="One identity deleting five or more branches/tags within an hour - typical of covering tracks or sabotage after an intrusion.",
    recommendation="Confirm the cleanup was planned; restore branches from their last commit ids if not.",
    severity=Severity.HIGH,
    requires=("pushes",),
    threat=PACK,
)
def bulk_deletions(snap: Snapshot, ctx) -> Outcome:
    by_actor: dict[str, list] = defaultdict(list)
    for u in snap.ref_updates:
        if u.kind == "delete" and u.time:
            by_actor[u.actor or "unknown"].append(u)
    findings = []
    for actor, events in by_actor.items():
        events.sort(key=lambda u: u.time)
        i = 0
        while i < len(events):
            j = i
            while j + 1 < len(events) and events[j + 1].time - events[i].time <= timedelta(hours=1):
                j += 1
            burst = events[i : j + 1]
            if len(burst) >= 5:
                findings.append(
                    Finding(
                        check_id="WFX-014",
                        title=f"{actor} deleted {len(burst)} refs within an hour",
                        severity=Severity.HIGH,
                        category=CAT,
                        description=f"Between {fmt_dt(burst[0].time)} and {fmt_dt(burst[-1].time)} {actor} deleted: "
                        + ", ".join(u.short_ref for u in burst[:12]) + ("…" if len(burst) > 12 else "") + ".",
                        location=f"bulk-delete:{actor}:{burst[0].time.isoformat()}",
                        actor=actor,
                        when=burst[0].time,
                        evidence={"refs": [u.ref for u in burst][:50]},
                        recommendation="Confirm intent; restore anything removed without approval.",
                        threat=PACK,
                        mitre=["T1070", "T1485"],
                    )
                )
                i = j + 1
            else:
                i += 1
    return Outcome(findings=findings, summary=f"{plural(len(findings), 'bulk deletion burst')}." if findings else "No bulk ref deletions.")
