"""Secret detection across all history, and insecure dependency sources."""

from __future__ import annotations

import re

from ddf_paw.checks.common import outcome_from_hits
from ddf_paw.models import Severity, Snapshot
from ddf_paw.pathclass import LOCKFILE_GLOBS
from ddf_paw.registry import ContentRule, Outcome, check, content_rule

CAT = "Secrets"
SE = "SE-001"


def _secret(id: str, title: str, pattern: str, sev: Severity, group: int = 1, entropy: float = 0.0, **kw) -> None:
    content_rule(
        ContentRule(
            id=id,
            check_id=SE,
            title=title,
            pattern=re.compile(pattern),
            severity=sev,
            secret_group=group,
            min_entropy=entropy,
            mitre=("T1552.001",),
            exclude=kw.pop("exclude", LOCKFILE_GLOBS),
            **kw,
        )
    )


_secret("private-key", "Private key", r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----[A-Za-z0-9+/=\s]{20,})", Severity.CRITICAL)
_secret("aws-access-key", "AWS access key ID", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", Severity.CRITICAL)
_secret("aws-secret-key", "AWS secret access key", r"(?i)aws.{0,25}(?:secret|private).{0,25}['\"=:\s]([A-Za-z0-9/+=]{40})\b", Severity.CRITICAL, entropy=3.5)
_secret("azure-storage-key", "Azure Storage account key", r"AccountKey=([A-Za-z0-9+/=]{60,100})", Severity.CRITICAL)
_secret("azure-sas", "Azure SAS token", r"\bsv=\d{4}-\d{2}-\d{2}&[^\s'\"]{0,300}?\bsig=([A-Za-z0-9%+/=]{30,})", Severity.HIGH)
_secret("azure-ado-pat", "Azure DevOps personal access token", r"\b([A-Za-z0-9]{52}AZDO[A-Za-z0-9]{4}|[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4})\b", Severity.CRITICAL)
_secret("azure-ado-pat-legacy", "Azure DevOps PAT (legacy format)", r"(?i)(?:pat|token|azure_devops|ado|vsts|password|pwd)[\w.\-]{0,20}['\"]?\s*[:=]\s*['\"]?([a-z2-7]{52})\b", Severity.HIGH, entropy=3.8)
_secret("azure-client-secret", "Azure AD client secret", r"\b([a-zA-Z0-9_~.]{3}\dQ~[a-zA-Z0-9_~.\-]{31,34})\b", Severity.CRITICAL)
_secret("azure-client-secret-assign", "Azure AD client secret (assignment)", r"(?i)(?:client_?secret|azure_?secret|arm_client_secret)['\"]?\s*[:=]\s*['\"]([A-Za-z0-9_~.\-]{30,44})['\"]", Severity.HIGH, entropy=3.5)
_secret("github-token", "GitHub token", r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82})\b", Severity.CRITICAL)
_secret("gitlab-token", "GitLab token", r"\b(glpat-[A-Za-z0-9\-_]{20})\b", Severity.CRITICAL)
_secret("slack-token", "Slack token", r"\b(xox[baprs]-[A-Za-z0-9-]{10,})\b", Severity.HIGH)
_secret("slack-webhook", "Slack incoming webhook", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})", Severity.MEDIUM)
_secret("teams-webhook", "Microsoft Teams webhook", r"(https://[a-z0-9-]+\.webhook\.office\.com/webhookb2/[A-Za-z0-9@\-/]{40,})", Severity.MEDIUM)
_secret("google-api-key", "Google API key", r"\b(AIza[0-9A-Za-z\-_]{35})\b", Severity.HIGH)
_secret("stripe-key", "Stripe live key", r"\b((?:sk|rk)_live_[0-9a-zA-Z]{24,})\b", Severity.CRITICAL)
_secret("sendgrid-key", "SendGrid API key", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b", Severity.HIGH)
_secret("npm-token", "npm access token", r"\b(npm_[A-Za-z0-9]{36})\b", Severity.HIGH)
_secret("npmrc-auth-token", "Registry auth token in .npmrc", r"_authToken\s*=\s*([A-Za-z0-9\-_.=]{20,})", Severity.HIGH)
_secret("nuget-key", "NuGet API key", r"\b(oy2[a-z0-9]{43})\b", Severity.HIGH)
_secret("jwt", "JSON Web Token", r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b", Severity.MEDIUM)
_secret("conn-string-password", "Connection string with password", r"(?i)(?:server|data source|host)=[^;\n]{1,200};[^\n]{0,300}?(?:password|pwd)=([^;'\"\s<>]{4,})", Severity.HIGH, entropy=2.5)
_secret("url-credentials", "Credentials embedded in URL", r"\b[a-z][a-z0-9+.\-]{1,15}://[^\s:/@'\"]{1,64}:([^\s:/@'\"$]{6,})@[a-z0-9.\-]+", Severity.HIGH, entropy=2.8)
_secret(
    "env-assignment",
    "Secret in environment/config assignment",
    r"(?im)^\s*(?:export\s+|set\s+|ENV\s+)?[A-Z0-9_.]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CLIENT_?SECRET)[A-Z0-9_.]*\s*[=:]\s*([^\s'\"#$%{<][^\s]{7,127})\s*$",
    Severity.HIGH,
    entropy=3.0,
    include=("*.env", "*.env.*", "*.properties", "*.ini", "*.cfg", "*.conf", "*.sh", "*.bash", "*.bat", "*.cmd", "*Dockerfile*", "*.envrc", "*.tfvars"),
)
_secret(
    "generic-secret",
    "Hard-coded password or secret",
    r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)\b['\"]?\s*[:=]\s*['\"]([^'\"\s]{8,128})['\"]",
    Severity.MEDIUM,
    entropy=3.2,
)

@check(
    SE,
    "Secrets in code and history",
    CAT,
    description="Every file version on every branch - including files and lines deleted later - is scanned for credentials (cloud keys, PATs, tokens, private keys, connection strings).",
    recommendation="Revoke and rotate each credential first, then purge it from history with git filter-repo and enable push protection / pre-commit secret scanning.",
    severity=Severity.CRITICAL,
)
def secrets_check(snap: Snapshot, ctx) -> Outcome:
    out = outcome_from_hits(snap, SE, CAT, "Rotate the credential immediately, then purge it from git history.", noun="secret")
    out.metrics["secrets"] = len(out.findings)
    return out


# --- supply chain ------------------------------------------------------------------

SC = "SC-001"
_MANIFESTS = ("*requirements*.txt", "*pip.conf", "*pip.ini", "*pyproject.toml", "*setup.cfg", "*.npmrc", "*package.json",
              "*nuget.config", "*NuGet.Config", "*.csproj", "*Directory.Packages.props", "*pom.xml", "*settings.xml",
              "*build.gradle*", "*Dockerfile*", "*azure-pipelines*.y*ml", "*.sh", "*.ps1")


def _sc(id: str, title: str, pattern: str, sev: Severity, include=_MANIFESTS) -> None:
    content_rule(ContentRule(id=id, check_id=SC, title=title, pattern=re.compile(pattern), severity=sev, include=include,
                             exclude=LOCKFILE_GLOBS, mitre=("T1195.001",)))


_sc("pip-extra-index", "pip --extra-index-url (dependency confusion risk)", r"(?i)--extra-index-url\s+\S+|extra-index-url\s*=", Severity.MEDIUM)
_sc("insecure-registry", "Package source over plain HTTP", r"(?i)(?:registry|index-url|source|url|repository)\s*[=:\"' ]+\s*['\"]?http://(?!localhost|127\.0\.0\.1)[^\s'\"<>]+", Severity.MEDIUM)
_sc("trusted-host", "TLS verification disabled for package source", r"(?i)--trusted-host\s+\S+|strict-ssl\s*=\s*false|sslverify\s*=\s*false|--insecure\b|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0", Severity.MEDIUM)
_sc("git-dependency", "Dependency fetched from a git URL", r"(?i)git\+(?:https?|ssh)://[^\s'\"]+|\"[\w@/.-]+\"\s*:\s*\"(?:git\+|github:)[^\"]+\"", Severity.LOW)
_sc("install-script", "npm lifecycle install script", r"\"(?:preinstall|postinstall|install)\"\s*:\s*\"[^\"]*(?:curl|wget|node -e|powershell|bash|sh -c|http)[^\"]*\"", Severity.HIGH, include=("*package.json",))


@check(
    SC,
    "Insecure dependency sources",
    "Supply chain",
    description="Package manager configuration that enables dependency confusion, plain-HTTP or unverified sources, git-URL dependencies and network-fetching install scripts.",
    recommendation="Use a single trusted upstream feed (Azure Artifacts with upstream sources), HTTPS only, and pinned versions.",
    severity=Severity.MEDIUM,
)
def supply_chain(snap: Snapshot, ctx) -> Outcome:
    return outcome_from_hits(snap, SC, "Supply chain", "Point the package source at a trusted HTTPS feed and pin versions.", noun="insecure source")
