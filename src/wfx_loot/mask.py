"""Secret masking and IOC defanging applied to every string wfx-loot emits."""

from __future__ import annotations

import re
from typing import Any

# Secret formats: each match is replaced by its first 4 and last 4 characters.
_SECRET_PATTERNS = [
    re.compile(r"(?<![0-9])[0-9]{8,10}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])"),  # Telegram bot token (also inside /bot<token>/)
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"),  # GitHub tokens
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{40,}\b"),
    re.compile(r"\b[A-Za-z0-9]{76}AZDO[A-Za-z0-9]{4}\b"),  # Azure DevOps PAT (84-character format)
    re.compile(r"(?<![A-Za-z0-9])[a-z2-7]{52}(?![A-Za-z0-9])"),  # Azure DevOps PAT (legacy 52-character base32)
    re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA)[A-Z0-9]{16}\b"),  # AWS access key ids
    re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"),  # Slack
    re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}"),  # Anthropic
    re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}"),  # OpenAI
    re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),  # Google API key
    re.compile(r"\bhf_[A-Za-z0-9]{30,}\b"),  # Hugging Face
    re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"),  # npm
    re.compile(r"\bpypi-[A-Za-z0-9_-]{50,}"),  # PyPI
    re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"),  # GitLab
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),  # JWT
    re.compile(r"\b[A-Za-z0-9+/]{40}(?=\s*$|\s*[\"',;])"),  # bare 40-char base64 (AWS secret style)
]
# key = value assignments whose value is secret-like.
_ASSIGN = re.compile(
    r"(?i)\b((?:[a-z0-9_]*?)(?:secret|password|passwd|token|api[_-]?key|private[_-]?key|access[_-]?key|credential)s?)"
    r"(\s*[:=]\s*[\"']?)([^\s\"',;}{$()]{8,})"
)
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")
_HEX40 = re.compile(r"^[0-9a-f]{40}$")
# Values that name a variable rather than hold a secret.
_REFERENCE = re.compile(r"(?i)^(process\.env|env\.|secrets\.|vars\.|os\.environ|github\.|inputs\.|steps\.|variables[.\[]|parameters\.|system\.|build\.)")


def mask_secret(value: str) -> str:
    """Show only the first 4 and last 4 characters."""
    if value is None:
        return value
    value = str(value)
    if len(value) <= 10:
        return "*" * len(value)
    return f"{value[:4]}{'*' * min(8, len(value) - 8)}{value[-4:]}"


def _mask_match(m: re.Match) -> str:
    text = m.group(0)
    if _HEX40.match(text):  # git object ids are not secrets
        return text
    return mask_secret(text)


def mask_text(text: str) -> str:
    if not text:
        return text
    text = _PEM.sub("-----BEGIN PRIVATE KEY----- [masked] -----END PRIVATE KEY-----", text)
    for pattern in _SECRET_PATTERNS:
        text = pattern.sub(_mask_match, text)

    def assign(m: re.Match) -> str:
        value = m.group(3)
        if value.startswith("$") or "*" in value or _REFERENCE.match(value):
            return m.group(0)
        return m.group(1) + m.group(2) + mask_secret(value)

    return _ASSIGN.sub(assign, text)


_IPV4 = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\.((?:25[0-5]|2[0-4]\d|1?\d?\d))(?![\d.]|\[)")
_SCHEME = re.compile(r"(?i)\bhttp(s?)://")
_TG_DOMAINS = re.compile(r"(?i)\b(api\.telegram|core\.telegram|telegram)\.(org|me)\b|(?<![\w.-])t\.me(?![\w-])")


def defang(text: str) -> str:
    """Defang IPv4 literals, URL schemes and Telegram hosts in evidence text."""
    if not text:
        return text
    text = _IPV4.sub(r"\1[.]\2", text)
    text = _SCHEME.sub(lambda m: f"hxxp{m.group(1)}://", text)

    def tg(m: re.Match) -> str:
        s = m.group(0)
        if s.lower() == "t.me":
            return "t[.]me"
        return f"{m.group(1)}[.]{m.group(2)}"

    return _TG_DOMAINS.sub(tg, text)


def refang(text: str) -> str:
    return (
        text.replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":")
        .replace("hxxps://", "https://")
        .replace("hxxp://", "http://")
    )


def safe_evidence(text: str, limit: int = 240) -> str:
    """Single-line, masked, defanged, length-limited snippet."""
    if text is None:
        return ""
    text = " ".join(str(text).replace("\r", " ").replace("\n", " ").split())
    text = defang(mask_text(text))
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return text


_NO_MASK_KEYS = {"id", "check", "severity", "commit", "sha", "fingerprint", "schema", "status"}


def scrub(obj: Any, key: str | None = None) -> Any:
    """Final pass over a whole report: mask every string value (defence in depth)."""
    if isinstance(obj, dict):
        return {k: scrub(v, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [scrub(v, key) for v in obj]
    if isinstance(obj, str) and key not in _NO_MASK_KEYS:
        return mask_text(obj)
    return obj
