"""Core data types shared by every scanner and output."""

from __future__ import annotations

import hashlib
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

SEVERITIES = ("critical", "high", "medium", "info")
_RANK = {"info": 0, "medium": 1, "high": 2, "critical": 3}

# Checklist cell states.
PASS, FAIL, NA = "pass", "fail", "na"


def sev_rank(sev: str) -> int:
    return _RANK.get(sev, 0)


def max_sev(*sevs: str | None) -> str | None:
    best = None
    for s in sevs:
        if s and (best is None or sev_rank(s) > sev_rank(best)):
            best = s
    return best


def iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value: Any) -> datetime | None:
    """Parse the timestamp formats found in GitHub, AWS, Entra, GCP, Vault and K8s exports."""
    if value is None or value == "":
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e12:  # epoch milliseconds
            v /= 1000.0
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    text = str(value).strip()
    if text.isdigit():
        return parse_time(int(text))
    text = text.replace("Z", "+00:00").replace("z", "+00:00")
    if " " in text and "T" not in text[:11]:
        text = text.replace(" ", "T", 1)
    # Trim sub-microsecond precision (e.g. 2026-11-12T10:00:00.123456789+00:00).
    if "." in text:
        head, _, rest = text.partition(".")
        digits = ""
        i = 0
        while i < len(rest) and rest[i].isdigit():
            digits += rest[i]
            i += 1
        text = f"{head}.{digits[:6] or '0'}{rest[i:]}"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        for fmt in ("%Y-%m-%dT%H:%M:%S%z", "%d/%b/%Y:%H:%M:%S %z", "%Y/%m/%d %H:%M:%S"):
            try:
                dt = datetime.strptime(str(value).strip(), fmt)
                break
            except ValueError:
                continue
        else:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


@dataclass
class Finding:
    check: str
    severity: str
    title: str
    detail: str = ""
    repo: str | None = None  # "owner/name"; None for environment-level findings
    path: str | None = None
    line: int | None = None
    commit: str | None = None
    ref: str | None = None
    url: str | None = None
    source: str | None = None  # log file, API endpoint, "git history", ...
    time: str | None = None
    evidence: str | None = None
    version: str | None = None  # campaign payload generation (v1..v5)
    actor: str | None = None
    tags: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    @property
    def fingerprint(self) -> str:
        basis = "|".join(
            str(x or "") for x in (self.check, self.repo, self.title, self.path, self.line, self.commit, self.ref, self.source, self.evidence)
        )
        return hashlib.sha256(basis.encode("utf-8", "replace")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        out = {
            "id": self.fingerprint,
            "check": self.check,
            "severity": self.severity,
            "title": self.title,
            "detail": self.detail,
            "repo": self.repo,
        }
        for key in ("path", "line", "commit", "ref", "url", "source", "time", "evidence", "version", "actor"):
            val = getattr(self, key)
            if val not in (None, ""):
                out[key] = val
        if self.tags:
            out["tags"] = list(self.tags)
        if self.data:
            out["data"] = self.data
        return out


class Collector:
    """Findings plus coverage bookkeeping for one target (a repository or the environment).

    Every scanner states which checklist items it evaluated (`covered`) or could not evaluate
    (`skipped`, with the reason). A checklist cell is only ever shown as passed when the item was
    actually evaluated - lack of data is reported as "not checked", never as clean.
    """

    def __init__(self, target: str | None):
        self.target = target
        self.findings: list[Finding] = []
        self.covered: dict[str, list[str]] = {}
        self.skipped: dict[str, list[str]] = {}
        self.facts: dict[str, Any] = {}
        self.errors: list[str] = []
        self._seen: set[str] = set()
        self._lock = threading.Lock()

    def add(self, finding: Finding) -> Finding | None:
        if finding.repo is None:
            finding.repo = self.target
        fp = finding.fingerprint
        with self._lock:
            if fp in self._seen:
                return None
            self._seen.add(fp)
            self.findings.append(finding)
            self.covered.setdefault(finding.check, [])
        return finding

    def cover(self, item: str, note: str | None = None) -> None:
        with self._lock:
            notes = self.covered.setdefault(item, [])
            if note and note not in notes:
                notes.append(note)

    def skip(self, item: str, reason: str) -> None:
        with self._lock:
            reasons = self.skipped.setdefault(item, [])
            if reason not in reasons:
                reasons.append(reason)

    def error(self, message: str) -> None:
        with self._lock:
            if message not in self.errors:
                self.errors.append(message)
