"""Core data model: what the collectors gather and what checks produce."""

from __future__ import annotations

import dataclasses
import hashlib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import TYPE_CHECKING, Any, Iterable

if TYPE_CHECKING:  # pragma: no cover
    from ddf_paw.repo_url import RepoRef

ZERO_SHA = "0" * 40


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


# --------------------------------------------------------------------------- severity


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.INFO,
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)
SEVERITY_WEIGHT = {
    Severity.CRITICAL: 20,
    Severity.HIGH: 8,
    Severity.MEDIUM: 3,
    Severity.LOW: 1,
    Severity.INFO: 0,
}


def sev_rank(sev: Severity) -> int:
    return SEVERITY_ORDER.index(sev)


def sev_shift(sev: Severity, steps: int, floor: Severity = Severity.LOW) -> Severity:
    idx = max(sev_rank(floor), min(len(SEVERITY_ORDER) - 1, sev_rank(sev) + steps))
    if sev == Severity.INFO and steps <= 0:
        return Severity.INFO
    return SEVERITY_ORDER[idx]


def sev_max(items: Iterable[Severity], default: Severity = Severity.INFO) -> Severity:
    best = default
    for item in items:
        if sev_rank(item) > sev_rank(best):
            best = item
    return best


class Status(str, Enum):
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"
    NA = "na"


# --------------------------------------------------------------------------- results


def stable_id(*parts: Any) -> str:
    digest = hashlib.sha1("\x1f".join(str(p) for p in parts).encode("utf-8", "replace")).hexdigest()
    return digest[:12]


@dataclass
class Finding:
    check_id: str
    title: str
    severity: Severity
    category: str = ""
    description: str = ""
    location: str = ""
    actor: str | None = None
    when: datetime | None = None
    evidence: dict[str, Any] = field(default_factory=dict)
    recommendation: str = ""
    threat: str | None = None
    mitre: list[str] = field(default_factory=list)
    id: str = ""

    def __post_init__(self) -> None:
        if not self.id:
            self.id = "F-" + stable_id(self.check_id, self.title, self.location)


@dataclass
class CheckResult:
    id: str
    title: str
    category: str
    description: str
    recommendation: str
    status: Status
    severity: Severity
    summary: str
    findings: list[Finding] = field(default_factory=list)
    total_findings: int = 0
    threat: str | None = None
    requires: list[str] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)


# --------------------------------------------------------------------------- snapshot


@dataclass
class FileChange:
    status: str  # A, M, D, T
    path: str
    old_mode: str = ""
    new_mode: str = ""
    old_blob: str = ""
    new_blob: str = ""
    added: int | None = None
    deleted: int | None = None
    binary: bool = False


@dataclass
class Commit:
    sha: str
    parents: list[str]
    author: str
    author_email: str
    author_time: datetime
    committer: str
    committer_email: str
    commit_time: datetime
    subject: str
    files: list[FileChange] = field(default_factory=list)

    @property
    def is_merge(self) -> bool:
        return len(self.parents) > 1


@dataclass
class Branch:
    name: str
    sha: str
    kind: str
    last_commit_time: datetime | None = None
    last_author: str | None = None
    is_default: bool = False
    creator: str | None = None
    created_at: datetime | None = None
    merged: bool = False
    ahead: int | None = None
    behind: int | None = None
    stale: bool = False
    locked: bool = False
    pr_ids: list[int] = field(default_factory=list)


@dataclass
class DeletedBranch:
    name: str
    kind: str
    last_sha: str | None
    source: str  # push-log | merge-message | pr-ref
    deleted_by: str | None = None
    deleted_at: datetime | None = None
    created_by: str | None = None
    created_at: datetime | None = None
    merged: bool | None = None
    via_pr: int | None = None
    pr_ids: list[int] = field(default_factory=list)
    lifetime_hours: float | None = None
    touched_paths: list[str] | None = None


@dataclass
class PrComment:
    """One comment of a pull-request thread (kept in memory for the checks, never written to a report)."""

    thread_id: int
    comment_id: int
    author: str | None
    when: datetime | None
    text: str
    kind: str = "text"  # text | system | codeChange
    path: str | None = None  # file the thread is attached to
    url: str | None = None  # link to the comment, when the platform has one (GitHub)


@dataclass
class Reviewer:
    name: str
    unique: str
    vote: int = 0
    required: bool = False
    is_container: bool = False


@dataclass
class PullRequest:
    id: int
    title: str
    status: str  # active | completed | abandoned | merged | open
    author: str | None = None
    author_unique: str | None = None
    created: datetime | None = None
    closed: datetime | None = None
    source: str = ""
    target: str = ""
    is_draft: bool = False
    reviewers: list[Reviewer] = field(default_factory=list)
    merge_commit: str | None = None
    source_commit: str | None = None
    target_commit: str | None = None
    bypass_policy: bool = False
    bypass_reason: str | None = None
    delete_source_branch: bool | None = None
    merge_strategy: str | None = None
    closed_by: str | None = None
    url: str | None = None
    files: list[str] | None = None
    flags: list[str] = field(default_factory=list)
    description: str = ""
    comments: list[PrComment] | None = None  # None: the threads were not read
    prefix: str = "!"  # how the platform writes a pull request number: Azure DevOps !12, GitHub #12

    @property
    def label(self) -> str:
        return f"{self.prefix}{self.id}"

    @property
    def approvers(self) -> list[Reviewer]:
        return [r for r in self.reviewers if r.vote >= 5 and not r.is_container]

    @property
    def rejecters(self) -> list[Reviewer]:
        return [r for r in self.reviewers if r.vote <= -10]


@dataclass
class RefUpdate:
    push_id: int | None
    time: datetime | None
    actor: str | None
    actor_unique: str | None
    ref: str
    old: str
    new: str
    kind: str  # create | delete | update | force

    @property
    def short_ref(self) -> str:
        for prefix in ("refs/heads/", "refs/tags/"):
            if self.ref.startswith(prefix):
                return self.ref[len(prefix):]
        return self.ref

    @property
    def is_branch(self) -> bool:
        return self.ref.startswith("refs/heads/")

    @property
    def is_tag(self) -> bool:
        return self.ref.startswith("refs/tags/")


@dataclass
class Policy:
    id: Any
    type_name: str
    enabled: bool
    blocking: bool
    settings: dict[str, Any]
    scope: list[dict[str, Any]]
    is_deleted: bool = False


@dataclass
class AuditEvent:
    time: datetime | None
    actor: str | None
    action: str
    details: str
    area: str = ""


@dataclass
class ContentHit:
    rule_id: str
    check_id: str
    title: str
    severity: Severity
    path: str
    line: int
    snippet: str
    commit: str | None
    author: str | None
    time: datetime | None
    blob: str
    in_default: bool = False
    branches: list[str] = field(default_factory=list)
    secret_preview: str | None = None
    fingerprint: str | None = None
    mitre: list[str] = field(default_factory=list)
    threat: str | None = None
    note: str | None = None


@dataclass
class ScanWindow:
    """A date-range scan: only activity between `since` and `until` (inclusive, UTC-aware) is analysed."""

    since: datetime
    until: datetime
    until_now: bool = True  # "till date": re-scans move the end to the time of the re-scan

    def __post_init__(self) -> None:
        self.since = _aware(self.since)
        self.until = _aware(self.until)
        if self.since > self.until:
            raise ValueError("The start date is after the end date.")

    def contains(self, when: datetime | None) -> bool:
        return when is not None and self.since <= _aware(when) <= self.until

    def to_dict(self) -> dict[str, Any]:
        return {"mode": "range", "since": self.since.isoformat(), "until": self.until.isoformat(), "until_now": self.until_now}


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


@dataclass
class Snapshot:
    repo: "RepoRef"
    window: ScanWindow | None = None  # None: deep scan of the whole history
    platform: str | None = None  # "azure" | "github": whose API supplied pull requests, pushes and policies
    now: datetime = field(default_factory=utcnow)
    default_branch: str | None = None
    head_sha: str | None = None
    repo_meta: dict[str, Any] = field(default_factory=dict)
    commits: dict[str, Commit] = field(default_factory=dict)
    commit_order: list[str] = field(default_factory=list)  # newest first
    commit_messages: dict[str, str] = field(default_factory=dict)  # full message of commits matching MESSAGE_TERMS
    history_truncated: bool = False
    default_reachable: set[str] = field(default_factory=set)
    branches: list[Branch] = field(default_factory=list)
    tags: list[dict[str, Any]] = field(default_factory=list)
    deleted_branches: list[DeletedBranch] = field(default_factory=list)
    pull_requests: list[PullRequest] = field(default_factory=list)
    # Commits that reached the default branch through a pull request other than its merge commit
    # (GitHub rebase merges re-create every commit of the pull request).
    pr_landed: set[str] = field(default_factory=set)
    ref_updates: list[RefUpdate] = field(default_factory=list)
    policies: list[Policy] = field(default_factory=list)
    audit: list[AuditEvent] = field(default_factory=list)
    content_hits: list[ContentHit] = field(default_factory=list)
    capabilities: set[str] = field(default_factory=set)
    gaps: list[str] = field(default_factory=list)
    stats: dict[str, Any] = field(default_factory=dict)

    def has(self, *caps: str) -> bool:
        return all(c in self.capabilities for c in caps)

    @property
    def platform_name(self) -> str:
        """The platform whose API is (or would be) read, for messages."""
        return {"github": "GitHub", "azure": "Azure DevOps"}.get(self.platform or "", "Azure DevOps or GitHub")

    def in_window(self, commit: Commit) -> bool:
        """True in a deep scan; in a date-range scan, whether the commit was authored or committed in it."""
        w = self.window
        return w is None or w.contains(commit.commit_time) or w.contains(commit.author_time)

    def branch(self, name: str) -> Branch | None:
        for b in self.branches:
            if b.name == name:
                return b
        return None


# --------------------------------------------------------------------------- json


def jsonable(obj: Any) -> Any:
    """Recursively convert dataclasses / enums / datetimes into JSON-safe values."""
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, Enum):
        return obj.value
    if isinstance(obj, str):
        return obj
    if isinstance(obj, datetime):
        if obj.tzinfo is None:
            obj = obj.replace(tzinfo=timezone.utc)
        return obj.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {f.name: jsonable(getattr(obj, f.name)) for f in dataclasses.fields(obj)}
    if isinstance(obj, dict):
        return {str(k): jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set, frozenset)):
        return [jsonable(v) for v in obj]
    return str(obj)
