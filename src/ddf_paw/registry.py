"""Registries for checks, content rules and threat packs.

Adding a new validation is one decorated function; adding a new threat pack is one
module in ddf_paw/threats/ that registers its checks/rules with `threat="<pack id>"`.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

from ddf_paw.models import Finding, PullRequest, Severity, Snapshot, Status


@dataclass
class Outcome:
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    status: Status | None = None
    metrics: dict[str, Any] = field(default_factory=dict)


CheckFn = Callable[[Snapshot, Any], Outcome]


@dataclass
class CheckSpec:
    id: str
    title: str
    category: str
    description: str
    recommendation: str
    severity: Severity
    requires: tuple[str, ...]
    threat: str | None
    fn: CheckFn
    order: int = 0


@dataclass
class ContentRule:
    id: str
    check_id: str
    title: str
    pattern: re.Pattern[str]
    severity: Severity
    include: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    secret_group: int | None = None
    min_entropy: float = 0.0
    escalate: tuple[str, ...] = ()
    allow_line: re.Pattern[str] | None = None
    mitre: tuple[str, ...] = ()
    threat: str | None = None
    max_per_blob: int = 3


@dataclass
class ThreatPack:
    id: str
    name: str
    tagline: str
    description: str
    references: list[str] = field(default_factory=list)


CHECKS: dict[str, CheckSpec] = {}
CONTENT_RULES: list[ContentRule] = []
THREAT_PACKS: dict[str, ThreatPack] = {}
# Pull requests a threat pack wants read first when comment threads are budgeted (DDF_MAX_PR_THREADS).
PR_INTEREST: list[Callable[[PullRequest], bool]] = []
# Words whose commits get their full message (subject and body) collected in Snapshot.commit_messages.
MESSAGE_TERMS: list[str] = []
_order = [0]


def check(
    id: str,
    title: str,
    category: str,
    *,
    description: str,
    recommendation: str,
    severity: Severity,
    requires: tuple[str, ...] = ("git",),
    threat: str | None = None,
) -> Callable[[CheckFn], CheckFn]:
    def deco(fn: CheckFn) -> CheckFn:
        if id in CHECKS:
            raise ValueError(f"Duplicate check id {id}")
        _order[0] += 1
        CHECKS[id] = CheckSpec(id, title, category, description, recommendation, severity, requires, threat, fn, _order[0])
        return fn

    return deco


def content_rule(rule: ContentRule) -> ContentRule:
    CONTENT_RULES.append(rule)
    return rule


def pr_interest(fn: Callable[[PullRequest], bool]) -> Callable[[PullRequest], bool]:
    PR_INTEREST.append(fn)
    return fn


def threat_pack(pack: ThreatPack) -> ThreatPack:
    THREAT_PACKS[pack.id] = pack
    return pack


def load_all() -> None:
    """Import every module that registers checks (idempotent)."""
    from ddf_paw.checks import branches, pull_requests, history, secrets, policies  # noqa: F401  (order = checklist order)
    from ddf_paw import threats  # noqa: F401

    threats.load_packs()
