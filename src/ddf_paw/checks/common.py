"""Helpers shared by check modules."""

from __future__ import annotations

from datetime import datetime

from ddf_paw.models import ContentHit, Finding, Severity, Snapshot, sev_max
from ddf_paw.registry import Outcome


def short(sha: str | None) -> str:
    return (sha or "")[:8]


def fmt_dt(dt: datetime | None) -> str:
    return dt.strftime("%Y-%m-%d %H:%M UTC") if dt else "unknown time"


def plural(n: int, word: str, suffix: str = "s") -> str:
    return f"{n:,} {word}{'' if n == 1 else suffix}"


def days_between(a: datetime | None, b: datetime | None) -> float | None:
    if a is None or b is None:
        return None
    return (b - a).total_seconds() / 86400


def hits_for(snap: Snapshot, check_id: str) -> list[ContentHit]:
    return [h for h in snap.content_hits if h.check_id == check_id]


def finding_from_hit(hit: ContentHit, category: str, recommendation: str) -> Finding:
    where = f"{hit.path}:{hit.line}"
    evidence = {
        "file": hit.path,
        "line": hit.line,
        "snippet": hit.snippet,
        "rule": hit.rule_id,
        "introduced_in": short(hit.commit) or "current tree",
        "present_on_default_branch": hit.in_default,
    }
    if hit.branches:
        evidence["present_on_branches"] = ", ".join(hit.branches)
    if hit.secret_preview:
        evidence["secret_preview"] = hit.secret_preview
        evidence["fingerprint"] = hit.fingerprint
    if hit.note:
        evidence["context"] = hit.note
    description = f"{hit.title} in {where}"
    if hit.note:
        description += f" ({hit.note})"
    return Finding(
        check_id=hit.check_id,
        title=hit.title,
        severity=hit.severity,
        category=category,
        description=description + ".",
        location=where if not hit.fingerprint else f"{where}#{hit.fingerprint}",
        actor=hit.author,
        when=hit.time,
        evidence=evidence,
        recommendation=recommendation,
        threat=hit.threat,
        mitre=list(hit.mitre),
    )


def outcome_from_hits(snap: Snapshot, check_id: str, category: str, recommendation: str, noun: str = "indicator") -> Outcome:
    hits = hits_for(snap, check_id)
    findings = [finding_from_hit(h, category, recommendation) for h in hits]
    scanned = snap.stats.get("blobs_scanned", 0)
    if not findings:
        return Outcome(summary=f"No {noun}s found in {scanned:,} scanned file versions.")
    live = sum(1 for h in hits if h.in_default or h.branches)
    worst = sev_max(f.severity for f in findings)
    summary = (
        f"{plural(len(findings), noun)} found ({live} on current branches, "
        f"{len(findings) - live} history-only); worst severity {worst.value}."
    )
    return Outcome(findings=findings, summary=summary)


def aggregate(check_id: str, title: str, severity: Severity, category: str, items: list[str], description: str, recommendation: str, location: str, **evidence) -> Finding:
    shown = items[:60]
    ev = dict(evidence)
    ev["count"] = len(items)
    ev["items"] = shown
    if len(items) > len(shown):
        ev["truncated"] = f"{len(items) - len(shown)} more not shown"
    return Finding(
        check_id=check_id,
        title=title,
        severity=severity,
        category=category,
        description=description,
        location=location,
        evidence=ev,
        recommendation=recommendation,
    )
