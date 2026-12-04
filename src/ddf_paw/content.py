"""Content scanning engine: one pass over every blob in history, all rules at once.

Every file version ever committed (on any branch, including since-deleted files) is
scanned, so secrets that were "removed" in a later commit are still found.
Matched secret values are never stored: only a short preview and a fingerprint.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from typing import Callable

from ddf_paw.gitlocal import GitRepo
from ddf_paw.models import ContentHit, Severity, Snapshot, sev_rank, sev_shift
from ddf_paw.pathclass import is_binary_path, is_doc_or_test, matches
from ddf_paw.registry import ContentRule
from wfx_loot.mask import mask_text

PLACEHOLDER_RE = re.compile(
    r"(?i)(example|sample|dummy|changeme|change_me|your[_-]?|<[^>]*>|\$\{|\$\(|\{\{|%\(|%[A-Z_]+%|xxxx|\*\*\*|placeholder|"
    r"redacted|fake|lorem|todo|^null$|^none$|undefined|^password1?2?3?$|^secret$|^\.+$|insert|replace_?me|^[a-z_]+$)"
)

ZERO_BLOB = "0" * 40
MAX_HITS_PER_RULE = 300


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def redact(value: str) -> str:
    keep = 4 if len(value) > 12 else 2
    return f"{value[:keep]}…[{len(value)} chars]"


def _applies(rule: ContentRule, path: str) -> bool:
    if rule.include and not matches(path, rule.include):
        return False
    if rule.exclude and matches(path, rule.exclude):
        return False
    return True


def scan_content(
    snap: Snapshot,
    git: GitRepo,
    rules: list[ContentRule],
    max_blob_bytes: int,
    max_scan_bytes: int,
    branch_trees: dict[str, dict[str, str]],
    progress: Callable[[float, str], None] | None = None,
    window_only: bool = False,
) -> None:
    """window_only: a date-range scan - only file versions added by commits in the range (the only
    commits whose file changes were read), not the rest of the current tree."""
    # 1. earliest introduction of every blob (commit, path)
    first_seen: dict[str, tuple[str, str]] = {}
    for sha in reversed(snap.commit_order):
        commit = snap.commits[sha]
        for fc in commit.files:
            if fc.status == "D" or fc.new_blob == ZERO_BLOB or fc.new_mode.startswith("16"):
                continue
            if is_binary_path(fc.path):
                continue
            first_seen.setdefault(fc.new_blob, (sha, fc.path))

    default_tree = branch_trees.get(snap.default_branch or "", {})
    for blob, path in default_tree.items():
        if not is_binary_path(path) and not window_only:
            first_seen.setdefault(blob, ("", path))

    presence: dict[str, list[str]] = {}
    for branch, tree in branch_trees.items():
        for blob in tree:
            presence.setdefault(blob, []).append(branch)

    # 2. prioritise: default tree, then other branch tips, then history (newest first)
    sizes = git.blob_sizes(first_seen.keys())
    commit_rank = {sha: i for i, sha in enumerate(snap.commit_order)}

    def priority(blob: str) -> tuple[int, int]:
        tier = 0 if blob in default_tree else (1 if blob in presence else 2)
        sha = first_seen[blob][0]
        return tier, commit_rank.get(sha, 0)

    ordered = sorted((b for b in first_seen if b in sizes and sizes[b] <= max_blob_bytes), key=priority)
    budget = max_scan_bytes
    selected: list[str] = []
    for blob in ordered:
        if sizes[blob] > budget:
            continue
        budget -= sizes[blob]
        selected.append(blob)
    skipped = len(first_seen) - len(selected)

    # 3. scan
    hits: dict[tuple, ContentHit] = {}
    per_rule: Counter[str] = Counter()
    scanned_bytes = 0
    total = max(1, len(selected))
    for i, (blob, data) in enumerate(git.read_blobs(selected)):
        if progress and i % 250 == 0:
            progress(i / total, f"Scanned {i:,} of {len(selected):,} file versions")
        scanned_bytes += len(data)
        if b"\x00" in data[:8000]:
            continue
        text = data.decode("utf-8", "replace")
        commit_sha, path = first_seen[blob]
        commit = snap.commits.get(commit_sha)
        for rule in rules:
            if per_rule[rule.id] >= MAX_HITS_PER_RULE or not _applies(rule, path):
                continue
            count = 0
            for m in rule.pattern.finditer(text):
                hit = _make_hit(rule, m, text, path, blob, commit_sha, commit, blob in default_tree, presence.get(blob, []))
                if hit is None:
                    continue
                key = (rule.id, hit.fingerprint) if hit.fingerprint else (rule.id, path, hit.snippet)
                existing = hits.get(key)
                if existing is None:
                    hits[key] = hit
                    per_rule[rule.id] += 1
                else:
                    existing.in_default = existing.in_default or hit.in_default
                    existing.branches = sorted(set(existing.branches) | set(hit.branches))
                    if hit.time and existing.time and hit.time < existing.time:
                        existing.commit, existing.time, existing.author = hit.commit, hit.time, hit.author
                count += 1
                if count >= rule.max_per_blob:
                    break

    # 4. finalise severity using context
    for hit in hits.values():
        notes = []
        rule_threat = hit.threat
        if not hit.in_default and not hit.branches:
            notes.append("only in history - removed from every current branch, but still retrievable from git")
            if rule_threat:
                hit.severity = sev_shift(hit.severity, -1)
            elif hit.severity == Severity.CRITICAL:
                hit.severity = Severity.HIGH
        if is_doc_or_test(hit.path):
            notes.append("in a documentation/test path")
            hit.severity = sev_shift(hit.severity, -1)
        if notes:
            hit.note = "; ".join(notes)

    snap.content_hits = sorted(hits.values(), key=lambda h: (-sev_rank(h.severity), h.path, h.line))
    snap.stats.update(
        {
            "blobs_total": len(first_seen),
            "blobs_scanned": len(selected),
            "blobs_skipped": skipped,
            "bytes_scanned": scanned_bytes,
        }
    )
    if skipped:
        snap.gaps.append(
            f"{skipped:,} file versions were not content-scanned (over the per-file or total size budget)."
        )


def _make_hit(rule, m, text, path, blob, commit_sha, commit, in_default, branches) -> ContentHit | None:
    start = text.rfind("\n", 0, m.start()) + 1
    end = text.find("\n", m.end())
    if end == -1:
        end = len(text)
    line_text = text[start:end]
    if rule.allow_line is not None and rule.allow_line.search(line_text):
        return None

    preview = fingerprint = None
    snippet = line_text.strip()
    if rule.secret_group is not None:
        value = m.group(rule.secret_group) or ""
        if not value or PLACEHOLDER_RE.search(value):
            return None
        if rule.min_entropy and shannon_entropy(value) < rule.min_entropy:
            return None
        preview = redact(value)
        fingerprint = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]
        snippet = snippet.replace(value, preview)
    # Defence in depth: a non-secret rule can match a line that also holds a token
    # (e.g. a Telegram chat id next to /bot<token>/) - mask every known token format.
    snippet = mask_text(snippet)
    if len(snippet) > 220:
        anchor = snippet.find(m.group(0)[:24])
        rel = max(0, (anchor if anchor >= 0 else m.start() - start) - 60)
        snippet = ("…" if rel else "") + snippet[rel : rel + 200] + "…"

    severity = rule.severity
    if rule.escalate and matches(path, rule.escalate):
        severity = sev_shift(severity, +1)

    return ContentHit(
        rule_id=rule.id,
        check_id=rule.check_id,
        title=rule.title,
        severity=severity,
        path=path,
        line=text.count("\n", 0, m.start()) + 1,
        snippet=snippet,
        commit=commit_sha or None,
        author=commit.author if commit else None,
        time=commit.author_time if commit else None,
        blob=blob,
        in_default=in_default,
        branches=sorted(branches)[:8],
        secret_preview=preview,
        fingerprint=fingerprint,
        mitre=list(rule.mitre),
        threat=rule.threat,
    )
