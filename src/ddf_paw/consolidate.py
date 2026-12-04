"""Consolidated report: merge the reports and reviewer verdicts of a batch of repositories.

Everything is derived from stored single-repository reports, so the consolidated view is
always consistent with what each repository's own report shows.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ddf_paw import __version__
from ddf_paw.models import SEVERITY_ORDER, Severity, sev_rank

SEVERITIES = [s.value for s in SEVERITY_ORDER]
_STATUS_RANK = {"fail": 3, "warn": 2, "pass": 1, "na": 0}
MAX_FINDINGS = 6000
TOP_PER_REPO = 3
TOP_TOTAL = 15


def _rank(sev: str) -> int:
    try:
        return sev_rank(Severity(sev))
    except ValueError:
        return 0


def grade_for(score: float) -> str:
    return "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"


def batch_status(scans: list[dict[str, Any]]) -> dict[str, Any]:
    """Overall state of a batch from its scans' status rows."""
    counts = Counter(s["status"] for s in scans)
    total = len(scans)
    finished = counts.get("done", 0) + counts.get("failed", 0)
    if total and finished == total:
        status = "done" if counts.get("done") else "failed"
    elif counts.get("running") or finished:
        status = "running"
    else:
        status = "queued"
    progress = sum(1.0 if s["status"] in ("done", "failed") else float(s.get("progress") or 0) for s in scans) / total if total else 1.0
    return {
        "status": status,
        "progress": round(progress, 4),
        "total": total,
        "done": counts.get("done", 0),
        "failed": counts.get("failed", 0),
        "running": counts.get("running", 0),
        "queued": counts.get("queued", 0),
    }


def batch_summary(batch: dict[str, Any], scans: list[dict[str, Any]]) -> dict[str, Any]:
    """Light-weight batch row for lists and progress polling (no reports are read)."""
    state = batch_status(scans)
    scores = [s["score"] for s in scans if s["status"] == "done" and s.get("score") is not None]
    totals: Counter[str] = Counter()
    for s in scans:
        for k, v in (s.get("totals") or {}).items():
            totals[k] += v
    avg = round(sum(scores) / len(scores)) if scores else None
    return {
        "id": batch["id"],
        "name": batch["name"],
        "org": batch.get("org"),
        "created_at": batch["created_at"],
        **state,
        "score": avg,
        "grade": grade_for(avg) if avg is not None else None,
        "min_score": min(scores) if scores else None,
        "totals": {k: totals.get(k, 0) for k in SEVERITIES},
        "scans": scans,
    }


def _repo_label(scan: dict[str, Any], report: dict[str, Any] | None) -> dict[str, Any]:
    repo = (report or {}).get("repo") or {}
    name = repo.get("repository") or (scan.get("display_name") or "").rsplit("/", 1)[-1] or scan["id"]
    project = repo.get("project")
    if project is None and scan.get("display_name") and scan["display_name"].count("/") >= 2:
        project = scan["display_name"].split("/")[1]
    return {"name": name, "project": project, "display_name": scan.get("display_name") or name}


def consolidate(
    batch: dict[str, Any],
    scans: list[dict[str, Any]],
    reports: dict[str, dict[str, Any]],
    verdicts: dict[str, dict[str, dict[str, Any]]],
) -> dict[str, Any]:
    """Merge single-repository reports into one consolidated report.

    ``scans`` are the batch's scan rows in selection order, ``reports`` maps scan id to the
    finished report and ``verdicts`` maps scan id to that scan's reviewer verdicts.
    """
    state = batch_status(scans)
    labels = {s["id"]: _repo_label(s, reports.get(s["id"])) for s in scans}
    done = [s for s in scans if s["id"] in reports]

    # ------------------------------------------------------------------ repositories
    repos: list[dict[str, Any]] = []
    for s in scans:
        sid = s["id"]
        rep = reports.get(sid)
        lab = labels[sid]
        row: dict[str, Any] = {
            "scan_id": sid,
            "name": lab["name"],
            "project": lab["project"],
            "display_name": lab["display_name"],
            "url": s["url"],
            "status": s["status"],
            "progress": s.get("progress"),
            "message": s.get("message"),
            "error": s.get("error"),
        }
        if rep:
            checklist = rep.get("checklist", [])
            v = verdicts.get(sid, {})
            reviewed = [c for c in checklist if (v.get(c["id"]) or {}).get("verdict")]
            threat_findings = sum(p.get("findings", 0) for p in rep.get("threat_packs", []))
            row.update(
                {
                    "score": rep.get("score"),
                    "grade": rep.get("grade"),
                    "totals": rep.get("totals", {}),
                    "default_branch": (rep.get("repo") or {}).get("default_branch"),
                    "scanned_at": rep.get("scanned_at"),
                    "scan": rep.get("scan") or {"mode": "deep"},
                    "duration_s": rep.get("duration_s"),
                    "checks_summary": rep.get("checks_summary", {}),
                    "failing": [c["id"] for c in checklist if c["status"] == "fail"],
                    "warning": [c["id"] for c in checklist if c["status"] == "warn"],
                    "threat_findings": threat_findings,
                    "gaps": rep.get("gaps", []),
                    "capabilities": rep.get("capabilities", []),
                    "stats": {
                        k: (rep.get("stats") or {}).get(k)
                        for k in ("commits", "branches_active", "branches_feature", "branches_stale", "branches_deleted",
                                  "prs_total", "prs_active", "prs_flagged", "secrets", "findings")
                    },
                    "review": {
                        "items": len(checklist),
                        "reviewed": len(reviewed),
                        "right": sum(1 for x in v.values() if x.get("verdict") == "right"),
                        "wrong": sum(1 for x in v.values() if x.get("verdict") == "wrong"),
                        "notes": sum(1 for x in v.values() if x.get("note")),
                    },
                }
            )
        repos.append(row)

    # ------------------------------------------------------------------ totals and score
    totals: Counter[str] = Counter()
    for s in done:
        for k, val in (reports[s["id"]].get("totals") or {}).items():
            totals[k] += val
    scores = [(reports[s["id"]].get("score"), s["id"]) for s in done if reports[s["id"]].get("score") is not None]
    score_block: dict[str, Any] = {"avg": None, "min": None, "max": None, "grade": None, "worst": None, "best": None,
                                   "grades": {}}
    if scores:
        avg = round(sum(x for x, _ in scores) / len(scores))
        worst = min(scores)
        best = max(scores)
        score_block = {
            "avg": avg,
            "grade": grade_for(avg),
            "min": worst[0],
            "max": best[0],
            "worst": worst[1],
            "best": best[1],
            "grades": dict(Counter(reports[sid].get("grade") for _, sid in scores)),
        }

    # ------------------------------------------------------------------ check matrix
    checks: dict[str, dict[str, Any]] = {}
    for s in done:
        sid = s["id"]
        v = verdicts.get(sid, {})
        for c in reports[sid].get("checklist", []):
            entry = checks.get(c["id"])
            if entry is None:
                entry = checks[c["id"]] = {
                    "id": c["id"], "title": c["title"], "category": c["category"], "threat": c.get("threat"),
                    "description": c.get("description"), "recommendation": c.get("recommendation"),
                    "severity": c["severity"], "cells": {}, "counts": Counter(), "total_findings": 0,
                    "_order": len(checks),
                }
            entry["cells"][sid] = {
                "status": c["status"],
                "severity": c["severity"],
                "findings": c.get("total_findings", 0),
                "summary": c.get("summary"),
                "verdict": (v.get(c["id"]) or {}).get("verdict"),
                "note": (v.get(c["id"]) or {}).get("note"),
            }
            entry["counts"][c["status"]] += 1
            entry["total_findings"] += c.get("total_findings", 0)
            if c["status"] in ("fail", "warn") and _rank(c["severity"]) > _rank(entry["severity"]):
                entry["severity"] = c["severity"]
    check_rows = []
    for entry in sorted(checks.values(), key=lambda e: e["_order"]):
        counts = entry.pop("counts")
        entry.pop("_order")
        entry["fail"] = counts.get("fail", 0)
        entry["warn"] = counts.get("warn", 0)
        entry["pass"] = counts.get("pass", 0)
        entry["na"] = counts.get("na", 0)
        entry["worst"] = max((c["status"] for c in entry["cells"].values()), key=lambda st: _STATUS_RANK.get(st, 0), default="na")
        check_rows.append(entry)

    # ------------------------------------------------------------------ findings and top anomalies
    findings: list[dict[str, Any]] = []
    top_candidates: list[dict[str, Any]] = []
    for s in done:
        sid = s["id"]
        rep = reports[sid]
        lab = labels[sid]
        v = verdicts.get(sid, {})
        top_ids = set(rep.get("top_anomalies", [])[:TOP_PER_REPO])
        for f in rep.get("findings", []):
            item = {
                **f,
                "key": f"{sid}:{f['id']}",
                "scan_id": sid,
                "repo": lab["name"],
                "project": lab["project"],
                "verdict": (v.get(f["id"]) or {}).get("verdict"),
                "note": (v.get(f["id"]) or {}).get("note"),
            }
            findings.append(item)
            if f["id"] in top_ids:
                top_candidates.append(item)
    # Most severe first, newest first within a severity (two stable sorts).
    findings.sort(key=lambda f: f.get("when") or "", reverse=True)
    findings.sort(key=lambda f: -_rank(f["severity"]))
    truncated = len(findings) > MAX_FINDINGS
    findings = findings[:MAX_FINDINGS]
    repo_score = {sid: (reports[sid].get("score") or 0) for sid in reports}
    top_candidates.sort(key=lambda f: (-_rank(f["severity"]), repo_score.get(f["scan_id"], 0)))
    top = [f["key"] for f in top_candidates[:TOP_TOTAL]]

    # ------------------------------------------------------------------ categories (non-info findings)
    cats: dict[str, Counter] = defaultdict(Counter)
    for f in findings:
        if f["severity"] != "info":
            cats[f["category"]][f["severity"]] += 1
    categories = sorted(
        ({"category": c, "total": sum(v.values()), **{k: v.get(k, 0) for k in SEVERITIES}} for c, v in cats.items()),
        key=lambda x: -x["total"],
    )

    # ------------------------------------------------------------------ threat packs
    packs: dict[str, dict[str, Any]] = {}
    for s in done:
        sid = s["id"]
        for p in reports[sid].get("threat_packs", []):
            pack = packs.get(p["id"])
            if pack is None:
                pack = packs[p["id"]] = {
                    "id": p["id"], "name": p["name"], "tagline": p.get("tagline"), "description": p.get("description"),
                    "references": p.get("references", []), "checks": list(p.get("checks", [])), "findings": 0,
                    "repos": [], "techniques": Counter(),
                }
            pack["findings"] += p.get("findings", 0)
    for pid, pack in packs.items():
        pack_findings = [f for f in findings if f.get("threat") == pid]
        by_repo: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for f in pack_findings:
            by_repo[f["scan_id"]].append(f)
            for m in f.get("mitre") or []:
                pack["techniques"][m] += 1
        for s in done:
            sid = s["id"]
            hits = by_repo.get(sid, [])
            sev = Counter(f["severity"] for f in hits)
            pack["repos"].append(
                {
                    "scan_id": sid,
                    "repo": labels[sid]["name"],
                    "project": labels[sid]["project"],
                    "findings": len(hits),
                    "worst": max((f["severity"] for f in hits), key=_rank, default=None),
                    "by_severity": {k: sev.get(k, 0) for k in SEVERITIES},
                    "by_check": dict(Counter(f["check_id"] for f in hits)),
                }
            )
        pack["repos"].sort(key=lambda r: (-_rank(r["worst"] or "info") if r["worst"] else 1, -r["findings"]))
        pack["techniques"] = [{"id": t, "count": n} for t, n in pack["techniques"].most_common()]
        pack["affected"] = sum(1 for r in pack["repos"] if r["findings"])
        pack["top"] = [f["key"] for f in pack_findings[:25]]

    # ------------------------------------------------------------------ reviewer notes and verdicts
    notes: list[dict[str, Any]] = []
    review = Counter()
    for s in done:
        sid = s["id"]
        rep = reports[sid]
        checklist = {c["id"]: c for c in rep.get("checklist", [])}
        by_fid = {f["id"]: f for f in rep.get("findings", [])}
        review["items"] += len(checklist)
        for item_id, v in verdicts.get(sid, {}).items():
            check = checklist.get(item_id)
            finding = by_fid.get(item_id)
            if check is None and finding is None:
                continue
            if v.get("verdict"):
                review[v["verdict"]] += 1
                if check is not None:
                    review["reviewed"] += 1
            if v.get("note"):
                review["notes"] += 1
            notes.append(
                {
                    "scan_id": sid,
                    "repo": labels[sid]["name"],
                    "project": labels[sid]["project"],
                    "item_id": item_id,
                    "kind": "check" if check is not None else "finding",
                    "check_id": item_id if check is not None else finding["check_id"],
                    "title": check["title"] if check is not None else finding["title"],
                    "severity": check["severity"] if check is not None else finding["severity"],
                    "status": check["status"] if check is not None else None,
                    "verdict": v.get("verdict"),
                    "note": v.get("note"),
                    "updated_at": v.get("updated_at"),
                }
            )
    notes.sort(key=lambda n: n.get("updated_at") or "", reverse=True)

    return {
        "schema": 1,
        "kind": "consolidated",
        "tool": {"name": "ddf-paw", "version": __version__},
        "batch": {"id": batch["id"], "name": batch["name"], "org": batch.get("org"), "created_at": batch["created_at"], **state},
        "repos": repos,
        # Every scan of a batch shares one mode: deep, or the same date range.
        "scan": next((r["scan"] for r in repos if r.get("scan")), {"mode": "deep"}),
        "score": score_block,
        "totals": {k: totals.get(k, 0) for k in SEVERITIES},
        "checks": check_rows,
        "categories": categories,
        "findings": findings,
        "findings_truncated": truncated,
        "top_anomalies": top,
        "threat_packs": list(packs.values()),
        "notes": notes,
        "review": {
            "items": review.get("items", 0),
            "reviewed": review.get("reviewed", 0),
            "right": review.get("right", 0),
            "wrong": review.get("wrong", 0),
            "notes": review.get("notes", 0),
        },
        "verdicts": {sid: verdicts.get(sid, {}) for sid in reports},
    }
