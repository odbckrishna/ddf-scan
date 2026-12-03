"""SQLite persistence for scans and reviewer verdicts (local file, no external DB)."""

from __future__ import annotations

import json
import sqlite3
import threading
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    display_name TEXT,
    provider TEXT,
    status TEXT NOT NULL,
    stage TEXT,
    progress REAL DEFAULT 0,
    message TEXT,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    error TEXT,
    score INTEGER,
    grade TEXT,
    totals TEXT,
    report TEXT
);
CREATE INDEX IF NOT EXISTS scans_created ON scans(created_at DESC);
CREATE TABLE IF NOT EXISTS verdicts (
    scan_id TEXT NOT NULL,
    item_id TEXT NOT NULL,
    verdict TEXT,
    note TEXT,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (scan_id, item_id)
);
CREATE TABLE IF NOT EXISTS batches (
    id TEXT PRIMARY KEY,
    name TEXT,
    org TEXT,
    created_at TEXT NOT NULL,
    scan_ids TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS batches_created ON batches(created_at DESC);
"""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


class Store:
    def __init__(self, path: Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(str(path), check_same_thread=False)
        self._db.row_factory = sqlite3.Row
        with self._lock:
            self._db.execute("PRAGMA journal_mode=WAL")
            self._db.executescript(_SCHEMA)
            columns = {r[1] for r in self._db.execute("PRAGMA table_info(scans)")}
            if "batch_id" not in columns:  # databases created before consolidated reports existed
                self._db.execute("ALTER TABLE scans ADD COLUMN batch_id TEXT")
            self._db.execute("CREATE INDEX IF NOT EXISTS scans_batch ON scans(batch_id)")
            self._db.execute(
                "UPDATE scans SET status='failed', error='Interrupted (server restarted)' WHERE status IN ('queued','running')"
            )
            self._db.commit()
        # Finished reports never change: keep a few parsed ones around for consolidated views.
        self._reports: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._reports_max = 64

    def _exec(self, sql: str, args: tuple = ()) -> None:
        with self._lock:
            self._db.execute(sql, args)
            self._db.commit()

    def _one(self, sql: str, args: tuple = ()) -> sqlite3.Row | None:
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def _all(self, sql: str, args: tuple = ()) -> list[sqlite3.Row]:
        with self._lock:
            return self._db.execute(sql, args).fetchall()

    # ------------------------------------------------------------------ scans

    def create(self, scan_id: str, url: str, display_name: str, provider: str, batch_id: str | None = None) -> None:
        self._exec(
            "INSERT INTO scans (id, url, display_name, provider, status, stage, progress, message, created_at, batch_id) "
            "VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan_id, url, display_name, provider, "queued", "queued", 0.0, "Waiting for a worker", _now(), batch_id),
        )

    def progress(self, scan_id: str, stage: str, progress: float, message: str) -> None:
        self._exec(
            "UPDATE scans SET status='running', stage=?, progress=?, message=? WHERE id=?",
            (stage, round(progress, 4), message[:300], scan_id),
        )

    def finish(self, scan_id: str, report: dict[str, Any]) -> None:
        self._exec(
            "UPDATE scans SET status='done', stage='done', progress=1, message='Complete', finished_at=?, score=?, grade=?, totals=?, report=? WHERE id=?",
            (_now(), report.get("score"), report.get("grade"), json.dumps(report.get("totals", {})), json.dumps(report), scan_id),
        )

    def fail(self, scan_id: str, error: str) -> None:
        self._exec(
            "UPDATE scans SET status='failed', finished_at=?, error=?, message='Failed' WHERE id=?",
            (_now(), error[:2000], scan_id),
        )

    _LIGHT = ("id, url, display_name, provider, status, stage, progress, message, created_at, finished_at, error, "
              "score, grade, totals, batch_id")

    def get(self, scan_id: str, with_report: bool = True) -> dict[str, Any] | None:
        cols = "*" if with_report else self._LIGHT
        row = self._one(f"SELECT {cols} FROM scans WHERE id=?", (scan_id,))
        if row is None:
            return None
        out = self._row(row)
        if with_report and row["report"]:
            out["report"] = json.loads(row["report"])
        return out

    def report(self, scan_id: str) -> dict[str, Any] | None:
        """Parsed report of a finished scan (cached; callers must not mutate it)."""
        with self._lock:
            cached = self._reports.get(scan_id)
            if cached is not None:
                self._reports.move_to_end(scan_id)
                return cached
            row = self._db.execute("SELECT report FROM scans WHERE id=? AND status='done'", (scan_id,)).fetchone()
        if row is None or not row["report"]:
            return None
        report = json.loads(row["report"])
        with self._lock:
            self._reports[scan_id] = report
            while len(self._reports) > self._reports_max:
                self._reports.popitem(last=False)
        return report

    def list(self, limit: int = 50, standalone: bool = False) -> list[dict[str, Any]]:
        where = "WHERE batch_id IS NULL " if standalone else ""
        rows = self._all(f"SELECT {self._LIGHT} FROM scans {where}ORDER BY created_at DESC LIMIT ?", (limit,))
        return [self._row(r) for r in rows]

    def delete(self, scan_id: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
            self._db.execute("DELETE FROM verdicts WHERE scan_id=?", (scan_id,))
            self._db.commit()
            self._reports.pop(scan_id, None)
            return cur.rowcount > 0

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "url": row["url"],
            "display_name": row["display_name"],
            "provider": row["provider"],
            "status": row["status"],
            "stage": row["stage"],
            "progress": row["progress"],
            "message": row["message"],
            "created_at": row["created_at"],
            "finished_at": row["finished_at"],
            "error": row["error"],
            "score": row["score"],
            "grade": row["grade"],
            "totals": json.loads(row["totals"]) if row["totals"] else None,
            "batch_id": row["batch_id"],
        }

    # ------------------------------------------------------------------ verdicts

    def set_verdict(self, scan_id: str, item_id: str, verdict: str | None, note: str | None) -> None:
        if verdict is None and not note:
            self._exec("DELETE FROM verdicts WHERE scan_id=? AND item_id=?", (scan_id, item_id))
            return
        self._exec(
            "INSERT INTO verdicts (scan_id, item_id, verdict, note, updated_at) VALUES (?,?,?,?,?) "
            "ON CONFLICT(scan_id, item_id) DO UPDATE SET verdict=excluded.verdict, note=excluded.note, updated_at=excluded.updated_at",
            (scan_id, item_id, verdict, note, _now()),
        )

    def verdicts(self, scan_id: str) -> dict[str, dict[str, Any]]:
        rows = self._all("SELECT item_id, verdict, note, updated_at FROM verdicts WHERE scan_id=?", (scan_id,))
        return {r["item_id"]: {"verdict": r["verdict"], "note": r["note"], "updated_at": r["updated_at"]} for r in rows}

    def verdicts_for(self, scan_ids: list[str]) -> dict[str, dict[str, dict[str, Any]]]:
        out: dict[str, dict[str, dict[str, Any]]] = {sid: {} for sid in scan_ids}
        if not scan_ids:
            return out
        marks = ",".join("?" * len(scan_ids))
        rows = self._all(f"SELECT scan_id, item_id, verdict, note, updated_at FROM verdicts WHERE scan_id IN ({marks})", tuple(scan_ids))
        for r in rows:
            out[r["scan_id"]][r["item_id"]] = {"verdict": r["verdict"], "note": r["note"], "updated_at": r["updated_at"]}
        return out

    # ------------------------------------------------------------------ batches (multi-repository scans)

    def create_batch(self, batch_id: str, name: str, org: str | None, scan_ids: list[str]) -> None:
        self._exec(
            "INSERT INTO batches (id, name, org, created_at, scan_ids) VALUES (?,?,?,?,?)",
            (batch_id, name, org, _now(), json.dumps(scan_ids)),
        )

    def get_batch(self, batch_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT * FROM batches WHERE id=?", (batch_id,))
        if row is None:
            return None
        return {"id": row["id"], "name": row["name"], "org": row["org"], "created_at": row["created_at"],
                "scan_ids": json.loads(row["scan_ids"])}

    def list_batches(self, limit: int = 30) -> list[dict[str, Any]]:
        rows = self._all("SELECT * FROM batches ORDER BY created_at DESC LIMIT ?", (limit,))
        return [{"id": r["id"], "name": r["name"], "org": r["org"], "created_at": r["created_at"],
                 "scan_ids": json.loads(r["scan_ids"])} for r in rows]

    def batch_scans(self, batch: dict[str, Any]) -> list[dict[str, Any]]:
        """Scan rows (without reports) of a batch, in the order the repositories were selected."""
        ids = batch["scan_ids"]
        if not ids:
            return []
        marks = ",".join("?" * len(ids))
        rows = {r["id"]: self._row(r) for r in self._all(f"SELECT {self._LIGHT} FROM scans WHERE id IN ({marks})", tuple(ids))}
        return [rows[i] for i in ids if i in rows]

    def delete_batch(self, batch_id: str) -> bool:
        batch = self.get_batch(batch_id)
        if batch is None:
            return False
        with self._lock:
            for sid in batch["scan_ids"]:
                self._db.execute("DELETE FROM scans WHERE id=?", (sid,))
                self._db.execute("DELETE FROM verdicts WHERE scan_id=?", (sid,))
                self._reports.pop(sid, None)
            self._db.execute("DELETE FROM batches WHERE id=?", (batch_id,))
            self._db.commit()
        return True
