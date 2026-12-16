"""Local summaries. Never serialize the raw options, diagnosis text or URLs."""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from .model import LAYERS, Report, Status


def snapshot(report: Report) -> dict:
    try:
        url = urlsplit(report.target)
        host = url.hostname or "—"
        if url.port:
            host += f":{url.port}"
    except ValueError:
        host = "—"
    return dict(start=report.started, host=host, profile=report.profile,
                route=report.options.get("route", "direct"), family=report.options.get("family", "auto"),
                seconds=round((report.finished or report.started) - report.started, 2),
                status=report.overall.value,
                counts={s.value: sum(c.status == s for c in report.checks) for s in Status},
                layers={key: report.layer_status(key).value for key, _ in LAYERS
                        if any(c.layer == key for c in report.checks)})


def compare(before: dict, after: dict) -> list[str]:
    result = []
    for key, label in LAYERS:
        a, b = (r["layers"].get(key, "—") for r in (before, after))
        if a != b:
            result.append(f"{label}  {a} → {b}")
    return result


class History:
    def __init__(self, path: Path):
        self.path = path

    def update(self, record=None, *, clear=False):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path, timeout=0.4)) as db, db:
            db.execute("CREATE TABLE IF NOT EXISTS runs (id INTEGER PRIMARY KEY, data TEXT NOT NULL)")
            if clear:
                db.execute("DELETE FROM runs")
            if record:
                db.execute("INSERT INTO runs(data) VALUES (?)", (json.dumps(record),))
                db.execute("DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY id DESC LIMIT 200)")
            return [json.loads(row[0]) for row in db.execute("SELECT data FROM runs ORDER BY id DESC")]
