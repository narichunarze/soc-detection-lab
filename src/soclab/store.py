"""SQLite event store: one row per event, one column per field name.

Keeping the native Sysmon/Security field names means a Sigma rule converted to SQL
runs here exactly as it would run against a SIEM that keeps the same names.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Iterable

META_COLUMNS = ("_dataset", "_row")


def _quote(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _value(v):
    if isinstance(v, bool):
        return int(v)
    if v is None or isinstance(v, (int, float, str)):
        return v
    return json.dumps(v, ensure_ascii=False)


class EventStore:
    def __init__(self, path: str | Path = ":memory:"):
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.execute('CREATE TABLE IF NOT EXISTS logs ("_dataset", "_row")')
        self.columns: set[str] = set(META_COLUMNS)

    def ensure_columns(self, names: Iterable[str]) -> None:
        # Column names are matched case-insensitively by SQLite, like Windows field names.
        known = {c.lower() for c in self.columns}
        for name in names:
            if name.lower() not in known:
                self.conn.execute(f"ALTER TABLE logs ADD COLUMN {_quote(name)}")
                self.columns.add(name)
                known.add(name.lower())

    def add_events(self, dataset_id: str, events: Iterable[dict]) -> int:
        events = list(events)
        keys: dict[str, None] = {}
        for e in events:
            for k in e:
                keys.setdefault(k, None)
        self.ensure_columns(keys)
        count = 0
        for i, e in enumerate(events):
            cols = ["_dataset", "_row", *e.keys()]
            vals = [dataset_id, i, *(_value(v) for v in e.values())]
            placeholders = ",".join("?" * len(cols))
            self.conn.execute(
                f"INSERT INTO logs ({','.join(_quote(c) for c in cols)}) VALUES ({placeholders})",
                vals,
            )
            count += 1
        self.conn.commit()
        return count

    def query(self, sql: str) -> list[sqlite3.Row]:
        """Run a query; add any missing column (as empty) and retry, so a rule that
        references a field absent from the data simply matches nothing."""
        for _ in range(20):
            try:
                return self.conn.execute(sql).fetchall()
            except sqlite3.OperationalError as exc:
                msg = str(exc)
                if msg.startswith("no such column: "):
                    self.ensure_columns([msg.split(": ", 1)[1]])
                    continue
                raise
        raise RuntimeError(f"could not run query: {sql}")

    def count(self) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM logs").fetchone()[0]
