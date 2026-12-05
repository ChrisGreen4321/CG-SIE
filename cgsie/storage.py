"""SQLite event & alert store with FTS5 full-text search.

One file, WAL mode, no server. Hot columns are indexed; the full event
is kept as JSON so any field remains queryable via json_extract().
"""
from __future__ import annotations

import ipaddress
import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Iterable

from . import registry

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS events (
    rowid INTEGER PRIMARY KEY,
    id TEXT UNIQUE, ts REAL, dataset TEXT, category TEXT, action TEXT, outcome TEXT,
    severity INTEGER, host TEXT, user TEXT, src_ip TEXT, dst_ip TEXT, message TEXT, doc TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_dataset ON events(dataset, ts);
CREATE INDEX IF NOT EXISTS ix_events_src ON events(src_ip, ts);
CREATE INDEX IF NOT EXISTS ix_events_user ON events(user, ts);
CREATE INDEX IF NOT EXISTS ix_events_host ON events(host, ts);
CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(message, content='events', content_rowid='rowid');
CREATE TRIGGER IF NOT EXISTS events_ai AFTER INSERT ON events BEGIN
  INSERT INTO events_fts(rowid, message) VALUES (new.rowid, new.message);
END;
CREATE TRIGGER IF NOT EXISTS events_ad AFTER DELETE ON events BEGIN
  INSERT INTO events_fts(events_fts, rowid, message) VALUES ('delete', old.rowid, old.message);
END;

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY, ts REAL, rule_id TEXT, title TEXT, severity TEXT, risk INTEGER,
    status TEXT DEFAULT 'new', entity TEXT, mitre TEXT, event_ids TEXT, details TEXT,
    assignee TEXT, case_id INTEGER, updated REAL
);
CREATE INDEX IF NOT EXISTS ix_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS ix_alerts_status ON alerts(status);

CREATE TABLE IF NOT EXISTS cases (
    id INTEGER PRIMARY KEY, ts REAL, title TEXT, status TEXT DEFAULT 'open', severity TEXT,
    assignee TEXT, notes TEXT, updated REAL
);

CREATE TABLE IF NOT EXISTS iocs (
    value TEXT PRIMARY KEY, type TEXT, source TEXT, confidence INTEGER, added REAL, expires REAL
);

CREATE TABLE IF NOT EXISTS audit (
    id INTEGER PRIMARY KEY, ts REAL, actor TEXT, action TEXT, details TEXT
);

CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT);
"""

def _cidr_match(value, net):
    if value is None:
        return 0
    try:
        return int(ipaddress.ip_address(str(value)) in ipaddress.ip_network(net, strict=False))
    except ValueError:
        return 0


def _prepare(conn: sqlite3.Connection) -> sqlite3.Connection:
    conn.create_function("cidr_match", 2, _cidr_match, deterministic=True)
    return conn


registry.provides("storage.embedded", "storage")
registry.provides("search.full_text", "storage")
registry.provides("storage.retention", "storage")
registry.provides("audit.log", "storage")
registry.provides("case.management", "storage")


class Store:
    def __init__(self, path: str | Path = ":memory:"):
        if str(path) != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = str(path)
        self._local = threading.local()
        self._write_lock = threading.Lock()
        self._mem_conn = _prepare(sqlite3.connect(":memory:", check_same_thread=False)) if self.path == ":memory:" else None
        self.conn.executescript(SCHEMA)

    @property
    def conn(self) -> sqlite3.Connection:
        if self._mem_conn is not None:
            return self._mem_conn
        c = getattr(self._local, "conn", None)
        if c is None:
            c = _prepare(sqlite3.connect(self.path, timeout=30, check_same_thread=False))
            self._local.conn = c
        return c

    # ---------------- events
    def insert_events(self, events: Iterable[dict]) -> int:
        rows = []
        for e in events:
            rows.append((
                e.get("event.id"), e.get("@timestamp"), e.get("event.dataset"), e.get("event.category"),
                e.get("event.action"), e.get("event.outcome"), int(e.get("event.severity") or 0),
                e.get("host.name"), e.get("user.name"), e.get("source.ip"), e.get("destination.ip"),
                str(e.get("message") or ""), json.dumps(e, default=str),
            ))
        if not rows:
            return 0
        with self._write_lock, self.conn:
            self.conn.executemany(
                "INSERT OR IGNORE INTO events(id, ts, dataset, category, action, outcome, severity, host, user,"
                " src_ip, dst_ip, message, doc) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        return len(rows)

    def query(self, sql: str, params: Iterable = ()) -> list[tuple]:
        return self.conn.execute(sql, tuple(params)).fetchall()

    def get_events(self, ids: list[str]) -> list[dict]:
        if not ids:
            return []
        q = ",".join("?" * len(ids))
        return [json.loads(r[0]) for r in self.query(f"SELECT doc FROM events WHERE id IN ({q})", ids)]

    def count_events(self) -> int:
        return self.query("SELECT count(*) FROM events")[0][0]

    def purge(self, retention_days: float) -> int:
        cutoff = time.time() - retention_days * 86400
        with self._write_lock, self.conn:
            cur = self.conn.execute("DELETE FROM events WHERE ts < ?", (cutoff,))
            self.conn.execute("DELETE FROM iocs WHERE expires IS NOT NULL AND expires < ?", (time.time(),))
        return cur.rowcount

    # ---------------- alerts & cases
    def insert_alert(self, a: dict) -> int:
        with self._write_lock, self.conn:
            cur = self.conn.execute(
                "INSERT INTO alerts(ts, rule_id, title, severity, risk, status, entity, mitre, event_ids, details, updated)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (a["ts"], a["rule_id"], a["title"], a["severity"], a.get("risk", 0), a.get("status", "new"),
                 a.get("entity"), json.dumps(a.get("mitre", [])), json.dumps(a.get("event_ids", [])),
                 json.dumps(a.get("details", {}), default=str), time.time()))
        return cur.lastrowid

    ALERT_COLS = ("id", "ts", "rule_id", "title", "severity", "risk", "status", "entity", "mitre",
                  "event_ids", "details", "assignee", "case_id", "updated")

    def _alert_row(self, r: tuple) -> dict:
        d = dict(zip(self.ALERT_COLS, r))
        for k in ("mitre", "event_ids", "details"):
            d[k] = json.loads(d[k] or "null")
        return d

    def alerts(self, status: str | None = None, limit: int = 200, since: float = 0) -> list[dict]:
        sql = f"SELECT {','.join(self.ALERT_COLS)} FROM alerts WHERE ts >= ?"
        params: list = [since]
        if status:
            sql += " AND status = ?"
            params.append(status)
        sql += " ORDER BY ts DESC LIMIT ?"
        params.append(limit)
        return [self._alert_row(r) for r in self.query(sql, params)]

    def alert(self, alert_id: int) -> dict | None:
        rows = self.query(f"SELECT {','.join(self.ALERT_COLS)} FROM alerts WHERE id=?", (alert_id,))
        return self._alert_row(rows[0]) if rows else None

    def update_alert(self, alert_id: int, actor: str = "system", **fields) -> None:
        allowed = {k: v for k, v in fields.items() if k in ("status", "assignee", "case_id", "severity")}
        if not allowed:
            return
        sets = ", ".join(f"{k}=?" for k in allowed)
        with self._write_lock, self.conn:
            self.conn.execute(f"UPDATE alerts SET {sets}, updated=? WHERE id=?",
                              (*allowed.values(), time.time(), alert_id))
        self.audit(actor, "alert.update", {"id": alert_id, **allowed})

    def create_case(self, title: str, severity: str, alert_ids: list[int], actor: str = "system") -> int:
        with self._write_lock, self.conn:
            cur = self.conn.execute("INSERT INTO cases(ts, title, severity, updated) VALUES (?,?,?,?)",
                                    (time.time(), title, severity, time.time()))
            cid = cur.lastrowid
            for aid in alert_ids:
                self.conn.execute("UPDATE alerts SET case_id=?, status='in_progress' WHERE id=?", (cid, aid))
        self.audit(actor, "case.create", {"id": cid, "alerts": alert_ids})
        return cid

    def cases(self) -> list[dict]:
        cols = ("id", "ts", "title", "status", "severity", "assignee", "notes", "updated")
        return [dict(zip(cols, r)) for r in self.query(f"SELECT {','.join(cols)} FROM cases ORDER BY ts DESC")]

    # ---------------- misc
    def audit(self, actor: str, action: str, details: dict) -> None:
        with self._write_lock, self.conn:
            self.conn.execute("INSERT INTO audit(ts, actor, action, details) VALUES (?,?,?,?)",
                              (time.time(), actor, action, json.dumps(details, default=str)))

    def kv_get(self, k: str, default=None):
        r = self.query("SELECT v FROM kv WHERE k=?", (k,))
        return json.loads(r[0][0]) if r else default

    def kv_set(self, k: str, v) -> None:
        with self._write_lock, self.conn:
            self.conn.execute("INSERT OR REPLACE INTO kv(k, v) VALUES (?,?)", (k, json.dumps(v, default=str)))
