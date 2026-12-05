"""CQL: a compact search language compiled to parameterized SQLite.

    user.name:root AND event.outcome:failure
    source.ip:10.0.0.* NOT http.response.status_code>=500
    "connection refused" OR sshd
    dataset:linux.auth | stats count by source.ip | sort -count | head 10
    * | timechart 1h count
    event.action:ssh_login | stats dc(user.name) as users by source.ip

Pipe commands: stats (count, dc(f), sum(f), avg(f), min(f), max(f)) [by f,...],
timechart <span> count [by f], sort [-]f, head N, fields f1,f2, table f1,f2.
"""
from __future__ import annotations

import json
import re
import time

from . import registry

for _c in ("search.query_language", "search.aggregations", "search.timechart", "search.saved_searches"):
    registry.provides(_c, "query")

COLUMN = {"@timestamp": "ts", "event.id": "id", "event.dataset": "dataset", "dataset": "dataset",
          "event.category": "category", "event.action": "action", "event.outcome": "outcome",
          "event.severity": "severity", "host.name": "host", "user.name": "user",
          "source.ip": "src_ip", "destination.ip": "dst_ip", "message": "message"}

_TOK = re.compile(r'\s*(?:(\()|(\))|"((?:[^"\\]|\\.)*)"|([^\s()"]+))')


class QueryError(ValueError):
    pass


def _col(field: str) -> str:
    if field in COLUMN:
        return COLUMN[field]
    if not re.fullmatch(r"[\w.@\-]+", field):
        raise QueryError(f"bad field {field!r}")
    return f"json_extract(doc, '$.\"{field}\"')"


def _tokens(s: str) -> list[tuple[str, str]]:
    out, pos = [], 0
    s = s.strip()
    while pos < len(s):
        m = _TOK.match(s, pos)
        if not m or m.end() == pos:
            raise QueryError(f"cannot parse near {s[pos:pos+20]!r}")
        pos = m.end()
        if m[1]:
            out.append(("(", "("))
        elif m[2]:
            out.append((")", ")"))
        elif m[3] is not None:
            out.append(("phrase", m[3]))
        else:
            w = m[4]
            out.append(("op", w.upper()) if w.upper() in ("AND", "OR", "NOT") else ("term", w))
    return out


_CMP = re.compile(r"^([\w.@\-]+)(>=|<=|!=|>|<|:|=)(.*)$")


def _term_sql(tok: tuple[str, str], params: list) -> str:
    kind, val = tok
    if kind == "phrase":
        params.append('"' + val.replace('"', '""') + '"')
        return "rowid IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)"
    if val == "*":
        return "1=1"
    m = _CMP.match(val)
    if not m:
        if "*" in val:
            params.append(val.replace("*", "%"))
            return "message LIKE ?"
        params.append('"' + val.replace('"', '""') + '"')
        return "rowid IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)"
    field, op, v = m.groups()
    v = v.strip('"')
    col = _col(field)
    if op in (":", "="):
        if v == "*":
            return f"{col} IS NOT NULL"
        if "*" in v:
            params.append(v.replace("*", "%"))
            return f"{col} LIKE ?"
        if "/" in v and re.fullmatch(r"[\d.]+/\d+", v):
            params.append(v)
            return f"cidr_match({col}, ?)"
        params.append(_num(v))
        return f"{col} = ?" if not isinstance(params[-1], str) else f"lower({col}) = lower(?)"
    if op == "!=":
        params.append(_num(v))
        return f"({col} IS NULL OR {col} != ?)"
    params.append(_num(v))
    return f"CAST({col} AS REAL) {op} ?"


def _num(v: str):
    try:
        return int(v)
    except ValueError:
        try:
            return float(v)
        except ValueError:
            return v


def compile_where(q: str, params: list) -> str:
    toks = _tokens(q) if q.strip() else []
    pos = 0

    def peek():
        return toks[pos] if pos < len(toks) else None

    def primary():
        nonlocal pos
        t = peek()
        if t is None:
            raise QueryError("unexpected end of query")
        if t[0] == "(":
            pos += 1
            e = expr()
            if peek() is None or peek()[0] != ")":
                raise QueryError("missing )")
            pos += 1
            return f"({e})"
        if t == ("op", "NOT"):
            pos += 1
            return f"NOT ({primary()})"
        if t[0] in ("term", "phrase"):
            pos += 1
            return _term_sql(t, params)
        raise QueryError(f"unexpected {t[1]!r}")

    def conj():
        nonlocal pos
        parts = [primary()]
        while (t := peek()) is not None and t[0] != ")" and t != ("op", "OR"):
            if t == ("op", "AND"):
                pos += 1
            parts.append(primary())
        return " AND ".join(parts)

    def expr():
        nonlocal pos
        parts = [conj()]
        while peek() == ("op", "OR"):
            pos += 1
            parts.append(conj())
        return " OR ".join(f"({p})" for p in parts) if len(parts) > 1 else parts[0]

    if not toks:
        return "1=1"
    e = expr()
    if pos != len(toks):
        raise QueryError(f"unexpected {toks[pos][1]!r}")
    return e


def _span(s: str) -> int:
    m = re.fullmatch(r"(\d+)([smhd])", s)
    if not m:
        raise QueryError(f"bad span {s}")
    return int(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


_AGG = re.compile(r"(count|dc|sum|avg|min|max)(?:\(([\w.@\-]+)\))?(?:\s+as\s+(\w+))?", re.I)


def search(store, q: str, earliest: float | None = None, latest: float | None = None, limit: int = 500) -> dict:
    t0 = time.time()
    parts = [p.strip() for p in q.split("|")]
    params: list = []
    where = compile_where(parts[0] or "*", params)
    if earliest is not None:
        where += " AND ts >= ?"
        params.append(earliest)
    if latest is not None:
        where += " AND ts <= ?"
        params.append(latest)
    cmds = parts[1:]
    agg = next((c for c in cmds if c.split()[0].lower() in ("stats", "timechart")), None)
    if agg:
        result = _aggregate(store, where, params, agg)
    else:
        rows = store.query(f"SELECT doc FROM events WHERE {where} ORDER BY ts DESC LIMIT ?", params + [limit])
        result = {"type": "events", "rows": [json.loads(r[0]) for r in rows]}
    for c in cmds:
        w = c.split()
        name = w[0].lower()
        if name in ("stats", "timechart"):
            continue
        rows = result["rows"]
        if name == "sort" and len(w) > 1:
            key = w[1].lstrip("-+")
            result["rows"] = sorted(rows, key=lambda r: (r.get(key) is None, r.get(key) if not isinstance(r.get(key), str) else r.get(key)),
                                    reverse=w[1].startswith("-"))
        elif name == "head":
            result["rows"] = rows[: int(w[1]) if len(w) > 1 else 10]
        elif name in ("fields", "table"):
            keep = [f.strip() for f in " ".join(w[1:]).split(",") if f.strip()]
            result["rows"] = [{k: r.get(k) for k in keep} for r in rows]
        else:
            raise QueryError(f"unknown command {name!r}")
    result["took_ms"] = round((time.time() - t0) * 1000, 1)
    result["count"] = len(result["rows"])
    return result


def _aggregate(store, where: str, params: list, cmd: str) -> dict:
    w = cmd.split(None, 1)
    rest = w[1] if len(w) > 1 else "count"
    bucket = None
    if w[0].lower() == "timechart":
        span, _, rest = rest.partition(" ")
        bucket = _span(span)
        rest = rest or "count"
    split = re.split(r"\s+by\s+", rest, maxsplit=1, flags=re.I)
    aggs_s, by_s = split[0], (split[1] if len(split) > 1 else "")
    by = [b.strip() for b in by_s.split(",") if b.strip()]
    selects, names = [], []
    for m in _AGG.finditer(aggs_s):
        fn, field, alias = m[1].lower(), m[2], m[3]
        if fn == "count":
            expr = "count(*)" if not field else f"count({_col(field)})"
        elif fn == "dc":
            expr = f"count(DISTINCT {_col(field)})"
        else:
            expr = f"{fn}(CAST({_col(field)} AS REAL))"
        name = alias or (fn if not field else f"{fn}({field})")
        selects.append(f"{expr} AS \"{name}\"")
        names.append(name)
    if not selects:
        raise QueryError("no aggregation function")
    groups = []
    if bucket:
        groups.append(("_time", f"CAST(ts / {bucket} AS INTEGER) * {bucket}"))
    groups += [(b, _col(b)) for b in by]
    gsel = [f"{e} AS \"{n}\"" for n, e in groups]
    sql = f"SELECT {', '.join(gsel + selects)} FROM events WHERE {where}"
    if groups:
        sql += " GROUP BY " + ", ".join(e for _, e in groups)
        sql += " ORDER BY " + ("1" if bucket else f"\"{names[0]}\" DESC")
    sql += " LIMIT 10000"
    cols = [n for n, _ in groups] + names
    rows = [dict(zip(cols, r)) for r in store.query(sql, params)]
    return {"type": "timechart" if bucket else "stats", "columns": cols, "rows": rows}
