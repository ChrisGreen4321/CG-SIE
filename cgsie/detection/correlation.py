"""Stateful correlation rules (Sigma-correlation style), evaluated in-stream.

Types:
  event_count  - N events from base rule(s)/filter grouped by fields within timespan
  value_count  - N *distinct* values of a field within timespan (e.g. password spray)
  temporal     - all listed rules fire for the same group within timespan (any order)
  sequence     - listed rules fire in order for the same group within timespan

Rule YAML::

    title: SSH brute force followed by success
    id: corr-ssh-bf-success
    correlation:
      type: sequence
      rules: [ssh-failed-login, ssh-failed-login, ...] | or a 'filter' selection
      group-by: [source.ip]
      timespan: 10m
      condition: {gte: 5}
"""
from __future__ import annotations

import re
import threading
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .. import registry
from ..event import get
from .sigma import SEVERITY_SCORE, _compile_selection, _logsource_ok

registry.provides("detection.correlation", "detection.correlation")
registry.provides("detection.threshold", "detection.correlation")
registry.provides("detection.sequence", "detection.correlation")


def parse_timespan(s) -> float:
    if isinstance(s, (int, float)):
        return float(s)
    m = re.fullmatch(r"(\d+)\s*([smhd])", str(s).strip())
    if not m:
        raise ValueError(f"bad timespan {s!r}")
    return int(m[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2]]


def _cond_ok(n: int, cond: dict) -> bool:
    ops = {"gt": n.__gt__, "gte": n.__ge__, "lt": n.__lt__, "lte": n.__le__, "eq": n.__eq__}
    return all(ops[k](int(v)) for k, v in cond.items() if k in ops)


@dataclass
class CorrelationRule:
    id: str
    title: str
    level: str
    type: str
    rules: list[str]
    group_by: list[str]
    timespan: float
    condition: dict
    value_field: str | None = None
    filter: object = None
    logsource: dict = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    description: str = ""
    source: str = ""
    # state: group -> deque[(ts, rule_id, value, event_id)]
    _state: dict = field(default_factory=lambda: defaultdict(deque))
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def mitre(self):
        return [t.split(".", 1)[1].upper() for t in self.tags if t.lower().startswith("attack.t")]

    @property
    def risk(self):
        return SEVERITY_SCORE.get(self.level, 40)

    def interested(self, ev: dict, fired: set[str]) -> str | None:
        if self.filter is not None:
            if _logsource_ok(self.logsource, ev) and self.filter(ev):
                return "__filter__"
            return None
        for r in self.rules:
            if r in fired:
                return r
        return None

    def feed(self, ev: dict, fired: set[str]) -> dict | None:
        tag = self.interested(ev, fired)
        if tag is None:
            return None
        key = tuple(str(get(ev, g)) for g in self.group_by)
        if any(k == "None" for k in key):
            return None
        ts = ev["@timestamp"]
        val = get(ev, self.value_field) if self.value_field else None
        with self._lock:
            q = self._state[key]
            q.append((ts, tag, val, ev.get("event.id")))
            while q and q[0][0] < ts - self.timespan:
                q.popleft()
            hit = self._evaluate(q)
            if hit:
                ids = [x[3] for x in q][-50:]
                q.clear()
                return {"group": dict(zip(self.group_by, key)), "event_ids": ids, "count": hit}
        return None

    def _evaluate(self, q: deque) -> int | None:
        if self.type == "event_count":
            return len(q) if _cond_ok(len(q), self.condition) else None
        if self.type == "value_count":
            n = len({x[2] for x in q if x[2] is not None})
            return n if _cond_ok(n, self.condition) else None
        if self.type == "temporal":
            seen = {x[1] for x in q}
            return len(seen) if all(r in seen for r in self.rules) else None
        if self.type == "sequence":
            i = 0
            for x in q:
                if x[1] == self.rules[i]:
                    i += 1
                    if i == len(self.rules):
                        return i
            return None
        return None


def compile_correlation(doc: dict, source: str = "") -> CorrelationRule:
    c = doc["correlation"]
    typ = c["type"]
    if typ not in ("event_count", "value_count", "temporal", "sequence"):
        raise ValueError(f"unknown correlation type {typ}")
    rules = c.get("rules", [])
    if isinstance(rules, str):
        rules = [rules]
    filt = _compile_selection(c["filter"]) if "filter" in c else None
    if not rules and filt is None:
        raise ValueError("correlation needs 'rules' or 'filter'")
    gb = c.get("group-by", c.get("group_by", []))
    cond = c.get("condition", {"gte": 1})
    value_field = cond.pop("field", None) if isinstance(cond, dict) else None
    return CorrelationRule(
        id=str(doc.get("id") or doc["title"]), title=doc["title"], level=str(doc.get("level", "high")).lower(),
        type=typ, rules=rules, group_by=gb if isinstance(gb, list) else [gb],
        timespan=parse_timespan(c.get("timespan", "5m")), condition=cond, value_field=value_field,
        filter=filt, logsource=doc.get("logsource", {}) or {}, tags=doc.get("tags", []),
        description=doc.get("description", ""), source=source)
