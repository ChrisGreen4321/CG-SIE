"""Detection engine: runs every event through Sigma rules, correlations,
threat intel and UEBA, producing alert candidates."""
from __future__ import annotations

import logging
import threading
from pathlib import Path

import yaml

from .anomaly import AnomalyDetector
from .correlation import CorrelationRule, compile_correlation
from .intel import IntelStore
from .. import registry
from .sigma import RuleError, SigmaRule, compile_rule, logsource_supported

log = logging.getLogger("cgsie.detect")


class RuleSet:
    def __init__(self):
        self.rules: dict[str, SigmaRule] = {}
        self.correlations: dict[str, CorrelationRule] = {}
        self.errors: list[dict] = []
        self.skipped = 0
        self.disabled: set[str] = set()

    def load_doc(self, doc: dict, source: str) -> str | None:
        if not isinstance(doc, dict):
            return None
        x = doc.get("x-cgsie") if isinstance(doc.get("x-cgsie"), dict) else {}
        if x.get("capability"):
            registry.provides(x["capability"], f"rule:{Path(source).name}", x.get("capability_level", "full"))
        if "correlation" in doc:
            r = compile_correlation(doc, source)
            self.correlations[r.id] = r
            return r.id
        if not logsource_supported(doc.get("logsource", {}) or {}):
            self.skipped += 1
            return None
        r = compile_rule(doc, source)
        self.rules[r.id] = r
        return r.id

    def load_path(self, path: Path) -> int:
        n = 0
        files = [path] if path.is_file() else sorted(path.rglob("*.y*ml")) if path.exists() else []
        for f in files:
            try:
                for doc in yaml.safe_load_all(f.read_text()):
                    try:
                        if self.load_doc(doc, str(f)):
                            n += 1
                    except (RuleError, ValueError, KeyError, TypeError) as e:
                        self.errors.append({"file": str(f), "error": str(e)})
            except yaml.YAMLError as e:
                self.errors.append({"file": str(f), "error": f"yaml: {e}"})
        return n


class DetectionEngine:
    def __init__(self, store, rule_dirs: list[Path], anomaly_cfg: dict | None = None):
        self.store = store
        self.rule_dirs = rule_dirs
        self.intel = IntelStore(store)
        a = anomaly_cfg or {}
        self.anomaly = AnomalyDetector(a.get("bucket_seconds", 300), a.get("z_threshold", 4.0),
                                       a.get("min_samples", 12)) if a.get("enabled", True) else None
        self.lock = threading.RLock()
        self.ruleset = RuleSet()
        self.reload()

    def reload(self) -> dict:
        rs = RuleSet()
        rs.disabled = set(self.store.kv_get("disabled_rules", []))
        for d in self.rule_dirs:
            rs.load_path(d)
        with self.lock:
            # carry correlation state across reloads
            for rid, cr in rs.correlations.items():
                old = self.ruleset.correlations.get(rid)
                if old is not None:
                    cr._state = old._state
            self.ruleset = rs
        summary = {"rules": len(rs.rules), "correlations": len(rs.correlations),
                   "errors": len(rs.errors), "skipped_unsupported_logsource": rs.skipped}
        log.info("rules loaded: %s", summary)
        return summary

    def set_enabled(self, rule_id: str, enabled: bool) -> None:
        dis = set(self.store.kv_get("disabled_rules", []))
        (dis.discard if enabled else dis.add)(rule_id)
        self.store.kv_set("disabled_rules", sorted(dis))
        self.ruleset.disabled = dis

    def evaluate(self, ev: dict) -> list[dict]:
        """Return alert candidates for one event (and enrich it in place)."""
        out: list[dict] = []
        rs = self.ruleset
        fired: set[str] = set()
        for r in rs.rules.values():
            if r.id in rs.disabled:
                continue
            if r.matches(ev):
                fired.add(r.id)
                if r.building_block:
                    continue
                ent = _entity(ev, r.group_by)
                out.append({"rule_id": r.id, "title": r.title, "level": r.level, "risk": r.risk,
                            "mitre": r.mitre, "entity": ent, "event_ids": [ev["event.id"]],
                            "details": {"tactics": r.tactics, "source": Path(r.source).name}})
        if fired:
            ev["rule.matched"] = sorted(fired)
        for c in rs.correlations.values():
            if c.id in rs.disabled:
                continue
            hit = c.feed(ev, fired)
            if hit:
                ent = ",".join(f"{k}:{v}" for k, v in hit["group"].items())
                out.append({"rule_id": c.id, "title": c.title, "level": c.level, "risk": c.risk,
                            "mitre": c.mitre, "entity": ent, "event_ids": hit["event_ids"],
                            "details": {"correlation": c.type, "count": hit["count"], **hit["group"]}})
        hits = self.intel.match(ev)
        if hits:
            ev["threat.indicator.matched"] = hits
            for h in hits:
                out.append({"rule_id": "ti-ioc-match", "title": f"Threat intel match: {h['type']} {h['value']}",
                            "level": "high", "risk": 70, "mitre": [], "entity": f"{h['field']}:{h['value']}",
                            "event_ids": [ev["event.id"]], "details": h})
        if self.anomaly:
            for a in self.anomaly.observe(ev):
                a.setdefault("risk", 30)
                a.setdefault("mitre", [])
                a.setdefault("event_ids", [ev["event.id"]])
                out.append(a)
        for c in out:
            c.setdefault("ts", ev["@timestamp"])
        return out


def _entity(ev: dict, group_by: list[str]) -> str:
    fields = group_by or ["user.name", "source.ip", "host.name"]
    for f in fields:
        if ev.get(f):
            return f"{f}:{ev[f]}"
    return "unknown"
