"""Declarative regex parsers loaded from YAML.

Example spec::

    name: fortigate_kv
    match: 'devname="?\\S+ .*type="?traffic'      # optional pre-filter regex
    pattern: 'srcip=(?P<source__ip>\\S+) .*dstip=(?P<destination__ip>\\S+)'
    static: {event.dataset: fortinet.fortigate, event.category: network}
    capabilities: [parse.fortinet]
"""
from __future__ import annotations

import re
from pathlib import Path

import yaml


class RegexParser:
    def __init__(self, spec: dict):
        self.name = spec["name"]
        self.match = re.compile(spec["match"]) if spec.get("match") else None
        self.patterns = [re.compile(p) for p in ([spec["pattern"]] if "pattern" in spec else spec["patterns"])]
        self.static = spec.get("static", {})
        self.capabilities = spec.get("capabilities", [])
        self.explicit_only = bool(spec.get("explicit_only", False))
        self.samples = spec.get("samples", [])

    def parse(self, raw: str):
        if self.match and not self.match.search(raw):
            return None
        for p in self.patterns:
            m = p.search(raw)
            if m:
                ev = {k.replace("__", "."): v for k, v in m.groupdict().items() if v is not None}
                ev.update(self.static)
                ev.setdefault("message", raw)
                return ev
        return None

    def self_test(self) -> list[str]:
        """Every sample must parse and contain its expected fields."""
        errors = []
        for s in self.samples:
            ev = self.parse(s["raw"])
            if ev is None:
                errors.append(f"sample did not parse: {s['raw'][:80]}")
                continue
            for k, v in (s.get("expect") or {}).items():
                if str(ev.get(k)) != str(v):
                    errors.append(f"{k}: expected {v!r} got {ev.get(k)!r}")
        return errors


def load_specs(path: Path) -> list[RegexParser]:
    out = []
    if not path.exists():
        return out
    for f in sorted(path.glob("*.y*ml")):
        for doc in yaml.safe_load_all(f.read_text()):
            if doc:
                out.append(RegexParser(doc))
    return out
