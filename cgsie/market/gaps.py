"""Coverage & gap analysis: market catalog vs. what is actually registered."""
from __future__ import annotations

import math
from pathlib import Path

import yaml

from .. import registry


def load_catalog(path: Path) -> list[dict]:
    caps = (yaml.safe_load(path.read_text()) or {}).get("capabilities", [])
    discovered = path.with_name("discovered.yaml")
    if discovered.exists():
        caps += (yaml.safe_load(discovered.read_text()) or {}).get("capabilities", [])
    seen, out = set(), []
    for c in caps:
        if c["id"] not in seen:
            seen.add(c["id"])
            out.append(c)
    return out


def ensure_loaded() -> None:
    """Import every CG-SIE module so all built-in capabilities are registered."""
    import importlib
    import pkgutil

    import cgsie
    for m in pkgutil.walk_packages(cgsie.__path__, "cgsie."):
        if not m.name.endswith(("__main__", ".cli")):
            importlib.import_module(m.name)


def analyze(catalog: list[dict], momentum: dict[str, float] | None = None) -> dict:
    ensure_loaded()
    momentum = momentum or {}
    max_m = max(momentum.values(), default=0) or 1
    rows = []
    for c in catalog:
        lvl = registry.level_of(c["id"])
        status = {"full": "implemented", "partial": "partial", None: "missing"}[lvl]
        gap = {"implemented": 0.0, "partial": 0.5, "missing": 1.0}[status]
        m = momentum.get(c["id"], 0.0)
        # priority: how common in the market x how hot right now x how big the gap is
        priority = round(100 * gap * (0.6 * c.get("prevalence", 0.5) + 0.4 * math.sqrt(m / max_m)), 1)
        rows.append({**{k: c.get(k) for k in ("id", "name", "category", "prevalence", "strategy")},
                     "status": status, "momentum": round(m, 2), "priority": priority,
                     "providers": [p.provider for p in registry.implemented().get(c["id"], [])]})
    rows.sort(key=lambda r: -r["priority"])
    weight = sum(c.get("prevalence", 0.5) for c in catalog) or 1
    covered = sum(c.get("prevalence", 0.5) * {"implemented": 1, "partial": 0.5, "missing": 0}[r["status"]]
                  for c, r in zip(catalog, sorted(rows, key=lambda r: [c["id"] for c in catalog].index(r["id"]))))
    by_cat: dict = {}
    for r in rows:
        d = by_cat.setdefault(r["category"], {"implemented": 0, "partial": 0, "missing": 0})
        d[r["status"]] += 1
    return {"score": round(100 * covered / weight, 1), "total": len(rows),
            "implemented": sum(r["status"] == "implemented" for r in rows),
            "partial": sum(r["status"] == "partial" for r in rows),
            "missing": sum(r["status"] == "missing" for r in rows),
            "by_category": by_cat, "capabilities": rows,
            "unregistered": sorted(set(registry.implemented()) - {c["id"] for c in catalog})}
