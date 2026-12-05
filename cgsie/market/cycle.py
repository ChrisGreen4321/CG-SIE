"""One market cycle: monitor -> score -> gap analysis -> build -> report."""
from __future__ import annotations

import json
import logging
import threading
import time
from pathlib import Path

import yaml

from ..config import ROOT
from . import builder, content, gaps, monitor

log = logging.getLogger("cgsie.market")


def _sources(cfg) -> list[dict]:
    p = cfg.path(cfg["market"]["sources"]) if hasattr(cfg, "path") else ROOT / cfg["market"]["sources"]
    return (yaml.safe_load(Path(p).read_text()) or {}).get("sources", [])


def run_cycle(siem, fetch: bool = True, build: bool = True, sync_content: bool = True,
              extra_items: list[dict] | None = None) -> dict:
    cfg = siem.cfg
    mcfg = cfg["market"]
    data_dir = cfg.path("data_dir") / "market"
    data_dir.mkdir(parents=True, exist_ok=True)
    started = time.time()
    report: dict = {"started": started, "actions": [], "backlog": []}
    catalog = gaps.load_catalog(ROOT / mcfg["catalog"])
    builder.register_generated_content()

    # 1. monitor the market
    sources = _sources(cfg)
    items, status = monitor.collect(sources) if fetch else ([], [])
    items += extra_items or []
    weights = {s["name"]: s.get("weight", 1.0) for s in sources}
    signals = monitor.score(items, catalog, weights)
    # blend with history so one noisy week doesn't dominate (EWMA)
    hist = siem.store.kv_get("market.momentum", {})
    blended = {k: round(0.6 * signals["momentum"].get(k, 0) + 0.4 * hist.get(k, 0), 3)
               for k in set(hist) | set(signals["momentum"])}
    if items:
        siem.store.kv_set("market.momentum", blended)
    report["sources"] = status
    report["signals"] = {"items": len(items), "emerging": signals["emerging"][:20],
                         "top_momentum": sorted(blended.items(), key=lambda x: -x[1])[:15]}

    # 2. keep detection content current (safe, automatic)
    if sync_content and fetch:
        for name, fn in (("sigma_sync", lambda: content.sync_sigma(cfg)),
                         ("attack_sync", lambda: content.sync_attack(cfg, cfg.path("data_dir")))):
            if mcfg[name].get("enabled"):
                try:
                    report["actions"].append({"action": name, "result": "ok", **fn()})
                except Exception as e:
                    report["actions"].append({"action": name, "result": "error", "error": str(e)[:300]})
        siem.reload()

    # 3. discover new capabilities the market is talking about
    bcfg = mcfg["builder"]
    if build and bcfg.get("ai_enabled") and signals["emerging"]:
        try:
            new = builder.discover(signals["emerging"], catalog, bcfg["model"])
            report["actions"].append({"action": "discover", "result": "ok", "new_capabilities": [c["id"] for c in new]})
            catalog = gaps.load_catalog(ROOT / mcfg["catalog"])
        except Exception as e:
            report["actions"].append({"action": "discover", "result": "error", "error": str(e)[:300]})

    # 4. gap analysis
    analysis = gaps.analyze(catalog, blended)
    report["coverage_before"] = {k: analysis[k] for k in ("score", "implemented", "partial", "missing")}

    # 5. close the top gaps
    if build:
        budget = bcfg.get("max_features_per_cycle", 2)
        cap_by_id = {c["id"]: c for c in catalog}
        for row in analysis["capabilities"]:
            if budget <= 0 or row["status"] == "implemented":
                continue
            cap = cap_by_id[row["id"]]
            strat = cap.get("strategy")
            ev = signals["evidence"].get(cap["id"], [])
            result = None
            try:
                if strat == "sigma_pack" and fetch:
                    r = content.sync_sigma(cfg, categories=cap.get("sigma_tags"))
                    if r["accepted"]:
                        builder._register_generated_capability(cap["id"], "sigma_pack")
                    result = {"capability": cap["id"], "result": "enabled" if r["accepted"] else "no_rules", **r}
                elif strat in ("rule", "parser_spec", "plugin") and bcfg.get("ai_enabled"):
                    fn = {"rule": builder.build_rule, "parser_spec": builder.build_parser}.get(strat)
                    result = fn(cap, ev, bcfg["model"]) if fn else builder.build_plugin(
                        cap, ev, bcfg["model"], auto_enable=bcfg.get("auto_enable_generated_code", False))
                elif strat in ("rule", "parser_spec", "plugin", "manual"):
                    result = {"capability": cap["id"], "result": "backlog",
                              "reason": "manual engineering" if strat == "manual" else "AI builder disabled"}
            except builder.LLMUnavailable as e:
                result = {"capability": cap["id"], "result": "skipped", "reason": str(e)}
            except Exception as e:
                log.exception("building %s failed", cap["id"])
                result = {"capability": cap["id"], "result": "error", "error": str(e)[:300]}
            if result and result["result"] == "backlog":
                report["backlog"].append({"capability": cap["id"], "name": cap["name"], "strategy": strat,
                                          "priority": row["priority"], "reason": result["reason"]})
            elif result:
                result["priority"] = row["priority"]
                report["actions"].append({"action": f"build:{strat}", **result})
                if result["result"] in ("enabled", "awaiting_review", "failed_validation", "failed_tests"):
                    budget -= 1
        siem.reload()

    after = gaps.analyze(catalog, blended)
    report["coverage"] = after
    report["finished"] = time.time()
    (data_dir / "latest.json").write_text(json.dumps(report, indent=2, default=str))
    (data_dir / f"report-{int(started)}.json").write_text(json.dumps(report, default=str))
    (data_dir / "latest.md").write_text(to_markdown(report))
    siem.store.audit("market", "cycle", {k: report["coverage"][k] for k in ("score", "implemented", "missing")})
    return report


def to_markdown(r: dict) -> str:
    c = r["coverage"]
    lines = [f"# CG-SIE market report ({time.strftime('%Y-%m-%d %H:%M', time.gmtime(r['started']))} UTC)", "",
             f"**Market coverage score: {c['score']}%** — {c['implemented']} implemented, {c['partial']} partial, "
             f"{c['missing']} missing (of {c['total']})", ""]
    if r.get("sources"):
        ok = sum(s["ok"] for s in r["sources"])
        lines += [f"Sources: {ok}/{len(r['sources'])} reachable, {r['signals']['items']} items scored.", ""]
    lines += ["## Actions this cycle", ""]
    for a in r["actions"] or [{"action": "none"}]:
        lines.append("- " + ", ".join(f"{k}={v}" for k, v in a.items() if k not in ("errors",)))
    if r.get("backlog"):
        lines += ["", f"{len(r['backlog'])} gaps queued in the backlog (AI builder disabled or manual work needed)."]
    lines += ["", "## Top gaps", "", "| priority | capability | status | strategy | market momentum |", "|---|---|---|---|---|"]
    for row in [x for x in c["capabilities"] if x["status"] != "implemented"][:15]:
        lines.append(f"| {row['priority']} | {row['name']} (`{row['id']}`) | {row['status']} | {row['strategy']} | {row['momentum']} |")
    if r["signals"]["emerging"]:
        lines += ["", "## Emerging market terms (not in catalog)", ""]
        lines += [f"- {e['phrase']} ({e['documents']} docs)" for e in r["signals"]["emerging"][:15]]
    return "\n".join(lines) + "\n"


class MarketScheduler(threading.Thread):
    def __init__(self, siem):
        super().__init__(daemon=True)
        self.siem = siem
        self.running = threading.Lock()

    def run(self):
        interval = self.siem.cfg["market"]["interval_hours"] * 3600
        time.sleep(60)  # let the server settle
        while True:
            last = self.siem.store.kv_get("market.last_run", 0)
            if time.time() - last >= interval:
                self.trigger()
            time.sleep(300)

    def trigger(self, **kw) -> dict | None:
        if not self.running.acquire(blocking=False):
            return None
        try:
            self.siem.store.kv_set("market.last_run", time.time())
            return run_cycle(self.siem, **kw)
        except Exception:
            log.exception("market cycle failed")
            return None
        finally:
            self.running.release()
