"""Automatic detection-content updates: SigmaHQ rules and MITRE ATT&CK.

Fully automatic and safe: rules are data, every rule is compiled and
logsource-checked before it is written, and nothing executes code.
"""
from __future__ import annotations

import io
import json
import logging
import shutil
import urllib.request
import zipfile
from pathlib import Path

import yaml

from .. import registry
from ..config import ROOT
from ..detection.sigma import RuleError, compile_rule, logsource_supported

log = logging.getLogger("cgsie.market.content")
registry.provides("detection.content_updates", "market.content")
registry.provides("detection.attack_coverage", "market.content")


def _download(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "cgsie-content-sync/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(300_000_000)


def import_sigma_rules(docs: list[tuple[str, str]], dest: Path, categories: list[str] | None = None,
                       max_rules: int = 2000, min_status: tuple = ("stable", "test")) -> dict:
    """docs: [(path_in_repo, yaml_text)]. Writes accepted rules under dest."""
    accepted, rejected, unsupported = 0, 0, 0
    tmp = dest.with_name(dest.name + ".tmp")
    shutil.rmtree(tmp, ignore_errors=True)
    tmp.mkdir(parents=True)
    for path, text in docs:
        parts = path.split("/")
        if "rules" not in parts:
            continue
        sub = parts[parts.index("rules") + 1] if parts.index("rules") + 1 < len(parts) else ""
        if categories and sub not in categories:
            continue
        try:
            doc = yaml.safe_load(text)
            if not isinstance(doc, dict) or doc.get("status", "stable") not in min_status:
                continue
            if not logsource_supported(doc.get("logsource", {}) or {}):
                unsupported += 1
                continue
            compile_rule(doc)
        except (RuleError, yaml.YAMLError, ValueError, KeyError, TypeError):
            rejected += 1
            continue
        out = tmp / sub / Path(path).name
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        accepted += 1
        if accepted >= max_rules:
            break
    if accepted:
        shutil.rmtree(dest, ignore_errors=True)
        tmp.rename(dest)
    else:
        shutil.rmtree(tmp, ignore_errors=True)
    return {"accepted": accepted, "rejected": rejected, "unsupported_logsource": unsupported}


def sync_sigma(cfg: dict, categories: list[str] | None = None) -> dict:
    scfg = cfg["market"]["sigma_sync"]
    blob = _download(scfg["url"])
    zf = zipfile.ZipFile(io.BytesIO(blob))
    docs = [(n, zf.read(n).decode("utf-8", "replace")) for n in zf.namelist()
            if n.endswith((".yml", ".yaml")) and "/rules" in n and "/deprecated/" not in n]
    return import_sigma_rules(docs, ROOT / "rules" / "sigma", categories or scfg.get("categories"),
                              scfg.get("max_rules", 2000))


def sync_attack(cfg: dict, data_dir: Path) -> dict:
    bundle = json.loads(_download(cfg["market"]["attack_sync"]["url"]))
    techniques = {}
    for o in bundle.get("objects", []):
        if o.get("type") != "attack-pattern" or o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        ext = next((r for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), None)
        if not ext:
            continue
        techniques[ext["external_id"]] = {"name": o.get("name"),
                                          "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])]}
    data_dir.mkdir(parents=True, exist_ok=True)
    (data_dir / "attack.json").write_text(json.dumps(techniques))
    return {"techniques": len(techniques)}


def attack_coverage(engine, data_dir: Path) -> dict:
    f = data_dir / "attack.json"
    techniques = json.loads(f.read_text()) if f.exists() else {}
    covered: dict[str, list[str]] = {}
    for r in list(engine.ruleset.rules.values()) + list(engine.ruleset.correlations.values()):
        for t in r.mitre:
            covered.setdefault(t, []).append(r.id)
    tactics: dict[str, dict] = {}
    for tid, t in techniques.items():
        for tac in t["tactics"]:
            d = tactics.setdefault(tac, {"total": 0, "covered": 0})
            d["total"] += 1
            d["covered"] += int(tid in covered or tid.split(".")[0] in covered)
    return {"techniques_known": len(techniques), "techniques_covered": len(covered),
            "by_tactic": tactics, "covered": covered}
