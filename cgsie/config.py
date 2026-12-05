"""Configuration loading with sane defaults. Everything is optional."""
from __future__ import annotations

import copy
import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent

DEFAULTS: dict = {
    "data_dir": "data",
    "retention_days": 30,
    "api": {"host": "127.0.0.1", "port": 8080, "token": None},
    "ingest": {
        "syslog_udp": None,   # e.g. 5514
        "syslog_tcp": None,   # e.g. 5514
        "files": [],          # [{path: /var/log/auth.log, dataset: linux.auth}]
    },
    "rules_dirs": ["rules/builtin", "rules/correlation", "rules/sigma", "rules/generated"],
    "playbooks_dir": "playbooks",
    "plugins_dir": "plugins/enabled",
    "intel": {"feeds": []},   # [{name, url, type: ip|domain|hash|url, format: lines|csv, column}]
    "notify": {"webhooks": [], "email": None},
    "anomaly": {"enabled": True, "z_threshold": 4.0, "min_samples": 12, "bucket_seconds": 300},
    "risk": {"threshold": 100, "window_seconds": 86400},
    "market": {
        "enabled": True,
        "interval_hours": 24,
        "catalog": "catalog/capabilities.yaml",
        "sources": "catalog/sources.yaml",
        "sigma_sync": {"enabled": True, "url": "https://github.com/SigmaHQ/sigma/archive/refs/heads/master.zip",
                       "categories": ["linux", "web", "network", "cloud"], "max_rules": 2000},
        "attack_sync": {"enabled": True,
                        "url": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"},
        "builder": {
            "ai_enabled": False,               # needs the `anthropic` package and credentials
            "model": "claude-opus-5-5",
            "max_features_per_cycle": 2,
            # Declarative content (rules, parsers, intel) that passes validation is enabled
            # automatically. Generated *code* is staged for review unless this is True.
            "auto_enable_generated_code": False,
        },
    },
}


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _merge(out[k], v)
        else:
            out[k] = v
    return out


class Config(dict):
    def path(self, key_or_value: str) -> Path:
        """Resolve a relative path against the project root."""
        value = self.get(key_or_value, key_or_value)
        p = Path(value)
        return p if p.is_absolute() else ROOT / p


def load(path: str | os.PathLike | None = None, overrides: dict | None = None) -> Config:
    data: dict = {}
    path = path or os.environ.get("CGSIE_CONFIG")
    if path and Path(path).exists():
        data = yaml.safe_load(Path(path).read_text()) or {}
    cfg = Config(_merge(_merge(DEFAULTS, data), overrides or {}))
    if os.environ.get("CGSIE_API_TOKEN"):
        cfg["api"]["token"] = os.environ["CGSIE_API_TOKEN"]
    return cfg
