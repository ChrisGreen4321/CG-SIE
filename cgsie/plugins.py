"""Plugin system. A plugin is a Python module in ``plugins/enabled/`` exposing
``PLUGIN`` (an instance of :class:`Plugin`). Plugins declare the market
capabilities they provide; that is how generated features show up in the
coverage report.

    from cgsie.plugins import Plugin

    class GeoTag(Plugin):
        name = "geo_tag"
        capabilities = ["enrich.geoip"]
        def enrich(self, ev):
            ...
            return ev

    PLUGIN = GeoTag()
"""
from __future__ import annotations

import importlib.util
import logging
import sys
from pathlib import Path

from . import registry

log = logging.getLogger("cgsie.plugins")
registry.provides("platform.plugins", "plugins")


class Plugin:
    name = "unnamed"
    version = "0.1"
    description = ""
    capabilities: list[str] = []

    def setup(self, siem) -> None:  # called once with the running SIEM
        pass

    def enrich(self, ev: dict) -> dict:  # per event, before detection
        return ev

    def on_alert(self, alert: dict) -> None:
        pass

    def routes(self) -> dict:  # {"GET /api/plugin/x": handler(siem, query, body) -> json}
        return {}


def load_module(path: Path):
    mod_name = f"cgsie_plugin_{path.stem}"
    spec = importlib.util.spec_from_file_location(mod_name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def load_plugins(directory: Path) -> tuple[list[Plugin], list[dict]]:
    plugins, errors = [], []
    if not directory.exists():
        return plugins, errors
    for f in sorted(directory.glob("*.py")):
        if f.name.startswith("_"):
            continue
        try:
            mod = load_module(f)
            p = getattr(mod, "PLUGIN", None)
            if not isinstance(p, Plugin):
                raise TypeError("module does not define PLUGIN = <Plugin instance>")
            for cap in p.capabilities:
                registry.provides(cap, f"plugin:{p.name}")
            plugins.append(p)
        except Exception as e:
            log.exception("failed to load plugin %s", f)
            errors.append({"file": str(f), "error": repr(e)})
    return plugins, errors
