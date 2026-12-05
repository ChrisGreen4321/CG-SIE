"""SOAR-lite: YAML playbooks triggered by alerts.

    name: block brute forcers
    when: {rule_id: corr-ssh-bruteforce, severity: [high, critical]}
    actions:
      - add_ioc: {field: source.ip, type: ip, ttl_days: 1}
      - set_status: in_progress
      - create_case: "Brute force from {entity}"
      - webhook: {url: https://firewall.example/api/block, body: {ip: "{details.source.ip}"}}
"""
from __future__ import annotations

import fnmatch
import json
import logging
import re
import urllib.request
from pathlib import Path

import yaml

from .. import registry

log = logging.getLogger("cgsie.soar")
registry.provides("soar.playbooks", "soar")
registry.provides("soar.auto_containment", "soar", level="partial", notes="via webhook + IOC blocklist")


def _fmt(template, alert: dict):
    if isinstance(template, dict):
        return {k: _fmt(v, alert) for k, v in template.items()}
    if not isinstance(template, str):
        return template

    def repl(m):
        cur = alert
        path = m[1]
        if path.startswith("details."):
            return str(alert.get("details", {}).get(path[8:], ""))
        for part in path.split("."):
            cur = cur.get(part, "") if isinstance(cur, dict) else ""
        return str(cur)
    return re.sub(r"\{([\w.\-@]+)\}", repl, template)


class Playbooks:
    def __init__(self, path: Path, store, intel=None):
        self.path, self.store, self.intel = path, store, intel
        self.books: list[dict] = []
        self.reload()

    def reload(self) -> int:
        books = []
        if self.path.exists():
            for f in sorted(self.path.glob("*.y*ml")):
                for doc in yaml.safe_load_all(f.read_text()):
                    if doc and doc.get("enabled", True):
                        books.append(doc)
        self.books = books
        return len(books)

    @staticmethod
    def _when(cond: dict, alert: dict) -> bool:
        for k, want in (cond or {}).items():
            have = alert.get(k)
            wants = want if isinstance(want, list) else [want]
            if not any(fnmatch.fnmatch(str(have), str(w)) for w in wants):
                return False
        return True

    def on_alert(self, alert: dict) -> list[str]:
        ran = []
        for pb in self.books:
            if self._when(pb.get("when", {}), alert):
                for action in pb.get("actions", []):
                    try:
                        self._run(action, alert)
                    except Exception as e:
                        log.warning("playbook %s action %s failed: %s", pb.get("name"), action, e)
                ran.append(pb.get("name", "?"))
                self.store.audit("soar", "playbook.run", {"playbook": pb.get("name"), "alert": alert["id"]})
        return ran

    def _run(self, action: dict, alert: dict) -> None:
        (name, arg), = action.items() if isinstance(action, dict) else ((action, None),)
        if name == "set_status":
            self.store.update_alert(alert["id"], actor="soar", status=arg)
        elif name == "assign":
            self.store.update_alert(alert["id"], actor="soar", assignee=arg)
        elif name == "create_case":
            self.store.create_case(_fmt(arg, alert), alert["severity"], [alert["id"]], actor="soar")
        elif name == "add_ioc" and self.intel:
            field = arg.get("field")
            ent = alert.get("entity") or ""
            val = alert.get("details", {}).get(field)
            if not val and ent.startswith(field + ":"):
                val = ent.split(":", 1)[1]
            if val:
                self.intel.add([str(val)], arg.get("type", "ip"), f"soar:{alert['rule_id']}",
                               ttl_days=arg.get("ttl_days", 1))
        elif name == "webhook":
            body = json.dumps(_fmt(arg.get("body", alert), alert), default=str).encode()
            req = urllib.request.Request(arg["url"], data=body, method=arg.get("method", "POST"),
                                         headers={"Content-Type": "application/json", **arg.get("headers", {})})
            urllib.request.urlopen(req, timeout=10).read()
        elif name == "log":
            log.warning("PLAYBOOK: %s", _fmt(arg, alert))
        else:
            raise ValueError(f"unknown action {name}")
