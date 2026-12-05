"""Log parsers. ``parse(raw, hint)`` returns a normalized event dict.

Built-in parsers handle JSON, CEF, LEEF, syslog (RFC 3164/5424), key=value,
web access logs, and Linux auth programs (sshd, sudo). Additional parsers can be
added *declaratively* (YAML regex specs in ``parsers/``) which is how the market
builder adds new log-source support without writing code.
"""
from __future__ import annotations

from pathlib import Path
from typing import Callable

from .. import registry
from ..event import finalize, normalize_field
from . import builtin
from .spec import RegexParser, load_specs

Parser = Callable[[str], "dict | None"]

_DETECT_ORDER: list[tuple[str, Parser]] = [
    ("json", builtin.parse_json),
    ("cef", builtin.parse_cef),
    ("leef", builtin.parse_leef),
    ("syslog", builtin.parse_syslog),
    ("access", builtin.parse_access_log),
    ("kv", builtin.parse_kv),
]
_spec_parsers: list[RegexParser] = []

for _cap in ("parse.json", "parse.cef", "parse.leef", "parse.syslog", "parse.kv", "parse.web_access",
             "parse.linux_auth", "normalize.common_schema", "parse.custom_declarative"):
    registry.provides(_cap, "parsers")


def load_spec_dir(path: Path) -> int:
    specs = load_specs(path)
    names = {p.name for p in specs}
    _spec_parsers[:] = [p for p in _spec_parsers if p.name not in names] + specs
    for p in specs:
        for cap in p.capabilities:
            registry.provides(cap, f"parser:{p.name}")
    return len(specs)


def available() -> list[str]:
    return [n for n, _ in _DETECT_ORDER] + [p.name for p in _spec_parsers]


def parse(raw: str | dict, hint: str | None = None, dataset: str | None = None) -> dict:
    if isinstance(raw, dict):
        ev = {normalize_field(k) if "." not in k else k: v for k, v in builtin.flatten(raw).items()}
    else:
        raw = raw.rstrip("\r\n")
        ev = None
        candidates = list(_DETECT_ORDER)
        if hint:
            candidates = [c for c in candidates if c[0] == hint] + [c for c in candidates if c[0] != hint]
            for sp in _spec_parsers:
                if sp.name == hint:
                    ev = sp.parse(raw)
        if ev is None:
            for sp in _spec_parsers:
                if not sp.explicit_only:
                    ev = sp.parse(raw)
                    if ev is not None:
                        break
        if ev is None:
            for _, fn in candidates:
                ev = fn(raw)
                if ev is not None:
                    break
        if ev is None:
            ev = {"message": raw, "event.dataset": "generic"}
        ev["raw"] = raw
    if dataset:
        ev["event.dataset"] = dataset
    builtin.post_process(ev)
    return finalize(ev)
