"""Sigma rule engine (in-stream evaluation).

Supports the bulk of the Sigma spec used by real-world rules:
  * selections as maps or lists of maps; value lists (OR)
  * modifiers: contains, startswith, endswith, all, re, cidr, base64,
    base64offset, windash, gt/gte/lt/lte, exists, fieldref, cased
  * keyword (list-of-strings) selections matched against the message
  * conditions: and / or / not / parentheses / "1 of x*" / "all of x*" /
    "1 of them" / "all of them"
Rules are compiled once into Python closures for speed.
"""
from __future__ import annotations

import base64
import fnmatch
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from .. import registry
from ..event import get

registry.provides("detection.sigma", "detection.sigma")
registry.provides("detection.realtime_streaming", "detection.sigma")
registry.provides("detection.mitre_mapping", "detection.sigma")

Pred = Callable[[dict], bool]
SEVERITY_SCORE = {"informational": 5, "low": 15, "medium": 40, "high": 70, "critical": 100}


class RuleError(ValueError):
    pass


def _wild_to_re(s: str) -> str:
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c == "\\" and i + 1 < len(s) and s[i + 1] in "*?\\":
            out.append(re.escape(s[i + 1])); i += 2; continue
        out.append(".*" if c == "*" else "." if c == "?" else re.escape(c))
        i += 1
    return "".join(out)


def _b64_variants(s: str) -> list[str]:
    b = s.encode()
    out = []
    for i in range(3):
        enc = base64.b64encode(b"\0" * i + b).decode()
        start = (0, 2, 3)[i]
        end = len(enc) - ((len(b) + i) % 3 and 3 - ((len(b) + i) % 3) or 0)
        out.append(enc[start:end].rstrip("="))
    return out


def _value_pred(fieldname: str, value: Any, mods: list[str]) -> Pred:
    cased = "cased" in mods
    if "exists" in mods:
        want = bool(value)
        return lambda ev: (get(ev, fieldname) is not None) == want
    if "fieldref" in mods:
        return lambda ev: get(ev, fieldname) is not None and str(get(ev, fieldname)) == str(get(ev, value))
    if value is None:
        return lambda ev: get(ev, fieldname) in (None, "")
    for op in ("gt", "gte", "lt", "lte"):
        if op in mods:
            num = float(value)
            cmp = {"gt": float.__gt__, "gte": float.__ge__, "lt": float.__lt__, "lte": float.__le__}[op]

            def p(ev, num=num, cmp=cmp):
                v = get(ev, fieldname)
                try:
                    return v is not None and cmp(float(v), num)
                except (TypeError, ValueError):
                    return False
            return p
    if "cidr" in mods:
        net = ipaddress.ip_network(str(value), strict=False)

        def p(ev, net=net):
            v = get(ev, fieldname)
            try:
                return v is not None and ipaddress.ip_address(str(v)) in net
            except ValueError:
                return False
        return p
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return lambda ev: str(get(ev, fieldname)).lower() == str(value).lower()
    sval = str(value)
    if "re" in mods:
        flags = 0 if "i" not in mods else re.I
        rx = re.compile(sval, flags)
        return lambda ev: (v := get(ev, fieldname)) is not None and rx.search(str(v)) is not None
    variants = [sval]
    if "windash" in mods:
        variants = list({sval, sval.replace("-", "/"), sval.replace("/", "-"), sval.replace("-", "–")})
    if "base64offset" in mods:
        variants = [x for v in variants for x in _b64_variants(v)]
        mods = mods + ["contains"]
    elif "base64" in mods:
        variants = [base64.b64encode(v.encode()).decode() for v in variants]
    if "contains" in mods:
        pats = ["*" + v + "*" for v in variants]
    elif "startswith" in mods:
        pats = [v + "*" for v in variants]
    elif "endswith" in mods:
        pats = ["*" + v for v in variants]
    else:
        pats = variants
    rx = re.compile("^(?:" + "|".join(_wild_to_re(p) for p in pats) + ")$", 0 if cased else re.I | re.S)

    def p(ev):
        v = get(ev, fieldname)
        if v is None:
            return False
        if isinstance(v, list):
            return any(rx.match(str(x)) for x in v)
        return rx.match(str(v)) is not None
    return p


def _compile_map(m: dict) -> Pred:
    preds: list[Pred] = []
    for key, values in m.items():
        fieldname, *mods = str(key).split("|")
        mods = [x.lower() for x in mods]
        vals = values if isinstance(values, list) else [values]
        vps = [_value_pred(fieldname, v, mods) for v in vals] or [lambda ev: False]
        if "all" in mods:
            preds.append(lambda ev, vps=vps: all(p(ev) for p in vps))
        else:
            preds.append(lambda ev, vps=vps: any(p(ev) for p in vps))
    return lambda ev: all(p(ev) for p in preds)


def _compile_keywords(words: list) -> Pred:
    rx = re.compile("|".join(_wild_to_re(str(w)) for w in words), re.I)
    return lambda ev: rx.search(str(ev.get("message") or ev.get("raw") or "")) is not None


def _compile_selection(sel: Any) -> Pred:
    if isinstance(sel, dict):
        return _compile_map(sel)
    if isinstance(sel, list):
        if all(isinstance(x, dict) for x in sel):
            maps = [_compile_map(x) for x in sel]
            return lambda ev: any(p(ev) for p in maps)
        return _compile_keywords(sel)
    if isinstance(sel, str):
        return _compile_keywords([sel])
    raise RuleError(f"unsupported selection: {sel!r}")


_TOKEN = re.compile(r"\s*(\(|\)|[\w*\-.]+)")


def _compile_condition(cond: str, sels: dict[str, Pred]) -> Pred:
    tokens = [t for t in _TOKEN.findall(cond) if t]
    pos = 0

    def peek():
        return tokens[pos].lower() if pos < len(tokens) else None

    def take():
        nonlocal pos
        pos += 1
        return tokens[pos - 1]

    def matching(pattern: str) -> list[Pred]:
        names = list(sels) if pattern == "them" else [n for n in sels if fnmatch.fnmatchcase(n, pattern)]
        if not names:
            raise RuleError(f"condition references unknown selection {pattern!r}")
        return [sels[n] for n in names]

    def primary() -> Pred:
        t = peek()
        if t is None:
            raise RuleError("unexpected end of condition")
        if t == "(":
            take(); p = expr()
            if take() != ")":
                raise RuleError("missing )")
            return p
        if t == "not":
            take(); p = primary()
            return lambda ev: not p(ev)
        if t in ("1", "all", "any") and pos + 2 < len(tokens) and tokens[pos + 1].lower() == "of":
            q = take().lower(); take(); ps = matching(take())
            if q == "all":
                return lambda ev: all(p(ev) for p in ps)
            return lambda ev: any(p(ev) for p in ps)
        name = take()
        if name not in sels:
            raise RuleError(f"unknown selection {name!r}")
        return sels[name]

    def conj() -> Pred:
        p = primary()
        while peek() == "and":
            take(); q = primary(); p = (lambda a, b: lambda ev: a(ev) and b(ev))(p, q)
        return p

    def expr() -> Pred:
        p = conj()
        while peek() == "or":
            take(); q = conj(); p = (lambda a, b: lambda ev: a(ev) or b(ev))(p, q)
        return p

    result = expr()
    if pos != len(tokens):
        raise RuleError(f"trailing tokens in condition: {tokens[pos:]}")
    return result


@dataclass
class SigmaRule:
    id: str
    title: str
    level: str
    description: str
    tags: list[str]
    logsource: dict
    predicate: Pred
    source: str = ""
    status: str = "stable"
    falsepositives: list = field(default_factory=list)
    group_by: list[str] = field(default_factory=list)  # entity fields for alert grouping
    raw: dict = field(default_factory=dict)

    @property
    def mitre(self) -> list[str]:
        return [t.split(".", 1)[1].upper() for t in self.tags if t.lower().startswith("attack.t")]

    @property
    def tactics(self) -> list[str]:
        return [t.split(".", 1)[1] for t in self.tags if t.lower().startswith("attack.") and not t.lower().startswith("attack.t")]

    @property
    def building_block(self) -> bool:
        """Building-block rules feed correlations but raise no alert of their own."""
        x = self.raw.get("x-cgsie")
        return isinstance(x, dict) and x.get("alert") is False

    @property
    def risk(self) -> int:
        return SEVERITY_SCORE.get(self.level, 20)

    def matches(self, ev: dict) -> bool:
        if not _logsource_ok(self.logsource, ev):
            return False
        try:
            return self.predicate(ev)
        except Exception:
            return False


# Map Sigma logsource -> constraints on normalized events. Unknown logsources
# match nothing (prevents noisy false positives from unsupported rule sets).
LOGSOURCE_MAP = {
    ("product", "linux"): lambda ev: str(ev.get("event.dataset", "")).startswith(("linux", "syslog", "auditd")),
    ("service", "auth"): lambda ev: ev.get("event.dataset") == "linux.auth",
    ("service", "sshd"): lambda ev: ev.get("process.name") == "sshd",
    ("service", "sudo"): lambda ev: ev.get("process.name") == "sudo",
    ("service", "syslog"): lambda ev: str(ev.get("event.dataset", "")).startswith(("syslog", "linux")),
    ("category", "webserver"): lambda ev: ev.get("event.category") == "web",
    ("category", "proxy"): lambda ev: ev.get("event.category") in ("web", "proxy"),
    ("category", "firewall"): lambda ev: ev.get("event.category") in ("network", "firewall"),
    ("category", "dns"): lambda ev: ev.get("event.category") == "dns" or "dns.question.name" in ev,
    ("category", "process_creation"): lambda ev: ev.get("event.category") == "process" and ev.get("event.action") in ("process_start", "exec", "sudo", None),
    ("category", "authentication"): lambda ev: ev.get("event.category") == "authentication",
    ("product", "windows"): lambda ev: str(ev.get("event.dataset", "")).startswith("windows"),
    ("service", "security"): lambda ev: ev.get("event.dataset") in ("windows.security",),
    ("product", "aws"): lambda ev: str(ev.get("event.dataset", "")).startswith("aws"),
    ("service", "cloudtrail"): lambda ev: ev.get("event.dataset") == "aws.cloudtrail",
    ("product", "cgsie"): lambda ev: True,
    ("product", "any"): lambda ev: True,
}


def logsource_supported(ls: dict) -> bool:
    return all((k, str(v).lower()) in LOGSOURCE_MAP for k, v in ls.items() if k in ("product", "service", "category"))


def _logsource_ok(ls: dict, ev: dict) -> bool:
    for k in ("product", "service", "category"):
        if k in ls:
            fn = LOGSOURCE_MAP.get((k, str(ls[k]).lower()))
            if fn is None or not fn(ev):
                return False
    return True


def compile_rule(doc: dict, source: str = "") -> SigmaRule:
    if "detection" not in doc or "condition" not in doc["detection"]:
        raise RuleError("rule has no detection/condition")
    det = dict(doc["detection"])
    cond = det.pop("condition")
    det.pop("timeframe", None)
    sels = {name: _compile_selection(sel) for name, sel in det.items()}
    conds = cond if isinstance(cond, list) else [cond]
    if any("|" in c for c in conds):
        raise RuleError("Sigma v1 aggregation conditions are not supported; use a correlation rule")
    preds = [_compile_condition(c, sels) for c in conds]
    pred = preds[0] if len(preds) == 1 else (lambda ev: any(p(ev) for p in preds))
    return SigmaRule(
        id=str(doc.get("id") or doc.get("title")), title=doc.get("title", "untitled"),
        level=str(doc.get("level", "medium")).lower(), description=doc.get("description", ""),
        tags=[str(t) for t in doc.get("tags", [])], logsource=doc.get("logsource", {}) or {},
        predicate=pred, source=source, status=doc.get("status", "stable"),
        falsepositives=doc.get("falsepositives", []) or [],
        group_by=doc.get("x-cgsie", {}).get("group_by", []) if isinstance(doc.get("x-cgsie"), dict) else [],
        raw=doc,
    )
