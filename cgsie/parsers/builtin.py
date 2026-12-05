from __future__ import annotations

import json
import re
import shlex

from ..event import normalize_field


def flatten(d: dict, prefix: str = "") -> dict:
    out: dict = {}
    for k, v in d.items():
        key = f"{prefix}{k}"
        if isinstance(v, dict) and k not in ("labels",):
            out.update(flatten(v, key + "."))
        else:
            out[key] = v
    return out


def parse_json(raw: str):
    s = raw.lstrip()
    if not s.startswith("{"):
        return None
    try:
        obj = json.loads(s)
    except ValueError:
        return None
    if not isinstance(obj, dict):
        return None
    ev = {}
    for k, v in flatten(obj).items():
        ev[normalize_field(k) if "." not in k else k] = v
    for tk in ("timestamp", "time", "ts", "eventTime", "date"):
        if tk in ev and "@timestamp" not in ev:
            ev["@timestamp"] = ev.pop(tk)
    if "msg" in ev and "message" not in ev:
        ev["message"] = ev.pop("msg")
    ev.setdefault("event.dataset", "json")
    return ev


_CEF_HDR = re.compile(r"CEF:(\d+)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|"
                      r"((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|((?:[^|\\]|\\.)*)\|(.*)")
_CEF_EXT = re.compile(r"(\w+)=((?:[^=\\]|\\.)*?)(?=\s+\w+=|\s*$)")
CEF_MAP = {"src": "source.ip", "dst": "destination.ip", "spt": "source.port", "dpt": "destination.port",
           "suser": "user.name", "duser": "user.target.name", "shost": "source.domain", "dhost": "host.name",
           "act": "event.action", "outcome": "event.outcome", "request": "url.original", "proto": "network.transport",
           "msg": "message", "fname": "file.name", "filePath": "file.path", "fileHash": "file.hash.sha256",
           "rt": "@timestamp", "app": "network.protocol", "deviceProcessName": "process.name",
           "sproc": "process.name", "cs1": "labels.cs1", "requestClientApplication": "user_agent.original"}


def parse_cef(raw: str):
    i = raw.find("CEF:")
    if i < 0:
        return None
    m = _CEF_HDR.match(raw[i:])
    if not m:
        return None
    ver, vendor, product, dver, sig, name, sev, ext = m.groups()
    try:
        sevn = int(sev)
    except ValueError:
        sevn = {"low": 3, "medium": 5, "high": 8, "very-high": 10}.get(sev.lower(), 0)
    ev = {"observer.vendor": vendor, "observer.product": product, "rule.id": sig, "event.action": name,
          "event.severity": sevn, "event.dataset": f"cef.{product.lower().replace(' ', '_')}", "message": name}
    for k, v in _CEF_EXT.findall(ext):
        v = v.replace("\\=", "=").replace("\\\\", "\\").strip()
        ev[CEF_MAP.get(k, f"cef.{k}")] = v
    return ev


def parse_leef(raw: str):
    i = raw.find("LEEF:")
    if i < 0:
        return None
    parts = raw[i:].split("|", 5)
    if len(parts) < 6:
        return None
    ver, vendor, product, pver, eid, rest = parts
    delim = "\t"
    if ver.endswith("2.0") and "|" in rest:
        d, rest = rest.split("|", 1)
        delim = bytes(d, "utf-8").decode("unicode_escape") if d.startswith("\\") or d.startswith("x") else (d or "\t")
    ev = {"observer.vendor": vendor, "observer.product": product, "event.action": eid,
          "event.dataset": f"leef.{product.lower()}", "message": eid}
    for pair in rest.split(delim):
        if "=" in pair:
            k, v = pair.split("=", 1)
            ev[CEF_MAP.get(k, normalize_field(k) if normalize_field(k) != k else f"leef.{k}")] = v
    return ev


_RFC5424 = re.compile(r"^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|\[.*?\]) ?(.*)$")
_RFC3164 = re.compile(r"^(?:<(\d{1,3})>)?([A-Z][a-z]{2}\s+\d{1,2} \d\d:\d\d:\d\d|\d{4}-\d\d-\d\dT\S+) (\S+) "
                      r"([\w\-./]+)(?:\[(\d+)\])?: ?(.*)$")
SYSLOG_SEV = ["emergency", "alert", "critical", "error", "warning", "notice", "info", "debug"]


def _pri(ev: dict, pri: str | None) -> None:
    if pri:
        p = int(pri)
        sev = p % 8
        ev["log.syslog.facility.code"] = p // 8
        ev["log.syslog.severity.name"] = SYSLOG_SEV[sev]
        ev["event.severity"] = max(0, 7 - sev)


def parse_syslog(raw: str):
    m = _RFC5424.match(raw)
    if m:
        pri, ts, host, app, pid, msgid, sd, msg = m.groups()
        ev = {"@timestamp": ts, "host.name": host, "process.name": app, "message": msg,
              "event.dataset": f"syslog.{app}" if app != "-" else "syslog"}
        if pid != "-":
            ev["process.pid"] = pid
        _pri(ev, pri)
        for k, v in re.findall(r'(\w+)="((?:[^"\\]|\\.)*)"', sd if sd != "-" else ""):
            ev[f"labels.{k}"] = v
    else:
        m = _RFC3164.match(raw)
        if not m:
            return None
        pri, ts, host, app, pid, msg = m.groups()
        ev = {"@timestamp": ts, "host.name": host, "process.name": app, "message": msg,
              "event.dataset": f"syslog.{app}"}
        if pid:
            ev["process.pid"] = pid
        _pri(ev, pri)
    _program_parsers(ev)
    return ev


# ---- program-specific message parsers (Linux auth etc.)
_SSH_FAIL = re.compile(r"Failed (\w+) for (?:invalid user )?(\S+) from (\S+) port (\d+)")
_SSH_OK = re.compile(r"Accepted (\w+) for (\S+) from (\S+) port (\d+)")
_SSH_INVALID = re.compile(r"Invalid user (\S*) from (\S+)(?: port (\d+))?")
_SUDO = re.compile(r"^\s*(\S+) : (?:.*?; )?TTY=(\S+) ; PWD=(\S+) ; USER=(\S+) ; COMMAND=(.*)$")
_SUDO_FAIL = re.compile(r"(\S+) : (\d+) incorrect password attempts?")
_USERADD = re.compile(r"new user: name=([^,]+),")


def _program_parsers(ev: dict) -> None:
    prog = (ev.get("process.name") or "").lower()
    msg = ev.get("message") or ""
    if prog == "sshd":
        ev["event.dataset"] = "linux.auth"
        ev["event.category"] = "authentication"
        if m := _SSH_FAIL.search(msg):
            ev.update({"event.action": "ssh_login", "event.outcome": "failure", "auth.method": m[1],
                       "user.name": m[2], "source.ip": m[3], "source.port": int(m[4])})
        elif m := _SSH_OK.search(msg):
            ev.update({"event.action": "ssh_login", "event.outcome": "success", "auth.method": m[1],
                       "user.name": m[2], "source.ip": m[3], "source.port": int(m[4])})
        elif m := _SSH_INVALID.search(msg):
            ev.update({"event.action": "ssh_invalid_user", "event.outcome": "failure",
                       "user.name": m[1], "source.ip": m[2]})
    elif prog == "sudo":
        ev["event.dataset"] = "linux.auth"
        ev["event.category"] = "process"
        if m := _SUDO.search(msg):
            ev.update({"event.action": "sudo", "event.outcome": "success", "user.name": m[1],
                       "user.effective.name": m[4], "process.working_directory": m[3],
                       "process.command_line": m[5].strip()})
        elif m := _SUDO_FAIL.search(msg):
            ev.update({"event.action": "sudo", "event.outcome": "failure", "user.name": m[1]})
    elif prog in ("useradd", "adduser"):
        ev["event.dataset"] = "linux.auth"
        ev["event.category"] = "iam"
        if m := _USERADD.search(msg):
            ev.update({"event.action": "user_created", "user.target.name": m[1], "event.outcome": "success"})


_ACCESS = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "(\S+) (.*?)(?: (HTTP/[\d.]+))?" (\d{3}) (\d+|-)'
                     r'(?: "([^"]*)" "([^"]*)")?')


def parse_access_log(raw: str):
    m = _ACCESS.match(raw)
    if not m:
        return None
    ip, user, ts, method, url, proto, status, size, ref, ua = m.groups()
    path, _, query = url.partition("?")
    status_i = int(status)
    ev = {"@timestamp": ts, "source.ip": ip, "http.request.method": method, "url.original": url,
          "url.path": path, "url.query": query or None, "http.response.status_code": status_i,
          "http.response.body.bytes": int(size) if size.isdigit() else 0, "http.request.referrer": ref,
          "user_agent.original": ua, "event.dataset": "web.access", "event.category": "web",
          "event.action": "http_request", "event.outcome": "failure" if status_i >= 400 else "success",
          "message": f"{method} {url} {status}"}
    if user != "-":
        ev["user.name"] = user
    return {k: v for k, v in ev.items() if v is not None}


_KV = re.compile(r'([\w.\-]+)=("(?:[^"\\]|\\.)*"|\S+)')


def parse_kv(raw: str):
    pairs = _KV.findall(raw)
    if len(pairs) < 2:
        return None
    ev = {"event.dataset": "kv", "message": raw}
    for k, v in pairs:
        if v.startswith('"'):
            try:
                v = shlex.split(v)[0]
            except ValueError:
                v = v.strip('"')
        ev[normalize_field(k)] = v
    return ev


_IP = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]*$")


def post_process(ev: dict) -> None:
    """Type coercion and derived fields applied after any parser."""
    for k in ("source.port", "destination.port", "http.response.status_code", "process.pid", "event.severity"):
        if k in ev and isinstance(ev[k], str) and ev[k].isdigit():
            ev[k] = int(ev[k])
    for k in ("source.ip", "destination.ip"):
        if k in ev and not _IP.match(str(ev[k])):
            ev.pop(k)
    if ev.get("event.outcome") in ("failed", "fail", "denied", "blocked"):
        ev["event.outcome"] = "failure"
