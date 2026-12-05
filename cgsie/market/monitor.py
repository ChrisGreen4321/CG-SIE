"""Fetch market sources and turn them into capability signals.

Each item (blog post, release note, analyst note) is matched against catalog
keywords. Mentions are weighted by source and summed per capability: that is
the capability's *market momentum*. Phrases that recur across items but match
no catalog keyword are reported as *emerging terms*, candidates for new
catalog entries.
"""
from __future__ import annotations

import html
import json
import logging
import re
import time
import urllib.request
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from email.utils import parsedate_to_datetime
from pathlib import Path

from ..config import ROOT

log = logging.getLogger("cgsie.market")
UA = {"User-Agent": "cgsie-market-monitor/0.1", "Accept": "application/json, application/xml, text/xml, */*"}

STOP = set("""a an and are as at be by for from has have in into is it its of on or our that the this to was
were will with you your we new now how why what when can more than all also not but they their them which
using use used about over just get out one two up may may via any these those been into most other such
blog post read learn today week year month team customers customer help helps announcing announced""".split())


def _text(el, *names) -> str:
    for n in names:
        found = el.find(n)
        if found is not None and (found.text or "").strip():
            return found.text.strip()
    return ""


def _strip_html(s: str) -> str:
    return html.unescape(re.sub(r"<[^>]+>", " ", s or ""))


def _ts(s: str) -> float | None:
    if not s:
        return None
    try:
        return parsedate_to_datetime(s).timestamp()
    except (TypeError, ValueError):
        pass
    try:
        from datetime import datetime
        return datetime.fromisoformat(s.replace("Z", "+00:00")).timestamp()
    except ValueError:
        return None


def parse_feed(xml_text: str, source: str) -> list[dict]:
    root = ET.fromstring(xml_text)
    items = []
    atom = "{http://www.w3.org/2005/Atom}"
    for it in root.iter("item"):
        items.append({"title": _text(it, "title"), "summary": _strip_html(_text(it, "description")),
                      "link": _text(it, "link"), "published": _ts(_text(it, "pubDate")), "source": source})
    for it in root.iter(atom + "entry"):
        link = it.find(atom + "link")
        items.append({"title": _text(it, atom + "title"),
                      "summary": _strip_html(_text(it, atom + "summary", atom + "content")),
                      "link": link.get("href") if link is not None else "",
                      "published": _ts(_text(it, atom + "updated", atom + "published")), "source": source})
    return items


def _get(url: str, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(5_000_000).decode("utf-8", "replace")


def fetch_source(src: dict) -> list[dict]:
    t = src.get("type", "rss")
    name = src["name"]
    if t == "rss":
        return parse_feed(_get(src["url"]), name)
    if t == "github_releases":
        data = json.loads(_get(f"https://api.github.com/repos/{src['repo']}/releases?per_page=20"))
        return [{"title": f"{src['repo']} {r.get('name') or r.get('tag_name')}", "summary": r.get("body") or "",
                 "link": r.get("html_url"), "published": _ts(r.get("published_at") or ""), "source": name}
                for r in data]
    if t == "local":
        p = Path(src["path"])
        p = p if p.is_absolute() else ROOT / p
        out = []
        for f in sorted(p.glob("*")):
            if f.suffix.lower() in (".txt", ".md", ".html", ".htm") and f.name.lower() != "readme.md":
                body = f.read_text(errors="replace")
                out.append({"title": f.stem, "summary": _strip_html(body), "link": str(f),
                            "published": f.stat().st_mtime, "source": name})
        return out
    raise ValueError(f"unknown source type {t}")


def _kw_regex(kw: str) -> re.Pattern:
    return re.compile(r"(?<![\w-])" + re.escape(kw.lower()) + r"(?![\w-])")


def score(items: list[dict], catalog: list[dict], weights: dict[str, float], max_age_days: float = 120) -> dict:
    """Return per-capability momentum and emerging (unmapped) terms."""
    now = time.time()
    kw_index = [(c["id"], [_kw_regex(k) for k in c.get("keywords", [])]) for c in catalog]
    known_words = {w for c in catalog for k in c.get("keywords", []) for w in k.lower().split()}
    momentum: dict[str, float] = defaultdict(float)
    evidence: dict[str, list] = defaultdict(list)
    phrase_docs: Counter = Counter()
    for it in items:
        if it.get("published") and now - it["published"] > max_age_days * 86400:
            continue
        text = f"{it.get('title', '')} {it.get('summary', '')}".lower()
        w = weights.get(it["source"], 1.0)
        for cid, rxs in kw_index:
            hits = sum(1 for rx in rxs if rx.search(text))
            if hits:
                momentum[cid] += w * min(hits, 3)
                if len(evidence[cid]) < 5:
                    evidence[cid].append({"title": it.get("title"), "link": it.get("link"), "source": it["source"]})
        words = [x for x in re.findall(r"[a-z][a-z0-9\-]{2,}", text)]
        phrases = set()
        for n in (2, 3):
            for i in range(len(words) - n + 1):
                g = words[i:i + n]
                if g[0] in STOP or g[-1] in STOP or any(x in STOP for x in g):
                    continue
                if all(x in known_words for x in g):
                    continue
                phrases.add(" ".join(g))
        phrase_docs.update(phrases)
    emerging = [{"phrase": p, "documents": n} for p, n in phrase_docs.most_common(200) if n >= 3][:40]
    return {"momentum": dict(momentum), "evidence": dict(evidence), "emerging": emerging,
            "items_scored": len(items)}


def collect(sources: list[dict]) -> tuple[list[dict], list[dict]]:
    items, status = [], []
    for s in sources:
        try:
            got = fetch_source(s)
            items.extend(got)
            status.append({"source": s["name"], "ok": True, "items": len(got)})
        except Exception as e:
            log.warning("source %s failed: %s", s["name"], e)
            status.append({"source": s["name"], "ok": False, "error": str(e)[:200]})
    return items, status
