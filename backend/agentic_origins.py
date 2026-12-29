"""Which pieces of evidence go back to the same original source.

Two publishers that repeat one report are one source. MANTIS joins items when their publisher, website, text or citations show a common origin, or when
the model says so. The model can only join items. An item whose origin the model does not know never counts as an independent confirmation.
"""
import json
import re
from typing import Any, Dict, Iterable, List, Set
from urllib.parse import urlsplit

_SHARED_HOSTS = {"github.com", "gist.github.com", "x.com", "twitter.com", "t.me", "medium.com", "linkedin.com", "www.linkedin.com", "reddit.com", "youtube.com", "facebook.com", "pastebin.com", "virustotal.com"}
_CITES = re.compile(r"(?is)\b(according to|cit(?:es|ing|ed from)|(?:reported|published|described|documented) by|report (?:by|from|of)|research (?:by|from|of)|analysis (?:by|from|of)|based on|republish\w*|reprint\w*"
                    r"|quot(?:es|ing)|summari[sz](?:es|ing)|credit(?:s|ed)? to|via)\s+(?=(.{1,90}))")
_NAMING = re.compile(r"(?i)^(according|cit|reported|published|described|documented|report|research|analysis|credit)")
_NAME = re.compile(r"(?:[Tt]he |[Aa]n? )?([A-Z][\w&.\-]*(?: [A-Z0-9][\w&.\-]*){0,3})")
_UNKNOWN = re.compile(r"(?i)^\W*(unknown|unclear|unstated|unspecified|undetermined|none|n/?a|not |cannot |no )|^\W*$")


def shingles(text: str, size: int = 6) -> Set[int]:
    words = re.findall(r"[^\W_]+", text.lower())
    return {hash(tuple(words[i:i + size])) for i in range(len(words) - size + 1)}


def overlap(one: Set[int], two: Set[int]) -> float:
    """Share of the shorter text that also stands in the other one. 0 for texts that are too short to compare."""
    small = min(len(one), len(two))
    return len(one & two) / small if small >= 10 else 0.0


def _content(item: Dict[str, Any]) -> str:
    """The text of a case record without the fields that every record has."""
    try:
        value = json.loads(item["text"])
    except ValueError:
        return item["text"]
    return " ".join(json.dumps(value[key], ensure_ascii=False) for key in ("title", "analyst_note", "content") if key in value) if isinstance(value, dict) else item["text"]


def _plain(text: str) -> str:
    return re.sub(r"\W+", " ", text.lower()).strip()


def groups(items: List[Dict[str, Any]], stated: Iterable[Dict[str, Any]] = ()) -> List[Dict[str, Any]]:
    """Origins of these items: [{"evidence": [IDs], "origin", "known", "why": [reasons]}]. `stated`: rows of the model with `evidence` and `origin`."""
    parent = {item["id"]: item["id"] for item in items}
    why: Dict[str, List[str]] = {}

    def find(key: str) -> str:
        while parent[key] != key:
            key = parent[key]
        return key

    def join(one: str, two: str, reason: str) -> None:
        a, b = find(one), find(two)
        if a == b:
            return
        parent[b] = a
        why[a] = list(dict.fromkeys([*why.get(a, []), *why.pop(b, []), reason]))

    def join_equal(keys: Dict[str, List[str]], reason: str) -> None:
        for ids in keys.values():
            for other in ids[1:]:
                join(ids[0], other, reason)

    publisher = {i["id"]: "" if _UNKNOWN.search(i["source"]) else _plain(i["source"]) for i in items}
    by_publisher: Dict[str, List[str]] = {}
    by_site: Dict[str, List[str]] = {}
    by_name: Dict[str, List[str]] = {}
    links, texts = {}, {i["id"]: _content(i) for i in items}
    for item in items:
        name, url = item["id"], str((item.get("origin") or {}).get("url") or "").strip().rstrip("/").lower()
        if publisher[name]:
            by_publisher.setdefault(publisher[name], []).append(name)
        host = (urlsplit(url).hostname or "").removeprefix("www.") if "://" in url else ""
        if host:
            links[name] = url
            by_site.setdefault(url if host in _SHARED_HOSTS else host, []).append(name)
    join_equal(by_publisher, "same publisher")
    join_equal(by_site, "same website")
    for name, text in texts.items():
        low = text.lower()
        for other, url in links.items():
            if other != name and len(url) > 14 and re.search(re.escape(url) + r"(?![\w\-])", low):
                join(name, other, f"{name} links to {other}")
        for match in _CITES.finditer(text):
            window = match.group(2)
            for other, title in publisher.items():
                if other != name and len(title) >= 4 and title != publisher[name] and f" {title} " in f" {_plain(window)} ":
                    join(name, other, f"{name} cites {other}")
            if _NAMING.search(match.group(1)) and (found := _NAME.match(window)) and len(found.group(1)) >= 4:
                by_name.setdefault(_plain(found.group(1)), []).append(name)
    join_equal(by_name, "same cited source")
    marks = {name: shingles(text) for name, text in texts.items()}
    names = list(marks)
    for n, one in enumerate(names):
        for two in names[n + 1:]:
            if overlap(marks[one], marks[two]) >= 0.4:
                join(one, two, "largely the same text")
    origin: Dict[str, str] = {}
    by_origin: Dict[str, List[str]] = {}
    for row in stated:
        text = str(row.get("origin") or "").strip()
        if _UNKNOWN.search(text):
            continue
        for name in row.get("evidence") or []:
            if name in parent:
                origin.setdefault(name, text[:200])
                by_origin.setdefault(_plain(text), []).append(name)
    join_equal(by_origin, "same origin according to the model")
    out: Dict[str, Dict[str, Any]] = {}
    for item in items:
        root = find(item["id"])
        group = out.setdefault(root, {"evidence": [], "origin": "", "known": False, "why": why.get(root, [])})
        group["evidence"].append(item["id"])
        group["origin"] = group["origin"] or origin.get(item["id"], "")
        group["known"] = group["known"] or bool(origin.get(item["id"]) and publisher[item["id"]])
    return list(out.values())
