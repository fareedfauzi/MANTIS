"""CTI Articles: turning a page into readable blocks, and showing a stored article.

Nothing here requests a page or changes a stored article. Teasers are recognised by the marks that publishers leave, so
that the reader can say when the full text is only on the publisher's site.
"""
import codecs
import html as html_lib
import re
import urllib.parse
import zlib
from typing import Any, Dict, List, Tuple

from bs4 import BeautifulSoup, NavigableString, Tag
from bs4.dammit import EncodingDetector, UnicodeDammit
from bs4.element import CData

import cti_quality as quality

TEXT_LIMIT, HTML_LIMIT = 200_000, 400_000
_BLOCKS = {"h1", "h2", "h3", "h4", "h5", "h6", "p", "ul", "ol", "pre", "blockquote", "table"}
_INLINE = {"a", "abbr", "acronym", "b", "bdi", "bdo", "big", "cite", "code", "data", "del", "dfn", "em", "font", "i", "img", "ins", "kbd", "label",
           "mark", "q", "s", "samp", "small", "span", "strike", "strong", "sub", "sup", "time", "tt", "u", "var", "wbr"}
_CHROME = ("nav", "footer", "header", "aside", "form")


# ---- Bytes to text ----
def gunzip(body: bytes, limit: int) -> bytes:
    """Some servers send gzip although it was not asked for."""
    if not body.startswith(b"\x1f\x8b"):
        return body
    try:
        return zlib.decompressobj(31).decompress(body, limit)
    except zlib.error:
        return body


def _charset(content_type: str) -> str:
    match = re.search(r"charset=[\"']?([\w.:-]+)", content_type or "", re.I)
    try:
        return codecs.lookup(match.group(1)).name if match else ""
    except LookupError:
        return ""


def _utf8(body: bytes) -> str:
    """Strict UTF-8, except that a character cut off by the size limit is dropped. Raises UnicodeDecodeError."""
    return codecs.getincrementaldecoder("utf-8-sig")().decode(body)


def decode_page(body: bytes, content_type: str = "") -> str:
    """Bytes that are valid UTF-8 are UTF-8. Otherwise the header, then the page itself, names the encoding."""
    if body.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return body.decode("utf-16", errors="replace")
    try:
        return _utf8(body)
    except UnicodeDecodeError:
        pass
    declared = _charset(content_type) or EncodingDetector.find_declared_encoding(body, is_html=True) or ""
    if declared and declared.lower().replace("_", "-") not in ("utf-8", "utf8"):
        try:
            return body.decode("cp1252" if declared.lower() in ("iso8859-1", "iso-8859-1", "latin-1", "ascii") else declared, errors="replace")
        except LookupError:
            pass
    if declared:  # says UTF-8 and has a few broken bytes
        return body.decode("utf-8", errors="replace")
    return UnicodeDammit(body, is_html=True).unicode_markup or body.decode("utf-8", errors="replace")


def feed_bytes(body: bytes, content_type: str = "") -> bytes:
    """A feed that names its encoding only in the HTTP header, as UTF-8 for the parser."""
    charset = _charset(content_type)
    if not charset or charset == "utf-8" or re.match(rb"\s*<\?xml[^>]*encoding", body[:300]):
        return body
    try:
        _utf8(body)
        return body
    except UnicodeDecodeError:
        return body.decode(charset, errors="replace").encode("utf-8")


# ---- HTML to blocks ----
def _soup(markup: str) -> BeautifulSoup:
    try:
        return BeautifulSoup(markup, "html.parser")
    except Exception:  # Word-style <![if ...]> sections stop Python's parser
        return BeautifulSoup(re.sub(r"<!(?!--|doctype)[^>]*>?", "", markup, flags=re.I), "html.parser")


def _one_line(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip()


def _flat(node: Tag) -> str:
    """Text on one line, with a space where a block or a line break separates words."""
    parts: List[str] = []
    for item in node.descendants:
        if isinstance(item, Tag):
            if item.name not in _INLINE:
                parts.append(" ")
        elif type(item) in (NavigableString, CData):
            before = item.previous_sibling
            parts.append((" " if isinstance(before, Tag) and before.name not in _INLINE else "") + str(item))
    return _one_line("".join(parts))


def _is_menu(node: Tag, site: str) -> bool:
    """Navigation: many links to the same site and hardly anything else. A list of references links elsewhere."""
    if not site:
        return False
    links = node.find_all("a", href=True)
    if len(links) < 5:
        return False
    if sum(len(_one_line(a.get_text())) for a in links) < 0.85 * len(_one_line(node.get_text())):
        return False
    hosts = [quality.host_of(urllib.parse.urljoin(f"https://{site}/", a["href"])) for a in links]
    return sum(h == site or h.endswith("." + site) or site.endswith("." + h) for h in hosts if h) >= 0.8 * len(links)


def blocks_of(root: Tag, site: str = "") -> List[Tuple[str, Any]]:
    """[(tag, text)], with a list of items for lists and a list of rows for tables, in reading order."""
    out: List[Tuple[str, Any]] = []

    def emit(tag: str, value: Any) -> None:
        if value and (not isinstance(value, str) or value.strip("\u200b\u200c\u200d\u2060\ufeff \n\t")):
            out.append((tag, value))

    def block(node: Tag) -> None:
        name = node.name
        if name in ("ul", "ol"):
            if _is_menu(node, site):
                return
            items = node.find_all("li", recursive=False)
            if items and not any(li.find(["h1", "h2", "h3", "h4", "pre", "table"]) for li in items):
                emit(name, [text for text in map(_flat, items) if text])
            else:
                walk(node)
        elif name == "table":
            rows = [[_flat(cell) for cell in row.find_all(["td", "th"], recursive=False)] for row in node.find_all("tr")]
            layout = node.find(["table", "h1", "h2", "h3", "pre"]) or max((len(row) for row in rows), default=0) < 2
            walk(node) if layout else emit("table", [row for row in rows if any(row)])
        elif name == "pre":
            emit("pre", node.get_text().strip("\n"))
        elif name == "blockquote" and not node.find(["ul", "ol", "pre", "table", "h1", "h2", "h3"]):
            emit(name, _flat(node))
        elif node.find(_BLOCKS):  # an unclosed <p> holds everything that follows it
            walk(node)
        else:
            emit({"h5": "h4", "h6": "h4"}.get(name, name), _flat(node))

    def walk(node: Tag) -> None:
        loose: List[str] = []

        def flush() -> None:
            emit("p", _one_line("".join(loose)))
            loose.clear()

        after_break = False
        for child in list(node.children):
            if not isinstance(child, Tag):
                if type(child) in (NavigableString, CData):
                    loose.append(str(child))
                    after_break = after_break and not str(child).strip()
                continue
            if child.name == "br":
                flush() if after_break else loose.append(" ")
                after_break = not after_break
                continue
            after_break = False
            if child.name in _BLOCKS:
                flush()
                block(child)
            elif child.name in _INLINE and not child.find(_BLOCKS):
                loose.append(_flat(child) if child.find("br") else child.get_text())
            elif not _is_menu(child, site):
                flush()
                walk(child)
        flush()

    walk(root)
    return out


_CLOSING = re.compile(r"(?:related|recommended|similar|latest|more) (?:content|articles?|posts?|stories|reading|news|blogs?)|more from .{2,40}|keep learning|you (?:may|might) also like|read next|up next"
                      r"|share this (?:article|post|story)|comments|leave a (?:comment|reply)|diary archives", re.I)
_EVIDENCE = re.compile(r"indicators?|iocs?|appendix|references?|yara|sigma|hash(?:es)?|att&ck", re.I)


def _length(block: Tuple[str, Any]) -> int:
    value = block[1]
    return len(value) if isinstance(value, str) else sum(len(v) if isinstance(v, str) else sum(map(len, v)) for v in value)


def trim(blocks: List[Tuple[str, Any]], title: str) -> List[Tuple[str, Any]]:
    """Without the site's own parts: what stands before the headline of the article, and the related stories after its end."""
    key = lambda value: re.sub(r"\W+", "", value).lower()  # noqa: E731
    wanted, total = key(title), sum(map(_length, blocks))
    for i, (tag, value) in enumerate(blocks):
        if tag == "h1" and len(key(value)) >= 10 and (key(value) in wanted or wanted and wanted in key(value)):
            if sum(map(_length, blocks[:i])) < 0.6 * total:
                blocks = blocks[i:]
            break
    total, passed = sum(map(_length, blocks)), 0
    for i, block in enumerate(blocks):
        if passed >= 0.5 * total and isinstance(block[1], str) and _CLOSING.fullmatch(block[1].strip(" :")):
            rest = blocks[i:]
            if not any(tag in ("pre", "table") or tag[0] == "h" and _EVIDENCE.search(str(value)) for tag, value in rest):
                return blocks[:i]
        passed += _length(block)
    return blocks


def _render(blocks: List[Tuple[str, Any]]) -> Tuple[str, str]:
    esc = lambda value: html_lib.escape(value, quote=True).replace("&#x27;", "'")
    texts, parts, size = [], [], 0
    for tag, value in blocks:
        if tag == "table":
            texts.append("\n".join(" | ".join(row) for row in value))
            part = "<table>" + "".join("<tr>" + "".join(f"<td>{esc(cell)}</td>" for cell in row) + "</tr>" for row in value) + "</table>"
        elif isinstance(value, list):
            texts.append("\n".join(value))
            part = f"<{tag}>" + "".join(f"<li>{esc(item)}</li>" for item in value) + f"</{tag}>"
        else:
            texts.append(value)
            part = f"<{tag}>{esc(value)}</{tag}>"
        size += len(part)
        if size <= HTML_LIMIT:  # whole blocks only: a cut tag would hide text
            parts.append(part)
    return "\n\n".join(texts).strip()[:TEXT_LIMIT], "".join(parts)


def extract(markup: str, url: str = "") -> Dict[str, str]:
    """HTML -> {title, text, html, excerpt}. No assets kept, no JS run. Never raises for a malformed page."""
    try:
        soup = _soup(markup or "")
    except Exception:
        return {"title": "", "text": "", "html": "", "excerpt": ""}
    title = soup.title.get_text(" ", strip=True)[:300] if soup.title else ""
    for node in soup.find_all(["script", "style", "noscript", "iframe", "button", "select", "svg", "template", "title"]):
        node.decompose()
    size = lambda node: len(node.get_text(" ", strip=True))
    whole = size(soup)
    for node in soup.find_all(_CHROME) + soup.find_all(attrs={"role": ["navigation", "contentinfo", "banner"]}):
        # Some sites wrap the whole page in a <form>, or never close a <header>.
        if not node.decomposed and size(node) <= 0.5 * whole:
            node.decompose()
    # Related stories are often <article> cards that come before the story, so the longest text wins.
    body = soup.body or soup
    page = soup.find("main") or body
    if page is not body and size(page) < 0.3 * size(body):
        page = body
    root = max(soup.find_all("article"), key=size, default=None)
    if root is None or size(root) < 0.3 * size(page):
        root = page
    try:
        blocks = blocks_of(root, quality.host_of(url))
        blocks = trim(blocks, title) if url else blocks
    except RecursionError:  # thousands of tags that are never closed
        blocks = [("p", line) for line in map(_one_line, root.get_text("\n").splitlines()) if line]
    text, safe_html = _render(blocks)
    return {"title": title, "text": text, "html": safe_html, "excerpt": quality.describe(text, title)[:600]}


# ---- What a stored text is ----
_TAIL = re.compile(r"\s*(?:The post\s.{0,300}?appeared first on\s.{0,120}|Comments)\s*$", re.S)
_CUT = re.compile(r"(?:\[\s*(?:…|\.{3,4})\s*\]|…|\.{3})\s*$|\b(?:read (?:the )?(?:full|entire) (?:article|story|post)|continue reading|read more)\W{0,4}$", re.I)


def is_teaser(text: str) -> bool:
    """The publisher's feed gave only the beginning of the article."""
    body = _TAIL.sub("", _TAIL.sub("", (text or "").strip()))
    if len(body) > 4000:
        return False
    return bool(_CUT.search(body[-80:])) or (len(body) < 1000 and body != (text or "").strip() and "appeared first on" in text)


def wrong_body(title: str, text: str) -> bool:
    """The text belongs to another story: not one longer word of the title occurs in it."""
    words = {w[:6] for w in re.findall(r"[a-z0-9]{5,}", (title or "").lower())}
    lowered = (text or "").lower()
    return len(words) >= 3 and not any(w in lowered for w in words)


def is_flat(article: Dict[str, Any]) -> bool:
    """Old collector stored lengthy articles as a single escaped paragraph."""
    fragment, text = (article.get("content_html") or "").strip(), article.get("content_text") or ""
    return len(text) > 700 and text.count("\n") >= 8 and fragment.startswith("<p>") and fragment.count("<p>") == 1


def _paragraphs(text: str) -> str:
    """Lines that were split at every link or bold word, joined into paragraphs again."""
    out: List[str] = []
    for part in re.split(r"\n\s*\n", text):
        run = ""
        for line in filter(None, map(_one_line, part.split("\n"))):
            if len(run) > 200 and run[-1] in '.!?:”"' and line[0].isupper():
                out.append(run)
                run = ""
            run = run + ("" if not run or line[0] in ",.;:)" else " ") + line
        out.append(run)
    return "".join(f"<p>{html_lib.escape(p)}</p>" for p in out if p)


def _stored_blocks(fragment: str) -> List[Tuple[str, Any]]:
    """The blocks of an HTML text that this module wrote, or [] for anything else."""
    pieces = re.findall(r"<(h[1-4]|p|ul|ol|pre|blockquote|table)>(.*?)</\1>", fragment, re.S)
    if sum(len(tag) * 2 + 5 + len(inner) for tag, inner in pieces) != len(fragment):
        return []
    text = html_lib.unescape
    return [(tag, [text(item) for item in re.findall(r"<li>(.*?)</li>", inner, re.S)] if tag in ("ul", "ol")
             else [[text(cell) for cell in re.findall(r"<td>(.*?)</td>", row, re.S)] for row in re.findall(r"<tr>(.*?)</tr>", inner, re.S)] if tag == "table"
             else text(inner)) for tag, inner in pieces]


def describe(article: Dict[str, Any]) -> str:
    """Description of a stored article, from its own text and not from the menu above it."""
    title = html_lib.unescape(article.get("title") or "")
    text = article.get("content_text") or ""
    blocks = _stored_blocks(article.get("content_html") or "")
    kept = trim(blocks, title)
    return quality.describe(_render(kept)[0] if len(kept) < len(blocks) else text, title)


def readable_html(article: Dict[str, Any], domain: str = "") -> str:
    """The stored article for the reader: complete, in paragraphs, and without markup shown as text. Nothing is saved."""
    fragment, text = article.get("content_html") or "", article.get("content_text") or ""
    if is_flat(article):
        return _paragraphs(text)
    words = lambda value: len(re.findall(r"\w+", value))
    if words(html_lib.unescape(re.sub(r"<[^>]+>", " ", fragment))) < 0.9 * words(text):  # earlier versions kept the first 20,000 characters or six paragraphs
        kept = fragment[:max((fragment.rfind(end) + len(end) for end in ("</p>", "</ul>", "</ol>", "</pre>", "</h2>", "</h3>", "</blockquote>") if end in fragment), default=0)]
        last = html_lib.unescape(re.sub(r"<[^>]+>", "\n", kept)).rstrip().rsplit("\n", 1)[-1].strip()
        at = text.find(last, len(kept) // 3) if last else -1
        if at < 0:
            kept, at, last = "", 0, ""
        fragment = kept + "".join(f"<p>{html_lib.escape(p.strip())}</p>" for p in re.split(r"\n\s*\n", text[at + len(last):]) if p.strip())
    if domain.lower().removeprefix("www.") in quality.AGGREGATORS and re.search(r"&lt;/?(?:div|p|span|a|br|img|strong)\b", fragment):
        # The forum shows the indented HTML of a republished post as code.
        def unwrap(match: "re.Match") -> str:
            inner = html_lib.unescape(match.group(2))
            return extract(inner)["html"] if re.match(r"\s*</?\w", inner) else match.group(0)
        fragment = re.sub(r"<(pre|p)>(.*?)</\1>", unwrap, fragment, flags=re.S)
    blocks = _stored_blocks(fragment)
    kept = trim(blocks, html_lib.unescape(article.get("title") or ""))
    return _render(kept)[1] if len(kept) < len(blocks) else fragment


def content_state(article: Dict[str, Any], domain: str = "") -> Dict[str, str]:
    """'full', 'summary' or 'unreadable', with the sentence that the reader shows."""
    text = article.get("content_text") or ""
    if not text.strip():
        return {"state": "unreadable", "note": "The text of this article is not stored."}
    if len(text) < 1000 and domain.lower().removeprefix("www.") not in quality.AGGREGATORS and wrong_body(html_lib.unescape(article.get("title") or ""), text):
        return {"state": "unreadable", "note": "This text may not belong to the article: no important word of the title occurs in it. Read the original."}
    if is_teaser(text):
        return {"state": "summary", "note": "This is the summary from the publisher's feed. The full article is on the publisher's site."}
    return {"state": "full", "note": ""}
