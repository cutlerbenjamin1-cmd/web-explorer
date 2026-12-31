"""
Harvester module - saves fetched web content server-side, returns metadata only.

Reduces context waste by processing and saving content without passing it
back through the AI's context window.

Usage:
    from tools.harvester import process
    result = await process(content, url, "anthropic_docs/", format="md", source_tool="web")
"""
import asyncio
import copy
import logging
import os
import re
import time
import unicodedata
from pathlib import Path
from typing import Optional
from urllib.parse import urljoin, urlparse

from tools.hidden_text import REMOVED_KEY, strip_hidden_text

logger = logging.getLogger(__name__)

# Base path for harvested content
HARVEST_BASE = Path(os.getenv("HARVEST_ROOT", str(Path(__file__).resolve().parent.parent / "harvested")))


# =============================================================================
# Site-Specific Content Selectors
# =============================================================================
# CSS selectors for the main content of known sites. "select": every outermost
# match is kept, in document order. "strip": removed before selection.

SITE_SELECTORS = {
    "chatgpt.com": {
        "select": ["main"],
        "strip": ["nav", "aside"],
        # Applied to the markdown output
        "post_strip": [
            r'^ChatGPT[^\n]*Share[^\n]*\n+',
            r'^Skip to content[^\n]*\n+',
        ],
    },
    "docs.anthropic.com": {"select": ["main"], "strip": ["nav"]},
    "platform.openai.com": {"select": ["main"], "strip": ["nav", "aside"]},
    # Every rendered markdown box of the page, in page order: a README, a wiki page, or an issue with all its comments
    "github.com": {"select": ["[data-testid=issue-title], .js-issue-title, .markdown-body"],
                   "strip": ["#wiki-rightbar", ".wiki-rightbar"], "title_first": True},
    "python.langchain.com": {"select": ["article"], "strip": ["nav"]},
}

# Tried in order on unknown sites. A candidate is used only when it holds most
# of the page text, so a narrow match can never cut the page short.
GENERIC_SELECT = ["main", "[role=main]", "article", "#content", "#main-content", ".markdown-body", "div.content"]
GENERIC_STRIP = ["nav", "aside", "footer"]
MIN_MAIN_SHARE = 0.6
_FARM_TAGS = {"ul", "ol", "nav", "div", "section", "aside", "table", "dl", "header", "footer"}
_CHROME_NAME_RE = re.compile(r"sidebar|side-bar|sidenav|navbar|navigation|(?<![a-z])nav(?![a-z])|menu|breadcrumb|"
                             r"(?<![a-z])toc(?![a-z])|table-of-contents|footer|(?<![a-z])header(?![a-z])|widget|drawer", re.I)
_CONTENT_CLASS_RE = re.compile(r"\b(?:prose|markdown-body|markdown|article|post-content|entry-content|docs-content)\b")
_DIAGRAM_MAX = 20000


def _site_config(url: str) -> Optional[dict]:
    domain = urlparse(url).netloc.lower() if url else ""
    if domain.startswith("www."):
        domain = domain[4:]
    if not domain:
        return None
    for site_pattern, site_config in SITE_SELECTORS.items():
        if site_pattern in domain:
            return site_config
    return None


# =============================================================================
# HTML to Markdown
# =============================================================================
# DOM pre-pass (BeautifulSoup) + markdownify. Code, inline code and math are
# lifted out before conversion and put back verbatim afterwards.

_S0, _S1 = "\ue000", "\ue001"
_SENT_RE = re.compile("\ue000([BIM])(\\d+)\ue001")
_PUA_RE = re.compile("[\ue000-\uf8ff]")
_ZW_RE = re.compile("[\u200b\u2060\ufeff\u00ad]")
_ODD_SPACE_RE = re.compile("[\u00a0\u2000-\u200a\u202f\u205f\u3000]")
_CTRL_RE = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")

_DROP_TAGS = ("script", "style", "noscript", "template", "iframe", "object", "embed", "svg", "canvas",
              "button", "input", "select", "textarea", "link", "meta", "head")
_BLOCK_TAGS = {"div", "p", "h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "li", "table", "pre", "section",
               "article", "figure", "blockquote", "dl", "header", "footer"}
_PRE_LINE_TAGS = {"div", "p", "tr", "li"}
_GUTTER_RE = re.compile(r"linenos|lineno|gutter|line-?numbers?|hljs-ln-numbers|blob-num|linenodiv")
_NOSELECT_RE = re.compile(r"user-select\s*:\s*none")
_NOSELECT_CLASS_RE = re.compile(r"(?<![\w-])select-none(?![\w-])")
_NUMBER_BOX_TAGS = {"div", "td", "ol", "ul", "table", "section", "aside"}
_INLINE_WRAP = {"i", "em", "b", "strong", "span", "a", "u", "font", "mark", "small", "big", "s", "del", "ins", "abbr",
                "cite", "q", "var", "dfn"}
_GAP_TAGS = ["div", "p", "section", "article", "table", "ul", "ol", "dl", "blockquote", "figure", "header", "footer",
             "aside", "form", "nav"]
# Scripts written without spaces between words (Thai, Lao, Myanmar, Khmer, kana, Han, Hangul): no "inside a word" there
_NOSPACE_RE = re.compile("[%s]" % "".join(chr(a) + "-" + chr(b) for a, b in (
    (0x0E00, 0x0EFF), (0x1000, 0x109F), (0x1780, 0x17FF), (0x3040, 0x30FF), (0x3400, 0x4DBF), (0x4E00, 0x9FFF),
    (0xAC00, 0xD7AF), (0xF900, 0xFAFF))))
_ANCHOR_CLASSES = {"headerlink", "anchor", "anchor-link", "hash-link", "heading-anchor", "header-anchor",
                   "octicon-link", "anchorjs-link", "permalink"}
_ANCHOR_TEXT = {"", "¶", "#", "§", "\U0001f517", "link", "permalink"}

_LANG_OWN = [
    re.compile(r"(?:^|\s)(?:language|lang)-([\w+#.-]+)"),
    re.compile(r"(?:^|\s)highlight-source-([\w+#.-]+)"),
    re.compile(r"(?:^|\s)brush:\s*([\w+#.-]+)"),
    re.compile(r"(?:^|\s)sourceCode\s+([\w+#.-]+)"),
    re.compile(r"(?:^|\s)highlight-([\w+#.-]+)"),
]
_LANG_PARENT = [
    re.compile(r"(?:^|\s)language-([\w+#.-]+)"),
    re.compile(r"(?:^|\s)highlight-source-([\w+#.-]+)"),
    re.compile(r"(?:^|\s)highlight-([\w+#.-]+)"),
]
_NO_LANG = {"default", "none", "text", "plain", "plaintext", "nohighlight", "txt", "source", "undefined", "null",
            "box", "wrapper", "container", "line", "lines", "code", "block", "inner", "table", "row", "pre"}
_ROW_BLOCKS = ["div", "p", "ul", "ol", "blockquote", "dl", "pre"]
_NOT_CODE_TAGS = ["h1", "h2", "h3", "h4", "h5", "h6", "ul", "ol", "table", "dl", "blockquote", "section", "article",
                  "figure", "hr"]
_SUB_DIGITS = str.maketrans("0123456789+-\u2212=()", "\u2080\u2081\u2082\u2083\u2084\u2085\u2086\u2087\u2088\u2089\u208a\u208b\u208b\u208c\u208d\u208e")
_PLAIN_SUP = {"st", "nd", "rd", "th", "er", "e", "re", "me", "lle", "o", "a", "tm", "sm", "®", "©", "™"}


def _int_attr(value, default=1, cap=200) -> int:
    try:
        n = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(1, min(n, cap))


def _clean_lang(value: str) -> str:
    lang = (value or "").strip().lower()
    if not re.fullmatch(r"[\w+#.-]{1,24}", lang) or lang in _NO_LANG:
        return ""
    return lang


def _code_language(el) -> str:
    """Language only from explicit markers (language-x, lang-x, highlight-x, data-language), never a styling class."""
    from bs4 import Tag
    own = [el] + [c for c in el.find_all("code", limit=1)]
    parents = [p for p in list(el.parents)[:2] if isinstance(p, Tag)]
    for node, patterns in [(n, _LANG_OWN) for n in own] + [(n, _LANG_PARENT) for n in parents]:
        for attr in ("data-language", "data-lang"):
            if node.get(attr):
                lang = _clean_lang(node.get(attr))
                if lang:
                    return lang
        classes = " ".join(node.get("class") or [])
        for pat in patterns:
            m = pat.search(classes)
            if m:
                return _clean_lang(m.group(1))
    return ""


def _gutter_hint(tag) -> bool:
    cls = " ".join(tag.get("class") or [])
    return bool(_GUTTER_RE.search(cls) or _NOSELECT_CLASS_RE.search(cls) or _NOSELECT_RE.search(tag.get("style") or ""))


def _is_gutter(el) -> bool:
    """A line-number column: the page names it (a gutter class) or marks it as not selectable, and it holds digits
    only. Prism puts `line-numbers` on the code element itself; that is the code, not a gutter."""
    if el.name == "code":
        return False
    cls = " ".join(el.get("class") or [])
    text = el.get_text()
    if _GUTTER_RE.search(cls):
        return re.fullmatch(r"[\d\s.:|]*", text) is not None
    if _NOSELECT_CLASS_RE.search(cls) or _NOSELECT_RE.search(el.get("style") or ""):
        # Not selectable is also used for prompts and indentation: only a box of numbers is a gutter
        return re.fullmatch(r"\s*\d[\d\s]*", text) is not None
    return False


def _gutters(el):
    return [g for g in el.find_all(_gutter_hint) if _is_gutter(g)]


def _ink(el) -> int:
    return len("".join(el.get_text().split()))


def _norm_code(text: str) -> str:
    text = text.replace("\r\n", "\n").replace("\r", "\n").replace("\u00a0", " ")
    text = re.sub("[\u200b\u2060\ufeff]", "", text)
    lines = [ln.rstrip() for ln in text.split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    return "\n".join(lines)


def _pre_raw(pre) -> str:
    """Text of a code block as the browser shows it: <br> and line wrappers become line breaks."""
    from bs4 import Comment, NavigableString, Tag
    out = []

    def at_line_start() -> bool:
        for piece in reversed(out):
            if piece:
                return piece.endswith("\n")
        return True

    def walk(node):
        for child in node.children:
            if isinstance(child, Comment):
                continue
            if isinstance(child, NavigableString):
                out.append(str(child))
            elif isinstance(child, Tag):
                if child.name == "br":
                    out.append("\n")
                    continue
                is_line = child.name in _PRE_LINE_TAGS
                if is_line and not at_line_start():
                    out.append("\n")
                walk(child)
                if is_line and not at_line_start():
                    out.append("\n")

    walk(pre)
    return "".join(out)


def _number_lines(el) -> int:
    """N when the element shows the numbers 1..N, one to a line, and nothing else; otherwise 0."""
    lines = [ln.strip() for ln in _pre_raw(el).split("\n")]
    lines = [ln for ln in lines if ln]
    return len(lines) if lines and all(ln == str(i) for i, ln in enumerate(lines, 1)) else 0


def _lines_fit(n: int, code) -> bool:
    """A column of n numbers belongs to this code: the code has n lines (blank lines at its ends may be numbered or not)."""
    raw = _pre_raw(code)
    return bool(raw.strip()) and len(_norm_code(raw).split("\n")) <= n <= len(raw.split("\n"))


def _loose_text(el) -> bool:
    from bs4 import Comment, NavigableString
    return any(isinstance(k, NavigableString) and not isinstance(k, Comment) and str(k).strip() for k in el.children)


def _strip_row_numbers(pre) -> bool:
    """Rows of [number, code box] that carry no hint (openai.com): the numbers go when every row has its own, in order.
    A line of code that merely starts with a number has no box after it and stays."""
    from bs4 import Tag
    box = pre
    for _ in range(3):
        kids = [k for k in box.children if isinstance(k, Tag)]
        if not kids or _loose_text(box):
            return False
        nums = []
        for i, row in enumerate(kids, 1):
            cells = [c for c in row.children if isinstance(c, Tag)]
            if (len(cells) != 2 or _loose_text(row) or cells[0].get_text().strip() != str(i)
                    or cells[1].name not in ("div", "p", "code", "pre")):
                nums = []
                break
            nums.append(cells[0])
        if nums:
            for el in nums:
                el.decompose()
            return True
        if len(kids) != 1:
            return False
        box = kids[0]
    return False


def _strip_number_column(pre) -> bool:
    """A box of the numbers 1..N that stands first in the block, followed by N lines of code (no hint needed)."""
    from bs4 import Comment, Tag
    box = pre
    for _ in range(2):
        first = next((k for k in box.children if isinstance(k, Tag) or (not isinstance(k, Comment) and str(k).strip())), None)
        if not isinstance(first, Tag):
            return False
        n = _number_lines(first) if first.name in _NUMBER_BOX_TAGS else 0
        if n >= 2:
            parent = first.parent
            at = parent.index(first)
            first.extract()
            if _lines_fit(n, pre):
                first.decompose()
                return True
            parent.insert(at, first)
            return False
        box = first
    return False


def _number_cell(table):
    """The number cell of a one-row table [1..N, code of N lines] that carries no hint (line tables with inline styles)."""
    rows = [tr for tr in table.find_all("tr") if tr.find_parent("table") is table]
    if len(rows) != 1:
        return None
    cells = [c for c in rows[0].find_all(["td", "th"]) if c.find_parent("tr") is rows[0]]
    if len(cells) != 2:
        return None
    code = cells[1].find("pre")
    n = _number_lines(cells[0])
    return cells[0] if code is not None and n >= 2 and _lines_fit(n, code) else None


def _pre_text(pre) -> str:
    """Text of a code block as the browser shows it: <br> and line wrappers become line breaks, line numbers go."""
    for el in _gutters(pre):
        if not getattr(el, "decomposed", False):
            el.decompose()
    if pre.find("tr"):
        lines = []
        for tr in pre.find_all("tr"):
            cells = tr.find_all("td")
            if cells:
                lines.append(cells[-1].get_text())
        return _norm_code("\n".join(ln.rstrip("\n") for ln in lines))
    if not _strip_row_numbers(pre):
        _strip_number_column(pre)
    return _norm_code(_pre_raw(pre))


def _mathml_linear(el) -> str:
    """Readable one-line form of MathML that carries no TeX annotation: x^2, a_i, (a)/(b), sqrt(x)."""
    from bs4 import NavigableString, Tag
    if isinstance(el, NavigableString):
        return str(el).strip()
    if not isinstance(el, Tag):
        return ""
    name = el.name.split(":")[-1]
    kids = [c for c in el.children if isinstance(c, Tag)]

    def part(i, wrap=False):
        if i >= len(kids):
            return ""
        s = _mathml_linear(kids[i])
        if wrap and len(s) > 1 and not re.fullmatch(r"[\w.]+", s):
            return "(" + s + ")"
        return s

    if name in ("annotation", "annotation-xml", "mphantom"):
        return ""
    if name in ("mi", "mn", "mo", "mtext", "ms"):
        return el.get_text().strip()
    if name == "semantics":
        return part(0)
    if name == "msup":
        return f"{part(0, True)}^{part(1, True)}"
    if name == "msub":
        return f"{part(0, True)}_{part(1, True)}"
    if name == "msubsup":
        return f"{part(0, True)}_{part(1, True)}^{part(2, True)}"
    if name == "mfrac":
        return f"({part(0)})/({part(1)})"
    if name == "msqrt":
        return "sqrt(" + " ".join(_mathml_linear(k) for k in kids) + ")"
    if name == "mroot":
        return f"root({part(0)}, {part(1)})"
    if name == "mtable":
        return "; ".join(_mathml_linear(k) for k in kids)
    if name == "mtr":
        return ", ".join(_mathml_linear(k) for k in kids)
    if name == "mfenced":
        return el.get("open", "(") + ", ".join(_mathml_linear(k) for k in kids) + el.get("close", ")")
    return " ".join(s for s in (_mathml_linear(k) for k in kids) if s)


def _tex_of(math_el) -> Optional[str]:
    ann = math_el.find("annotation", attrs={"encoding": re.compile("tex", re.I)})
    tex = ann.get_text().strip() if ann else (math_el.get("alttext") or "").strip()
    if not tex and math_el.get("data-mw"):
        # Wikipedia's native MathML keeps the TeX source in a JSON attribute
        try:
            import json
            tex = str(json.loads(math_el["data-mw"]).get("body", {}).get("extsrc") or "").strip()
        except (ValueError, AttributeError):
            tex = ""
    if not tex:
        return None
    m = re.fullmatch(r"\{\\displaystyle\s*(.*)\}", tex, re.S)
    return (m.group(1) if m else tex).strip() or None


class _Lifted:
    """Content taken out of the tree before conversion; a sentinel marks its place."""

    def __init__(self, soup):
        self.soup = soup
        self.items = []

    def token(self, kind: str, **data) -> str:
        self.items.append(dict(kind=kind, **data))
        return f"{_S0}{kind}{len(self.items) - 1}{_S1}"

    def block(self, el, text: str, lang: str):
        if not text.strip():
            el.decompose()
            return
        in_cell = el.find_parent(["td", "th"]) is not None
        if in_cell and "\n" not in text:
            el.replace_with(self.token("I", text=text))
            return
        p = self.soup.new_tag("p")
        p.string = self.token("B", text=text, lang=lang)
        if in_cell:
            p["data-hv-block"] = "1"
        el.replace_with(p)

    def inline(self, el, text: str):
        raw = text.replace("\u00a0", " ")
        text = " ".join(raw.split())
        if not text:
            el.decompose()
            return
        # A space at the edge of the code is the word gap to its neighbour: it moves outside the span
        prev, nxt = el.previous_sibling, el.next_sibling
        lead = " " if raw[:1].isspace() and not (isinstance(prev, str) and prev[-1:].isspace()) else ""
        trail = " " if raw[-1:].isspace() and not (isinstance(nxt, str) and nxt[:1].isspace()) else ""
        el.replace_with(lead + self.token("I", text=text) + trail)

    def math(self, el, text: str, tex: bool, display: bool):
        el.replace_with(self.token("M", text=text, tex=tex, display=display))


def _outermost(found):
    ids = {id(e) for e in found}
    return [e for e in found if not any(id(p) in ids for p in e.parents)]


def _in_content(el) -> bool:
    """An <aside> or <footer> that is part of the article (a note, a warning), not a sidebar or a link list."""
    if el.find_parent(["main", "article"]) is None and el.find_parent(class_=_CONTENT_CLASS_RE) is None:
        return False
    text = len(el.get_text(" ", strip=True))
    links = sum(len(a.get_text(" ", strip=True)) for a in el.find_all("a"))
    return text >= 20 and links < 0.5 * text


def _strip_link_farms(body) -> int:
    """Menus, sidebars and category lists: blocks of 15 or more links whose text is almost only link text and that hold
    no sentence of their own. They go only when the page keeps real text without them: a page that is a link list
    keeps everything."""
    from bs4 import NavigableString, Tag
    stats = {}

    def measure(node, in_link):
        text = link_text = links = 0
        prose = False
        for child in node.children:
            if isinstance(child, NavigableString):
                n = len(" ".join(str(child).split()))
                text += n
                if in_link:
                    link_text += n
                elif n >= 80:
                    prose = True
            elif isinstance(child, Tag):
                t, lt, k, p = measure(child, in_link or child.name == "a")
                text, link_text, links, prose = text + t, link_text + lt, links + k + (child.name == "a"), prose or p
        stats[id(node)] = (text, link_text, links, prose)
        return text, link_text, links, prose

    try:
        total, total_links, _, _ = measure(body, False)
    except RecursionError:
        return 0
    farms = []

    def is_farm(el, least):
        text, link_text, links, prose = stats[id(el)]
        if el.name not in _FARM_TAGS or links < least or link_text < 0.8 * text or prose:
            return False
        # Only a block the page itself names as navigation: an unnamed list of links may be the content
        return el.name in ("nav", "aside", "header", "footer") or _CHROME_NAME_RE.search(
            " ".join([el.get("id") or "", el.get("role") or ""] + (el.get("class") or []))) is not None

    def collect(node):
        for child in node.children:
            if not isinstance(child, Tag):
                continue
            if is_farm(child, 15):
                farms.append(child)
            elif stats[id(child)][2] >= 15:
                collect(child)

    collect(body)
    if not farms:
        return 0
    left = (total - total_links) - sum(stats[id(f)][0] - stats[id(f)][1] for f in farms)
    if left < 200:
        return 0
    for f in farms:
        # A title that stands above the links in the same box (sqlite.org: page title, then the contents list) stays
        for child in list(f.children):
            if not isinstance(child, Tag):
                continue
            if stats[id(child)][2] or child.name in ("script", "style"):
                break
            if stats[id(child)][0]:
                f.insert_before(child.extract())
        f.decompose()
    return len(farms)


def _pick_candidate(body):
    total = len(body.get_text(" ", strip=True)) or 1
    for sel in GENERIC_SELECT:
        outer = _outermost(body.select(sel))
        # `content` is also a typography class set on many boxes of one page (Bulma). Several such boxes are the main
        # content only when they hold nearly all of the text; otherwise what stands between them would be cut
        need = 0.9 if sel == "div.content" and len(outer) > 1 else MIN_MAIN_SHARE
        if outer and sum(len(e.get_text(" ", strip=True)) for e in outer) >= need * total:
            return outer
    return None


def _place_streamed(soup, html: str) -> int:
    """React streaming (Next.js) sends late sections as <div hidden id="S:n"> at the end of the body, and a script
    moves each into its <template id="B:n"> or "P:n" placeholder. The same move is made here; without it those
    sections sit outside the content and are lost."""
    if 'id="S:' not in html:
        return 0
    pairs = []
    for a, b in re.findall(r'\$RC\("([BS]:[0-9a-z]+)","([BS]:[0-9a-z]+)"', html):
        pairs.append((a, b) if a.startswith("B:") else (b, a))
    for seg, place in re.findall(r'\$RS\("(S:[0-9a-z]+)","(P:[0-9a-z]+)"', html):
        pairs.append((place, seg))
    called = {seg for _, seg in pairs}
    for div in soup.find_all("div", id=re.compile(r"^S:[0-9a-z]+$")):
        if div["id"] not in called:
            pairs.append(("B:" + div["id"][2:], div["id"]))
    moved = 0
    for place_id, seg_id in pairs:
        div = soup.find("div", id=seg_id)
        place = soup.find("template", id=place_id)
        if div is None or place is None or not div.has_attr("hidden"):
            continue
        for child in list(div.contents):
            place.insert_before(child.extract())
        place.decompose()
        div.decompose()
        moved += 1
    return moved


def _select_main(soup, url: str):
    """The main-content elements of the page. Falls back to the whole body rather than cut content."""
    body = soup.body or soup
    cfg = _site_config(url)
    if cfg:
        for sel in cfg.get("strip", []):
            for el in body.select(sel):
                el.decompose()
        for sel in cfg.get("select", []):
            outer = _outermost(body.select(sel))
            if outer:
                return outer
        # This page type has none of the site's content elements: the general rules decide
    for sel in GENERIC_STRIP:
        for el in body.select(sel):
            if el.parent is None or (el.name in ("aside", "footer") and _in_content(el)):
                continue
            el.decompose()
    for el in body.find_all("header"):
        if not el.find(["h1", "h2"]):
            el.decompose()
    found = _pick_candidate(body)
    if found:
        return found
    # Nothing holds most of the text: menus outweigh the article. Take the link-only blocks out and look again.
    if _strip_link_farms(body):
        found = _pick_candidate(body)
        if found:
            return found
    return [body]


def _lift_math(root, lifted: _Lifted):
    for sc in root.find_all("script", type=re.compile(r"^math/tex")):
        tex = (sc.string or sc.get_text() or "").strip()
        display = "mode=display" in (sc.get("type") or "")
        for sib in (sc.find_previous_sibling(), sc.find_previous_sibling(class_="MathJax_Preview")):
            if sib is not None and any(c.startswith("MathJax") for c in (sib.get("class") or [])):
                sib.decompose()
        if tex:
            lifted.math(sc, tex, True, display)
        else:
            sc.decompose()
    for wrap in root.select("span.katex, .mwe-math-element, mjx-container"):
        if wrap.find_parent(class_="katex") is not None:
            continue
        math_el = wrap.find("math")
        if math_el is None:
            continue
        display = (math_el.get("display") == "block" or wrap.find_parent(class_="katex-display") is not None
                   or wrap.get("display") == "true")
        tex = _tex_of(math_el)
        if tex:
            lifted.math(wrap, tex, True, display)
        else:
            text = _mathml_linear(math_el)
            if text:
                lifted.math(wrap, text, False, display)
    for math_el in root.find_all("math"):
        tex = _tex_of(math_el)
        display = math_el.get("display") == "block"
        if tex:
            lifted.math(math_el, tex, True, display)
        else:
            text = _mathml_linear(math_el)
            if text:
                lifted.math(math_el, text, False, display)
            else:
                math_el.decompose()


def _lift_code(root, lifted: _Lifted):
    for table in root.find_all("table"):
        if table.parent is None or table.find_parent("pre") is not None:
            continue
        gutters = _gutters(table)
        if not gutters:
            cell = _number_cell(table)
            gutters = [cell] if cell is not None else []
        if not gutters:
            continue
        gutter_ids = {id(g) for g in gutters}
        code_pres = [p for p in table.find_all("pre")
                     if id(p) not in gutter_ids and not any(id(a) in gutter_ids for a in p.parents)]
        # A line table holds line numbers and one piece of code. With anything else in it, it is a table of data
        if code_pres and _ink(table) > sum(_ink(g) for g in _outermost(gutters)) + _ink(code_pres[-1]):
            continue
        lang = _code_language(code_pres[-1] if code_pres else table)
        if code_pres:
            text = _pre_text(code_pres[-1])
        else:
            for el in gutters:
                if not getattr(el, "decomposed", False):
                    el.decompose()
            text = _norm_code("\n".join(tr.get_text().rstrip("\n") for tr in table.find_all("tr")))
        lifted.block(table, text, lang)
    for pre in root.find_all("pre"):
        if pre.parent is None or pre.find_parent("pre") is not None:
            continue
        lang = _code_language(pre)
        lifted.block(pre, _pre_text(pre), lang)
    for code in root.find_all(["code", "tt", "samp", "kbd"]):
        if code.parent is None or code.find_parent(["code", "tt", "samp", "kbd"]) is not None:
            continue
        if code.find(_NOT_CODE_TAGS) is not None or _S0 + "B" in code.get_text():
            code.unwrap()
            continue
        for br in code.find_all("br"):
            br.replace_with("\n")
        for s in code.find_all(["sub", "sup"]):
            t = s.get_text().strip()
            mark = "_" if s.name == "sub" else "^"
            s.replace_with((mark + t if re.fullmatch(r"\w+", t) else f"{mark}({t})") if t else "")
        text = code.get_text()
        lines = [ln for ln in _norm_code(text).split("\n") if ln.strip()]
        parent = code.parent
        alone = parent is not None and not parent.get_text().replace(text, "", 1).strip()
        if len(lines) >= 2 and alone and parent.name in ("div", "p", "li", "td", "blockquote", "section", "article", "body", "figure"):
            lifted.block(code, _norm_code(text), _code_language(code))
        else:
            lifted.inline(code, text)


def _expand_table(table):
    """Rows of a table as a full grid: every rowspan / colspan cell repeated into the places it covers."""
    rows = [tr for tr in table.find_all("tr") if tr.find_parent("table") is table]
    rows.sort(key=lambda tr: 1 if tr.find_parent("tfoot") is not None else 0)
    grid, spans = [], {}
    for tr in rows:
        cells = [c for c in tr.find_all(["td", "th"]) if c.find_parent("tr") is tr]
        row, col, idx = [], 0, 0
        while idx < len(cells) or col in spans:
            if col in spans:
                left, cell = spans[col]
                row.append(cell)
                if left <= 1:
                    del spans[col]
                else:
                    spans[col] = (left - 1, cell)
                col += 1
                continue
            cell = cells[idx]
            idx += 1
            rowspan = _int_attr(cell.get("rowspan"))
            for _ in range(_int_attr(cell.get("colspan"), cap=50)):
                row.append(cell)
                if rowspan > 1:
                    spans[col] = (rowspan - 1, cell)
                col += 1
        while spans and col <= max(spans):
            if col in spans:
                left, cell = spans[col]
                row.append(cell)
                if left <= 1:
                    del spans[col]
                else:
                    spans[col] = (left - 1, cell)
            else:
                row.append(None)
            col += 1
        grid.append((tr, row))
    width = max((len(r) for _, r in grid), default=0)
    return [(tr, r + [None] * (width - len(r))) for tr, r in grid], width


def _cell_text(cell) -> str:
    return " ".join(cell.get_text(" ").split()) if cell is not None else ""


def _fill_cell(soup, new_cell, cell):
    if cell is None:
        return
    for child in cell.contents:
        new_cell.append(copy.copy(child))
    for lst in new_cell.find_all(["ul", "ol"]):
        for li in lst.find_all("li", recursive=False):
            li.insert_after("; ")
            li.unwrap()
        lst.unwrap()


def _unwrap_table(soup, table, grid, headers):
    """A table that cannot be a pipe table (layout, one column, block content in cells): cells become blocks, in reading order."""
    box = soup.new_tag("div")
    for _, row in grid:
        seen = set()
        for j, cell in enumerate(row):
            if cell is None or id(cell) in seen or not (cell.get_text(strip=True) or cell.find("img")):
                continue
            seen.add(id(cell))
            if headers and j < len(headers) and headers[j] and cell.name != "th":
                label = soup.new_tag("p")
                strong = soup.new_tag("strong")
                strong.string = headers[j].rstrip(":") + ":"
                label.append(strong)
                box.append(label)
            part = soup.new_tag("div")
            for child in list(cell.contents):
                part.append(child.extract())
            box.append(part)
    table.replace_with(box)


def _parts_text(el) -> bool:
    """True when the element stands between two runs of inline content (text, links, emphasis) of the same parent."""
    from bs4 import NavigableString
    for before in (True, False):
        sib = el.previous_sibling if before else el.next_sibling
        while sib is not None:
            if isinstance(sib, NavigableString):
                if str(sib).strip():
                    break
            elif sib.name in ("br", "hr", "img") or sib.get_text(strip=True) or sib.find(["img", "hr", "br"]) is not None:
                break
            sib = sib.previous_sibling if before else sib.next_sibling
        if sib is None or (not isinstance(sib, NavigableString) and (sib.name in _BLOCK_TAGS or sib.name in ("br", "hr"))):
            return False
    return True


def _gap(el, soup):
    """Remove an empty block. Between two runs of text it still parts them on the page: a line break takes its place."""
    if _parts_text(el):
        el.replace_with(soup.new_tag("br"))
    else:
        el.decompose()


def _edge_char(el, before: bool) -> str:
    """The character of running text that touches an inline element on one side (looking out of inline wrappers and
    over empty elements). Empty at a block edge, a line break, an image, a sub / superscript or another element."""
    from bs4 import NavigableString
    cur = el
    while True:
        sib = cur.previous_sibling if before else cur.next_sibling
        if sib is None:
            cur = cur.parent
            if cur is None or cur.name not in _INLINE_WRAP:
                return ""
            continue
        if isinstance(sib, NavigableString):
            text = str(sib)
        elif sib.name in ("i", "em", "b", "strong") or (sib.name in _INLINE_WRAP and not sib.get_text()):
            # Another element with text is a part of its own (scikit-learn: <strong>X</strong><span>array-like</span>)
            text = sib.get_text()
            if not text and sib.find(True) is not None:
                return ""
        else:
            return ""
        if text:
            return text[-1] if before else text[0]
        cur = sib


def _letter(ch: str) -> bool:
    return bool(ch) and ch.isalpha() and _NOSPACE_RE.match(ch) is None


def _rebuild_tables(root, soup):
    for table in reversed(root.find_all("table")):
        if table.parent is None:
            continue
        grid, width = _expand_table(table)
        if not grid or width == 0:
            _gap(table, soup)
            continue
        caption = table.find("caption")
        cap_text = _cell_text(caption) if caption is not None and caption.find_parent("table") is table else ""

        head_n = 0
        for tr, row in grid:
            cells = [c for c in row if c is not None]
            if cells and (tr.find_parent("thead") is not None or all(c.name == "th" for c in cells)):
                head_n += 1
            else:
                break
        if head_n == len(grid):
            head_n = 1 if len(grid) > 1 else 0
        headers = []
        for j in range(width):
            parts, seen = [], set()
            for _, row in grid[:head_n]:
                cell = row[j]
                if cell is None or id(cell) in seen:
                    continue
                seen.add(id(cell))
                text = _cell_text(cell)
                if text and text not in parts:
                    parts.append(text)
            headers.append(" / ".join(parts))

        layout = (table.get("role") == "presentation" or width == 1
                  or any(c is not None and c.find("table") is not None for _, r in grid for c in r)
                  or any(c is not None and c.find(attrs={"data-hv-block": "1"}) is not None for _, r in grid for c in r)
                  or any(c is not None and c.find(["h1", "h2", "h3", "h4", "h5", "h6"]) is not None for _, r in grid for c in r)
                  or (len(grid) == 1 and any(c is not None and (len(_cell_text(c)) > 120 or c.find(_ROW_BLOCKS) is not None)
                                             for c in grid[0][1])))
        if layout:
            if cap_text:
                cap = soup.new_tag("p")
                strong = soup.new_tag("strong")
                strong.string = cap_text
                cap.append(strong)
                table.insert_before(cap)
            _unwrap_table(soup, table, grid[head_n:] if head_n and width > 1 else grid, headers if head_n and width > 1 else None)
            continue

        body = [row for _, row in grid[head_n:]]
        body = [row for row in body if any(_cell_text(c) or (c is not None and c.find("img")) for c in row)]
        keep = [j for j in range(width) if headers[j] or any(_cell_text(r[j]) for r in body)]
        if not keep or not body and not any(headers):
            _gap(table, soup)
            continue
        if len(keep) == 1:
            # Only one column holds anything: that is running text in a table shell, not a table
            if cap_text:
                cap = soup.new_tag("p")
                strong = soup.new_tag("strong")
                strong.string = cap_text
                cap.append(strong)
                table.insert_before(cap)
            _unwrap_table(soup, table, grid, None)
            continue

        def full_span(row):
            return width > 1 and all(c is not None for c in row) and len({id(c) for c in row}) == 1

        pairs = [r for r in body if not full_span(r)]
        key_value = (len(keep) == 2 and len(pairs) >= 2
                     and all(full_span(row) for _, row in grid[:head_n])
                     and all(r[keep[0]] is not None and r[keep[0]].name == "th" for r in pairs)
                     and all(r[keep[1]] is None or r[keep[1]].name == "td" for r in pairs))
        out = []
        if cap_text:
            cap = soup.new_tag("p")
            strong = soup.new_tag("strong")
            strong.string = cap_text
            cap.append(strong)
            out.append(cap)
        if key_value:
            ul = None
            for row in [r for _, r in grid[:head_n]] + body:
                if full_span(row):
                    label = soup.new_tag("p")
                    strong = soup.new_tag("strong")
                    _fill_cell(soup, strong, row[0])
                    label.append(strong)
                    out.append(label)
                    ul = None
                    continue
                if ul is None:
                    ul = soup.new_tag("ul")
                    out.append(ul)
                li = soup.new_tag("li")
                strong = soup.new_tag("strong")
                strong.string = _cell_text(row[keep[0]]).rstrip(":") + ":"
                li.append(strong)
                li.append(" ")
                _fill_cell(soup, li, row[keep[1]])
                ul.append(li)
        else:
            new = soup.new_tag("table")
            if head_n == 0:
                first, body = body[0], body[1:]
                tr = soup.new_tag("tr")
                for j in keep:
                    th = soup.new_tag("th")
                    _fill_cell(soup, th, first[j])
                    tr.append(th)
                new.append(tr)
            else:
                tr = soup.new_tag("tr")
                single = head_n == 1
                for j in keep:
                    th = soup.new_tag("th")
                    if single:
                        _fill_cell(soup, th, grid[0][1][j])
                    else:
                        th.string = headers[j]
                    tr.append(th)
                new.append(tr)
            for row in body:
                tr = soup.new_tag("tr")
                label_row = full_span(row)
                for n, j in enumerate(keep):
                    td = soup.new_tag("td")
                    if not (label_row and n > 0):
                        _fill_cell(soup, td, row[j])
                    tr.append(td)
                new.append(tr)
            out.append(new)
        for el in out:
            table.insert_before(el)
        table.decompose()


def _absolute(url: str, target: str) -> str:
    """The target made absolute with the page address. urljoin raises ValueError on an address it cannot parse
    (a bracket where only an IPv6 host may stand); such a target stays as written."""
    if not (url and target):
        return target
    try:
        return urljoin(url, target)
    except ValueError:
        return target


def _prepare(root, soup, url: str, lifted: _Lifted):
    from bs4 import Comment, Declaration, Doctype, NavigableString, ProcessingInstruction

    for c in root.find_all(string=lambda s: isinstance(s, (Comment, ProcessingInstruction, Declaration, Doctype))):
        c.extract()
    # Private-use characters in page text are icon-font glyphs. They go before the sentinels (same range) come in.
    for s in root.find_all(string=True):
        if isinstance(s, NavigableString) and _PUA_RE.search(s) and s.find_parent(["pre", "code", "tt", "samp", "kbd"]) is None:
            s.replace_with(_PUA_RE.sub("", str(s)))
    # A word joiner that is a text node of its own stands between two boxes the page separates by CSS: it is a gap
    for s in root.find_all(string=True):
        if isinstance(s, NavigableString) and str(s) and not str(s).strip("\u2060") \
                and s.find_parent(["pre", "code", "tt", "samp", "kbd"]) is None:
            s.replace_with(" ")
    # Stainless API reference pages (class prefix stldocs-) separate signature, status and badges by CSS only
    for el in root.select('[data-cds="Badge"], .stldocs-property-signature, .stldocs-property-badges-nobreak'):
        el.insert_before(" ")
    for row in root.select(".stldocs-property-constraint"):
        kids = [k for k in row.children if getattr(k, "name", None)]
        if len(kids) >= 2:
            kids[0].append(": ")
            for k in kids[2:]:
                k.insert_before(" ")
    _lift_math(root, lifted)
    # A drawn diagram keeps its labels as one marked line; icons have no text and go.
    for svg in root.find_all("svg"):
        labels = []
        for t in svg.find_all(["text", "foreignobject", "foreignObject"]):
            if t.find_parent(["text", "foreignobject", "foreignObject"]) is not None:
                continue
            # <switch> holds the same label twice (HTML form and plain fallback): the first form counts
            sw = t.parent if t.parent is not None and t.parent.name == "switch" else None
            if sw is not None and sw.find(["text", "foreignobject", "foreignObject"]) is not t:
                continue
            label = " ".join(t.get_text(" ").split())
            if label:
                labels.append(label)
        joined = " ".join(labels)
        if len(joined) >= 3:
            if len(joined) > _DIAGRAM_MAX:
                joined = joined[:_DIAGRAM_MAX] + " ... [diagram labels cut at %d of %d characters]" % (_DIAGRAM_MAX, len(joined))
            p = soup.new_tag("p")
            p["data-hv-diagram"] = "1"
            p.string = "[Diagram: " + joined + "]"
            svg.replace_with(p)
    for el in root.find_all(_DROP_TAGS):
        el.decompose()

    # Hidden junk goes (short notices, menus). Hidden tab panels, code, tables, diagrams and longer text are content and stay.
    for el in root.find_all(lambda t: t.has_attr("hidden") or re.search(r"display\s*:\s*none", t.get("style") or "")):
        if el.parent is None:
            continue
        cls = " ".join(el.get("class") or []).lower()
        if el.get("role") == "tabpanel" or "tab" in cls:
            continue
        if el.find(["pre", "table", "code"]) is not None or el.find(attrs={"data-hv-diagram": "1"}) is not None or el.get("data-hv-diagram"):
            continue
        text_len = len(el.get_text(" ", strip=True))
        link_len = sum(len(a.get_text(" ", strip=True)) for a in el.find_all("a"))
        if text_len >= 200 and link_len < 0.6 * text_len:
            continue
        el.decompose()

    for h in root.find_all(["h1", "h2", "h3", "h4", "h5", "h6"]):
        for a in h.find_all("a"):
            # Only the permalink symbol goes; an anchor that wraps the heading text is unwrapped with the other links.
            if a.get_text(strip=True).lower() in _ANCHOR_TEXT:
                a.decompose()
    for a in root.find_all("a", class_=list(_ANCHOR_CLASSES)):
        if a.get_text(strip=True).lower() in _ANCHOR_TEXT:
            a.decompose()

    _lift_code(root, lifted)

    page = url.split("#")[0] if url else ""
    for sup in root.find_all("sup"):
        cls = " ".join(sup.get("class") or []).lower()
        if "reference" in cls or "footnote" in cls or (sup.get("id") or "").startswith("fnref") or sup.find("a", href=re.compile(r"^#|#(cite|fn|footnote)")):
            sup["data-hv-fn"] = "1"
    for a in root.find_all("a"):
        href = (a.get("href") or "").strip()
        full = _absolute(url, href)
        same_page = href.startswith("#") or (page and full.split("#")[0] == page and "#" in full)
        if not href or same_page or href.lower().startswith(("javascript:", "data:")) or a.find(list(_BLOCK_TAGS)) is not None:
            a.unwrap()
        else:
            a["href"] = full
            if a.has_attr("title"):
                del a["title"]
    for img in root.find_all("img"):
        alt = " ".join((img.get("alt") or "").split())
        src = (img.get("src") or "").strip()
        if not alt or not src or src.startswith("data:"):
            if alt and len(alt) > 3:
                img.replace_with(f"[Image: {alt}]")
            else:
                img.decompose()
        else:
            img["alt"] = alt
            img["src"] = _absolute(url, src)
    for el in root.find_all(["source", "picture"]):
        if el.name == "source":
            el.decompose()

    # Emphasis inside a word would put markers inside it: an identifier is broken (INT_FAST<i>N</i>_MIN) and a search no
    # longer finds the word (The <b>C</b>ore <b>W</b>orking <b>G</b>roup, update<b>s</b>). One or two letters glued to
    # a letter are such a piece of a word. A longer run glued to its neighbour (<i>TAPPI</i>50) is a word of its own
    # that the page set too close: there the markers are all that keeps the two apart, and they stay.
    for el in root.find_all(["i", "em", "b", "strong"]):
        if el.parent is None:
            continue
        prev, nxt = el.previous_sibling, el.next_sibling
        inside = (isinstance(prev, NavigableString) and re.search(r"\w\Z", str(prev)) is not None
                  and isinstance(nxt, NavigableString) and re.match(r"\w", str(nxt)) is not None)
        inner = el.get_text()
        piece = 0 < len(inner) <= 2 and inner.isalpha() and _NOSPACE_RE.search(inner) is None
        if (inside and el.find(True) is None) or (piece and (_letter(_edge_char(el, True)) or _letter(_edge_char(el, False)))):
            el.unwrap()
    # A list placed directly inside a list (not inside an item) is shown nested: it belongs to the item before it
    for lst in root.find_all(["ul", "ol"]):
        if lst.parent is None or lst.parent.name not in ("ul", "ol"):
            continue
        before = lst.find_previous_sibling(True)
        if before is not None and before.name == "li":
            before.append(lst.extract())
        else:
            lst.wrap(soup.new_tag("li"))
    # Text after a nested list in the same item is its own paragraph, or it runs into the last sub-item
    for lst in root.find_all(["ul", "ol"]):
        if lst.parent is None or lst.parent.name != "li":
            continue
        tail = []
        for sib in list(lst.next_siblings):
            if getattr(sib, "name", None) in _BLOCK_TAGS:
                break
            tail.append(sib)
        if any((t.get_text() if hasattr(t, "get_text") else str(t)).strip() for t in tail):
            p = soup.new_tag("p")
            lst.insert_after(p)
            for t in tail:
                p.append(t.extract())
    for el in root.find_all(["li", "h1", "h2", "h3", "h4", "h5", "h6"]):
        if el.parent is not None and not el.get_text(strip=True) and el.find("img") is None:
            if el.name == "li":
                el.decompose()
            else:
                _gap(el, soup)

    _rebuild_tables(root, soup)
    # An empty block between two runs of text still parts them on the page; without it the two words would be glued
    for el in root.find_all(_GAP_TAGS):
        if el.parent is not None and not el.get_text(strip=True) and el.find(["img", "hr", "br"]) is None and _parts_text(el):
            el.replace_with(soup.new_tag("br"))


def _make_converter():
    from markdownify import MarkdownConverter

    class _Converter(MarkdownConverter):
        def convert_br(self, el, text, parent_tags):
            return " " if ("_inline" in parent_tags or "a" in parent_tags) else "\n"

        def convert_sup(self, el, text, parent_tags):
            t = text.strip()
            if not t:
                return ""
            if el.get("data-hv-fn"):
                return "[" + t.strip("[]") + "]"
            if t.lower() in _PLAIN_SUP:
                return t
            # Bare form only for one signed atom (x^2, 10^-12, Ca^2+): "2^N-1" would read as (2^N) - 1
            atom = re.fullmatch(r"[+\-\u2212]?[\w.]+[+\-\u2212]?", t) is not None
            nxt = el.next_sibling
            after = (nxt.get_text() if hasattr(nxt, "get_text") else str(nxt or ""))[:1]
            if atom and not (after.isalnum() or after == "_"):
                return "^" + t
            return "^(" + t + ")"

        def convert_sub(self, el, text, parent_tags):
            t = text.strip()
            if not t:
                return ""
            if re.fullmatch(r"[0-9+\-\u2212=()]+", t):
                return t.translate(_SUB_DIGITS)
            nxt = el.next_sibling
            after = (nxt.get_text() if hasattr(nxt, "get_text") else str(nxt or ""))[:1]
            if re.fullmatch(r"[\w.]+", t) and not (after.isalnum() or after == "_"):
                return "_" + t
            return "_(" + t + ")"

        def convert_a(self, el, text, parent_tags):
            href = el.get("href") or ""
            t = text.strip()
            if t and t.replace("\\_", "_") == href and re.match(r"(?:https?|ftp|mailto):", href, re.I) and "_noformat" not in parent_tags:
                return "<%s>" % href
            return super().convert_a(el, text, parent_tags)

        def convert_td(self, el, text, parent_tags):
            return " " + " ".join(text.split()).rstrip("; ").replace("|", "\\|") + " |"

        convert_th = convert_td

        def convert_dt(self, el, text, parent_tags):
            t = " ".join(text.split())
            return f"\n\n**{t}**\n\n" if t else ""

        def convert_dd(self, el, text, parent_tags):
            t = text.strip()
            return f"\n\n{t}\n\n" if t else ""

        def convert_summary(self, el, text, parent_tags):
            if el.find(["div", "p", "ul", "ol", "table", "pre", "h1", "h2", "h3", "h4", "h5", "h6"]) is not None:
                t = text.strip()
                return f"\n\n{t}\n\n" if t else ""
            t = " ".join(text.split())
            return f"\n\n**{t}**\n\n" if t else ""

        def convert_img(self, el, text, parent_tags):
            alt, src = el.get("alt") or "", el.get("src") or ""
            if not alt:
                return ""
            if "_inline" in parent_tags or not src:
                return f"[Image: {alt}]"
            return f"![{alt}]({src})"

    return _Converter(heading_style="ATX", bullets="-", escape_asterisks=False, escape_underscores=False,
                      escape_misc=False, autolinks=False, table_infer_header=True, strip_document=None)


def _fence(text: str) -> str:
    runs = re.findall(r"`+", text)
    return "`" * max(3, max((len(r) for r in runs), default=0) + 1)


def _inline_code(text: str, in_table: bool) -> str:
    runs = re.findall(r"`+", text)
    ticks = "`" * (max((len(r) for r in runs), default=0) + 1)
    pad = " " if text.startswith("`") or text.endswith("`") else ""
    if in_table:
        text = text.replace("|", "\\|")
    return f"{ticks}{pad}{text}{pad}{ticks}"


def _clean_prose(md: str) -> str:
    md = unicodedata.normalize("NFC", md)
    md = _ZW_RE.sub("", md)
    md = _ODD_SPACE_RE.sub(" ", md)
    md = _CTRL_RE.sub("", md)
    lines = []
    for line in md.split("\n"):
        line = line.rstrip()
        if re.fullmatch(r"\s*#{1,6}", line):
            continue
        lines.append(line)
    return "\n".join(lines)


def _restore(md: str, lifted: _Lifted) -> str:
    items = lifted.items
    standalone = re.compile(r"[\s>]*(?:(?:[-*+]|\d+[.)])\s+)?\ue000([BM])(\d+)\ue001\s*")
    block_in_line = re.compile("\ue000B(\\d+)\ue001")
    out = []
    for line in md.split("\n"):
        m = standalone.fullmatch(line)
        if m:
            item = items[int(m.group(2))]
            if m.group(1) == "B":
                fence = _fence(item["text"])
                out += ["", fence + item["lang"], item["text"], fence, ""]
                continue
            if item["tex"] and item["display"]:
                out += ["", "$$" + item["text"] + "$$", ""]
                continue

        in_row = re.match(r"[\s>]*\|", line) is not None

        def put(mm):
            item = items[int(mm.group(2))]
            if mm.group(1) == "I":
                return _inline_code(item["text"], in_row)
            return ("$" + item["text"] + "$") if item["tex"] else item["text"]

        # A code block that shares its line with text: the text keeps its place, the block stands alone
        pieces = block_in_line.split(line)
        for k, piece in enumerate(pieces):
            if k % 2:
                item = items[int(piece)]
                fence = _fence(item["text"])
                out += ["", fence + item["lang"], item["text"], fence, ""]
            elif piece.strip() or len(pieces) == 1:
                text = _SENT_RE.sub(put, piece).rstrip()
                out.append(text.lstrip() if k else text)
    # Code text is one element with its own line breaks, so only blank lines outside code are merged
    res = []
    for s in out:
        if s == "" and (not res or res[-1] == ""):
            continue
        res.append(s)
    while res and res[-1] == "":
        res.pop()
    md = "\n".join(res).strip("\n")
    for _ in range(3):
        if not _SENT_RE.search(md):
            break
        md = _SENT_RE.sub(lambda mm: items[int(mm.group(2))]["text"], md)
    return md


def html_to_markdown(content: str, url: str = "") -> tuple[str, Optional[str]]:
    """
    Convert an HTML document to Markdown.

    Args:
        content: Raw HTML content
        url: Source URL (site-specific content selection, absolute links)

    Returns:
        Tuple of (markdown_content, title)
    """
    from bs4 import BeautifulSoup

    # Processing instructions and template markers (<?xml ...?>, lit's <?>) would surface as stray text
    content = re.sub(r"<\?[^>]*>", "", content)
    try:
        soup = BeautifulSoup(content, "lxml")
    except Exception as e:
        logger.warning(f"lxml parse failed, using html.parser: {e}")
        soup = BeautifulSoup(content, "html.parser")

    page_title = None
    if soup.title and soup.title.get_text(strip=True):
        page_title = " ".join(soup.title.get_text().split())

    _place_streamed(soup, content)
    roots = _select_main(soup, url)
    for el in roots:
        if el.name in ("td", "th"):
            # A table cell chosen as content (a GitHub comment body) holds blocks; converted as a cell it is one line
            el.name = "div"
    if len(roots) == 1:
        root = roots[0]
    else:
        root = soup.new_tag("div")
        roots[0].insert_before(root)
        for el in roots:
            root.append(el.extract())

    lifted = _Lifted(soup)
    _prepare(root, soup, url, lifted)
    md = _make_converter().convert_soup(root)
    md = _restore(_clean_prose(md), lifted)

    cfg = _site_config(url)
    if cfg and "post_strip" in cfg:
        for pattern in cfg["post_strip"]:
            md = re.sub(pattern, "", md, flags=re.MULTILINE)
        md = md.strip()

    m = re.search(r"^# +(.+)$", md, re.MULTILINE)
    if m and page_title and cfg and cfg.get("title_first") and not md.lstrip().startswith("# "):
        # The text does not start with its title: a heading further down (inside a comment) is not the page's title
        m = None
    title = m.group(1).strip() if m else page_title
    if not m and page_title:
        md = f"# {page_title}\n\n{md}"
    return md, title


_MD_SIGNS = re.compile(r"^(?:#{1,6} \S|```|~~~|\s*[-*+] \S|\s*\d+\. \S|> \S|\|.+\|\s*$)", re.MULTILINE)


def looks_like_html(content: str) -> bool:
    """True for an HTML document or fragment. Markdown or code that merely contains tags is not HTML."""
    head = content.lstrip("\ufeff \t\r\n")[:4000]
    head = re.sub(r"^(?:<\?xml[^>]*\?>|<!--.*?-->|\s)+", "", head, flags=re.S)
    low = head.lower()
    if low.startswith(("<!doctype html", "<html", "<head", "<body")):
        return True
    if re.match(r"<(div|p|article|main|section|table|ul|ol|h[1-6]|span|nav|header)\b", low):
        return len(_MD_SIGNS.findall(content[:200000])) < 3
    return False


def extract_title(content: str, format: str) -> Optional[str]:
    """Extract title from content based on format."""
    if format == "html":
        match = re.search(r"<title[^>]*>([^<]+)</title>", content, re.IGNORECASE)
        if match:
            return match.group(1).strip()
        match = re.search(r"<h1[^>]*>([^<]+)</h1>", content, re.IGNORECASE)
        if match:
            return match.group(1).strip()
    elif format == "md":
        match = re.search(r"^#\s+(.+)$", content, re.MULTILINE)
        if match:
            return match.group(1).strip()
    elif format == "txt":
        for line in content.split("\n"):
            line = line.strip()
            if line:
                return line[:100]
    return None


def url_to_slug(url: str, max_len: int = 100) -> str:
    """Convert URL to a safe filename slug. Includes netloc to avoid collisions."""
    parsed = urlparse(url)
    netloc = parsed.netloc.replace(".", "_").replace(":", "_")
    path = parsed.path.strip("/")

    if path:
        combined = f"{netloc}__{path}" if netloc else path
    else:
        combined = netloc or "index"

    slug = re.sub(r"[/\\]", "_", combined)
    slug = re.sub(r"[^a-zA-Z0-9_\-.]", "_", slug)
    slug = re.sub(r"_+", "_", slug)
    if len(slug) > max_len:
        slug = slug[:max_len]

    return slug.strip("_") or "index"


# =============================================================================
# Main Process Function
# =============================================================================

async def process(
    content: str,
    url: str,
    dest: str,
    format: str = "md",
    source_tool: str = "unknown",
    filename: Optional[str] = None,
    is_html: Optional[bool] = None,
) -> dict:
    """
    Process and save harvested content.

    Args:
        content: Raw content (HTML, text, etc.)
        url: Source URL
        dest: Destination subfolder under HARVEST_BASE (e.g., "anthropic_docs/")
        format: Output format - "md" (convert HTML), "html" (save as-is), "txt"
        source_tool: Which tool fetched this ("web", "fx", "github")
        filename: Optional explicit filename (without extension)
        is_html: True/False when the caller knows what the content is; None = detect

    Returns:
        Dict with: success, saved_to, title, size_bytes, source_url, source_tool
    """
    try:
        # A drive (C:\x, C:x) would replace HARVEST_BASE in the join below, like an absolute path.
        if ".." in dest or dest.startswith(("/", "\\")) or Path(dest).drive:
            return {
                "success": False,
                "error": f"Invalid dest path: {dest} (give a relative folder, without '..' or a drive)"
            }

        dest = dest.strip("/\\")
        output_dir = HARVEST_BASE / dest
        output_dir.mkdir(parents=True, exist_ok=True)

        if filename:
            slug = re.sub(r"[^a-zA-Z0-9_\-.]", "_", filename)
        else:
            slug = url_to_slug(url)

        ext_map = {"md": ".md", "html": ".html", "txt": ".txt"}
        ext = ext_map.get(format, ".txt")

        title = None
        output_content = content
        html_input = looks_like_html(content) if is_html is None else is_html

        if format == "md":
            if html_input:
                output_content, title = await asyncio.to_thread(html_to_markdown, content, url)
            else:
                # Already markdown or plain text: saved as it is
                title = extract_title(content, "md")
        elif format == "html":
            title = extract_title(content, "html")
        else:  # txt
            if html_input:
                output_content, title = await asyncio.to_thread(html_to_markdown, content, url)
            else:
                # Source code and plain text are saved verbatim (angle brackets are content)
                title = extract_title(content, "txt")

        output_content, hidden = strip_hidden_text(output_content)
        title = strip_hidden_text(title or "")[0]
        if not title:
            title = slug.replace("_", " ").title()

        output_path = output_dir / f"{slug}{ext}"

        header = f"---\nsource: {url}\nharvested: {time.strftime('%Y-%m-%d %H:%M:%S')}\ntool: {source_tool}\n---\n\n"
        final_content = header + output_content

        await asyncio.to_thread(
            output_path.write_text,
            final_content,
            encoding="utf-8",
            errors="replace"
        )

        size_bytes = len(final_content.encode("utf-8", errors="replace"))

        logger.info(f"[HARVEST] Saved {size_bytes} bytes to {output_path}")

        result = {
            "success": True,
            "saved_to": str(output_path),
            "title": title,
            "size_bytes": size_bytes,
            "source_url": url,
            "source_tool": source_tool,
            "format": format,
        }
        if hidden:
            result[REMOVED_KEY] = hidden
        return result

    except Exception as e:
        logger.exception(f"Harvest failed for {url}")
        return {
            "success": False,
            "error": str(e),
            "source_url": url,
        }


# =============================================================================
# Convenience Functions
# =============================================================================

async def harvest_html(content: str, url: str, dest: str, source_tool: str = "unknown") -> dict:
    """Harvest HTML content, converting to Markdown."""
    return await process(content, url, dest, format="md", source_tool=source_tool, is_html=True)


async def harvest_raw(content: str, url: str, dest: str, ext: str = "txt", source_tool: str = "unknown") -> dict:
    """Harvest raw content without conversion."""
    format_map = {".md": "md", ".html": "html", ".htm": "html"}
    fmt = format_map.get(ext.lower(), "txt")
    return await process(content, url, dest, format=fmt, source_tool=source_tool, is_html=False)
