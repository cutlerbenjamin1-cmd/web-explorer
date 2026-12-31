import asyncio
import time
import logging
import ipaddress
import socket
import os
from typing import Dict, Any, Optional
from urllib.parse import urlparse
import httpx
import re
from html.parser import HTMLParser

from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict
from tools.github_fetch import PAGING_FIELDS_CHARS, RESPONSE_BUDGET_CHARS, _fit_text, _json_len
from tools.hidden_text import REMOVED_KEY, count_hidden_in_html
from tools.reddit_pages import is_reddit_url
import tools.rate_limit as rate_limit

logger = logging.getLogger(__name__)


# --------------------------------------------------------------
# Crawl Cache
# --------------------------------------------------------------

class BoundedTTLCache:
    """LRU cache with TTL and max size."""

    def __init__(self, max_size: int = 100, ttl_seconds: int = 1200):
        self._cache = OrderedDict()
        self._max_size = max_size
        self._ttl = ttl_seconds

    def get(self, key: str):
        if key not in self._cache:
            return None
        value, timestamp = self._cache[key]
        if time.time() - timestamp > self._ttl:
            del self._cache[key]
            return None
        self._cache.move_to_end(key)
        return value

    def set(self, key: str, value):
        if key in self._cache:
            del self._cache[key]
        elif len(self._cache) >= self._max_size:
            self._cache.popitem(last=False)
        self._cache[key] = (value, time.time())


_CRAWL_CACHE = BoundedTTLCache(max_size=100, ttl_seconds=1200)  # 20 min TTL


# --------------------------------------------------------------
# Security: SSRF Protection
# --------------------------------------------------------------

# Allowed ports for HTTP/HTTPS only
ALLOWED_PORTS = {80, 443, 8080, 8443}

# Private/internal IP ranges to block
BLOCKED_IP_RANGES = [
    ipaddress.ip_network("10.0.0.0/8"),        # Private Class A
    ipaddress.ip_network("172.16.0.0/12"),     # Private Class B
    ipaddress.ip_network("192.168.0.0/16"),    # Private Class C
    ipaddress.ip_network("127.0.0.0/8"),       # Loopback
    ipaddress.ip_network("169.254.0.0/16"),    # Link-local
    ipaddress.ip_network("::1/128"),           # IPv6 loopback
    ipaddress.ip_network("fc00::/7"),          # IPv6 private
    ipaddress.ip_network("fe80::/10"),         # IPv6 link-local
    ipaddress.ip_network("0.0.0.0/8"),         # "This" network
]

MAX_RESPONSE_BYTES = int(os.getenv("WEB_CRAWL_MAX_BYTES", str(2_000_000)))  # ~2MB cap for HTML/text
MAX_PDF_BYTES = int(os.getenv("WEB_CRAWL_MAX_PDF_BYTES", str(50_000_000)))  # 50MB cap for PDF bodies
HTTP_LIMITS = httpx.Limits(max_keepalive_connections=10, max_connections=20)
DEFAULT_HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/128.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/webp,*/*;q=0.8"
    ),
    "Connection": "keep-alive",
    "DNT": "1"
}

_HTTP_CLIENT: Optional[httpx.AsyncClient] = None


def _is_private_ip(ip_str: str) -> bool:
    """Check if an IP address is in a private/blocked range."""
    try:
        ip = ipaddress.ip_address(ip_str)
        for network in BLOCKED_IP_RANGES:
            if ip in network:
                return True
        return False
    except ValueError:
        return False


def _validate_url_security(url: str) -> Optional[str]:
    """
    Validate URL for SSRF protection.
    Returns error message if invalid, None if OK.
    """
    try:
        parsed = urlparse(url)

        # Protocol check - only HTTP/HTTPS allowed
        if parsed.scheme.lower() not in ("http", "https"):
            return f"Invalid protocol '{parsed.scheme}'. Only http/https allowed."

        # Get hostname
        hostname = parsed.hostname
        if not hostname:
            return "URL has no hostname."

        # Port check
        port = parsed.port
        if port is None:
            port = 443 if parsed.scheme == "https" else 80

        if port not in ALLOWED_PORTS:
            return f"Port {port} not allowed. Allowed ports: {ALLOWED_PORTS}"

        # Resolve hostname to check for private IPs
        try:
            # Get all IP addresses for hostname
            addr_info = socket.getaddrinfo(hostname, port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            for family, socktype, proto, canonname, sockaddr in addr_info:
                ip = sockaddr[0]
                if _is_private_ip(ip):
                    return f"URL resolves to private/internal IP ({ip}). Blocked for security."
        except socket.gaierror:
            # DNS resolution failed - let httpx handle it
            pass

        return None  # URL is safe

    except Exception as e:
        return f"URL validation error: {e}"

# --------------------------------------------------------------
# Minimal additions from Universal Scraper
# --------------------------------------------------------------

def extract_youtube_video_id(url: str) -> str | None:
    """
    Detect YouTube urls. Used only to prevent naive html crawling.
    """
    match = re.search(
        r"(?:https?://)?(?:www\.)?(?:youtube\.com/(?:watch\?v=|embed/|v/)|youtu\.be/)([^&?\n]+)",
        url
    )
    if match:
        return match.group(1)
    return None


# --------------------------------------------------------------
# Built in HTML text extractor
# --------------------------------------------------------------

class TextExtractor(HTMLParser):
    def __init__(self):
        super().__init__()
        self.text_parts = []
        self.skip_stack = []

        self.exclude_tags = {
            "script", "style", "nav", "footer", "header",
            "aside", "button", "img", "noscript", "form",
            "iframe", "svg", "path", "meta", "link"
        }

    def handle_starttag(self, tag, attrs):
        if tag in self.exclude_tags:
            self.skip_stack.append(tag)

    def handle_endtag(self, tag):
        if self.skip_stack and self.skip_stack[-1] == tag:
            self.skip_stack.pop()

    def handle_data(self, data):
        if not self.skip_stack and data.strip():
            self.text_parts.append(data.strip())

    def get_text(self):
        text = " ".join(self.text_parts)
        return " ".join(text.split())


# --------------------------------------------------------------
# JS challenge / bot-protection detection
# --------------------------------------------------------------

_CHALLENGE_HTML_MARKERS = [
    "cf-browser-verification", "__cf_chl_", "cf_chl_prog",
    "cf-challenge-", "challenges.cloudflare.com", "cf-turnstile",
    "id=\"challenge-form\"", "id=\"challenge-running\"",
    "_Incapsula_Resource", "incap_ses_",
    "datadome", "dd.createCaptchaFrame",
    "px-captcha", "_pxhd",
    "akamai-bm-telemetry",
]

_CHALLENGE_TEXT_PHRASES = [
    "just a moment",
    "checking your browser",
    "checking if the site connection is secure",
    "enable javascript and cookies to continue",
    "please verify you are a human",
    "verify you are human",
    "please turn javascript on",
    "please enable javascript",
    "pardon our interruption",
    "one more step",
    "attention required",
    "access denied",
    "before you continue",
    "ray id",
    "performance & security by cloudflare",
    "ddos protection by",
]


def _detect_js_challenge(raw_html: str, extracted_text: str) -> Optional[str]:
    """Returns a description of the detected challenge, or None if clean."""
    html_lower = raw_html[:50000].lower()
    for marker in _CHALLENGE_HTML_MARKERS:
        if marker in html_lower:
            return f"bot-protection marker in HTML: {marker}"

    text_lower = extracted_text.lower()
    if len(extracted_text) < 2000:
        hits = sum(1 for phrase in _CHALLENGE_TEXT_PHRASES if phrase in text_lower)
        if hits >= 2:
            matched = [p for p in _CHALLENGE_TEXT_PHRASES if p in text_lower]
            return f"challenge page phrases detected: {', '.join(matched[:3])}"

    return None


# --------------------------------------------------------------
# Content extraction (trafilatura primary, TextExtractor fallback)
# --------------------------------------------------------------

MAX_SUMMARY = 5000
MAX_FULL = 15000


def _head_tail(text: str, limit: Optional[int]) -> str:
    if limit is None or len(text) <= limit:
        return text
    head = int(limit * 0.7)
    tail = limit - head - 80
    return text[:head] + f"\n\n[...{len(text) - head - tail:,} chars omitted...]\n\n" + text[-tail:]


def _extract_content(raw_html: str, url: str = "", summary: bool = True, cap: bool = True) -> tuple:
    """Returns (text, extraction_quality: str) where quality is 'good', 'fallback', or 'empty'.

    cap=False returns the whole text; summary then only picks precision over recall.
    """
    MIN_USEFUL = 200
    limit = (MAX_SUMMARY if summary else MAX_FULL) if cap else None
    raw_len = len(raw_html)

    # Tier 1: trafilatura (article-aware extraction)
    traf_text = None
    try:
        import trafilatura
        traf_text = trafilatura.extract(
            raw_html,
            url=url or None,
            fast=summary,
            favor_precision=summary,
            favor_recall=not summary,
            include_comments=False,
            include_tables=True,
            include_links=False,
            deduplicate=True,
        )
    except Exception:
        pass

    # Accept trafilatura if it returned substantial content relative to page size
    traf_len = len(traf_text.strip()) if traf_text else 0
    traf_trustworthy = traf_len > MIN_USEFUL and (raw_len < 10000 or traf_len / raw_len > 0.01)
    if traf_trustworthy:
        return _head_tail(traf_text.strip(), limit), "good"

    # Tier 2: BS4 smart extraction (article/main with noise removal)
    try:
        from bs4 import BeautifulSoup
        soup = BeautifulSoup(raw_html, 'html.parser')

        for selector in [
            'script', 'style', 'nav', 'footer', 'header', 'aside',
            'noscript', 'iframe', 'form', 'button', 'svg',
            '[role="navigation"]', '[role="banner"]', '[role="contentinfo"]',
            '.nav', '.navbar', '.header', '.footer', '.sidebar', '.menu',
            '.advertisement', '.ads', '.ad', '.social', '.share',
            '.cookie', '.popup', '.modal', '.overlay',
            '#nav', '#header', '#footer', '#sidebar', '#menu',
        ]:
            for el in soup.select(selector):
                el.decompose()

        main_content = None
        for selector in [
            'article', 'main', '[role="main"]',
            '.article', '.post', '.content', '.entry-content',
            '.post-content', '.article-content', '.main-content',
            '#content', '#main', '#article',
            '.markdown-body', '.blob-wrapper', '.readme',
        ]:
            main_content = soup.select_one(selector)
            if main_content:
                break

        if not main_content:
            main_content = soup.body or soup

        text_parts = []
        for el in main_content.find_all(['h1', 'h2', 'h3', 'h4', 'h5', 'h6', 'p', 'li', 'td', 'th', 'pre', 'code', 'blockquote']):
            t = el.get_text(separator=' ', strip=True)
            if t and len(t) > 2:
                if el.name in ('h1', 'h2', 'h3', 'h4', 'h5', 'h6'):
                    t = '#' * int(el.name[1]) + ' ' + t
                text_parts.append(t)

        text = '\n\n'.join(text_parts)
        if len(text) < 200:
            text = main_content.get_text(separator=' ', strip=True)
        text = re.sub(r'\n{3,}', '\n\n', text)
        text = re.sub(r' {2,}', ' ', text)

        if text and len(text) > MIN_USEFUL:
            return _head_tail(text, limit), "good"
    except Exception:
        pass

    # Accept short trafilatura output if it had anything at all
    if traf_text and len(traf_text.strip()) > 50:
        return _head_tail(traf_text.strip(), limit), "fallback"

    # Tier 3: TextExtractor (last resort)
    try:
        extractor = TextExtractor()
        extractor.feed(raw_html)
        text = extractor.get_text()
        if text:
            return _head_tail(text, limit), "fallback"
    except Exception:
        pass
    return "", "empty"


# --------------------------------------------------------------
# PDF handling
# --------------------------------------------------------------

def _is_pdf_url(url: str) -> bool:
    """URL-shape-only PDF detection. Cheap, no network needed.

    Matches '.pdf' suffix and known paper-host '/pdf/' conventions that
    don't carry a .pdf extension (arxiv, ACL anthology, OpenReview, SSRN).
    """
    u = url.lower().split("?", 1)[0].split("#", 1)[0]
    if u.endswith(".pdf"):
        return True
    if "/pdf/" in u and (
        "arxiv.org" in u
        or "aclanthology.org" in u
        or "openreview.net" in u
        or "papers.ssrn.com" in u
    ):
        return True
    return False


def _is_pdf_response(response, content_bytes: bytes, url: str) -> bool:
    """Detect whether a fetched response is a PDF (header / magic / URL shape)."""
    ctype = (response.headers.get("content-type") or "").lower()
    if "application/pdf" in ctype:
        return True
    if content_bytes[:5] == b"%PDF-":
        return True
    return _is_pdf_url(url)


_PDF_LIGATURES = {chr(0xFB00 + i): s for i, s in enumerate(("ff", "fi", "fl", "ffi", "ffl", "st", "st"))}
_PDF_UNMAPPED = chr(0xFFFD)
# C0 and C1 controls in PDF text are glyphs with no Unicode map. NUL is glyph code 0: a hyphen in one font, 'fi' or a big
# parenthesis in another.
_PDF_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_PDF_PUA = f"{chr(0xE000)}-{chr(0xF8FF)}{chr(0xF0000)}-{chr(0x10FFFD)}"
_PDF_PRIVATE_USE_RE = re.compile(f"[{_PDF_PUA}]")
_PDF_PUA_BULLET_RE = re.compile(rf"(?m)^[ \t]*[{_PDF_PUA}](?=\s|$)")
_PDF_GLYPH_WARN_AT = 5
_PDF_SPACE_MIN = 20      # places with text on both sides before a control code can be judged a word space

_FURNITURE_BAND = 0.12   # share of the page height from the top or bottom edge
_FURNITURE_ROWS = 4      # text rows from each edge
_FURNITURE_TOL = 2.0     # points; a running head sits at the same height on every page
_FURNITURE_MIN_PAGES = 3
_FURNITURE_MIN_RUN = 5   # pages, for text with no page number that repeats on less than half the document
_PDF_NUM = "\x00"        # page number in a line key
_ROMAN_RE = re.compile(r"^(?=[ivxlcdm]+$)m{0,3}(?:cm|cd|d?c{0,3})(?:xc|xl|l?x{0,3})(?:ix|iv|v?i{0,3})$")
_ROMAN_VALUES = {"i": 1, "v": 5, "x": 10, "l": 50, "c": 100, "d": 500, "m": 1000}
_PAGE_NUMBER_LINE_RE = re.compile(r"^\W*(?:page|pg|p)?\W*\x00(?:\W*(?:of|/)\W*\d+)?\W*$")


def _roman_value(s: str) -> int:
    total = 0
    for a, b in zip(s, s[1:] + " "):
        v = _ROMAN_VALUES[a]
        total += -v if _ROMAN_VALUES.get(b, 0) > v else v
    return total


def _pdf_space_codes(lines) -> dict:
    """{font name: str.translate table} for the control codes that stand for a font's word space.

    `lines` holds each text line as a list of (font name, span text). A font whose space glyph
    has no Unicode map gives its glyph code instead: U+0003 in the 2025 AP course guides
    ('stands\\x03for\\x03clarity'). Judged per font and code, over the spans that hold the code:
    the font's most common control code, seen with text on both sides _PDF_SPACE_MIN+ times
    and then between two letters (or a letter and a punctuation mark) in 90% of those places,
    next to a digit in at most 5% of all places, once per 15 letters or more often, in spans
    with almost no real spaces. A lost minus, degree, micro or ohm sits next to digits or alone
    in a symbol-font span; a lost ligature, hyphen or apostrophe sits among real spaces. Those
    stay marked.
    """
    def word_side(ch):
        return bool(ch) and not (ch.isspace() or ch.isdigit() or ch == _PDF_UNMAPPED or _PDF_CONTROL_RE.match(ch))

    stats = {}
    for spans in lines:
        text = "".join(t for _, t in spans)
        pos = 0
        for font, t in spans:
            counted = set()
            for m in _PDF_CONTROL_RE.finditer(t):
                st = stats.setdefault((font, m.group()), Counter())
                if m.group() not in counted:
                    counted.add(m.group())
                    st["letters"] += sum(ch.isalpha() for ch in t)
                    st["spaces"] += t.count(" ")
                i = pos + m.start()
                before, after = text[i - 1:i], text[i + 1:i + 2]
                st["places"] += 1
                if before and after:
                    st["inner"] += 1
                    if word_side(before) and word_side(after) and (before.isalpha() or after.isalpha()):
                        st["joins"] += 1
                if before.isdigit() or after.isdigit():
                    st["digits"] += 1
            pos += len(t)
    table = {}
    for (font, code), st in stats.items():
        n = st["places"]
        rival = max((s["places"] for (f, c), s in stats.items() if f == font and c != code), default=0)
        if (n > rival and st["inner"] >= _PDF_SPACE_MIN and st["joins"] >= 0.9 * st["inner"]
                and st["digits"] <= 0.05 * n and st["letters"] <= 15 * n and st["spaces"] * 10 <= n):
            table.setdefault(font, {})[ord(code)] = " "
    return table


def _fitz():
    """PyMuPDF under its own name pymupdf (since 1.24.3; 2.x deprecates the old name fitz), else as fitz."""
    try:
        import pymupdf
    except ImportError:
        import fitz as pymupdf
    return pymupdf


def _settle_soft_hyphens(line: dict) -> None:
    """Give the spans of a rawdict line their text, with each soft hyphen inside the line dropped or made a hyphen.

    Layout programs leave a word's unused break points in the text ('en\\u00adshrined'): nothing is drawn, and the
    next glyph starts where the soft hyphen does. One that moves the next glyph on is a printed hyphen. A soft
    hyphen at the line's end stays for _pdf_bytes_to_markdown, which knows the next line.
    """
    chars = [(c["c"], c["origin"], span["size"]) for span in line["spans"] for c in span["chars"]]
    last = max((i for i, c in enumerate(chars) if c[0].strip()), default=-1)
    i = 0
    for span in line["spans"]:
        out = []
        for _ in span.pop("chars"):
            char, (x, y), size = chars[i]
            if char == "\u00ad" and i < last:
                nx, ny = chars[i + 1][1]
                char = "-" if max(abs(nx - x), abs(ny - y)) > 0.1 * size else ""
            out.append(char)
            i += 1
        span["text"] = "".join(out)


def _pdf_read_pages(doc) -> list:
    """Per page: (page number, width, height, lines) with lines in content order as
    (text, baseline y, x0, x1, 'h' horizontal / 'v' vertical / '' other direction).

    The line texts joined with newlines are what page.get_text("text") returns, except that
    a control code found to be a font's word space (_pdf_space_codes) reads as a space and
    soft hyphens inside a line are settled (_settle_soft_hyphens).
    """
    fitz = _fitz()

    pages = []
    for pno, page in enumerate(doc, 1):
        lines = []
        blocks = page.get_text("dict", flags=fitz.TEXTFLAGS_TEXT)["blocks"]
        if any("\u00ad" in s["text"] for b in blocks if b.get("type") == 0 for ln in b["lines"] for s in ln["spans"]):
            # Glyph positions cost several times the time of plain spans, so only pages that need them pay.
            blocks = page.get_text("rawdict", flags=fitz.TEXTFLAGS_TEXT)["blocks"]
            for block in blocks:
                for line in block.get("lines", ()):
                    _settle_soft_hyphens(line)
        for block in blocks:
            if block.get("type") != 0:
                continue
            for line in block["lines"]:
                spans = line["spans"]
                x0, _, x1, y1 = line["bbox"]
                base = spans[0]["origin"][1] if spans else y1
                kind = "h" if line["dir"][0] > 0.99 else "v" if abs(line["dir"][0]) < 0.01 else ""
                lines.append(([(s["font"], s["text"]) for s in spans], base, x0, x1, kind))
        pages.append((pno, page.rect.width, page.rect.height, lines))
    spaces = _pdf_space_codes(line[0] for _, _, _, lines in pages for line in lines)
    return [(pno, width, height, [("".join(t.translate(spaces[f]) if f in spaces else t for f, t in spans), *rest)
                                  for spans, *rest in lines])
            for pno, width, height, lines in pages]


def _pdf_line_key(text: str, pno: int, offsets=(), literal=frozenset()) -> str:
    """A line's text for repeat detection: spacing and case folded, its page number as _PDF_NUM.

    Text in `literal` (repeated as it is) keeps its digits; otherwise the first number that
    tracks the page (number - pno in offsets) is the page number.
    """
    s = " ".join(text.replace(_PDF_NUM, "").split()).casefold()
    if s in literal or not offsets:
        return s
    if _ROMAN_RE.match(s):
        return _PDF_NUM if _roman_value(s) - pno in offsets else s
    for m in re.finditer(r"\d+", s):
        if len(m.group()) <= 5 and int(m.group()) - pno in offsets:
            return s[:m.start()] + _PDF_NUM + s[m.end():]
    return s


def _pdf_group_key(key: str) -> str:
    return " ".join(key.replace(_PDF_NUM, " ").split())


def _pdf_furniture(pages: list, outline: dict) -> set:
    """(page, line index) of the running heads, footers and page numbers to leave out.

    Candidates sit in the first _FURNITURE_ROWS text rows from a page edge (top, bottom, or
    the side for rotated margin text), within _FURNITURE_BAND of the page size from it.
    A printed page number is a number whose offset from the page index holds on a run of 3+
    pages (gaps of at most 2). A candidate text (page number aside) at the same place on 3+
    pages and on half the pages of its run (odd or even pages only, for heads that alternate)
    is furniture. Text without a page number that is on less than half the document needs
    _FURNITURE_MIN_RUN pages; a single plain word or number (Note, Example, a table cell)
    must be near that edge on half the document. A line that holds only a page number needs
    the same place on 3+ pages. A line goes only when every line of its row is furniture,
    and its first copy stays: only repeats are dropped, plus lines that hold only a page number.
    A line that matches an outline heading of its own page always stays.
    """
    lines_of = {pno: lines for pno, _, _, lines in pages}
    text_pages = [pno for pno, _, _, lines in pages if any(ln[0].strip() for ln in lines)]
    by_parity = ([p for p in text_pages if p % 2 == 0], [p for p in text_pages if p % 2 == 1])

    def share(pnos, whole_document=False):
        pool = by_parity[pnos[0] % 2] if len({p % 2 for p in pnos}) == 1 else text_pages
        span = len(pool) if whole_document else bisect_right(pool, pnos[-1]) - bisect_left(pool, pnos[0])
        return len(pnos) / max(span, 1)

    cands, rows, row_of = [], {}, {}
    for pno, width, height, lines in pages:
        for edge in range(4):  # top, bottom, left, right
            near = []
            for n, (text, base, x0, x1, kind) in enumerate(lines):
                if kind == ("h" if edge < 2 else "v") and text.strip():
                    pos = (base, height - base, x0, width - x1)[edge]
                    if 0 <= pos <= (height if edge < 2 else width) * _FURNITURE_BAND:
                        near.append((pos, n))
            row, row_start = 0, None
            for pos, n in sorted(near):
                if row_start is None or pos - row_start > _FURNITURE_TOL:
                    row, row_start = row + 1, pos
                if row > _FURNITURE_ROWS:
                    break
                cands.append((pno, n, edge, pos))
                rows.setdefault((pno, edge, row), []).append(n)
                row_of[(pno, n)] = (pno, edge, row)
    if not cands:
        return set()

    pages_by_offset = {}
    for pno, n, _, _ in cands:
        s = " ".join(lines_of[pno][n][0].split()).casefold()
        nums = [_roman_value(s)] if _ROMAN_RE.match(s) else [int(d) for d in re.findall(r"\d+", s) if len(d) <= 5]
        for num in nums:
            pages_by_offset.setdefault(num - pno, set()).add(pno)
    index = {p: i for i, p in enumerate(text_pages)}
    offsets = {}
    for off, ps in pages_by_offset.items():
        runs = []
        for p in sorted(ps):
            if runs and index[p] - index[runs[-1][-1]] <= 2:
                runs[-1].append(p)
            else:
                runs.append([p])
        for run in runs:
            if len(run) >= _FURNITURE_MIN_PAGES:
                for p in run:
                    offsets.setdefault(p, set()).add(off)

    pages_by_text = {}
    for pno, n, edge, _ in cands:
        pages_by_text.setdefault((edge, _pdf_line_key(lines_of[pno][n][0], pno)), set()).add(pno)
    literal = {}
    for (edge, s), ps in pages_by_text.items():
        if len(ps) >= _FURNITURE_MIN_PAGES:
            literal.setdefault(edge, set()).add(s)

    groups, keys = {}, {}
    for pno, n, edge, pos in cands:
        key = keys[(pno, n)] = _pdf_line_key(lines_of[pno][n][0], pno, offsets.get(pno, ()), literal.get(edge, ()))
        group = groups.setdefault((edge, _pdf_group_key(key)), [[], False, True])
        group[0].append((pos, pno, n))
        group[1] = group[1] or _PDF_NUM in key
        group[2] = group[2] and bool(_PAGE_NUMBER_LINE_RE.match(key))

    furniture = set()
    for (_, gkey), (items, numbered, page_number_only) in groups.items():
        if len(items) < _FURNITURE_MIN_PAGES:
            continue
        word_share = share(sorted({p for _, p, _ in items}), True)
        clusters, cluster = [], []
        for item in sorted(items):
            if cluster and item[0] - cluster[0][0] > _FURNITURE_TOL:
                clusters.append(cluster)
                cluster = []
            cluster.append(item)
        clusters.append(cluster)
        for cluster in clusters:
            pnos = sorted({p for _, p, _ in cluster})
            if len(pnos) < _FURNITURE_MIN_PAGES or (share(pnos) < 0.5 and not page_number_only):
                continue
            if not numbered and re.fullmatch(r"[^\W\d_]+|[\d\W_]+", gkey) and word_share < 0.5:
                continue
            if not numbered and len(pnos) < _FURNITURE_MIN_RUN and share(pnos, True) < 0.5:
                continue
            furniture.update((p, n) for _, p, n in cluster)
    furniture = {ln for ln in furniture if all((ln[0], m) in furniture for m in rows[row_of[ln]])}

    drop, seen = set(), set()
    for pno, _, _, lines in pages:
        headings = {k for _, title in outline.get(pno, []) if (k := re.sub(r"\W+", "", title).casefold())}
        for n, line in enumerate(lines):
            if not line[0].strip():
                continue
            key = keys.get((pno, n)) or _pdf_line_key(line[0], pno, offsets.get(pno, ()))
            gkey = _pdf_group_key(key)
            if (pno, n) in furniture and re.sub(r"\W+", "", line[0]).casefold() not in headings:
                if gkey in seen or _PAGE_NUMBER_LINE_RE.match(key):
                    drop.add((pno, n))
                    continue
            seen.add(gkey)
    return drop


def _pdf_glyph_report(markdown: str) -> Optional[Dict[str, Any]]:
    """Characters the PDF text layer could not map to Unicode, or None when there are none.

    U+FFFD (it also stands in for control characters) and private-use code points come from
    fonts without a Unicode map: minus signs, units, math, bullets, even word spaces. A
    private-use character alone at the start of a line is a bullet; the rest add a warning
    from _PDF_GLYPH_WARN_AT on.
    """
    unmapped = markdown.count(_PDF_UNMAPPED)
    private = _PDF_PRIVATE_USE_RE.findall(markdown)
    if not unmapped and not private:
        return None
    bullets = len(_PDF_PUA_BULLET_RE.findall(markdown))
    counts = Counter(private)
    if unmapped:
        counts[_PDF_UNMAPPED] = unmapped
    report = {
        "unmapped_chars": unmapped,
        "private_use_chars": len(private),
        "private_use_bullets": bullets,
        "most_common": [f"U+{ord(c):04X} x{n}" for c, n in counts.most_common(5)],
    }
    lost = unmapped + len(private) - bullets
    if lost >= _PDF_GLYPH_WARN_AT:
        report["warning"] = (
            f"{lost} characters have no Unicode mapping in the PDF text layer (bullets not counted). "
            "Signs and units (minus, degree, micro, ohm), math symbols or word spaces may be missing "
            "or shown as U+FFFD: check numbers and units against the PDF."
        )
    return report


def _pdf_title(doc, first_lines, url: str) -> str:
    meta = " ".join(((doc.metadata or {}).get("title") or "").split())
    junk = re.search(r"(?i)^(untitled|microsoft word|powerpoint|document\d*$)|\.(docx?|indd|pptx?|qxd|dvi|pdf|tex)$", meta)
    if 4 <= len(meta) <= 200 and not junk:
        return meta
    for line in first_lines:
        line = " ".join(line.split())
        if 4 <= len(line) <= 150 and re.search(r"[A-Za-z]{3}", line):
            return line
    name = urlparse(url).path.rstrip("/").rsplit("/", 1)[-1]
    return re.sub(r"(?i)\.pdf$", "", name).replace("_", " ").replace("-", " ").strip() or "PDF document"


def _pdf_bytes_to_markdown(content_bytes: bytes, url: str, page_markers: bool = True) -> str:
    """Convert in-memory PDF bytes to a markdown body string (no frontmatter).

    Plain page text from PyMuPDF without running heads, footers and page numbers
    (_pdf_furniture). page_markers=True (reading a PDF in a session) starts each page
    with a '[p. N]' line, which is not a heading. page_markers=False (saving to disk)
    writes a title and the headings of the PDF outline instead, because a saved file
    is indexed by its headings and 'Page 218' is not one.
    This is not the book converter: no tables, no symbol-font mapping, no OCR.
    """
    try:
        fitz = _fitz()
    except ImportError:
        raise RuntimeError('reading PDFs needs PyMuPDF: pip install PyMuPDF (or "web-explorer[pdf]")') from None
    import unicodedata

    doc = fitz.open(stream=content_bytes, filetype="pdf")
    try:
        outline = {}
        try:
            for level, title, page_no, *_ in doc.get_toc(simple=True):
                title = " ".join((title or "").split())
                if title and page_no >= 1:
                    outline.setdefault(page_no, []).append((min(max(level, 1), 5), title))
        except Exception as e:
            logger.debug(f"PDF outline not readable for {url}: {e}")
            outline = {}
        pages = _pdf_read_pages(doc)
        drop = _pdf_furniture(pages, outline)
        parts = []
        first_lines = []
        for i, _, _, lines in pages:
            text = "".join(line[0] + "\n" for n, line in enumerate(lines) if (i, n) not in drop)
            if not text.strip() and (page_markers or i not in outline):
                continue
            # NFC, not NFKC: NFKC rewrites quantities (1½ -> 11⁄2, 10² -> 102)
            text = unicodedata.normalize("NFC", text)
            for lig, plain in _PDF_LIGATURES.items():
                text = text.replace(lig, plain)
            # A control character is a glyph of a symbol font with no Unicode map, often a minus
            # sign or a unit. Mark it; dropping it silently changes numbers.
            text = _PDF_CONTROL_RE.sub(_PDF_UNMAPPED, text)
            # '-' and a soft hyphen together break a word that keeps its own hyphen: 'spring-' + 'loaded'.
            text = re.sub(r"-\u00ad[ \xa0]*(?:\n(?=\w))?", "-", text)
            # Join words hyphenated at a line end, with '-' or a soft hyphen. Letters only: '10-\n20' is a range, not '1020'.
            text = re.sub(r"(?<=[a-z])[-\u00ad]\n(?=[a-z])", "", text)
            # The soft hyphens left end a line. After a letter they are printed; after a space they break no word.
            text = re.sub(r"(?<=\S)\u00ad", "-", text).replace("\u00ad", "")
            text = re.sub(r"\n{4,}", "\n\n\n", text)
            text = re.sub(r" {3,}", "  ", text)
            text = text.strip()
            if page_markers:
                parts.append(f"[p. {i}]\n\n{text}\n")
                continue
            lines = text.split("\n")
            if not first_lines:
                first_lines = [ln for ln in lines if ln.strip()][:5]
            missing = []
            for level, title in outline.get(i, []):
                heading = "#" * (level + 1) + " " + title
                key = re.sub(r"\W+", "", title).casefold()
                for n, line in enumerate(lines):
                    if not line.startswith("#") and re.sub(r"\W+", "", line).casefold() == key:
                        lines[n] = "\n" + heading + "\n"
                        break
                else:
                    missing.append(heading + "\n")
            parts.append("\n".join(missing + lines).strip() + "\n")
        if page_markers:
            return "\n".join(parts).strip()
        body = re.sub(r"\n{4,}", "\n\n\n", "\n".join(parts)).strip()
        return f"# {_pdf_title(doc, first_lines, url)}\n\n{body}" if body else ""
    finally:
        doc.close()


# --------------------------------------------------------------
# Shared HTTP client
# --------------------------------------------------------------

def _get_http_client() -> httpx.AsyncClient:
    """Return a shared AsyncClient to reuse connections across crawls."""
    global _HTTP_CLIENT
    if _HTTP_CLIENT is None or _HTTP_CLIENT.is_closed:
        _HTTP_CLIENT = httpx.AsyncClient(
            limits=HTTP_LIMITS,
            headers=DEFAULT_HEADERS,
            follow_redirects=True,
        )
    return _HTTP_CLIENT


# --------------------------------------------------------------
# Core crawl logic
# --------------------------------------------------------------

_SECURITY_NOTE_CHARS = 300  # duckduckgo_search.web adds its _security line after the page is sized


def _crawl_response(entry: Dict[str, Any], summary: bool, char_offset: int) -> Dict[str, Any]:
    """Build the reply from a cached page: a short preview, or the page text from char_offset on."""
    text = entry["text"]
    total = len(text)
    page: Dict[str, Any] = {"success": True, "content_length": total, **entry["meta"]}

    if summary:
        is_pdf = page.get("content_type") == "pdf"
        page["content"] = text[:MAX_SUMMARY] if is_pdf else _head_tail(text, MAX_SUMMARY)
        if total > MAX_SUMMARY:
            page["note"] = (
                f"Preview of {total:,} chars. summary=false reads the page in order (follow next_char_offset), "
                "harvest=True saves all of it to disk."
            )
        return page

    if char_offset and char_offset >= total:
        return {"success": False, "url": page["url"], "error": f"char_offset {char_offset} is past the end: the page has {total} chars."}
    page["char_offset"] = char_offset
    budget = RESPONSE_BUDGET_CHARS - _json_len(page) - PAGING_FIELDS_CHARS - _SECURITY_NOTE_CHARS
    content, end = _fit_text(text, char_offset, budget)
    if end < total:
        page["has_more"] = True
        page["next_char_offset"] = end
        page["note"] = f"Page continues. Call crawl again with char_offset={end}, or use harvest=True for all of it."
    page["content"] = content
    return page


async def web_crawl(
    url: str,
    max_depth: int = 3,
    timeout_seconds: int = 15,
    harvest: bool = False,
    harvest_dest: str = "",
    summary: bool = True,
    char_offset: int = 0,
) -> Dict[str, Any]:
    """
    Web crawler that retrieves a page and embeds cleaned visible text.
    YouTube and Reddit links are refused with a pointer to the tool that can read them.
    
    Args:
        url: Target URL to crawl
        max_depth: Max crawl depth (unused currently)
        timeout_seconds: Request timeout
        harvest: If True, save content to disk and return metadata only
        harvest_dest: Subfolder under harvested/ or HARVEST_ROOT (e.g., "docs/")
        summary: Short preview. False returns the page text in pages that fit one response
        char_offset: Where the page of text starts (the previous reply's next_char_offset); implies summary=False
    """
    char_offset = max(int(char_offset or 0), 0)
    summary = summary and not char_offset

    if not isinstance(url, str) or not url.strip():
        return {
            "success": False,
            "error": "Invalid URL parameter (must be non empty string)"
        }

    if len(url) > 1000:
        return {
            "success": False,
            "error": "URL exceeds maximum allowed length"
        }

    # Security: SSRF protection - validate URL before any network calls
    security_error = _validate_url_security(url)
    if security_error:
        logger.warning(f"[HUMAN] Web crawl blocked - SSRF protection: {security_error}")
        return {
            "success": False,
            "error": security_error
        }

    # A harvest caches its result, a read caches the whole page text. The two extraction modes give
    # different text, so summary is part of the key.
    saving = bool(harvest and harvest_dest)
    cache_key = f"{url}|d={harvest_dest}" if saving else f"{url}|s={int(summary)}"
    cached = _CRAWL_CACHE.get(cache_key)
    if cached is not None:
        logger.info(f"[HUMAN] Web crawl cache HIT {url} harvest={saving}")
        return {**(cached if saving else _crawl_response(cached, summary, char_offset)), "cached": True}

    # New: YouTube detection block
    video_id = extract_youtube_video_id(url)
    if video_id:
        return {
            "success": False,
            "error": "This URL is a YouTube link. HTML crawl is not supported. Use a transcript tool instead."
        }

    if is_reddit_url(url):
        return {
            "success": False,
            "error": f"Reddit shows signed-out clients only a login page. Use fx(action='reddit', url='{url}'); it also searches: query='...', sort='new'."
        }

    cooldown = rate_limit.RATE_LIMITS.get("web", (0, 5))[1]
    if cooldown != 0:
        allowed = await rate_limit.enforce("web", {"url": url})
        if not allowed:
            info = rate_limit.get_rate_limit_info("web")
            return {
                "success": False,
                "error": f"Rate limit: 1 request per {info['cooldown']}s. Retry in {info['retry_in']}s."
            }

    logger.info(f"[HUMAN] Web crawl GET {url}")

    max_retries = 3
    backoff_base = 2
    client = _get_http_client()

    for attempt in range(max_retries):
        try:
            response = await client.get(url, timeout=timeout_seconds)
            content_bytes = await response.aread()

            logger.info(
                f"[HUMAN] Web crawl attempt {attempt+1}/{max_retries} "
                f"status={response.status_code}, bytes={len(content_bytes) if content_bytes else 0}"
            )

            is_pdf = _is_pdf_response(response, content_bytes, url)
            effective_cap = MAX_PDF_BYTES if is_pdf else MAX_RESPONSE_BYTES

            if len(content_bytes) > effective_cap:
                return {
                    "success": False,
                    "error": f"Response too large ({len(content_bytes)} bytes). Max allowed is {effective_cap} bytes."
                }

            if response.status_code == 200:
                if is_pdf:
                    try:
                        pdf_md = await asyncio.to_thread(
                            _pdf_bytes_to_markdown, content_bytes, url, not (harvest and harvest_dest)
                        )
                    except Exception as e:
                        logger.error(f"[HUMAN] PDF extraction failed for {url}: {e}")
                        return {
                            "success": False,
                            "error": f"PDF extraction failed: {e}",
                            "url": url,
                        }

                    if not pdf_md or len(pdf_md) < 200:
                        return {
                            "success": False,
                            "error": (
                                f"PDF extracted <200 chars (likely image-only/scanned). "
                                f"bytes={len(content_bytes)}"
                            ),
                            "url": url,
                        }

                    glyph_loss = _pdf_glyph_report(pdf_md)
                    if harvest and harvest_dest:
                        from tools.harvester import process as harvest_process
                        harvest_result = await harvest_process(
                            content=pdf_md,
                            url=url,
                            dest=harvest_dest,
                            format="md",
                            source_tool="web",
                            is_html=False,
                        )
                        if harvest_result.get("success"):
                            if glyph_loss:
                                harvest_result["pdf_glyph_loss"] = glyph_loss
                            _CRAWL_CACHE.set(cache_key, harvest_result)
                        return harvest_result

                    meta = {"url": url, "content_type": "pdf", "timestamp": time.time()}
                    if glyph_loss:
                        meta["pdf_glyph_loss"] = glyph_loss
                    entry = {"text": pdf_md, "meta": meta}
                    _CRAWL_CACHE.set(cache_key, entry)
                    return _crawl_response(entry, summary, char_offset)

                raw_content = content_bytes.decode(
                    response.encoding or response.charset or "utf-8",
                    errors="replace",
                )

                if raw_content.strip():
                    # Harvest mode: save raw HTML to disk, skip extraction
                    if harvest and harvest_dest:
                        from tools.harvester import process as harvest_process
                        ctype = (response.headers.get("content-type") or "").lower()
                        if "html" in ctype:
                            body_is_html = True
                        elif ctype.startswith(("text/plain", "text/markdown", "text/x-", "application/json")):
                            body_is_html = False
                        else:
                            body_is_html = None  # let the harvester look at the content
                        harvest_result = await harvest_process(
                            content=raw_content,
                            url=url,
                            dest=harvest_dest,
                            format="md",
                            source_tool="web",
                            is_html=body_is_html,
                        )
                        if harvest_result.get("success"):
                            _CRAWL_CACHE.set(cache_key, harvest_result)
                        return harvest_result

                    clean_content, quality = await asyncio.to_thread(
                        _extract_content, raw_content, url, summary, False
                    )

                    challenge = _detect_js_challenge(raw_content, clean_content)
                    if challenge:
                        logger.info(f"[HUMAN] Web crawl JS challenge detected on {url}: {challenge}")
                        return {
                            "success": False,
                            "error": (
                                f"Bot protection detected ({challenge}). "
                                f"Page content is behind a JS challenge, not real article text. "
                                f"Use the fx tool to bypass: fx(action='navigate', url='{url}') then fx(action='text'). "
                                f"Remember to fx(action='close') when done."
                            ),
                            "url": url,
                        }

                    raw_len = len(raw_content)
                    clean_len = len(clean_content)
                    if quality != "good" and raw_len > 5000 and clean_len < 1000:
                        return {
                            "success": False,
                            "error": (
                                f"Page returned {raw_len:,} bytes of HTML but no article content detected "
                                f"({clean_len} chars of nav/boilerplate only). "
                                "Likely JS-rendered: article content is loaded client-side. "
                                "Use fx tool to bypass: fx(action='navigate', url='...') then fx(action='text'). "
                                "Remember to fx(action='close') when done."
                            ),
                            "url": url,
                        }

                    entry = {"text": clean_content, "meta": {"url": url, "timestamp": time.time()}}
                    hidden = count_hidden_in_html(raw_content)
                    if hidden:
                        entry["meta"][REMOVED_KEY] = hidden
                    _CRAWL_CACHE.set(cache_key, entry)
                    return _crawl_response(entry, summary, char_offset)
                else:
                    return {
                        "success": False,
                        "error": "Empty content received. This may be bot protection serving a challenge page. Try the fx tool to bypass: fx(action='navigate', url='...') then fx(action='text'). Remember to fx(action='close') when done."
                    }
            else:
                # Non-200 status code - handle appropriately
                logger.warning(f"[HUMAN] Web crawl got HTTP {response.status_code} on attempt {attempt+1}")
                if response.status_code >= 500:
                    # Server errors - retry
                    if attempt < max_retries - 1:
                        sleep_time = backoff_base ** attempt
                        await asyncio.sleep(sleep_time)
                        continue
                # Client errors (4xx) or final attempt - return error
                hint = ""
                if response.status_code in (403, 401, 429):
                    hint = ". This may be bot protection (Cloudflare, Datadome, etc). Try the fx tool to bypass: fx(action='navigate', url='...') then fx(action='text'). Remember to fx(action='close') when done."
                return {
                    "success": False,
                    "error": f"HTTP {response.status_code}: Server returned non-success status{hint}"
                }

        except httpx.TimeoutException as e:
            logger.error(f"[HUMAN] Web crawl TIMEOUT attempt {attempt+1}: {e}")
            if attempt < max_retries - 1:
                sleep_time = backoff_base ** attempt
                await asyncio.sleep(sleep_time)
                continue
            return {
                "success": False,
                "error": f"Timeout after {max_retries} attempts: {str(e)}"
            }

        except httpx.RequestError as e:
            logger.error(f"[HUMAN] Web crawl HTTP ERROR attempt {attempt+1}: {e}")
            if attempt < max_retries - 1:
                sleep_time = backoff_base ** attempt
                await asyncio.sleep(sleep_time)
                continue
            return {
                "success": False,
                "error": f"HTTP request failed after {max_retries} attempts: {str(e)}"
            }

        except Exception as e:
            logger.error(f"[HUMAN] Web crawl UNEXPECTED ERROR attempt {attempt+1}: {e}")
            if attempt < max_retries - 1:
                sleep_time = backoff_base ** attempt
                await asyncio.sleep(sleep_time)
                continue
            return {
                "success": False,
                "error": f"Failed after {max_retries} attempts: {str(e)}"
            }

    return {
        "success": False,
        "error": "Unknown failure during crawl operation"
    }


logger.debug("Web crawler module loaded successfully")
