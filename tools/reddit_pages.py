"""
Reddit pages for fx(action="reddit"): build old.reddit.com URLs and parse their HTML. Read-only.

Reddit answers 403 on its .json endpoints and shows signed-out clients a login page, so
camoufox_tool loads these URLs in its signed-in profile and this module reads the markup.
"""
import re
import time
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qs, urlencode, urlparse

from tools.github_fetch import PAGING_FIELDS_CHARS, RESPONSE_BUDGET_CHARS, _fit_text, _json_len

OLD = "https://old.reddit.com"
WWW = "https://www.reddit.com"
MAX_PER_PAGE = 100
MAX_COMMENTS = 500          # the most Reddit renders on one page
BODY_JSON_CHARS = 7000      # a longer post body is cut so that comments still fit beside it
SNIPPET_CHARS = 300
_ENVELOPE_CHARS = 400       # _security line and banner, added after the reply is sized

LISTING_SORTS = ("hot", "new", "rising", "top", "controversial")
USER_SORTS = ("new", "hot", "top", "controversial")
SEARCH_SORTS = ("relevance", "new", "top", "comments", "hot")
POST_SORTS = ("best", "top", "new", "controversial", "old", "qa")
SPANS = {"hour": 3600, "day": 86400, "week": 7 * 86400, "month": 31 * 86400, "year": 366 * 86400, "all": None}
_SPAN_ALIASES = {"h": "hour", "d": "day", "w": "week", "m": "month", "y": "year"}

_POST_PATH = re.compile(r"/(?:(?:r|u|user)/[^/]+/)?comments/([a-z0-9]+)(?:/[^/]*(?:/([a-z0-9]+))?)?/?", re.I)
_SHARE_PATH = re.compile(r"/(?:r|u|user)/[^/]+/s/\w+/?", re.I)
_SUB_PATH = re.compile(r"/r/([\w+.-]+)(?:/(hot|new|rising|top|controversial|search))?/?", re.I)
_USER_PATH = re.compile(r"/(?:u|user)/([\w-]+)(?:/(overview|comments|submitted))?/?", re.I)
_FORMS = "r/NAME, u/NAME (or u/NAME/comments, u/NAME/submitted), a post or comment link, or a query"


class RedditError(ValueError):
    """The request can't be served; the message is for the caller."""


# --------------------------------------------------------------
# URLs
# --------------------------------------------------------------

def is_reddit_url(url: str) -> bool:
    """True for pages that need the signed-in browser; image and video hosts (redd.it subdomains) don't."""
    host = (urlparse(url).hostname or "").lower()
    return host in ("reddit.com", "redd.it") or host.endswith(".reddit.com")


def build_target(url: str = "", query: str = "", sort: str = "", timelimit: str = "",
                 limit: int = 0, after: str = "") -> Dict[str, Any]:
    """Turn the caller's arguments into {kind, url, ...}. Raises RedditError on anything unusable."""
    url, query, after = (url or "").strip(), (query or "").strip(), (after or "").strip()
    sort = (sort or "").strip().lower()
    span = (timelimit or "").strip().lower()
    span = _SPAN_ALIASES.get(span, span)
    if span and span not in SPANS:
        raise RedditError(f"timelimit must be one of {', '.join(SPANS)}, not {timelimit!r}")
    limit = max(int(limit or 0), 0)

    path = ""
    if url:
        if not re.match(r"https?://", url, re.I):
            bare = url.strip("/")
            if re.match(r"(?:[\w-]+\.)*(?:reddit\.com|redd\.it)(?:/|$)", bare, re.I):
                url = f"https://{bare}"
            else:
                url = f"{WWW}/{bare}" if "/" in bare else f"{WWW}/r/{bare}"
        parsed = urlparse(url)
        if not is_reddit_url(url):
            raise RedditError(f"Not a Reddit page: {url}. Pass {_FORMS}.")
        path = parsed.path
        if parsed.hostname.lower() == "redd.it":
            path = f"/comments{path}"
        if not query and path.rstrip("/").endswith("/search"):
            query = parse_qs(parsed.query).get("q", [""])[0]

    def pick(allowed, default):
        if sort and sort not in allowed:
            raise RedditError(f"sort must be one of {', '.join(allowed)} here, not {sort!r}")
        return sort or default

    if _SHARE_PATH.fullmatch(path):
        return {"kind": "share", "url": f"{WWW}{path}"}

    post = _POST_PATH.fullmatch(path)
    if post:
        if query:
            raise RedditError("query can't search inside a post. Pass r/NAME with the query, or the post link alone.")
        params = {"limit": MAX_COMMENTS, "sort": {"best": "confidence"}.get(pick(POST_SORTS, "best"), sort)}
        thread = post.group(2)
        if thread:
            params["context"] = 3
        return {"kind": "post", "url": f"{OLD}/comments/{post.group(1)}/{f'_/{thread}/' if thread else ''}?{urlencode(params)}",
                "limit": limit, "after": after}

    if after and not re.fullmatch(r"t[1-5]_[a-z0-9]+", after, re.I):
        raise RedditError(f"after must be a next_after value from an earlier reply, not {after!r}")
    params = {"limit": min(limit, MAX_PER_PAGE) or 25}
    sub, user = _SUB_PATH.fullmatch(path), _USER_PATH.fullmatch(path)
    search_root = path.rstrip("/") in ("", "/search")
    if not (sub or user or search_root):
        raise RedditError(f"Can't read {url}. Pass {_FORMS}.")

    if query:
        if user:
            raise RedditError(f"To search one user's posts, put author:{user.group(1)} in the query and leave url out.")
        params |= {"q": query, "sort": pick(SEARCH_SORTS, "relevance"), "t": span or "all"}
        if sub:
            params["restrict_sr"] = "on"
        kind, where = "search", f"/r/{sub.group(1)}/search" if sub else "/search"
    elif sub:
        named = (sub.group(2) or "").lower()
        order = pick(LISTING_SORTS, named if named in LISTING_SORTS else "hot")
        kind, where = "listing", f"/r/{sub.group(1)}/{order}/"
        params["sort"] = order
    elif user:
        order = pick(USER_SORTS, "new")
        kind, where = "listing", f"/user/{user.group(1)}/{user.group(2) or 'overview'}/"
        params["sort"] = order
    else:
        raise RedditError(f"Nothing to read. Pass {_FORMS}.")

    if span and kind == "listing" and params["sort"] in ("top", "controversial"):
        params["t"] = span
    # Reddit has no time filter for the other listings; "new" is in date order, so it can be cut here.
    cutoff = None
    if span and kind == "listing" and params["sort"] == "new" and SPANS[span]:
        cutoff = time.time() - SPANS[span]
    elif span and kind == "listing" and "t" not in params and SPANS[span]:
        raise RedditError(f"timelimit works with sort new, top or controversial, not {params['sort']}")
    if after:
        params["after"] = after
    return {"kind": kind, "url": f"{OLD}{where}?{urlencode(params)}", "cutoff": cutoff}


def page_problem(final_url: str, status: Optional[int], html: str) -> Optional[str]:
    """Say why a loaded page is not the one asked for, or None."""
    path = urlparse(final_url).path
    if path.startswith("/login"):
        return ("Reddit sent fx to its login page: the browser profile is signed out. "
                "The user has to sign in once with fx(action='navigate', url='https://old.reddit.com/login', visible=true).")
    if path.startswith(("/over18", "/quarantine")):
        return ("Reddit wants a confirmation before showing this page (18+ or quarantined). "
                "Ask the user whether to confirm it in a visible fx session.")
    if status and status >= 400:
        soup = _soup(html)
        content = soup.select_one("#classy-error") or soup.select_one("body > .content") or soup.body
        text = " ".join(content.get_text(" ").split())[:200] if content else ""
        return f"Reddit answered HTTP {status}: {text}"
    return None


# --------------------------------------------------------------
# Parsing
# --------------------------------------------------------------

def _soup(html: str):
    from bs4 import BeautifulSoup
    return BeautifulSoup(html, "lxml")


def _markdown(el) -> str:
    """One Reddit .md block (post body, comment) as Markdown with absolute links."""
    from markdownify import markdownify
    if el is None:
        return ""
    for a in el.select('a[href^="/"]'):
        a["href"] = WWW + a["href"]
    md = markdownify(str(el), heading_style="ATX", bullets="-", escape_asterisks=False,
                     escape_underscores=False, escape_misc=False)
    return re.sub(r"\n{3,}", "\n\n", md).strip()


def _number(text: Any) -> Optional[int]:
    found = re.search(r"-?\d[\d,]*", str(text or ""))
    return int(found.group().replace(",", "")) if found else None


def _utc(ts: Optional[float]) -> Optional[str]:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%Y-%m-%d %H:%M") if ts else None


def _time_of(el) -> Optional[float]:
    tag = el.select_one("time[datetime]") if el else None
    return datetime.fromisoformat(tag["datetime"]).timestamp() if tag else None


def _text_of(el) -> str:
    return " ".join(el.get_text(" ").split()) if el else ""


def _short_link(permalink: str) -> str:
    found = re.match(r"(?:https?://[^/]+)?(/(?:r|u|user)/[^/]+/comments/[a-z0-9]+/)(?:[^/]*/([a-z0-9]+))?", permalink or "", re.I)
    if not found:
        return permalink
    return f"{WWW}{found.group(1)}" + (f"_/{found.group(2)}/" if found.group(2) else "")


def _drop_empty(item: Dict[str, Any]) -> Dict[str, Any]:
    return {k: v for k, v in item.items() if v is not None and v is not False and v != ""}


def _post_item(thing) -> Dict[str, Any]:
    outside = thing.get("data-url") or ""
    stamp = _number(thing.get("data-timestamp"))
    return {
        "_fullname": thing.get("data-fullname"),
        "_ts": stamp / 1000 if stamp else None,
        "title": _text_of(thing.select_one("a.title")),
        "sub": thing.get("data-subreddit"),
        "author": thing.get("data-author") or "[deleted]",
        "date": _utc(stamp / 1000) if stamp else None,
        "score": _number(thing.get("data-score")),
        "comments": _number(thing.get("data-comments-count")),
        "flair": _text_of(thing.select_one(".linkflairlabel")),
        "nsfw": thing.get("data-nsfw") == "true",
        "pinned": "stickied" in thing.get("class", []),
        "url": _short_link(thing.get("data-permalink")),
        "link": outside if outside.startswith("http") else None,
    }


def _comment_fields(comment) -> Dict[str, Any]:
    """Fields of one comment, read from its own entry and never from its replies."""
    entry = comment.find("div", class_="entry", recursive=False)
    tagline = entry.select_one(".tagline")
    score = tagline.select_one(".score.unvoted")
    ident = re.search(r"/([a-z0-9]+)/?$", comment.get("data-permalink") or "", re.I)
    author = tagline.select_one("a.author")
    ts = _time_of(tagline)
    return {
        "_fullname": comment.get("data-fullname") or (f"t1_{ident.group(1)}" if ident else None),
        "_ts": ts,
        "author": author.get_text() if author else "[deleted]",
        "op": bool(author and "submitter" in author.get("class", [])),
        "score": _number(score.get("title") or score.get_text()) if score else None,
        "date": _utc(ts),
        "text": _markdown(entry.select_one(".usertext-body .md")),
    }


def parse_listing(html: str) -> Dict[str, Any]:
    """Subreddit and user pages. A user page mixes posts and comments."""
    soup = _soup(html)
    items = []
    for thing in soup.select("#siteTable > .thing"):
        if thing.get("data-promoted") == "true" or "promoted" in thing.get("class", []):
            continue
        if thing.get("data-type") == "comment":
            fields = _comment_fields(thing)
            fields.pop("op")
            items.append({**fields, "sub": thing.get("data-subreddit"),
                          "on_post": _text_of(thing.select_one(".parent a.title")),
                          "url": _short_link(thing.get("data-permalink"))})
        elif thing.get("data-type") == "link":
            items.append(_post_item(thing))
    return {"items": items, "next_after": _next_after(soup.select(".next-button a"))}


def parse_search(html: str) -> Dict[str, Any]:
    soup = _soup(html)
    items = []
    for hit in soup.select(".search-result-link"):
        title = hit.select_one("a.search-title")
        ts = _time_of(hit.select_one(".search-time"))
        body = " ".join(_markdown(hit.select_one(".search-result-body .md")).split())
        # The same footer class also holds a "search within r/NAME" link.
        outside = next((a["href"] for a in hit.select("a.search-link[href]") if not is_reddit_url(a["href"])), None)
        items.append({
            "_fullname": hit.get("data-fullname"),
            "_ts": ts,
            "title": _text_of(title),
            "sub": _text_of(hit.select_one(".search-subreddit-link")).removeprefix("r/"),
            "author": _text_of(hit.select_one(".search-author a.author")) or "[deleted]",
            "date": _utc(ts),
            "score": _number(_text_of(hit.select_one(".search-score"))),
            "comments": _number(_text_of(hit.select_one(".search-comments"))),
            "url": _short_link(title["href"]) if title else None,
            "link": outside,
            "text": body[:SNIPPET_CHARS] + ("..." if len(body) > SNIPPET_CHARS else ""),
        })
    # The page also has a "next" link for its subreddit results, with an after=t5_ cursor.
    return {"items": items, "next_after": _next_after(soup.select("a[rel~=next]"), "t3_")}


def _next_after(links, prefix: str = "") -> Optional[str]:
    for a in links:
        cursor = parse_qs(urlparse(a.get("href") or "").query).get("after", [""])[0]
        if cursor and cursor.startswith(prefix):
            return cursor
    return None


def parse_post(html: str) -> Dict[str, Any]:
    """A post and its comments in page order, each with its depth."""
    soup = _soup(html)
    # Not "> .thing": a hosted video's post sits two "pinnable" wrappers deeper.
    thing = soup.select_one("#siteTable .thing")
    if thing is None:
        raise RedditError("No post on this page: Reddit's markup may have changed.")
    post = _post_item(thing)
    post["upvoted"] = next(iter(re.findall(r"\d+%", _text_of(soup.select_one(".linkinfo .score")))), None)
    post["body"] = _markdown(thing.select_one(".expando .usertext-body .md"))

    comments: List[Dict[str, Any]] = []
    hidden = {"replies": 0, "threads": 0}

    def walk(table, depth, parent):
        for el in table.find_all("div", class_="thing", recursive=False):
            classes = el.get("class", [])
            if "comment" in classes:
                item = {"depth": depth, **_comment_fields(el)}
                comments.append(item)
                child = el.find("div", class_="child", recursive=False)
                replies = child.find("div", class_="sitetable", recursive=False) if child else None
                if replies:
                    walk(replies, depth + 1, item)
            elif "morechildren" in classes or "morerecursion" in classes:
                more = _number(_text_of(el.select_one(".gray"))) if "morechildren" in classes else None
                hidden["replies"] += more or 0
                hidden["threads"] += more is None
                if parent:
                    parent["more_replies"] = more or "thread continues"

    area = soup.select_one(".commentarea > .sitetable")
    if area:
        walk(area, 0, None)
    return {"post": post, "comments": comments, "hidden": hidden}


# --------------------------------------------------------------
# Replies
# --------------------------------------------------------------

def _public(item: Dict[str, Any]) -> Dict[str, Any]:
    return _drop_empty({k: v for k, v in item.items() if not k.startswith("_")})


def _fit(items: List[Dict[str, Any]], budget: int) -> List[Dict[str, Any]]:
    """As many items as fit; the first one is cut rather than dropped, so paging always moves on."""
    kept, used = [], 0
    for item in items:
        shown = _public(item)
        size = _json_len(shown) + 2
        if used + size > budget:
            if kept:
                break
            text, _ = _fit_text(shown.get("text", ""), 0, max(budget - (size - _json_len(shown.get("text", ""))) - 100, 100))
            shown["text"] = text + " [... cut]"
        kept.append(shown)
        used += size
    return kept


def listing_reply(target: Dict[str, Any], parsed: Dict[str, Any]) -> Dict[str, Any]:
    items, next_after, notes = parsed["items"], parsed["next_after"], []
    if target.get("cutoff"):
        fresh = [i for i in items if i.get("pinned") or (i["_ts"] or 0) >= target["cutoff"]]
        if len(fresh) < len(items):
            items, next_after = fresh, None
    reply = {"success": True, "url": target["url"]}
    kept = _fit(items, RESPONSE_BUDGET_CHARS - _json_len(reply) - PAGING_FIELDS_CHARS - _ENVELOPE_CHARS)
    if len(kept) < len(items):
        next_after = items[len(kept) - 1]["_fullname"]
    reply["count"] = len(kept)
    if next_after:
        reply["next_after"] = next_after
        notes.append("More: same call with after=next_after.")
    elif target.get("cutoff"):
        notes.append("That is everything inside the timelimit.")
    elif not items:
        notes.append("Nothing found.")
    if notes:
        reply["note"] = " ".join(notes)
    reply["results"] = kept
    return reply


def post_reply(target: Dict[str, Any], parsed: Dict[str, Any]) -> Dict[str, Any]:
    comments, hidden = parsed["comments"], parsed["hidden"]
    post = _public(parsed["post"])
    reply: Dict[str, Any] = {"success": True, "url": post["url"]}
    start = 0
    if target["after"]:
        start = next((i + 1 for i, c in enumerate(comments) if c["_fullname"] == target["after"]), 0)
        if not start:
            raise RedditError(f"Comment {target['after']} is no longer on the page. Read the post again without after.")
    else:
        body = post.pop("body", "")
        text, end = _fit_text(body, 0, BODY_JSON_CHARS)
        if text:
            post["body"] = text
        if end < len(body):
            post["body_cut"] = f"{end:,} of {len(body):,} chars shown; harvest=true saves all of it"
        reply["post"] = post

    todo = comments[start:]
    if target["limit"]:
        todo = todo[:target["limit"]]
    todo = [{"id": (c["_fullname"] or "").removeprefix("t1_"), **c} for c in todo]
    kept = _fit(todo, RESPONSE_BUDGET_CHARS - _json_len(reply) - PAGING_FIELDS_CHARS - _ENVELOPE_CHARS)
    end = start + len(kept)
    reply["comments_shown"] = f"{start + 1}-{end} of {len(comments)} loaded" if kept else f"0 of {len(comments)} loaded"
    notes = []
    if end < len(comments) and kept:
        reply["next_after"] = comments[end - 1]["_fullname"]
        notes.append("More: same call with after=next_after.")
    if hidden["replies"] or hidden["threads"]:
        notes.append(f"Reddit left out {hidden['replies']} replies and cut {hidden['threads']} deep threads (more_replies): "
                     f"read one with url={post['url']}_/<comment id>/")
    if notes:
        reply["note"] = " ".join(notes)
    reply["comments"] = kept
    return reply


def post_markdown(parsed: Dict[str, Any]) -> str:
    """The whole loaded page as Markdown, for harvest."""
    post, hidden = parsed["post"], parsed["hidden"]
    facts = [f"r/{post['sub']}", f"by {post['author']}", f"{post['date']} UTC", f"{post['score']} points", f"{post['comments']} comments"]
    parts = [f"# {post['title']}", " | ".join(facts)]
    if post["link"]:
        parts.append(f"Link: <{post['link']}>")
    if post["body"]:
        parts.append(post["body"])
    parts.append("## Comments")
    line_of: List[str] = []  # author at each depth above the current comment
    for c in parsed["comments"]:
        del line_of[c["depth"]:]
        reply_to = f", reply to {line_of[-1]}" if line_of else ""
        points = f"{c['score']} points, " if c["score"] is not None else ""
        parts.append(f"**{c['author']}** ({points}{c['date']}{reply_to}):\n\n{c['text']}")
        line_of.append(c["author"])
    if hidden["replies"] or hidden["threads"]:
        parts.append(f"(Not loaded: {hidden['replies']} replies and {hidden['threads']} deep threads.)")
    return "\n\n".join(parts) + "\n"
