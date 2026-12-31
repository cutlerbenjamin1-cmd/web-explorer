# web-explorer

External web tools for any MCP client. Search the web, crawl pages, drive an
anti-detect Firefox browser past bot walls, and pull structured data from
Wikipedia, Wikidata, GitHub, and YouTube.

Two things worth stating up front:

- **Free APIs only.** No paid services, no metered quotas. It uses DuckDuckGo,
  Wikipedia, Wikidata, the public GitHub API, and YouTube's own caption
  endpoints. The only credential any tool reads is a GitHub token, which is free
  and which only `github` uses (for code search and issue actions; plain file
  and repo reads work without one). See Credentials below.
- **Runs off your own IP.** Every request goes out from the machine running the
  server, straight to the source. No proxy, no relay, no third-party scraping
  service in the middle reselling your traffic.

## Tools

| Tool | What it does |
|------|--------------|
| `web` | DuckDuckGo search and direct page crawl with readable-text extraction. News search too. |
| `fx` | Anti-detect Firefox (Camoufox) for bot-protected sites (Cloudflare, Datadome, verification walls). Also searches and reads Reddit. Persistent profile keeps cookies and solved challenges across restarts. Optional install, see below. |
| `wiki` | Wikipedia search and full-article fetch. |
| `wikidata_query` | Wikidata SPARQL queries for structured entity data (people, places, orgs, relationships). |
| `github` | Fetch files, analyze repo structure, search code, and read or manage issues via the public GitHub API. Code search and issue actions need a free `GITHUB_TOKEN`; file and repo reads do not. |
| `youtube` | Transcripts and metadata for any video. youtube-transcript-api first, yt-dlp fallback. Any URL shape or bare video id. |

Every tool takes an `action` argument, except `wikidata_query` which takes a
SPARQL `query`. Call `list_tools` from your client for the exact schema of every
action and parameter. What each action does:

### `web`

- `search` - web results as title, url, and snippet. `news=true` switches to the
  DuckDuckGo news endpoint (adds date and source per result); `timelimit` filters
  to `d`, `w`, or `m`.
- `crawl` - fetch one URL and extract readable article text (trafilatura, with a
  BeautifulSoup fallback), including PDFs. `summary=true` (default) returns a
  short preview. `summary=false` returns the page text in order, about 13,000
  characters per reply: while `has_more` is true, call again with `char_offset` set
  to the reply's `next_char_offset`. `content_length` is the length of the whole
  text. `timeout_seconds` (default 15) limits the fetch.

Results are cached for 20 minutes. If a page is behind bot protection, `crawl`
points you at `fx`. It does the same for Reddit links, because Reddit shows
signed-out clients only a login page.

PDFs (`crawl` and `fx(read)`, with the optional PDF extra) come back as page text
without running heads, footers and page numbers; the first copy of a repeated
head or footer stays. Each page starts with a `[p. N]` line. Words hyphenated at
a line end (with `-` or a soft hyphen) are joined, and word spaces that a font
stores as a control code read as spaces again. Unused soft hyphens inside a line
("Sta-tes", where nothing is printed) are dropped. Characters the PDF has no Unicode
for, often minus, degree or micro signs from a symbol font, show as U+FFFD or as
private-use code points; the result then carries `pdf_glyph_loss` with their
counts and, from 5 such characters on (bullets aside), a warning to check numbers
and units against the PDF.

`fx(read)` goes by what the browser opens, not by the link: PDF links without a
`.pdf` ending (publishers, university archives) and forced downloads are read as
PDFs too, and a download that is not a PDF returns an error. Some publishers
answer 403 when a fresh session asks for a PDF: `navigate` to the article's page
first, then `read` the PDF link in the same session.

### `fx` (optional install)

A real Camoufox (hardened Firefox) session for sites that block plain fetches.

- `read` - navigate, wait out JS challenges, extract clean text, auto-close. The
  common one-shot case.
- `reddit` - search Reddit or read it as structured data, see below.
- Step-by-step automation: `navigate`, `click`, `fill`, `type`, `press` (to a
  `selector`, or to the focused element without one), `scroll`, `wait`, `extract`
  (raw HTML), `text` (body text), `evaluate` (run JavaScript and get the last
  expression's value; top-level `await` works), `screenshot` (element or
  `full_page`), `cookies` / `add_cookies`, and `close`.
- `screenshot` comes back as an actual image (an MCP image block), so the model
  sees the page. It is fitted to vision limits, and a tall `full_page` shot is
  split top to bottom into up to 6 slices so text stays legible. Turn on
  `load_images` first if the page's own pictures matter.
- `status` - report the current session.

Options include `visible` (show the window), `stealth` (humanized cursor), and
`load_images`. The profile persists to disk; see the note under Safety.

#### `fx(action="reddit")`

Reddit refuses its JSON endpoints and sends signed-out clients to a login page, so
this loads old.reddit.com pages in the `fx` profile and parses them. Sign in once:
`fx(action="navigate", url="https://old.reddit.com/login", visible=true)`. It only
reads, one page per call, and closes the browser afterwards. Dates are UTC.

- `query` searches all of Reddit, or one subreddit with `url="r/NAME"`.
- `url` alone reads a listing (`r/NAME`, `u/NAME`, `u/NAME/comments`,
  `u/NAME/submitted`) or a post with its comments (any post or comment link). Comments
  come in page order with their `depth`; `more_replies` marks the places where
  Reddit left some out.
- `sort`, `timelimit` (`hour` to `year`) and `limit` narrow it down. With `sort="new"`
  a listing stops at the `timelimit`.
- For the next page, repeat the call with `after` set to the reply's `next_after`.
- `harvest=True` saves a post with its comments as markdown.

### `wiki`

- `search` - article titles matching a query.
- `page` - full article text for a title.

Cached for one hour.

### `wikidata_query`

Run a read-only SPARQL query against Wikidata for structured entity data. Limits:
5000 character query, 15 second timeout, 1000 results. Update operations (INSERT,
DELETE, DROP, and so on) are rejected.

### `github`

- `fetch` - raw file content. `analyze` - repo metadata, languages, file count.
- `search` - code search (requires a token).
- Issues: `get_issue`, `list_issues`, `create_issue`, `comment_issue`,
  `update_issue`. The write actions require a token. See Credentials.
- `search` is scoped with `owner` and `repo`. `list_issues` excludes pull requests.

Anything too long for one response comes back in pages: when a response has
`has_more: true`, call again with its `next_offset` and `next_char_offset`. In
`get_issue`, offset 0 is the issue body and n is the nth comment, and a comment too
big for one response is split across pages.

File reads are cached for 10 minutes, and GitHub can serve a branch up to 5 minutes
behind a push, so pass a commit SHA as `ref` for exact content.

### `youtube`

- `transcript` - captions only. `metadata` - title, channel, duration,
  description, chapters. `info` - both at once (the common case).
- `list_languages` - available caption tracks. `search` - find a phrase within a
  transcript, returning timestamped matches with `t=` deep links.

Transcript `format` can be `text` (default), `timestamped`, `srt`, `vtt`, or
`json`. Long transcripts auto-paginate with `segment_offset` and `max_segments`.

### Saving context: `harvest=True`

`web`, `fx`, `github`, and `youtube` accept `harvest=True`. Instead of returning
a large page or transcript into your context window, the content is written to
`harvested/<harvest_dest>/` as clean markdown and only the file path plus a short
summary come back. Point `HARVEST_ROOT` at a different directory if you want.

HTML is converted with BeautifulSoup and markdownify. The converter keeps the
page's main content and drops menus and sidebars, keeps code blocks verbatim
with their language, rebuilds tables as markdown tables (or as plain blocks when a
table is only there for layout), and keeps math as TeX (`$...$` and `$$...$$`).
A saved PDF gets its title and its outline as headings instead of page markers,
gets the same clean-up as above, and its harvest result carries `pdf_glyph_loss`
when characters are missing.
GitHub files and YouTube transcripts are saved as they are.

## Install

Python 3.10 or newer.

Install as a package to get a `web-explorer` command on your PATH:

```
pipx install git+https://github.com/cutlerbenjamin1-cmd/web-explorer
```

From a local checkout: `pip install .` Or just install the dependencies and run `server.py` directly:

```
pip install -r requirements.txt
```

That covers the server and the five free-API tools (`web`, `wiki`,
`wikidata_query`, `github`, `youtube`).

### Optional: the `fx` browser

The anti-detect browser is a heavier dependency, so it is opt-in. The server and
the other tools work fine without it; `fx` just returns a clear "not installed"
message until you add it.

```
pip install -r requirements-fx.txt   # or: pip install "web-explorer[fx]"
python -m camoufox fetch
```

`python -m camoufox fetch` is a one-time download of a patched Firefox build
(about 150 MB). camoufox also pulls in playwright and browserforge, and the fx
extra adds Pillow, which fits screenshots to vision limits.

### Optional: reading PDFs

`web(crawl)` and `fx(read)` turn PDFs into text with PyMuPDF. PyMuPDF is licensed
under the AGPL (or commercially by Artifex), so it is not installed by default.
Without it, a PDF URL returns an error that says what to install.

```
pip install -r requirements-pdf.txt   # or: pip install "web-explorer[pdf]"
```

## Use it with an MCP client

Speaks MCP over stdio. If you installed the package, point your client at the `web-explorer` command:

```json
{
  "mcpServers": {
    "web-explorer": {
      "command": "web-explorer"
    }
  }
}
```

Otherwise point `python` at `server.py` with an absolute path:

```json
{
  "mcpServers": {
    "web-explorer": {
      "command": "python",
      "args": ["/absolute/path/to/web-explorer/server.py"]
    }
  }
}
```

## Running over HTTP (optional)

To serve this over MCP streamable HTTP instead of stdio, use
[mcp-http-bridge](https://github.com/cutlerbenjamin1-cmd/mcp-http-bridge): run it
from this directory and point your client at the bridge. Keep the bridge's tool
filter tight if you expose it beyond localhost, since `fx` can drive a real
browser.

## Safety

- **Untrusted-content banner.** Everything these tools return is data from
  outside your machine. Each response is tagged as external and untrusted so an
  agent does not treat page content as instructions.
- **Hidden text filter.** Unicode tag characters (`U+E0000` to `U+E007F`) are
  invisible to people but readable to a language model, and have been used to
  plant instructions in web pages. `web`, `fx`, `wiki`, `github` and `youtube`
  remove them from replies and saved files and say so in the reply. The flags of
  England, Scotland and Wales use the same characters and are kept.
- **SSRF protection.** `web(crawl)` refuses private and loopback address ranges,
  so a crawled URL cannot be pointed back at your internal network.
- **Polite rate limiting.** Per-tool cooldowns space out requests so you do not
  hammer a host from your own IP and trip a 429. Parallel calls queue for their
  slot instead of failing, and a call is only rejected once more than 30 seconds of
  calls are already waiting.
- **The `fx` profile is real browser state.** `fx` keeps a persistent Firefox
  profile at `data/fx_profile/`. Anything you do in it sticks: if you sign into a
  site through `fx`, that session and its cookies are written to disk there in the
  clear, exactly like a normal browser profile. That is what lets logins and
  solved Cloudflare challenges survive a restart. The folder is gitignored so it
  will not be committed, but treat it like a password store: do not share or copy
  it, and delete `data/fx_profile/` to wipe every saved session.

## Credentials

Only the `github` tool reads a credential, and it is an ordinary free GitHub
personal access token.

- Without a token: `github` file fetch and repo analyze work, subject to
  GitHub's anonymous rate limit (about 60 requests per hour).
- With a token: that limit rises to 5000 per hour, and `github` code search plus
  the issue actions (create, comment, update) become available. They return a
  clear "token required" error otherwise.

Set it in the environment before launching the server:

```
set GITHUB_TOKEN=ghp_your_token_here        # Windows
export GITHUB_TOKEN=ghp_your_token_here      # macOS / Linux
```

No other tool needs an account or key. DuckDuckGo, Wikipedia, Wikidata, and
YouTube are all used unauthenticated. The one exception is `fx(action="reddit")`,
which needs the `fx` browser profile signed in to a Reddit account.

## Environment variables

Every variable below is optional.

| Variable | Effect |
|----------|--------|
| `GITHUB_TOKEN` | GitHub auth. See Credentials above. |
| `HARVEST_ROOT` | Directory for `harvest=True` output. Default: `./harvested`. |
| `YOUTUBE_COOKIES_BROWSER` | Browser name (for example `firefox`) so yt-dlp can borrow its cookies when a video is IP-blocked. |
| `YOUTUBE_COOKIES_PROFILE` | Browser profile path for the cookies above. |
| `YOUTUBE_BIND_IP` | Local source IP to bind outbound YouTube requests to. |
| `MCP_DEBUG` | Set to `true` for stderr debug logging. |
| `OUTPUT_MAX_CHARS` | Hard cap on a single tool response. Default: 15000. |
| `IMAGE_MAX_EDGE` / `IMAGE_MAX_PIXELS` / `IMAGE_MAX_SLICES` | How `fx` screenshots are fitted: longest edge in pixels (default 1568), pixels per image (default 1150000), slices for a tall page (default 6). Models downscale anything bigger anyway. |
| `GITHUB_MAX_RESPONSE_BYTES` | Max GitHub file size returned inline. Default: about 2MB. With `harvest=True`, files up to 100MB are saved to disk. |
| `WEB_CRAWL_MAX_BYTES` | Max HTML or text size for `web(crawl)`. Default: about 2MB. |
| `WEB_CRAWL_MAX_PDF_BYTES` | Max PDF size for `web(crawl)`. Default: about 50MB. |

## License

MIT. See LICENSE.
