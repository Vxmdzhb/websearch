//! The no-JS search server — HTML UI + JSON API over the [`Index`].
//!
//! A port of the read side of the Python `websearch.server`, following
//! onioncrawler's serving pattern: **pure** renderers + a pure [`SearchServer::route`]
//! over an `Arc<Mutex<Index>>` (so routing is unit-tested without a socket), and
//! the async accept loop behind the `net` feature. Every field rendered into HTML
//! is escaped; snippets arrive already-escaped from [`crate::ranking::make_snippet`]
//! (only `<mark>` markup survives), so the results page is XSS-safe.
//!
//! The renderers take everything they render as arguments — including the wall
//! clock: the search `now` and its measured `elapsed` are read in the route layer
//! and handed down, so a renderer's output depends only on its inputs.
//! [`SearchServer::with_frontier`] adds an OPTIONAL second handle, read for the
//! `/about` Frontier table alone.
//!
//! The query language the search box accepts lives in [`crate::query`]
//! (phrases, `+`/`-` terms, `site:`/`-site:`/`filetype:`/`before:`/`after:` …);
//! whatever it parsed out of the box is echoed back on the results page as the
//! "Filters:" line, so a mistyped operator looks like a filter and not like a
//! query that found nothing.
//!
//! Routes: `/` + `/search` (HTML results, `?type=news|files` verticals,
//! `&format=atom` for the same results as a subscribable Atom 1.0 feed —
//! [`crate::atom`]),
//! `/images` + `/videos` (the media verticals, `?q=`), `/api/search` (JSON, the
//! endpoint the PHP bridge calls; `?limit=`/`?page_size=`/`?sort=` supported),
//! `/api/images` (the image vertical as JSON, `?q=&page=&limit=`),
//! `/api/crawl` (what the last crawl run did, how many seeds wait, and a run
//! asked for), `POST /api/crawl-now` (ask for a run: `<db>.crawl-now`, which a
//! systemd path unit can watch),
//! `/suggest` (OpenSearch Suggestions JSON typeahead, `?q=`), `/about` +
//! `/stats`, `/opensearch.xml`, `/metrics`, `/healthz`, `/style.css`,
//! `/favicon.ico`.
//!
//! # Not ported from the Python `websearch.server`
//!
//! Three pieces of the reference server have NO equivalent here. They are gaps,
//! not decisions the code makes elsewhere — anything deployed on an untrusted
//! network must supply them at the reverse proxy:
//!
//! - **Per-client rate limiting.** Python has a token-bucket `RateLimiter`
//!   (`server.py:72`) wired through `make_server(rate=…, burst=…)` and the
//!   `--rate`/`--burst` CLI flags, answering `429` when a client outruns it.
//!   This server applies no rate limit of any kind, so every route is served as
//!   fast as it is asked for.
//! - **HTTP Basic authentication.** Python's `_authorized` (`server.py:610`)
//!   gates every route except `_OPEN_PATHS` (`server.py:47`) behind
//!   `make_server(auth=(user, pw))` / `--auth user:pass`, answering `401` with a
//!   `WWW-Authenticate` challenge. Here every route is public and unauthenticated;
//!   there is no `auth` parameter to pass.
//! - **`/similar`** — the `more_like_this` "related pages" route, deferred.
//!
//! [`SearchServer::route`] therefore never returns `401` or `429`.
//!
//! # What the accept loop DOES bound
//!
//! Two resource limits are enforced here rather than at the proxy, because
//! without them a single client kills the process rather than merely outrunning
//! it (see [`ServeLimits`]): a **concurrent-connection cap**, whose permit is
//! taken *before* `accept()` so excess connections stay in the kernel backlog
//! instead of becoming spawned tasks holding file descriptors, and a **total
//! per-request deadline** covering the head read, the route and the write, so a
//! half-open request (`GET / HTTP/1.1\r\n` and then silence) cannot park a task
//! and its socket forever.

use crate::frontier::Frontier;
use crate::index::{ImageResult, Index, Stats, VideoResult};
use crate::ranking::{search, Query, SearchOpts, SearchResult};
use crawlcore::urlparse::{parse_qsl, urlencode, urlsplit};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

const PAGE_SIZE: usize = 10;
const API_MAX_LIMIT: usize = 200;
/// Max image/video results per vertical page (Python `IMAGE_LIMIT`).
const IMAGE_LIMIT: usize = 30;
/// Hard cap on the `/suggest` `q` at the edge — the echoed query and parse cost
/// bound, applied before [`crate::suggest::suggest`]'s own internal `q[:64]`
/// (Python `SUGGEST_MAX_QUERY`).
const SUGGEST_MAX_QUERY: usize = 128;

/// The most URLs one `POST /api/seed` takes.
const SEED_BATCH_MAX: usize = 100;

/// Seed addresses `/api/seeds` lists at most.
const SEEDS_LIST_MAX: usize = 10_000;

/// The `page` (1..=10 000) and `limit` (1..=200, default 50) of a listing.
fn paging(params: &[(String, String)]) -> (usize, usize) {
    let get = |k: &str| {
        param(params, k)
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
    };
    (
        get("page").unwrap_or(1).min(10_000),
        get("limit").unwrap_or(50).min(200),
    )
}

/// HTML-escape (`&`,`<`,`>`,`"`,`'`) — Python `html.escape(quote=True)`.
#[must_use]
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

/// Escape a string for embedding in a JSON string literal (no surrounding quotes).
#[must_use]
pub fn json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn jq(s: &str) -> String {
    format!("\"{}\"", json_str(s))
}

fn json_str_array(v: &[String]) -> String {
    let items: Vec<String> = v.iter().map(|s| jq(s)).collect();
    format!("[{}]", items.join(","))
}

/// A quoted JSON string literal byte-identical to Python
/// `json.dumps(s, ensure_ascii=False)`: short escapes for `"`, `\`, and
/// `\b`/`\f`/`\n`/`\r`/`\t`, `\uXXXX` (lowercase) for the other C0 control
/// characters, and every other code point — non-ASCII, and `<`/`>`/`&` — emitted
/// raw. Distinct from [`json_str`], which lacks the `\b`/`\f` short forms.
fn json_dq(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// The OpenSearch Suggestions JSON body `[query, [completions…]]`, byte-identical
/// to Python `json.dumps([q, terms], ensure_ascii=False)` — note the SPACED
/// separators (`", "`), unlike the compact [`json_str_array`] used by the search
/// API.
fn suggestions_json(q: &str, terms: &[String]) -> String {
    let items: Vec<String> = terms.iter().map(|t| json_dq(t)).collect();
    format!("[{}, [{}]]", json_dq(q), items.join(", "))
}

fn json_opt_str(v: &Option<String>) -> String {
    v.as_ref().map_or_else(|| "null".to_string(), |s| jq(s))
}

fn json_opt_num(v: Option<f64>) -> String {
    v.map_or_else(|| "null".to_string(), fmt_num)
}

/// Format an f64 without a trailing `.0` for integers (compact JSON numbers).
fn fmt_num(n: f64) -> String {
    if n.fract() == 0.0 && n.abs() < 1e15 {
        format!("{}", n as i64)
    } else {
        format!("{n}")
    }
}

/// An HTTP reply.
#[derive(Clone, Debug, PartialEq)]
pub struct Resp {
    /// Status code.
    pub status: u16,
    /// `Content-Type` header value.
    pub ctype: &'static str,
    /// Response body.
    pub body: String,
}

impl Resp {
    fn html(status: u16, body: String) -> Self {
        Resp {
            status,
            ctype: "text/html; charset=utf-8",
            body,
        }
    }
    fn json(status: u16, body: String) -> Self {
        Resp {
            status,
            ctype: "application/json; charset=utf-8",
            body,
        }
    }
    fn text(status: u16, body: &str) -> Self {
        Resp {
            status,
            ctype: "text/plain; charset=utf-8",
            body: body.to_string(),
        }
    }
    fn css(body: &'static str) -> Self {
        Resp {
            status: 200,
            ctype: "text/css; charset=utf-8",
            body: body.to_string(),
        }
    }
    fn xml(body: String) -> Self {
        Resp {
            status: 200,
            ctype: "application/opensearchdescription+xml; charset=utf-8",
            body,
        }
    }
    /// An Atom 1.0 feed. The media type is the registered one; a reader that
    /// gets `text/xml` here may refuse to treat the response as a feed.
    fn atom(body: String) -> Self {
        Resp {
            status: 200,
            ctype: "application/atom+xml; charset=utf-8",
            body,
        }
    }
    fn suggestions(status: u16, body: String) -> Self {
        Resp {
            status,
            ctype: "application/x-suggestions+json; charset=utf-8",
            body,
        }
    }
}

/// The stylesheet served at `/style.css`.
///
/// Byte-identical to the Python `websearch.server.STYLE`, kept as a raw
/// string (newlines and all) rather than reformatted, so it's trivial to diff
/// against the original.
const STYLE: &str = r#"
:root { color-scheme: light dark; }
* { box-sizing: border-box; }
body { font: 16px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
       Helvetica, Arial, sans-serif; margin: 0; background: #fafafa;
       color: #1a1a1a; }
a { color: #1a56db; text-decoration: none; }
a:hover { text-decoration: underline; }
header { background: #fff; border-bottom: 1px solid #e5e5e5; padding: 18px 20px; }
.wrap { max-width: 760px; margin: 0 auto; }
.brand { font-weight: 700; font-size: 20px; letter-spacing: -.3px; color:#111; }
.brand span { color: #1a56db; }
form.search { display: flex; gap: 8px; margin-top: 12px; }
form.search input[type=text] { flex: 1; padding: 11px 14px; font-size: 16px;
       border: 1px solid #cbcbcb; border-radius: 8px; background:#fff; }
form.search button { padding: 11px 18px; font-size: 15px; border: 0;
       border-radius: 8px; background: #1a56db; color: #fff; cursor: pointer; }
main { padding: 20px; }
.meta { color: #666; font-size: 13px; margin: 4px 0 18px; }
.result { margin: 0 0 22px; }
.result .url { color: #0a7d33; font-size: 13px; word-break: break-all; }
.result h2 { font-size: 18px; margin: 2px 0 3px; font-weight: 600; }
.result .snippet { color: #333; font-size: 14px; }
.result .sub { color: #777; font-size: 12px; margin-top: 3px; }
mark { background: #fff2ac; color: inherit; padding: 0 1px; border-radius: 2px; }
.pager { margin: 26px 0; display: flex; gap: 14px; align-items: center; }
.pager a { padding: 7px 14px; border: 1px solid #cbcbcb; border-radius: 8px;
       background:#fff; }
.empty { color:#555; }
table.stats { border-collapse: collapse; }
table.stats td, table.stats th { text-align: left; padding: 4px 18px 4px 0; }
footer { color:#999; font-size:12px; padding: 24px 20px; }
code { background:#eee; padding:1px 5px; border-radius:4px; }
.tabs { display:flex; gap:6px; margin: 2px 0 16px; }
.tabs a.tab { padding:6px 14px; border:1px solid #cbcbcb; border-radius:8px;
       background:#fff; color:#333; font-size:14px; }
.tabs a.tab.active { background:#1a56db; border-color:#1a56db; color:#fff; }
.imggrid { display:flex; flex-wrap:wrap; gap:14px; }
figure.imgcard { margin:0; width:180px; }
figure.imgcard img.thumb { width:180px; height:135px; object-fit:cover;
       background:#eee; border:1px solid #e5e5e5; border-radius:8px; }
figure.imgcard .thumb.noimg { width:180px; height:135px; display:flex;
       align-items:center; justify-content:center; background:#eee;
       border:1px solid #e5e5e5; border-radius:8px; color:#888;
       font-size:13px; text-transform:uppercase; letter-spacing:.05em; }
figure.imgcard figcaption { font-size:12px; color:#444; margin-top:4px;
       overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
figure.imgcard .imghost { display:block; color:#0a7d33; }
@media (prefers-color-scheme: dark) {
  body { background:#161616; color:#e8e8e8; }
  header, form.search input[type=text] { background:#1f1f1f; border-color:#333; }
  .brand { color:#f2f2f2; } a { color:#7aa2f7; }
  .result .url { color:#5fbf7f; } .result .snippet { color:#cfcfcf; }
  mark { background:#5b5220; color:#fff; }
  .pager a { background:#1f1f1f; border-color:#333; }
  .tabs a.tab { background:#1f1f1f; border-color:#333; color:#cfcfcf; }
  .tabs a.tab.active { background:#1a56db; border-color:#1a56db; color:#fff; }
  figure.imgcard figcaption { color:#cfcfcf; }
  figure.imgcard .imghost { color:#5fbf7f; }
}
"#;

/// The page shell.
///
/// `site_name` is config-derived and appears in the `rel=search` link's `title`,
/// which is the name a browser offers when adding this engine to its address
/// bar; `extra_head` carries the per-page `rel=alternate` feed link so a reader
/// can discover the Atom version of a results page without any JavaScript.
fn wrap_page(site_name: &str, title: &str, extra_head: &str, body: &str) -> String {
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8>\
<meta name=viewport content='width=device-width, initial-scale=1'>\
<title>{}</title><link rel=stylesheet href=/style.css>\
<link rel=search type='application/opensearchdescription+xml' title='{}' href=/opensearch.xml>\
{}</head>\
<body>{}</body></html>",
        esc(title),
        esc(site_name),
        extra_head,
        body
    )
}

/// The `<link rel=alternate>` that advertises a results page's Atom feed.
fn feed_link(q: &str, active: &str) -> String {
    format!(
        "<link rel=alternate type='application/atom+xml' title='astrx search feed' href='/search?{}'>",
        esc(&feed_href(q, active))
    )
}

/// The query string of the Atom feed for a results page (same `q` and vertical,
/// plus `format=atom`), percent-encoded.
fn feed_href(q: &str, active: &str) -> String {
    let mut pg = pager_params(q, active);
    pg.push(("format".to_string(), "atom".to_string()));
    urlencode(&pg)
}

fn header(q: &str) -> String {
    format!(
        "<header><div class=wrap>\
<a class=brand href='/'>astrx<span>search</span></a>\
<form class=search method=get action='/search'>\
<input type=text name=q value='{}' placeholder='Search the crawl…' autofocus autocomplete=off>\
<button type=submit>Search</button></form></div></header>",
        esc(q)
    )
}

/// The OpenSearch description served at `/opensearch.xml` and linked from
/// every page's `<head>`, so a browser can add this engine (and, through the
/// suggestions URL, complete queries in the address bar).
///
/// Both values come from config (the site name and the node's base URL), and
/// both go through the XML escaper, not the HTML one: browsers show
/// `ShortName`, and a `&` in it would make the document unparseable.
/// `{searchTerms}` is OpenSearch's own placeholder and must stay as is.
fn opensearch_xml(base: &str, site_name: &str) -> String {
    let b = crate::atom::xml_text(base.trim_end_matches('/'));
    let name = crate::atom::xml_text(site_name);
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<OpenSearchDescription xmlns=\"http://a9.com/-/spec/opensearch/1.1/\">\n\
  <ShortName>{name}</ShortName>\n\
  <Description>Zero-dependency clearnet search engine (crawler + inverted index + BM25).</Description>\n\
  <InputEncoding>UTF-8</InputEncoding>\n\
  <Url type=\"text/html\" method=\"get\" template=\"{b}/search?q={{searchTerms}}\"/>\n\
  <Url type=\"application/json\" method=\"get\" template=\"{b}/api/search?q={{searchTerms}}\"/>\n\
  <Url type=\"application/x-suggestions+json\" method=\"get\" template=\"{b}/suggest?q={{searchTerms}}\"/>\n\
  <Url type=\"application/atom+xml\" method=\"get\" template=\"{b}/search?q={{searchTerms}}&amp;format=atom\"/>\n\
</OpenSearchDescription>\n"
    )
}

fn fmt_date(ts: f64) -> String {
    if ts <= 0.0 {
        return String::new();
    }
    let days = (ts as i64).div_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Inverse of `days_from_civil` — a day count since the epoch to `(y, m, d)`.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// The "Filters:" line under the tabs — what the query language actually did
/// with what was typed. Without it a mistyped operator looks like a query that
/// found nothing, rather than a filter that excluded everything.
fn active_filters(q: &Query) -> String {
    let mut bits: Vec<String> = Vec::new();
    if let Some(s) = &q.site {
        bits.push(format!("site:{s}"));
    }
    for s in &q.not_site {
        bits.push(format!("-site:{s}"));
    }
    if let Some(l) = &q.lang {
        bits.push(format!("lang:{l}"));
    }
    if let Some(f) = &q.filetype {
        bits.push(format!("filetype:{f}"));
    }
    if !q.intitle.is_empty() {
        bits.push(format!("intitle:{}", q.intitle.join(" ")));
    }
    if let Some(a) = q.after {
        bits.push(format!("after:{}", fmt_date(a)));
    }
    if let Some(b) = q.before {
        bits.push(format!("before:{}", fmt_date(b)));
    }
    for p in &q.phrases {
        bits.push(format!("\"{}\"", p.join(" ")));
    }
    for e in &q.excluded {
        bits.push(format!("-{e}"));
    }
    if bits.is_empty() {
        String::new()
    } else {
        format!("<div class=meta>Filters: {}</div>", esc(&bits.join(" · ")))
    }
}

/// Whether a stored URL may become an `href`/`src` in a rendered page.
///
/// Escaping is not enough on its own: `javascript:alert(1)` passes through
/// [`esc`] unchanged and renders as `href='javascript:alert(1)'`, which is live
/// script the moment a user clicks the result. The crawler only stores
/// canonicalised http(s) URLs, so nothing reaches this today — but the whole
/// defence otherwise sits upstream of the renderer, and [`crate::federation`]
/// takes result URLs from other shards verbatim. This is the output-side half.
fn renderable_url(url: &str) -> bool {
    crate::canonical::is_http_url(url)
}

/// `text` linked to `url`, or `text` alone when the URL is not http(s): the
/// anchor is dropped, never the content.
fn anchor(url: &str, text: &str, attrs: &str) -> String {
    if renderable_url(url) {
        format!("<a href='{}'{attrs}>{text}</a>", esc(url))
    } else {
        text.to_string()
    }
}

fn result_row(r: &SearchResult) -> String {
    let mut s = String::from("<div class=result>");
    s.push_str(&format!("<div class=url>{}</div>", esc(&r.url)));
    let label = esc(if r.title.is_empty() { &r.url } else { &r.title });
    s.push_str(&format!("<h2>{}</h2>", anchor(&r.url, &label, "")));
    if !r.snippet.is_empty() {
        s.push_str(&format!("<div class=snippet>{}</div>", r.snippet));
    }
    let mut sub = esc(&r.host);
    let d = fmt_date(r.fetched_at);
    if !d.is_empty() {
        sub.push_str(" &middot; ");
        sub.push_str(&d);
    }
    if !r.lang.is_empty() {
        sub.push_str(" &middot; ");
        sub.push_str(&esc(&r.lang));
    }
    s.push_str(&format!("<div class=sub>{sub}</div></div>"));
    s
}

fn vertical_tabs(q: &str, active: &str) -> String {
    let qs = if q.is_empty() {
        String::new()
    } else {
        format!("?{}", urlencode(&[("q".to_string(), q.to_string())]))
    };
    // A plain tab (Web / Images / Videos) links to its own path with `?q=` appended.
    let tab = |href: &str, label: &str, key: &str| {
        let cls = if key == active { "tab active" } else { "tab" };
        format!(
            "<a class='{cls}' href='{}'>{label}</a>",
            esc(&format!("{href}{qs}"))
        )
    };
    // A `/search?type=` vertical (News / Files) puts `type` and `q` in one query.
    let vtab = |label: &str, key: &str| {
        let href = if q.is_empty() {
            format!(
                "/search?{}",
                urlencode(&[("type".to_string(), key.to_string())])
            )
        } else {
            format!(
                "/search?{}",
                urlencode(&[
                    ("type".to_string(), key.to_string()),
                    ("q".to_string(), q.to_string()),
                ])
            )
        };
        let cls = if key == active { "tab active" } else { "tab" };
        format!("<a class='{cls}' href='{}'>{label}</a>", esc(&href))
    };
    format!(
        "<div class=tabs>{}{}{}{}{}</div>",
        tab("/search", "Web", "web"),
        vtab("News", "news"),
        tab("/images", "Images", "images"),
        tab("/videos", "Videos", "videos"),
        vtab("Files", "files"),
    )
}

/// Whole seconds → `H:MM:SS` / `M:SS` (empty string if unknown/negative).
/// Mirrors the Python `_fmt_duration`.
fn fmt_duration(secs: Option<i64>) -> String {
    let s = match secs {
        Some(s) => s,
        None => return String::new(),
    };
    if s < 0 {
        return String::new();
    }
    let h = s / 3600;
    let rem = s % 3600;
    let m = rem / 60;
    let sec = rem % 60;
    if h != 0 {
        format!("{h}:{m:02}:{sec:02}")
    } else {
        format!("{m}:{sec:02}")
    }
}

/// No-JS image results. Each thumbnail is a plain `<img src>` pointing at the
/// ORIGINAL remote URL (the browser loads it — the server never fetches it), and
/// every field is HTML-escaped. Byte-identical to the Python `_render_images`.
fn render_images(q: &str, images: &[ImageResult]) -> String {
    let mut s = String::from("<main><div class=wrap>");
    s.push_str(&vertical_tabs(q, "images"));
    if q.is_empty() {
        s.push_str(
            "<p class=meta>Enter a query to search images harvested from crawled pages \
(no image is fetched by the server).</p>",
        );
    } else if images.is_empty() {
        s.push_str(&format!(
            "<p class=empty>No images matched <strong>{}</strong>.</p>",
            esc(q)
        ));
    } else {
        s.push_str(&format!(
            "<div class=meta>{} image result{}</div>",
            images.len(),
            if images.len() == 1 { "" } else { "s" }
        ));
        s.push_str("<div class=imggrid>");
        for im in images {
            let cap_src = if !im.alt.is_empty() {
                &im.alt
            } else if !im.title.is_empty() {
                &im.title
            } else {
                &im.src
            };
            // A non-http(s) `src` would be a `data:`/`javascript:` URL in an
            // attribute the browser fetches; it becomes the same "no image"
            // placeholder an absent thumbnail gets, so the card and its caption
            // still render.
            let media = if renderable_url(&im.src) {
                format!(
                    "<img class=thumb loading=lazy referrerpolicy=no-referrer src='{src}' alt='{alt}'>",
                    src = esc(&im.src),
                    alt = esc(&im.alt),
                )
            } else {
                "<div class='thumb noimg'>image</div>".to_string()
            };
            s.push_str(&format!(
                "<figure class=imgcard>{link}\
<figcaption>{cap}<span class=imghost>{host}</span></figcaption>\
</figure>",
                link = anchor(&im.page_url, &media, " rel='noreferrer nofollow'"),
                cap = esc(cap_src),
                host = esc(&im.host),
            ));
        }
        s.push_str("</div>");
    }
    s.push_str("<footer><a href='/'>&larr; Back to search</a></footer></div></main>");
    s
}

/// No-JS video results. Each card links to the source PAGE and shows the harvested
/// thumbnail (loaded by the browser from its ORIGINAL URL — the server fetches
/// nothing); every field is HTML-escaped. Byte-identical to Python `_render_videos`.
fn render_videos(q: &str, videos: &[VideoResult]) -> String {
    let mut s = String::from("<main><div class=wrap>");
    s.push_str(&vertical_tabs(q, "videos"));
    if q.is_empty() {
        s.push_str(
            "<p class=meta>Enter a query to search videos harvested from crawled pages \
(no video or thumbnail is fetched by the server).</p>",
        );
    } else if videos.is_empty() {
        s.push_str(&format!(
            "<p class=empty>No videos matched <strong>{}</strong>.</p>",
            esc(q)
        ));
    } else {
        s.push_str(&format!(
            "<div class=meta>{} video result{}</div>",
            videos.len(),
            if videos.len() == 1 { "" } else { "s" }
        ));
        s.push_str("<div class=imggrid>");
        for v in videos {
            let cap_src = if !v.title.is_empty() {
                v.title.as_str()
            } else if !v.watch_url.is_empty() {
                v.watch_url.as_str()
            } else if !v.embed_url.is_empty() {
                v.embed_url.as_str()
            } else if !v.video_url.is_empty() {
                v.video_url.as_str()
            } else {
                "video"
            };
            // A thumbnail that is absent OR not an http(s) URL gets the same
            // placeholder — the browser must never be handed a `data:`/
            // `javascript:` `src` that a shard supplied.
            let media = if renderable_url(&v.thumbnail_url) {
                format!(
                    "<img class=thumb loading=lazy referrerpolicy=no-referrer src='{}' alt=''>",
                    esc(&v.thumbnail_url)
                )
            } else {
                "<div class='thumb noimg'>video</div>".to_string()
            };
            let host = esc(&v.host);
            let mut bits: Vec<String> = Vec::new();
            if !v.source.is_empty() {
                bits.push(esc(&v.source));
            }
            let dur = fmt_duration(v.duration);
            if !dur.is_empty() {
                bits.push(esc(&dur));
            }
            let sub = if host.is_empty() {
                bits.join(" &middot; ")
            } else {
                let mut all: Vec<String> = Vec::with_capacity(bits.len() + 1);
                all.push(host);
                all.extend(bits);
                all.join(" &middot; ")
            };
            s.push_str(&format!(
                "<figure class=imgcard>{link}\
<figcaption>{cap}<span class=imghost>{sub}</span></figcaption>\
</figure>",
                link = anchor(&v.page_url, &media, " rel='noreferrer nofollow'"),
                cap = esc(cap_src),
            ));
        }
        s.push_str("</div>");
    }
    s.push_str("<footer><a href='/'>&larr; Back to search</a></footer></div></main>");
    s
}

fn render_home() -> String {
    "<main><div class=wrap><p class=meta>A from-scratch crawler + inverted index + \
explicit ranking. Enter a query above. Supports <code>\"exact phrase\"</code>, \
<code>+required</code>, <code>-excluded</code> terms and the <code>site:</code>, \
<code>-site:</code>, <code>lang:</code>, <code>filetype:</code>, \
<code>intitle:</code>, <code>before:</code>/<code>after:</code> operators.</p>\
<p class=meta>Every search is also a feed: add <code>&amp;format=atom</code> to a \
results URL to subscribe to it.</p>\
<footer><a href='/about'>About &amp; stats</a></footer></div></main>"
        .to_string()
}

/// The base pager query for the results page: `q`, plus `type` for the `news` /
/// `files` verticals so "Prev"/"Next" stay INSIDE the vertical the user is on.
/// Mirrors the Python `_pg` dict (insertion order `q`, `type`, then `page`).
fn pager_params(q: &str, active: &str) -> Vec<(String, String)> {
    let mut pg = vec![("q".to_string(), q.to_string())];
    if active == "news" || active == "files" {
        pg.push(("type".to_string(), active.to_string()));
    }
    pg
}

/// One pager href: [`pager_params`] with `page` appended, percent-encoded.
/// Like the Python, the encoded query string goes into the attribute unescaped —
/// `urlencode` already percent-encodes every character that could break out of
/// it (`'`, `"`, `<`, `>`, `&` inside values), so this is XSS-safe.
fn pager_href(q: &str, active: &str, page: usize) -> String {
    let mut pg = pager_params(q, active);
    pg.push(("page".to_string(), page.to_string()));
    urlencode(&pg)
}

/// The results page. PURE: `elapsed` (seconds) is measured by the caller and
/// passed in, exactly as `now` is. Byte-identical to the Python `_render_results`.
fn render_results(
    q: &str,
    resp: &crate::ranking::SearchResponse,
    page: usize,
    active: &str,
    elapsed: f64,
) -> String {
    let mut s = String::from("<main><div class=wrap>");
    s.push_str(&vertical_tabs(q, active));
    s.push_str(&active_filters(&resp.query));
    let total = resp.total;
    s.push_str(&format!(
        "<div class=meta>About {total} result{} ({elapsed:.3} seconds)</div>",
        if total == 1 { "" } else { "s" }
    ));
    if resp.results.is_empty() {
        s.push_str(&format!(
            "<p class=empty>No pages matched <strong>{}</strong>. Try fewer or different terms.</p>",
            esc(q)
        ));
    }
    for r in &resp.results {
        s.push_str(&result_row(r));
    }
    let last = std::cmp::max(1, total.div_ceil(PAGE_SIZE));
    if last > 1 {
        s.push_str("<div class=pager>");
        if page > 1 {
            let href = pager_href(q, active, page - 1);
            s.push_str(&format!("<a href='/search?{href}'>&larr; Prev</a>"));
        }
        s.push_str(&format!("<span>Page {page} of {last}</span>"));
        if page < last {
            let href = pager_href(q, active, page + 1);
            s.push_str(&format!("<a href='/search?{href}'>Next &rarr;</a>"));
        }
        s.push_str("</div>");
    }
    let jhref = urlencode(&[("q".to_string(), q.to_string())]);
    s.push_str(&format!(
        "<footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?{jhref}'>JSON API</a></footer></div></main>"
    ));
    s
}

/// The `/about` (= `/stats`) page. PURE: both the index [`Stats`] and the
/// optional frontier `status → count` map are gathered by the caller.
///
/// `frontier` is `None` when the server was built without a [`Frontier`] handle
/// ([`SearchServer::new`]); the Frontier section is then omitted — as it is for
/// an EMPTY map, matching the Python `if st.get("frontier")` (a falsy empty dict
/// prints nothing). Byte-identical to the Python `_render_about`.
fn render_about(st: &Stats, frontier: Option<&BTreeMap<String, usize>>) -> String {
    let mut b = String::from("<main><div class=wrap><h1>Index statistics</h1><table class=stats>");
    b.push_str(&format!(
        "<tr><td>Documents indexed</td><td>{}</td></tr>",
        st.docs
    ));
    b.push_str(&format!(
        "<tr><td>Distinct hosts</td><td>{}</td></tr>",
        st.hosts
    ));
    b.push_str(&format!(
        "<tr><td>Link edges</td><td>{}</td></tr>",
        st.links
    ));
    if let Some(newest) = st.newest {
        b.push_str(&format!(
            "<tr><td>Newest fetch</td><td>{}</td></tr>",
            fmt_date(newest)
        ));
        if let Some(oldest) = st.oldest {
            b.push_str(&format!(
                "<tr><td>Oldest fetch</td><td>{}</td></tr>",
                fmt_date(oldest)
            ));
        }
    }
    b.push_str("</table>");
    let rows = |pairs: &[(String, usize)]| -> String {
        pairs
            .iter()
            .map(|(k, v)| format!("<tr><td>{}</td><td>{v}</td></tr>", esc(k)))
            .collect::<String>()
    };
    if !st.top_hosts.is_empty() {
        b.push_str(&format!(
            "<h2>Top hosts</h2><table class=stats>{}</table>",
            rows(&st.top_hosts)
        ));
    }
    if !st.languages.is_empty() {
        b.push_str(&format!(
            "<h2>Languages</h2><table class=stats>{}</table>",
            rows(&st.languages)
        ));
    }
    // Frontier counts by status, ordered by status name (the Python sorts the
    // dict items; a `BTreeMap` already iterates in that order).
    if let Some(counts) = frontier {
        if !counts.is_empty() {
            let pairs: Vec<(String, usize)> = counts.iter().map(|(k, v)| (k.clone(), *v)).collect();
            b.push_str(&format!(
                "<h2>Frontier</h2><table class=stats>{}</table>",
                rows(&pairs)
            ));
        }
    }
    b.push_str("<footer><a href='/'>&larr; Back to search</a></footer></div></main>");
    b
}

/// A read-only search server over a shared [`Index`], and OPTIONALLY over the
/// shared [`Frontier`] that fills it (used only to render the `/about` Frontier
/// table — nothing on the read path queues work).
pub struct SearchServer {
    index: Arc<Mutex<Index>>,
    frontier: Option<Arc<Mutex<Frontier>>>,
    base_url: String,
    site_name: String,
    source: Option<(String, bool)>,
    publication: crawlcore::storefile::SnapshotReader,
    seed_inbox: Option<std::path::PathBuf>,
    /// The secret seed this install signs exchange batches with.
    exchange_key: Option<[u8; 32]>,
    /// Where `exchange pull` keeps what peers sent.
    peer_dir: Option<std::path::PathBuf>,
    /// The documents merged in from peers (address → peer name) and the
    /// peer stores' revision they came from.
    peers: Arc<Mutex<(String, std::collections::HashMap<String, String>)>>,
    /// The `<db>.excluded` text last applied to the index in memory.
    excluded_rev: Arc<Mutex<String>>,
    /// The least time between two loads of a newer index from disk, and when
    /// the last one was. See [`Self::with_reload_every`].
    reload_every: std::time::Duration,
    last_reload: Arc<Mutex<Option<std::time::Instant>>>,
}

/// The site name used when the operator has not set one.
const DEFAULT_SITE_NAME: &str = "astrx search";

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

fn param<'a>(params: &'a [(String, String)], name: &str) -> Option<&'a str> {
    params
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

impl SearchServer {
    /// A new server over `index`, describing itself at `base_url`. No frontier
    /// handle, so `/about` omits the Frontier table — see
    /// [`with_frontier`](Self::with_frontier).
    #[must_use]
    pub fn new(index: Arc<Mutex<Index>>, base_url: impl Into<String>) -> Self {
        SearchServer {
            index,
            frontier: None,
            base_url: base_url.into(),
            site_name: DEFAULT_SITE_NAME.to_string(),
            source: None,
            publication: Default::default(),
            seed_inbox: None,
            exchange_key: None,
            peer_dir: None,
            peers: Arc::default(),
            excluded_rev: Arc::default(),
            reload_every: std::time::Duration::ZERO,
            last_reload: Arc::default(),
        }
    }

    /// Let `POST /api/seed` append submitted URLs to `path`, the file the
    /// crawler reads its seeds from (`crawl --seeds`).
    #[must_use]
    pub fn with_seed_inbox(mut self, path: impl Into<std::path::PathBuf>) -> Self {
        self.seed_inbox = Some(path.into());
        self
    }

    /// Publish signed batches of this install's own documents at
    /// `/api/exchange`, signed with the secret `seed` (see [`crate::exchange`]).
    #[must_use]
    pub fn with_exchange_key(mut self, seed: [u8; 32]) -> Self {
        self.exchange_key = Some(seed);
        self
    }

    /// Search what peers sent (the stores `exchange pull` keeps in `dir`)
    /// beside this install's own documents.
    #[must_use]
    pub fn with_peer_dir(mut self, dir: impl Into<std::path::PathBuf>) -> Self {
        self.peer_dir = Some(dir.into());
        self
    }

    /// Refresh from an atomically published blob or segmented store.
    #[must_use]
    pub fn with_store_path(mut self, path: impl Into<String>, segmented: bool) -> Self {
        self.source = Some((path.into(), segmented));
        self
    }

    /// Load a newer index from disk at most once per `every`.
    ///
    /// A crawl publishes a new generation every few hundred pages, and each
    /// load reads the whole index again and holds it beside the old one until
    /// it is swapped in, with every search waiting. On a small server that is
    /// minutes of a stalled engine and twice its memory, many times an hour.
    /// The admin's removals still apply at once.
    #[must_use]
    pub fn with_reload_every(mut self, every: std::time::Duration) -> Self {
        self.reload_every = every;
        self
    }

    /// Load the published index now, before serving, and return how many
    /// documents it holds. The publication is then marked as read, so the
    /// first request doesn't load it all over again (which, on a big index,
    /// outlasted the admin page's patience: "the engine does not answer").
    ///
    /// # Errors
    /// The publication can't be read.
    pub fn load_now(&self) -> std::io::Result<usize> {
        self.refresh()?;
        Ok(self.index.lock().expect("index mutex").doc_count())
    }

    fn refresh(&self) -> std::io::Result<()> {
        let Some((path, segmented)) = &self.source else {
            return Ok(());
        };
        let load = |p: &std::path::Path| -> std::io::Result<Index> {
            if *segmented {
                crate::segindex::SegmentedIndex::read_snapshot(p)
                    .map_err(|e| std::io::Error::other(crate::segindex::describe(&e)))
            } else {
                Index::restore(&std::fs::read(p)?)
                    .ok_or_else(|| std::io::Error::other("invalid index snapshot"))
            }
        };
        let mut current = self.index.lock().expect("index mutex");
        let replaced = std::cell::Cell::new(false);
        let due = self
            .last_reload
            .lock()
            .expect("reload mutex")
            .is_none_or(|t| t.elapsed() >= self.reload_every);
        if due {
            self.publication.refresh(path, &mut *current, |p| {
                replaced.set(true);
                load(p)
            })?;
            if replaced.get() {
                *self.last_reload.lock().expect("reload mutex") = Some(std::time::Instant::now());
            }
        }
        // The admin's removals: a list that changed may have given something
        // back, which only a fresh load from disk has again.
        let excluded_text =
            std::fs::read_to_string(crate::exclude::path_for(path)).unwrap_or_default();
        let mut applied = self.excluded_rev.lock().expect("excluded mutex");
        let excluded_changed = *applied != excluded_text;
        if excluded_changed && !replaced.get() {
            *current = load(std::path::Path::new(path))?;
            replaced.set(true);
        }
        if let Some(dir) = &self.peer_dir {
            // Peers' documents go into the same index, so a change on either
            // side means reloading ours and merging theirs again.
            let rev = crate::exchange::peers_revision(dir);
            let mut peers = self.peers.lock().expect("peers mutex");
            if replaced.get() || peers.0 != rev {
                if !replaced.get() && !peers.1.is_empty() {
                    *current = load(std::path::Path::new(path))?;
                }
                let from = crate::exchange::merge_peers(dir, &mut current);
                *peers = (rev, from);
                replaced.set(true);
            }
        }
        if replaced.get() || excluded_changed {
            let x = crate::exclude::Exclusions::parse(&excluded_text);
            if !x.is_empty() {
                current.remove_where(|d| x.excludes(&d.url, &d.host));
            }
            *applied = excluded_text;
        }
        Ok(())
    }

    /// Set the site name this node calls itself — the OpenSearch `ShortName` a
    /// browser shows when adding the engine, the `rel=search` link title, and the
    /// Atom feed's `<title>`/`<author>`. Config-derived, because a fleet of nodes
    /// all called "astrx search" is indistinguishable in a browser's engine list.
    #[must_use]
    pub fn with_site_name(mut self, name: impl Into<String>) -> Self {
        let name = name.into();
        if !name.trim().is_empty() {
            self.site_name = name;
        }
        self
    }

    /// A new server that ALSO reads `frontier`, so `/about` renders the Frontier
    /// `status → count` table (the Python `stats(conn)["frontier"]`, which comes
    /// free there because the frontier shares the index's SQLite file). The
    /// handle is read-only in practice: the only thing the server calls on it is
    /// [`Frontier::counts`].
    #[must_use]
    pub fn with_frontier(
        index: Arc<Mutex<Index>>,
        frontier: Arc<Mutex<Frontier>>,
        base_url: impl Into<String>,
    ) -> Self {
        SearchServer {
            index,
            frontier: Some(frontier),
            base_url: base_url.into(),
            site_name: DEFAULT_SITE_NAME.to_string(),
            source: None,
            publication: Default::default(),
            seed_inbox: None,
            exchange_key: None,
            peer_dir: None,
            peers: Arc::default(),
            excluded_rev: Arc::default(),
            reload_every: std::time::Duration::ZERO,
            last_reload: Arc::default(),
        }
    }

    /// The frontier `status → count` map, or `None` when this server has no
    /// frontier handle. Locks the frontier ALONE (never while holding the index
    /// lock), so the two mutexes are never nested.
    fn frontier_counts(&self) -> Option<BTreeMap<String, usize>> {
        self.frontier
            .as_ref()
            .map(|f| f.lock().expect("frontier mutex").counts())
    }

    /// Route a request (`GET`/`HEAD` only). Pure — no socket. `target` is the raw
    /// request target (`path?query`).
    #[must_use]
    pub fn route(&self, method: &str, target: &str) -> Resp {
        if method == "POST" {
            let s = urlsplit(target, "");
            if s.path == "/api/seed" {
                return self.api_seed(&parse_qsl(&s.query, true));
            }
            if s.path == "/api/crawl-now" {
                return self.api_crawl_now();
            }
            let params = parse_qsl(&s.query, true);
            match s.path.as_str() {
                "/api/seeds/remove" => return self.api_seeds_remove(&params),
                "/api/exclude" => return self.api_exclude(&params, true),
                "/api/allow" => return self.api_exclude(&params, false),
                _ => {}
            }
        }
        if method != "GET" && method != "HEAD" {
            return Resp::text(405, "method not allowed");
        }
        if self.refresh().is_err() {
            return Resp::text(503, "published index unavailable");
        }
        let s = urlsplit(target, "");
        let params = parse_qsl(&s.query, true);
        match s.path.as_str() {
            "/api/storage" => Resp::json(200, self.publication.status_json()),
            "/style.css" => Resp::css(STYLE),
            "/healthz" => Resp::text(200, "ok"),
            "/favicon.ico" => Resp {
                status: 204,
                ctype: "text/plain; charset=utf-8",
                body: String::new(),
            },
            "/metrics" => self.metrics(),
            "/opensearch.xml" => Resp::xml(opensearch_xml(&self.base_url, &self.site_name)),
            "/images" => self.images_html(&params),
            "/videos" => self.videos_html(&params),
            "/api/search" => self.api_search(&params),
            "/api/images" => self.api_images(&params),
            "/api/crawl" => self.api_crawl(),
            "/api/hosts" => self.api_hosts(&params),
            "/api/pages" => self.api_pages(&params),
            "/api/seeds" => self.api_seeds(),
            "/api/excluded" => self.api_excluded(),
            "/api/exchange" => self.api_exchange(&params),
            "/api/exchange/status" => self.api_exchange_status(),
            "/api/site" => self.api_site(&params),
            "/api/explore" => self.api_explore(&params),
            "/api/cached" => self.api_cached(&params),
            "/suggest" => self.suggest(&params),
            "/about" | "/stats" => {
                let st = {
                    let ix = self.index.lock().expect("index mutex");
                    ix.stats()
                };
                let counts = self.frontier_counts();
                Resp::html(
                    200,
                    wrap_page(
                        &self.site_name,
                        "astrx search - stats",
                        "",
                        &(header("") + &render_about(&st, counts.as_ref())),
                    ),
                )
            }
            "/" | "/search" => self.search_html(&params),
            _ => Resp::html(
                404,
                wrap_page(
                    &self.site_name,
                    "Not found",
                    "",
                    &(header("") + "<main><div class=wrap><p>Not found.</p></div></main>"),
                ),
            ),
        }
    }

    fn query_and_page(params: &[(String, String)]) -> (String, usize) {
        let q = param(params, "q").unwrap_or("").trim().to_string();
        let page = param(params, "page")
            .and_then(|p| p.parse::<usize>().ok())
            .map_or(1, |p| p.max(1));
        (q, page)
    }

    fn search_html(&self, params: &[(String, String)]) -> Resp {
        let vertical = param(params, "type").unwrap_or("");
        let (sort, only_files, active) = match vertical {
            "news" => ("fresh", false, "news"),
            "files" => ("relevance", true, "files"),
            _ => ("relevance", false, "web"),
        };
        let (q, page) = Self::query_and_page(params);
        let as_atom = param(params, "format") == Some("atom");
        if q.is_empty() {
            // A reader that asked for a feed must get a feed, even of nothing:
            // handing it the HTML home page under a feed request is what makes a
            // subscription "break" rather than simply stay empty.
            if as_atom {
                let empty = crate::ranking::SearchResponse {
                    results: Vec::new(),
                    total: 0,
                    query: crate::query::parse_query(""),
                };
                return self.search_atom("", active, &empty, now_secs());
            }
            return Resp::html(
                200,
                wrap_page(
                    &self.site_name,
                    "astrx search",
                    "",
                    &(header("") + &render_home()),
                ),
            );
        }
        let opts = SearchOpts {
            page,
            page_size: PAGE_SIZE,
            now: now_secs(),
            sort: sort.to_string(),
            only_files,
        };
        let (resp, elapsed) = self.timed_search(&q, &opts);
        // `format=atom` renders the SAME search through the feed renderer. The
        // saved search is the URL: no accounts, no stored queries, no JavaScript.
        if as_atom {
            return self.search_atom(&q, active, &resp, opts.now);
        }
        let title = format!("{q} - astrx search");
        let body = header(&q) + &render_results(&q, &resp, page, active, elapsed);
        Resp::html(
            200,
            wrap_page(&self.site_name, &title, &feed_link(&q, active), &body),
        )
    }

    /// One page of results as an Atom 1.0 feed. The links are absolute (a feed
    /// reader has no page to resolve them against), built from the configured
    /// `base_url`.
    fn search_atom(
        &self,
        q: &str,
        active: &str,
        resp: &crate::ranking::SearchResponse,
        now: f64,
    ) -> Resp {
        let base = self.base_url.trim_end_matches('/');
        let self_url = format!("{base}/search?{}", feed_href(q, active));
        let html_url = format!("{base}/search?{}", urlencode(&pager_params(q, active)));
        let meta = crate::atom::FeedMeta {
            site_name: &self.site_name,
            base_url: base,
            query: q,
            self_url: &self_url,
            html_url: &html_url,
            now,
        };
        Resp::atom(crate::atom::render(&meta, &resp.results))
    }

    /// Run a search and return it with its wall-clock duration in seconds — the
    /// `elapsed` the Python `ranking.search` returns as its third value. The
    /// clock lives HERE, in the impure route layer; the renderers take the number
    /// as a parameter and stay pure.
    fn timed_search(&self, q: &str, opts: &SearchOpts) -> (crate::ranking::SearchResponse, f64) {
        let t0 = std::time::Instant::now();
        let resp = {
            let ix = self.index.lock().expect("index mutex");
            search(&ix, q, opts)
        };
        (resp, t0.elapsed().as_secs_f64())
    }

    fn images_html(&self, params: &[(String, String)]) -> Resp {
        let q = param(params, "q").unwrap_or("").trim().to_string();
        let images = if q.is_empty() {
            Vec::new()
        } else {
            let ix = self.index.lock().expect("index mutex");
            ix.image_search(&q, IMAGE_LIMIT)
        };
        let title = if q.is_empty() {
            "astrx images".to_string()
        } else {
            format!("{q} - images - astrx search")
        };
        Resp::html(
            200,
            wrap_page(
                &self.site_name,
                &title,
                "",
                &(header(&q) + &render_images(&q, &images)),
            ),
        )
    }

    fn videos_html(&self, params: &[(String, String)]) -> Resp {
        let q = param(params, "q").unwrap_or("").trim().to_string();
        let videos = if q.is_empty() {
            Vec::new()
        } else {
            let ix = self.index.lock().expect("index mutex");
            ix.video_search(&q, IMAGE_LIMIT)
        };
        let title = if q.is_empty() {
            "astrx videos".to_string()
        } else {
            format!("{q} - videos - astrx search")
        };
        Resp::html(
            200,
            wrap_page(
                &self.site_name,
                &title,
                "",
                &(header(&q) + &render_videos(&q, &videos)),
            ),
        )
    }

    /// `GET /api/exchange?since=&limit=` — a signed batch of this install's own
    /// documents fetched after `since` (see [`crate::exchange`]). 404 unless
    /// the server has an exchange key.
    fn api_exchange(&self, params: &[(String, String)]) -> Resp {
        let Some(seed) = &self.exchange_key else {
            return Resp::text(404, "this install does not publish its index");
        };
        let since = param(params, "since")
            .and_then(|v| v.parse::<f64>().ok())
            .filter(|v| v.is_finite())
            .unwrap_or(0.0);
        let limit = param(params, "limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(crate::exchange::MAX_BATCH_DOCS);
        let skip: std::collections::HashSet<String> = self
            .peers
            .lock()
            .expect("peers mutex")
            .1
            .keys()
            .cloned()
            .collect();
        let ix = self.index.lock().expect("index mutex");
        let created = now_secs() as u64;
        match crate::exchange::export_after(
            &ix,
            seed,
            since,
            param(params, "after"),
            limit,
            &skip,
            created,
        ) {
            Ok(body) => Resp::text(200, &body),
            Err(message) => Resp::text(409, message),
        }
    }

    /// `GET /api/exchange/status` — this install's public key (when it
    /// publishes) and what it has pulled from each peer.
    fn api_exchange_status(&self) -> Resp {
        let key = self.exchange_key.map_or_else(
            || "null".to_string(),
            |s| {
                jq(&crawlcore::hash::to_hex(&crawlcore::ed25519::public_key(
                    &s,
                )))
            },
        );
        let peers: Vec<String> = self
            .peer_dir
            .as_ref()
            .map(|d| crate::exchange::stored_peers(d))
            .unwrap_or_default()
            .iter()
            .map(|(k, st, _)| {
                format!(
                    "{{\"name\":{},\"key\":{},\"url\":{},\"docs\":{},\"last_try\":{},\"last_ok\":{},\"last_error\":{}}}",
                    jq(&st.name),
                    jq(k),
                    jq(&st.url),
                    st.docs,
                    st.last_try,
                    st.last_ok,
                    jq(&st.last_error)
                )
            })
            .collect();
        Resp::json(
            200,
            format!(
                "{{\"publishing\":{},\"key\":{key},\"pulling\":{},\"peers\":[{}]}}",
                self.exchange_key.is_some(),
                self.peer_dir.is_some(),
                peers.join(",")
            ),
        )
    }

    fn api_search(&self, params: &[(String, String)]) -> Resp {
        let (q, mut page) = Self::query_and_page(params);
        let mut page_size = PAGE_SIZE;
        if let Some(ps) = param(params, "page_size").and_then(|v| v.parse::<usize>().ok()) {
            if ps > 0 {
                page_size = ps.min(API_MAX_LIMIT);
            }
        }
        if let Some(lim) = param(params, "limit").and_then(|v| v.parse::<usize>().ok()) {
            if lim > 0 {
                page_size = lim.min(API_MAX_LIMIT);
                page = 1;
            }
        }
        let vtype = param(params, "type").unwrap_or("");
        let mut sort = if vtype == "news" {
            "fresh"
        } else {
            "relevance"
        };
        if let Some(rs) = param(params, "sort") {
            if rs == "relevance" || rs == "fresh" {
                sort = rs;
            }
        }
        let opts = SearchOpts {
            page,
            page_size,
            now: now_secs(),
            sort: sort.to_string(),
            only_files: vtype == "files",
        };
        let (resp, elapsed) = self.timed_search(&q, &opts);
        let parsed = &resp.query;
        let phrases: Vec<String> = parsed.phrases.iter().map(|p| json_str_array(p)).collect();
        let from = self.peers.lock().expect("peers mutex");
        let results: Vec<String> = resp
            .results
            .iter()
            .map(|r| {
                let json = result_json(r);
                // only a peer's document says where it came from, so our own
                // results stay exactly as before
                match from.1.get(&r.url) {
                    Some(peer) => format!("{},\"peer\":{}}}", &json[..json.len() - 1], jq(peer)),
                    None => json,
                }
            })
            .collect();
        drop(from);
        let payload = format!(
            "{{\"query\":{},\"parsed\":{{\"optional\":{},\"required\":{},\"excluded\":{},\
\"phrases\":[{}],\"intitle\":{},\"site\":{},\"not_site\":{},\"lang\":{},\"filetype\":{},\
\"after\":{},\"before\":{}}},\
\"page\":{},\"page_size\":{},\"total\":{},\"elapsed_seconds\":{},\"results\":[{}]}}",
            jq(&q),
            json_str_array(&parsed.optional),
            json_str_array(&parsed.required),
            json_str_array(&parsed.excluded),
            phrases.join(","),
            json_str_array(&parsed.intitle),
            json_opt_str(&parsed.site),
            json_str_array(&parsed.not_site),
            json_opt_str(&parsed.lang),
            json_opt_str(&parsed.filetype),
            json_opt_num(parsed.after),
            json_opt_num(parsed.before),
            page,
            page_size,
            resp.total,
            // Python: `round(elapsed, 6)`, the same rounding it applies to `score`.
            round6(elapsed),
            results.join(",")
        );
        Resp::json(200, payload)
    }

    /// `/api/site?host=`: what the index knows about one host
    /// ([`crate::siteinfo::site_report`]). 404 `{"error":"not indexed"}` when
    /// none of its pages is.
    fn api_site(&self, params: &[(String, String)]) -> Resp {
        let host = param(params, "host").unwrap_or("");
        let report = {
            let ix = self.index.lock().expect("index mutex");
            crate::siteinfo::site_report(&ix, host)
        };
        let Some(r) = report else {
            return Resp::json(404, "{\"error\":\"not indexed\"}".to_string());
        };
        let counts = |v: &[(String, usize)], key: &str| -> String {
            v.iter()
                .map(|(k, n)| format!("{{{}:{},\"count\":{n}}}", jq(key), jq(k)))
                .collect::<Vec<_>>()
                .join(",")
        };
        let pages: Vec<String> = r
            .top_pages
            .iter()
            .map(|p| {
                format!(
                    "{{\"url\":{},\"title\":{},\"fetched_at\":{}}}",
                    jq(&p.url),
                    jq(&p.title),
                    fmt_num(p.fetched_at)
                )
            })
            .collect();
        Resp::json(
            200,
            format!(
                "{{\"host\":{},\"pages\":{},\"first_fetched\":{},\"last_fetched\":{},\
\"authority\":{},\"quality\":{},\"languages\":[{}],\"top_pages\":[{}],\"inbound_links\":{},\
\"linked_from\":[{}],\"outbound_links\":{},\"links_to\":[{}],\"partial\":{}}}",
                jq(&r.host),
                r.pages,
                json_opt_num(r.first_fetched),
                json_opt_num(r.last_fetched),
                json_opt_num(r.authority.map(|a| (a * 1e6).round() / 1e6)),
                json_opt_num(r.quality.map(|q| (q * 1e3).round() / 1e3)),
                counts(&r.languages, "lang"),
                pages.join(","),
                r.inbound_links,
                counts(&r.linked_from, "host"),
                r.outbound_links,
                counts(&r.links_to, "host"),
                r.partial
            ),
        )
    }

    /// `POST /api/seed?url=…[&url=…]`: queue sites for the crawler, by
    /// appending them to the seed file it reads (`--seed-inbox`). Each URL is
    /// canonicalised and must be http(s); one already in the file is
    /// "known"; the answer lists which were queued, known and refused. 404
    /// when the server has no seed inbox, 507 when the file is full.
    fn api_seed(&self, params: &[(String, String)]) -> Resp {
        let Some(path) = &self.seed_inbox else {
            return Resp::json(404, "{\"error\":\"seeding is off\"}".to_string());
        };
        let urls: Vec<&str> = params
            .iter()
            .filter(|(k, _)| k == "url")
            .map(|(_, v)| v.as_str())
            .take(SEED_BATCH_MAX)
            .collect();
        match crate::siteinfo::append_seeds(path, &urls) {
            Ok(out) => {
                let list = |v: &[String]| v.iter().map(|u| jq(u)).collect::<Vec<_>>().join(",");
                Resp::json(
                    200,
                    format!(
                        "{{\"queued\":[{}],\"known\":[{}],\"refused\":[{}]}}",
                        list(&out.queued),
                        list(&out.known),
                        list(&out.refused)
                    ),
                )
            }
            Err(crate::siteinfo::SeedError::Full) => {
                Resp::json(507, "{\"error\":\"the seed file is full\"}".to_string())
            }
            Err(crate::siteinfo::SeedError::Io(_)) => Resp::json(
                500,
                "{\"error\":\"cannot write the seed file\"}".to_string(),
            ),
        }
    }

    /// `/api/images?q=&page=&limit=`: the image vertical as JSON, for a
    /// front-end with its own page. `limit` is 1..=[`API_MAX_LIMIT`]
    /// (default [`IMAGE_LIMIT`]); `has_more` says whether another page exists.
    fn api_images(&self, params: &[(String, String)]) -> Resp {
        let q = param(params, "q").unwrap_or("").trim().to_string();
        let limit = param(params, "limit")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .map_or(IMAGE_LIMIT, |n| n.min(API_MAX_LIMIT));
        let page = param(params, "page")
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or(1)
            .min(100);
        let found = if q.is_empty() {
            Vec::new()
        } else {
            // Twice as many rows as the page needs: the same picture on several
            // pages is one result (its best-ranked row), so some rows go.
            let ix = self.index.lock().expect("index mutex");
            ix.image_search(&q, (page * limit + 1) * 2)
        };
        let mut seen = std::collections::HashSet::new();
        let images: Vec<ImageResult> = found
            .into_iter()
            .filter(|im| seen.insert(im.src.clone()))
            .collect();
        let has_more = images.len() > page * limit;
        let rows: Vec<String> = images
            .into_iter()
            .skip((page - 1) * limit)
            .take(limit)
            .map(|im| {
                format!(
                    "{{\"src\":{},\"alt\":{},\"title\":{},\"page_url\":{},\"host\":{}}}",
                    jq(&im.src),
                    jq(&im.alt),
                    jq(&im.title),
                    jq(&im.page_url),
                    jq(&im.host)
                )
            })
            .collect();
        Resp::json(
            200,
            format!(
                "{{\"query\":{},\"page\":{page},\"limit\":{limit},\"has_more\":{has_more},\"results\":[{}]}}",
                jq(&q),
                rows.join(",")
            ),
        )
    }

    /// `/api/crawl`: the crawler's report of its last run (`<db>.crawl.json`,
    /// written by `crawl`; `null` when no run has written one), and how many
    /// seed URLs the seed file holds (`null` without a seed inbox).
    fn api_crawl(&self) -> Resp {
        let last = self
            .source
            .as_ref()
            .and_then(|(path, _)| std::fs::read_to_string(format!("{path}.crawl.json")).ok())
            .map(|t| t.trim().to_string())
            // Our own file, written whole by rename; anything that isn't an
            // object is reported as no report rather than passed on.
            .filter(|t| t.starts_with('{') && t.ends_with('}'))
            .unwrap_or_else(|| "null".to_string());
        let seeds = self.seed_inbox.as_ref().map_or("null".to_string(), |p| {
            std::fs::read_to_string(p).map_or("0".to_string(), |t| {
                t.lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .count()
                    .to_string()
            })
        });
        let requested = self
            .source
            .as_ref()
            .and_then(|(path, _)| std::fs::read_to_string(format!("{path}.crawl-now")).ok())
            .and_then(|t| t.trim().parse::<u64>().ok())
            .map_or("null".to_string(), |t| t.to_string());
        Resp::json(
            200,
            format!("{{\"seeds\":{seeds},\"last\":{last},\"requested\":{requested}}}"),
        )
    }

    /// `/api/hosts?q=&sort=pages|host&page=&limit=`: the sites in the index,
    /// each with its page count and when it was last fetched; `q` keeps hosts
    /// containing it. Most pages first (then by name), or by name.
    fn api_hosts(&self, params: &[(String, String)]) -> Resp {
        let q = param(params, "q").unwrap_or("").trim().to_ascii_lowercase();
        let (page, limit) = paging(params);
        // Per site: its pages, the last fetch, and its title: of its titled
        // page with the shortest address (the root, when it was fetched and
        // has a title).
        let mut rows: Vec<(String, usize, f64, String)> = {
            let ix = self.index.lock().expect("index mutex");
            let mut by: std::collections::HashMap<&str, (usize, f64, &str, &str)> =
                std::collections::HashMap::new();
            for d in ix.all_docs() {
                let e =
                    by.entry(d.host.as_str())
                        .or_insert((0, 0.0, d.url.as_str(), d.title.as_str()));
                e.0 += 1;
                e.1 = e.1.max(d.fetched_at);
                if (d.title.trim().is_empty(), d.url.len(), d.url.as_str())
                    < (e.3.trim().is_empty(), e.2.len(), e.2)
                {
                    e.2 = d.url.as_str();
                    e.3 = d.title.trim();
                }
            }
            by.into_iter()
                .filter(|(h, _)| q.is_empty() || h.to_ascii_lowercase().contains(&q))
                .map(|(h, (n, t, _, title))| (h.to_string(), n, t, title.to_string()))
                .collect()
        };
        if param(params, "sort") == Some("host") {
            rows.sort_by(|a, b| a.0.cmp(&b.0));
        } else {
            rows.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        }
        let total = rows.len();
        let out: Vec<String> = rows
            .into_iter()
            .skip((page - 1) * limit)
            .take(limit)
            .map(|(h, n, t, title)| {
                format!(
                    "{{\"host\":{},\"title\":{},\"pages\":{n},\"last_fetched\":{}}}",
                    jq(&h),
                    jq(&title),
                    t.floor()
                )
            })
            .collect();
        Resp::json(
            200,
            format!(
                "{{\"total\":{total},\"page\":{page},\"limit\":{limit},\"hosts\":[{}]}}",
                out.join(",")
            ),
        )
    }

    /// `/api/pages?host=&q=&page=&limit=`: the pages in the index, by address;
    /// `host` keeps one site's (exactly that host), `q` those whose address or
    /// title contains it.
    fn api_pages(&self, params: &[(String, String)]) -> Resp {
        let host = param(params, "host")
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let q = param(params, "q").unwrap_or("").trim().to_lowercase();
        let (page, limit) = paging(params);
        let mut rows: Vec<(String, String, f64, i64)> = {
            let ix = self.index.lock().expect("index mutex");
            ix.all_docs()
                .filter(|d| host.is_empty() || d.host.eq_ignore_ascii_case(&host))
                .filter(|d| {
                    q.is_empty()
                        || d.url.to_lowercase().contains(&q)
                        || d.title.to_lowercase().contains(&q)
                })
                .map(|d| (d.url.clone(), d.title.clone(), d.fetched_at, d.http_status))
                .collect()
        };
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        let total = rows.len();
        let out: Vec<String> = rows
            .into_iter()
            .skip((page - 1) * limit)
            .take(limit)
            .map(|(u, t, f, st)| {
                format!(
                    "{{\"url\":{},\"title\":{},\"fetched_at\":{},\"status\":{st}}}",
                    jq(&u),
                    jq(&t),
                    f.floor()
                )
            })
            .collect();
        Resp::json(
            200,
            format!(
                "{{\"total\":{total},\"page\":{page},\"limit\":{limit},\"pages\":[{}]}}",
                out.join(",")
            ),
        )
    }

    /// `/api/seeds`: the addresses in the seed file the crawl starts from.
    fn api_seeds(&self) -> Resp {
        let Some(path) = &self.seed_inbox else {
            return Resp::json(404, "{\"error\":\"seeding is off\"}".to_string());
        };
        let seeds: Vec<String> = crate::siteinfo::read_seeds(path)
            .iter()
            .take(SEEDS_LIST_MAX)
            .map(|u| jq(u))
            .collect();
        Resp::json(200, format!("{{\"seeds\":[{}]}}", seeds.join(",")))
    }

    /// `POST /api/seeds/remove?url=…` (repeatable): take addresses out of the
    /// seed file. What the crawl already fetched stays in the index.
    fn api_seeds_remove(&self, params: &[(String, String)]) -> Resp {
        let Some(path) = &self.seed_inbox else {
            return Resp::json(404, "{\"error\":\"seeding is off\"}".to_string());
        };
        let gone: std::collections::HashSet<String> = params
            .iter()
            .filter(|(k, _)| k == "url")
            .take(SEED_BATCH_MAX)
            .map(|(_, v)| {
                crate::canonical::canonicalize(v.trim(), None)
                    .unwrap_or_else(|| v.trim().to_string())
            })
            .collect();
        match crate::siteinfo::remove_seeds(path, |u| gone.contains(u)) {
            Ok(n) => Resp::json(200, format!("{{\"removed\":{n}}}")),
            Err(_) => Resp::json(
                500,
                "{\"error\":\"cannot write the seed file\"}".to_string(),
            ),
        }
    }

    /// `/api/excluded`: what the admin took out of the index.
    fn api_excluded(&self) -> Resp {
        let Some((path, _)) = &self.source else {
            return Resp::json(404, "{\"error\":\"no index on disk\"}".to_string());
        };
        let x = crate::exclude::Exclusions::load(path);
        let list = |v: &std::collections::BTreeSet<String>| {
            v.iter().map(|u| jq(u)).collect::<Vec<_>>().join(",")
        };
        Resp::json(
            200,
            format!(
                "{{\"hosts\":[{}],\"urls\":[{}]}}",
                list(&x.hosts),
                list(&x.urls)
            ),
        )
    }

    /// `POST /api/exclude?host=|url=` takes a site (and its subdomains) or a
    /// page out of the index: out of every answer at once, out of the stored
    /// index at the next crawl, and never crawled again. A host also leaves the
    /// seed file. `POST /api/allow` with the same parameter gives it back to
    /// the crawl.
    fn api_exclude(&self, params: &[(String, String)], exclude: bool) -> Resp {
        let Some((db, _)) = &self.source else {
            return Resp::json(404, "{\"error\":\"no index on disk\"}".to_string());
        };
        let (kind, value) = match (param(params, "host"), param(params, "url")) {
            (Some(h), None) => (crate::exclude::Kind::Host, h),
            (None, Some(u)) => (crate::exclude::Kind::Url, u),
            _ => return Resp::json(400, "{\"error\":\"give host or url\"}".to_string()),
        };
        let mut x = crate::exclude::Exclusions::load(db);
        let changed = if exclude {
            if !x.add(kind, value) {
                return Resp::json(
                    400,
                    "{\"error\":\"not a host or an http(s) address\"}".to_string(),
                );
            }
            true
        } else {
            x.remove(kind, value)
        };
        if changed && x.save(db).is_err() {
            return Resp::json(500, "{\"error\":\"cannot write the list\"}".to_string());
        }
        let mut seeds_removed = 0;
        if exclude {
            if let Some(seeds) = &self.seed_inbox {
                seeds_removed = crate::siteinfo::remove_seeds(seeds, |u| {
                    x.excludes(u, &crate::canonical::host_of(u))
                })
                .unwrap_or(0);
            }
        }
        Resp::json(
            200,
            format!("{{\"changed\":{changed},\"seeds_removed\":{seeds_removed}}}"),
        )
    }

    /// `POST /api/crawl-now`: ask for a crawl run by leaving `<db>.crawl-now`
    /// (the time asked) beside the index. Starting the run is the service
    /// manager's: a systemd path unit on that file starts the crawl, and the
    /// crawl removes the file as it starts. Asking twice keeps the first time.
    /// Like `/api/seed`, this listens on loopback for the site only.
    fn api_crawl_now(&self) -> Resp {
        let Some((path, _)) = &self.source else {
            return Resp::json(404, "{\"error\":\"no index on disk\"}".to_string());
        };
        let file = format!("{path}.crawl-now");
        if let Ok(t) = std::fs::read_to_string(&file) {
            if let Ok(at) = t.trim().parse::<u64>() {
                return Resp::json(200, format!("{{\"requested\":{at},\"already\":true}}"));
            }
        }
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        match crawlcore::atomicfile::write_atomic(&file, at.to_string().as_bytes()) {
            Ok(()) => Resp::json(200, format!("{{\"requested\":{at},\"already\":false}}")),
            Err(_) => Resp::json(500, "{\"error\":\"cannot write the request\"}".to_string()),
        }
    }

    /// `/api/explore?n=&seed=`: a random sample of the index's sites, small
    /// and clean ones first ([`crate::siteinfo::explore`]). The same seed
    /// gives the same sample.
    fn api_explore(&self, params: &[(String, String)]) -> Resp {
        let n = param(params, "n")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(24)
            .clamp(1, 100);
        let seed = param(params, "seed")
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let sites = {
            let ix = self.index.lock().expect("index mutex");
            crate::siteinfo::explore(&ix, n, seed)
        };
        let rows: Vec<String> = sites
            .iter()
            .map(|e| {
                format!(
                    "{{\"host\":{},\"url\":{},\"title\":{},\"description\":{},\"pages\":{},\"quality\":{}}}",
                    jq(&e.host),
                    jq(&e.url),
                    jq(&e.title),
                    jq(&e.description),
                    e.pages,
                    json_opt_num(e.quality.map(|q| (q * 1e3).round() / 1e3))
                )
            })
            .collect();
        Resp::json(
            200,
            format!("{{\"seed\":{seed},\"sites\":[{}]}}", rows.join(",")),
        )
    }

    /// `/api/cached?url=`: a page's text as it was crawled
    /// ([`crate::siteinfo::cached_page`]), for a front-end that shows it
    /// without sending the visitor to the site. 404 when the URL isn't indexed.
    fn api_cached(&self, params: &[(String, String)]) -> Resp {
        let url = param(params, "url").unwrap_or("");
        let page = {
            let ix = self.index.lock().expect("index mutex");
            crate::siteinfo::cached_page(&ix, url)
        };
        let Some(c) = page else {
            return Resp::json(404, "{\"error\":\"not indexed\"}".to_string());
        };
        Resp::json(
            200,
            format!(
                "{{\"url\":{},\"title\":{},\"description\":{},\"text\":{},\"truncated\":{},\
\"fetched_at\":{},\"lang\":{},\"content_type\":{}}}",
                jq(&c.url),
                jq(&c.title),
                jq(&c.description),
                jq(&c.text),
                c.truncated,
                fmt_num(c.fetched_at),
                jq(&c.lang),
                jq(&c.content_type)
            ),
        )
    }

    /// OpenSearch Suggestions typeahead: `q` is stripped then capped to the first
    /// [`SUGGEST_MAX_QUERY`] code points and echoed verbatim (original case). The
    /// body is `[q, [terms…]]` where `terms` is [`crate::suggest::suggest`] with an
    /// EMPTY `popular` slice (the in-process popular-query tracker is intentionally
    /// not implemented). An empty `q` short-circuits to `["", []]` without a search.
    /// Mirrors the Python `_suggest`.
    fn suggest(&self, params: &[(String, String)]) -> Resp {
        let q: String = param(params, "q")
            .unwrap_or("")
            .trim()
            .chars()
            .take(SUGGEST_MAX_QUERY)
            .collect();
        let terms = if q.is_empty() {
            Vec::new()
        } else {
            let ix = self.index.lock().expect("index mutex");
            crate::suggest::suggest(&ix, &q, &[], crate::suggest::MAX_SUGGESTIONS)
        };
        Resp::suggestions(200, suggestions_json(&q, &terms))
    }

    /// `/metrics`: Prometheus text.
    ///
    /// Index gauges, the frontier depth, then the request block every engine
    /// shares ([`crawlcore::metrics`]). `websearch_docs`, `websearch_hosts` and
    /// `websearch_searches_total` keep these exact names, because `suitedash`'s
    /// default configuration and the dashboards key on them.
    fn metrics(&self) -> Resp {
        let (docs, hosts) = {
            let ix = self.index.lock().expect("index mutex");
            let st = ix.stats();
            (st.docs, st.hosts)
        };
        let mut body = String::from("# astrx-websearch metrics\n");
        body.push_str("# HELP websearch_docs Documents in the index.\n");
        body.push_str("# TYPE websearch_docs gauge\n");
        body.push_str(&format!("websearch_docs {docs}\n"));
        body.push_str("# HELP websearch_hosts Distinct hosts in the index.\n");
        body.push_str("# TYPE websearch_hosts gauge\n");
        body.push_str(&format!("websearch_hosts {hosts}\n"));
        body.push_str("# HELP websearch_searches_total Search requests served (HTML + JSON).\n");
        body.push_str("# TYPE websearch_searches_total counter\n");
        body.push_str(&format!(
            "websearch_searches_total {}\n",
            crate::metrics::searches_total()
        ));
        // The frontier is only present on a server sharing one with a running
        // crawler. A serve-only process genuinely has no queue depth, so
        // emitting 0 would misreport "no crawler here" as "the queue is drained"
        // — the two need very different responses at 3am.
        if let Some(counts) = self.frontier_counts() {
            body.push_str("# HELP websearch_frontier URLs in the crawl frontier by status.\n");
            body.push_str("# TYPE websearch_frontier gauge\n");
            for (status, n) in &counts {
                // `status` comes from the frontier's own fixed status set, never
                // from a request, so the label value needs no escaping.
                body.push_str(&format!("websearch_frontier{{status=\"{status}\"}} {n}\n"));
            }
        }
        body.push_str(&crate::metrics::registry().render(crate::metrics::PREFIX));
        Resp::text(200, &body)
    }
}

fn result_json(r: &SearchResult) -> String {
    format!(
        "{{\"url\":{},\"title\":{},\"host\":{},\"snippet_html\":{},\"score\":{},\
\"fetched_at\":{},\"lang\":{},\"simhash\":{}}}",
        jq(&r.url),
        jq(&r.title),
        jq(&r.host),
        jq(&r.snippet),
        round6(r.score),
        fmt_num(r.fetched_at),
        jq(&r.lang),
        r.simhash
    )
}

fn round6(n: f64) -> String {
    let r = (n * 1e6).round() / 1e6;
    fmt_num(r)
}

#[cfg(feature = "net")]
pub use net_impl::{serve, serve_with_limits, ServeLimits};

#[cfg(feature = "net")]
mod net_impl {
    use super::{Resp, SearchServer};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::Semaphore;

    /// The resource limits the accept loop enforces.
    ///
    /// Both exist because of a measured failure, not as belt-and-braces: with
    /// neither in place, 500 connections that send `GET / HTTP/1.1\r\n` and then
    /// nothing were still open after 2 s, having taken the process to 1311 file
    /// descriptors, with no path in the code that would ever reap them — one
    /// client, no rate limit needed, and the server is out of descriptors.
    #[derive(Clone, Copy, Debug)]
    pub struct ServeLimits {
        /// Connections served at once. The permit is taken BEFORE `accept()`, so
        /// connection 513 waits in the listen backlog rather than becoming a
        /// spawned task holding an fd; the kernel's backlog is a bounded queue,
        /// `tokio::spawn` is not.
        pub max_connections: usize,
        /// Total deadline for one connection: head read + route + write. A
        /// half-open request never sends the blank line, so the head read alone
        /// would otherwise await forever.
        pub request_timeout: Duration,
    }

    impl Default for ServeLimits {
        fn default() -> Self {
            ServeLimits {
                max_connections: 512,
                request_timeout: Duration::from_secs(30),
            }
        }
    }

    /// Accept and serve connections until the listener errors, under the default
    /// [`ServeLimits`]. Each request is one `Connection: close` round-trip through
    /// [`SearchServer::route`].
    ///
    /// # Errors
    /// Propagates a fatal `accept()` error.
    pub async fn serve(listener: TcpListener, server: Arc<SearchServer>) -> std::io::Result<()> {
        serve_with_limits(listener, server, ServeLimits::default()).await
    }

    /// [`serve`] with explicit limits (the knob tests and embedders need).
    ///
    /// # Errors
    /// Propagates a fatal `accept()` error.
    pub async fn serve_with_limits(
        listener: TcpListener,
        server: Arc<SearchServer>,
        limits: ServeLimits,
    ) -> std::io::Result<()> {
        let sem = Arc::new(Semaphore::new(limits.max_connections.max(1)));
        loop {
            // Acquired BEFORE accept(): while we are at the cap this future is
            // parked, so pending connections stay in the kernel backlog and are
            // never turned into tasks. Acquiring after accept() would still spawn
            // (and hold an fd for) every connection ever offered.
            let permit = match Arc::clone(&sem).acquire_owned().await {
                Ok(p) => p,
                // The semaphore is never closed; if that ever changes, stopping is the only
                // safe reading, since an accept loop without the cap is the bug.
                Err(_) => return Ok(()),
            };
            let (sock, peer) = listener.accept().await?;
            let srv = server.clone();
            tokio::spawn(async move {
                // The permit is released when this task ends — including on the
                // timeout path, which drops `sock` and so closes the fd.
                let _permit = permit;
                let peer = peer.to_string();
                if tokio::time::timeout(limits.request_timeout, handle_conn(sock, srv, &peer))
                    .await
                    .is_err()
                {
                    // Counted, not just dropped: a server whose requests are all
                    // timing out looks identical to an idle one in
                    // `websearch_requests_total` unless the abandoned ones are
                    // recorded somewhere.
                    crate::metrics::registry().reject();
                }
            });
        }
    }

    /// One request/response round-trip. Runs entirely inside the caller's
    /// [`ServeLimits::request_timeout`], so a peer that stalls mid-head, mid-route
    /// or mid-write is cut off rather than owning the task for good.
    async fn handle_conn(mut sock: TcpStream, srv: Arc<SearchServer>, peer: &str) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        // read the request head
        while find(&buf, b"\r\n\r\n").is_none() && buf.len() < 64 * 1024 {
            match sock.read(&mut tmp).await {
                Ok(0) | Err(_) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
        }
        let (method, target) = parse_request_line(&buf);
        let started = std::time::Instant::now();
        crate::metrics::registry().begin();
        let resp = srv.route(&method, &target);
        let elapsed = started.elapsed().as_secs_f64();
        let action = crate::metrics::action_of(&target);
        crate::metrics::registry().end(resp.status, action, elapsed);
        crawlcore::logfmt::access(
            crate::metrics::PREFIX,
            &crawlcore::logfmt::Request {
                method: &method,
                path: &target,
                status: resp.status,
                duration_ms: elapsed * 1000.0,
                peer,
                action,
            },
        );
        let _ = write_resp(&mut sock, &resp).await;
    }

    fn find(b: &[u8], sep: &[u8]) -> Option<usize> {
        if b.len() < sep.len() {
            return None;
        }
        (0..=b.len() - sep.len()).find(|&i| &b[i..i + sep.len()] == sep)
    }

    fn parse_request_line(buf: &[u8]) -> (String, String) {
        let end = find(buf, b"\r\n").unwrap_or(buf.len());
        let line = String::from_utf8_lossy(&buf[..end]);
        let mut it = line.split(' ');
        let method = it.next().unwrap_or("GET").to_string();
        let target = it.next().unwrap_or("/").to_string();
        (method, target)
    }

    async fn write_resp(sock: &mut tokio::net::TcpStream, resp: &Resp) -> std::io::Result<()> {
        let head = format!(
            "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp.status,
            reason(resp.status),
            resp.ctype,
            resp.body.len()
        );
        sock.write_all(head.as_bytes()).await?;
        sock.write_all(resp.body.as_bytes()).await?;
        Ok(())
    }

    fn reason(status: u16) -> &'static str {
        match status {
            200 => "OK",
            204 => "No Content",
            404 => "Not Found",
            405 => "Method Not Allowed",
            _ => "OK",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::{DocFields, Index};

    fn server_with_docs() -> SearchServer {
        let mut ix = Index::new();
        ix.upsert_document(
            "http://a/rust",
            DocFields {
                title: "Rust guide",
                body: "learning rust programming today",
                host: "a",
                lang: "en",
                fetched_at: 1_700_000_000.0,
                http_status: 200,
                ..DocFields::default()
            },
        );
        ix.upsert_document(
            "http://b/java",
            DocFields {
                title: "Java notes",
                body: "some java things",
                host: "b",
                lang: "en",
                fetched_at: 1_700_000_000.0,
                http_status: 200,
                ..DocFields::default()
            },
        );
        SearchServer::new(Arc::new(Mutex::new(ix)), "http://localhost:8803")
    }

    #[test]
    fn seeding_needs_an_inbox_and_post_and_explore_samples_sites() {
        let srv = server_with_docs();
        assert_eq!(
            srv.route("POST", "/api/seed?url=https%3A%2F%2Fx.example%2F")
                .status,
            404
        );
        let dir = std::env::temp_dir().join(format!("ws-seed-route-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("seeds.txt");
        let srv = server_with_docs().with_seed_inbox(&f);
        let r = srv.route(
            "POST",
            "/api/seed?url=https%3A%2F%2Fx.example%2F&url=javascript%3Ax",
        );
        assert_eq!(r.status, 200, "{}", r.body);
        assert!(
            r.body.contains("\"queued\":[\"https://x.example/\"]"),
            "{}",
            r.body
        );
        assert!(
            r.body.contains("\"refused\":[\"javascript:x\"]"),
            "{}",
            r.body
        );
        // GET never writes.
        assert_eq!(
            srv.route("GET", "/api/seed?url=https%3A%2F%2Fy.example%2F")
                .status,
            404
        );
        assert_eq!(std::fs::read_to_string(&f).unwrap(), "https://x.example/\n");
        let _ = std::fs::remove_dir_all(&dir);

        let ex = srv.route("GET", "/api/explore?n=5&seed=3");
        assert_eq!(ex.status, 200);
        assert!(
            ex.body.starts_with("{\"seed\":3,\"sites\":[{\"host\":"),
            "{}",
            ex.body
        );
    }

    #[test]
    fn the_site_and_cached_apis_answer_from_the_index() {
        let srv = server_with_docs();
        let site = srv.route("GET", "/api/site?host=A");
        assert_eq!(site.status, 200);
        assert!(site.body.contains("\"host\":\"a\""), "{}", site.body);
        assert!(site.body.contains("\"pages\":1"));
        assert!(site
            .body
            .contains("\"top_pages\":[{\"url\":\"http://a/rust\""));
        assert_eq!(srv.route("GET", "/api/site?host=zz").status, 404);
        let cached = srv.route("GET", "/api/cached?url=http%3A%2F%2Fa%2Frust");
        assert_eq!(cached.status, 200);
        assert!(cached
            .body
            .contains("\"text\":\"learning rust programming today\""));
        assert_eq!(
            srv.route("GET", "/api/cached?url=http%3A%2F%2Fa%2Fnope")
                .status,
            404
        );
    }

    #[test]
    fn html_search_lists_matches() {
        let srv = server_with_docs();
        let r = srv.route("GET", "/search?q=rust");
        assert_eq!(r.status, 200);
        assert!(r.body.contains("http://a/rust"));
        assert!(!r.body.contains("http://b/java")); // 'rust' does not match java doc
        assert!(r.body.contains("astrx"));
    }

    #[test]
    fn home_and_about_and_health() {
        let srv = server_with_docs();
        assert!(srv.route("GET", "/").body.contains("Enter a query"));
        assert!(srv
            .route("GET", "/about")
            .body
            .contains("Documents indexed"));
        assert_eq!(srv.route("GET", "/healthz").body, "ok");
        assert_eq!(
            srv.route("GET", "/style.css").ctype,
            "text/css; charset=utf-8"
        );
        assert_eq!(srv.route("GET", "/nope").status, 404);
        assert_eq!(srv.route("POST", "/").status, 405);
    }

    #[test]
    fn api_search_json_shape() {
        let srv = server_with_docs();
        let r = srv.route("GET", "/api/search?q=rust+site:a");
        assert_eq!(r.status, 200);
        assert_eq!(r.ctype, "application/json; charset=utf-8");
        assert!(r.body.contains("\"query\":\"rust site:a\""));
        assert!(r.body.contains("\"site\":\"a\""));
        assert!(r.body.contains("\"url\":\"http://a/rust\""));
        assert!(r.body.contains("\"total\":1"));
    }

    #[test]
    fn opensearch_and_dates() {
        let srv = server_with_docs();
        let x = srv.route("GET", "/opensearch.xml");
        assert!(x.body.contains("http://localhost:8803/api/search?q="));
        // date round-trips through the civil<->days conversion
        assert_eq!(fmt_date(1_577_836_800.0), "2020-01-01");
        assert_eq!(fmt_date(1_623_715_200.0), "2021-06-15");
    }

    #[test]
    fn api_escapes_and_no_xss() {
        // a doc whose title carries markup must be JSON-escaped in the API and
        // HTML-escaped in the UI (never rendered as live markup).
        let mut ix = Index::new();
        ix.upsert_document(
            "http://a/x",
            DocFields {
                title: "<script>alert(1)</script> rust",
                body: "rust body text here",
                host: "a",
                fetched_at: 1_700_000_000.0,
                http_status: 200,
                ..DocFields::default()
            },
        );
        let srv = SearchServer::new(Arc::new(Mutex::new(ix)), "http://x");
        let html = srv.route("GET", "/search?q=rust").body;
        assert!(html.contains("&lt;script&gt;"));
        assert!(!html.contains("<script>alert"));
        let json = srv.route("GET", "/api/search?q=rust").body;
        assert!(json.contains("<script>")); // JSON keeps the raw title (string-escaped), not HTML
    }

    #[test]
    fn images_route_prompt_rows_and_empty() {
        let mut ix = Index::new();
        ix.replace_images(
            1,
            "https://ex.com/p",
            "ex.com",
            &[crate::htmlparse::Image {
                src: "https://ex.com/a.jpg".into(),
                alt: "a rusty cat".into(),
                title: String::new(),
                context: String::new(),
            }],
        );
        let srv = SearchServer::new(Arc::new(Mutex::new(ix)), "http://x");
        // no query -> prompt, Images tab active
        let prompt = srv.route("GET", "/images");
        assert_eq!(prompt.status, 200);
        assert!(prompt.body.contains("Enter a query to search images"));
        assert!(prompt.body.contains("class='tab active' href='/images'"));
        // a query renders the matching row
        let hit = srv.route("GET", "/images?q=cat").body;
        assert!(hit.contains("1 image result"));
        assert!(hit.contains("src='https://ex.com/a.jpg'"));
        // no match -> empty state
        assert!(srv
            .route("GET", "/images?q=zzzz")
            .body
            .contains("No images matched"));
    }

    #[test]
    fn api_images_pages_through_the_image_rows() {
        let mut ix = Index::new();
        let imgs: Vec<crate::htmlparse::Image> = (0..5)
            .map(|i| crate::htmlparse::Image {
                src: format!("https://ex.com/{i}.jpg"),
                alt: format!("cat number {i} \"quoted\""),
                title: String::new(),
                context: String::new(),
            })
            .collect();
        ix.replace_images(1, "https://ex.com/p", "ex.com", &imgs);
        // The same picture on a second page is still one result.
        ix.replace_images(2, "https://ex.com/q", "ex.com", &imgs[..1]);
        let srv = SearchServer::new(Arc::new(Mutex::new(ix)), "http://x");
        let r = srv.route("GET", "/api/images?q=cat&limit=2");
        assert_eq!(r.status, 200);
        assert!(r.body.starts_with("{\"query\":\"cat\",\"page\":1,\"limit\":2,\"has_more\":true,\"results\":[{\"src\":\"https://ex.com/"));
        assert_eq!(r.body.matches("\"src\"").count(), 2);
        assert!(r
            .body
            .contains("\"page_url\":\"https://ex.com/p\",\"host\":\"ex.com\""));
        assert!(
            r.body.contains("\\\"quoted\\\""),
            "alt is JSON-escaped: {}",
            r.body
        );
        let last = srv.route("GET", "/api/images?q=cat&limit=2&page=3").body;
        assert!(last.contains("\"has_more\":false"));
        assert_eq!(last.matches("\"src\"").count(), 1);
        let none = srv.route("GET", "/api/images?q=").body;
        assert_eq!(
            none,
            "{\"query\":\"\",\"page\":1,\"limit\":30,\"has_more\":false,\"results\":[]}"
        );
    }

    #[test]
    fn a_newer_index_is_taken_at_most_once_per_reload_interval() {
        let dir = std::env::temp_dir().join(format!("ws-reload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("index");
        let publish = |n: usize| {
            let mut ix = Index::new();
            for i in 0..n {
                ix.upsert_document(
                    &format!("https://a.example/{i}"),
                    crate::index::DocFields {
                        title: "t",
                        body: "b",
                        host: "a.example",
                        fetched_at: 1.0,
                        ..crate::index::DocFields::default()
                    },
                );
            }
            crawlcore::atomicfile::write_atomic(&db, &ix.snapshot()).unwrap();
        };
        let total = |srv: &SearchServer| {
            let body = srv.route("GET", "/api/pages").body;
            body.split(',').next().unwrap_or("").to_string()
        };
        publish(1);
        let slow = SearchServer::new(Arc::new(Mutex::new(Index::new())), "")
            .with_store_path(db.to_str().unwrap(), false)
            .with_reload_every(std::time::Duration::from_secs(3600));
        let eager = SearchServer::new(Arc::new(Mutex::new(Index::new())), "")
            .with_store_path(db.to_str().unwrap(), false);
        assert_eq!(total(&slow), "{\"total\":1");
        assert_eq!(total(&eager), "{\"total\":1");
        // a crawl publishes again: the throttled server keeps what it has
        std::thread::sleep(std::time::Duration::from_millis(20));
        publish(2);
        assert_eq!(total(&slow), "{\"total\":1");
        assert_eq!(total(&eager), "{\"total\":2");
        // loaded before serving: the first request doesn't load it again
        let started = SearchServer::new(Arc::new(Mutex::new(Index::new())), "")
            .with_store_path(db.to_str().unwrap(), false)
            .with_reload_every(std::time::Duration::from_secs(3600));
        assert_eq!(started.load_now().unwrap(), 2);
        std::thread::sleep(std::time::Duration::from_millis(20));
        publish(3);
        assert_eq!(total(&started), "{\"total\":2");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn api_crawl_reports_the_last_run_and_the_seeds() {
        let dir = std::env::temp_dir().join(format!("ws-crawl-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("index");
        let seeds = dir.join("seeds.txt");
        std::fs::write(
            &seeds,
            "# comment\nhttps://a.example/\n\nhttps://b.example/\n",
        )
        .unwrap();
        let srv = SearchServer::new(Arc::new(Mutex::new(Index::new())), "http://x")
            .with_store_path(db.to_string_lossy().to_string(), false)
            .with_seed_inbox(&seeds);
        // never crawled: no report
        assert_eq!(
            srv.api_crawl().body,
            "{\"seeds\":2,\"last\":null,\"requested\":null}"
        );
        let report = "{\"started\":1,\"finished\":2,\"error\":\"\",\"fetched\":3}";
        std::fs::write(
            format!("{}.crawl.json", db.display()),
            format!("{report}\n"),
        )
        .unwrap();
        assert_eq!(
            srv.api_crawl().body,
            format!("{{\"seeds\":2,\"last\":{report},\"requested\":null}}")
        );
        // a torn or foreign file is no report
        std::fs::write(format!("{}.crawl.json", db.display()), "{\"started\":1,").unwrap();
        assert_eq!(
            srv.api_crawl().body,
            "{\"seeds\":2,\"last\":null,\"requested\":null}"
        );
        // asking for a run: once, kept, and shown
        let first = srv.route("POST", "/api/crawl-now").body;
        assert!(
            first.starts_with("{\"requested\":") && first.ends_with(",\"already\":false}"),
            "{first}"
        );
        let at = first
            .trim_start_matches("{\"requested\":")
            .split(',')
            .next()
            .unwrap()
            .to_string();
        assert_eq!(
            srv.route("POST", "/api/crawl-now").body,
            format!("{{\"requested\":{at},\"already\":true}}")
        );
        assert!(srv
            .api_crawl()
            .body
            .ends_with(&format!(",\"requested\":{at}}}")));
        assert_eq!(
            srv.route("GET", "/api/crawl-now").status,
            404,
            "asking is a POST"
        );
        // no seed inbox: seeds unknown
        let bare = SearchServer::new(Arc::new(Mutex::new(Index::new())), "http://x");
        assert_eq!(
            bare.route("GET", "/api/crawl").body,
            "{\"seeds\":null,\"last\":null,\"requested\":null}"
        );
        assert_eq!(
            bare.route("POST", "/api/crawl-now").status,
            404,
            "no index on disk, nothing to crawl into"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn videos_route_prompt_and_rows() {
        let mut ix = Index::new();
        ix.replace_videos(
            1,
            "https://ex.com/v",
            "ex.com",
            &[crate::structured::Video {
                video_url: String::new(),
                embed_url: "https://yt/e".into(),
                watch_url: "https://yt/w".into(),
                title: "funny dogs".into(),
                thumbnail: "https://yt/t.jpg".into(),
                source: "youtube".into(),
                duration: Some(3723),
                context: String::new(),
            }],
        );
        let srv = SearchServer::new(Arc::new(Mutex::new(ix)), "http://x");
        assert!(srv
            .route("GET", "/videos")
            .body
            .contains("Enter a query to search videos"));
        let hit = srv.route("GET", "/videos?q=dogs").body;
        assert!(hit.contains("1 video result"));
        assert!(hit.contains("src='https://yt/t.jpg'"));
        assert!(hit.contains("1:02:03")); // duration H:MM:SS
        assert!(hit.contains("ex.com &middot; youtube &middot; 1:02:03"));
    }

    #[test]
    fn images_route_escapes_script_in_alt() {
        let mut ix = Index::new();
        ix.replace_images(
            1,
            "https://ex.com/p",
            "ex.com",
            &[crate::htmlparse::Image {
                src: "https://ex.com/a.jpg".into(),
                alt: "<script>alert(1)</script> cat".into(),
                title: String::new(),
                context: String::new(),
            }],
        );
        let srv = SearchServer::new(Arc::new(Mutex::new(ix)), "http://x");
        let body = srv.route("GET", "/images?q=cat").body;
        assert!(body.contains("&lt;script&gt;"));
        assert!(!body.contains("<script>alert"));
    }

    // Cross-check: the PURE renderers + duration formatter are byte-identical to
    // the Python `_render_images` / `_render_videos` / `_fmt_duration` /
    // `_vertical_tabs`. Goldens emitted by driving the real Python module.
    #[test]
    fn media_renderers_byte_identical_to_python() {
        // _fmt_duration
        assert_eq!(fmt_duration(None), "");
        assert_eq!(fmt_duration(Some(-1)), "");
        assert_eq!(fmt_duration(Some(0)), "0:00");
        assert_eq!(fmt_duration(Some(5)), "0:05");
        assert_eq!(fmt_duration(Some(65)), "1:05");
        assert_eq!(fmt_duration(Some(125)), "2:05");
        assert_eq!(fmt_duration(Some(3599)), "59:59");
        assert_eq!(fmt_duration(Some(3600)), "1:00:00");
        assert_eq!(fmt_duration(Some(3661)), "1:01:01");
        assert_eq!(fmt_duration(Some(7323)), "2:02:03");
        assert_eq!(fmt_duration(Some(3723)), "1:02:03");
        // _vertical_tabs (empty + query, active variations)
        assert_eq!(vertical_tabs("", "videos"), "<div class=tabs><a class='tab' href='/search'>Web</a><a class='tab' href='/search?type=news'>News</a><a class='tab' href='/images'>Images</a><a class='tab active' href='/videos'>Videos</a><a class='tab' href='/search?type=files'>Files</a></div>");
        assert_eq!(vertical_tabs("cats", "images"), "<div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab' href='/search?type=news&amp;q=cats'>News</a><a class='tab active' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div>");
        assert_eq!(vertical_tabs("foo bar & baz", "web"), "<div class=tabs><a class='tab active' href='/search?q=foo+bar+%26+baz'>Web</a><a class='tab' href='/search?type=news&amp;q=foo+bar+%26+baz'>News</a><a class='tab' href='/images?q=foo+bar+%26+baz'>Images</a><a class='tab' href='/videos?q=foo+bar+%26+baz'>Videos</a><a class='tab' href='/search?type=files&amp;q=foo+bar+%26+baz'>Files</a></div>");
        // _render_images: prompt / empty / rows
        assert_eq!(render_images("", &[]), "<main><div class=wrap><div class=tabs><a class='tab' href='/search'>Web</a><a class='tab' href='/search?type=news'>News</a><a class='tab active' href='/images'>Images</a><a class='tab' href='/videos'>Videos</a><a class='tab' href='/search?type=files'>Files</a></div><p class=meta>Enter a query to search images harvested from crawled pages (no image is fetched by the server).</p><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
        assert_eq!(render_images("cats", &[]), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab' href='/search?type=news&amp;q=cats'>News</a><a class='tab active' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div><p class=empty>No images matched <strong>cats</strong>.</p><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
        let imgs = vec![
            ImageResult {
                src: "https://ex.com/a.jpg".into(),
                alt: "A <cat> & dog".into(),
                title: "T1".into(),
                page_url: "https://ex.com/p1".into(),
                host: "ex.com".into(),
            },
            ImageResult {
                src: "https://ex.com/b.jpg".into(),
                alt: String::new(),
                title: String::new(),
                page_url: "https://ex.com/p2".into(),
                host: String::new(),
            },
        ];
        assert_eq!(render_images("cats", &imgs[..1]), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab' href='/search?type=news&amp;q=cats'>News</a><a class='tab active' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>1 image result</div><div class=imggrid><figure class=imgcard><a href='https://ex.com/p1' rel='noreferrer nofollow'><img class=thumb loading=lazy referrerpolicy=no-referrer src='https://ex.com/a.jpg' alt='A &lt;cat&gt; &amp; dog'></a><figcaption>A &lt;cat&gt; &amp; dog<span class=imghost>ex.com</span></figcaption></figure></div><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
        assert_eq!(render_images("cats", &imgs), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab' href='/search?type=news&amp;q=cats'>News</a><a class='tab active' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>2 image results</div><div class=imggrid><figure class=imgcard><a href='https://ex.com/p1' rel='noreferrer nofollow'><img class=thumb loading=lazy referrerpolicy=no-referrer src='https://ex.com/a.jpg' alt='A &lt;cat&gt; &amp; dog'></a><figcaption>A &lt;cat&gt; &amp; dog<span class=imghost>ex.com</span></figcaption></figure><figure class=imgcard><a href='https://ex.com/p2' rel='noreferrer nofollow'><img class=thumb loading=lazy referrerpolicy=no-referrer src='https://ex.com/b.jpg' alt=''></a><figcaption>https://ex.com/b.jpg<span class=imghost></span></figcaption></figure></div><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
        // _render_videos: prompt / empty / rows
        assert_eq!(render_videos("", &[]), "<main><div class=wrap><div class=tabs><a class='tab' href='/search'>Web</a><a class='tab' href='/search?type=news'>News</a><a class='tab' href='/images'>Images</a><a class='tab active' href='/videos'>Videos</a><a class='tab' href='/search?type=files'>Files</a></div><p class=meta>Enter a query to search videos harvested from crawled pages (no video or thumbnail is fetched by the server).</p><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
        assert_eq!(render_videos("dogs", &[]), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=dogs'>Web</a><a class='tab' href='/search?type=news&amp;q=dogs'>News</a><a class='tab' href='/images?q=dogs'>Images</a><a class='tab active' href='/videos?q=dogs'>Videos</a><a class='tab' href='/search?type=files&amp;q=dogs'>Files</a></div><p class=empty>No videos matched <strong>dogs</strong>.</p><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
        let vids = vec![
            VideoResult {
                video_url: String::new(),
                embed_url: "https://yt/embed/1".into(),
                watch_url: "https://yt/watch/1".into(),
                title: "Fun <b>clip</b> & more".into(),
                thumbnail_url: "https://yt/t1.jpg".into(),
                source: "youtube".into(),
                duration: Some(3723),
                page_url: "https://ex.com/v1".into(),
                host: "ex.com".into(),
            },
            VideoResult {
                video_url: "https://ex.com/x.mp4".into(),
                embed_url: String::new(),
                watch_url: String::new(),
                title: String::new(),
                thumbnail_url: String::new(),
                source: String::new(),
                duration: None,
                page_url: "https://ex.com/v2".into(),
                host: String::new(),
            },
        ];
        assert_eq!(render_videos("dogs", &vids), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=dogs'>Web</a><a class='tab' href='/search?type=news&amp;q=dogs'>News</a><a class='tab' href='/images?q=dogs'>Images</a><a class='tab active' href='/videos?q=dogs'>Videos</a><a class='tab' href='/search?type=files&amp;q=dogs'>Files</a></div><div class=meta>2 video results</div><div class=imggrid><figure class=imgcard><a href='https://ex.com/v1' rel='noreferrer nofollow'><img class=thumb loading=lazy referrerpolicy=no-referrer src='https://yt/t1.jpg' alt=''></a><figcaption>Fun &lt;b&gt;clip&lt;/b&gt; &amp; more<span class=imghost>ex.com &middot; youtube &middot; 1:02:03</span></figcaption></figure><figure class=imgcard><a href='https://ex.com/v2' rel='noreferrer nofollow'><div class='thumb noimg'>video</div></a><figcaption>https://ex.com/x.mp4<span class=imghost></span></figcaption></figure></div><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
    }

    // ---- pager verticals + elapsed (defects 1 and 3) -----------------------

    /// A [`SearchResponse`](crate::ranking::SearchResponse) with no rows but a
    /// stated `total`, so the pure renderer's pager/meta/empty-state bytes can be
    /// compared with the Python's for the same arguments. (Result ROWS are left
    /// out on purpose: the Rust `result_row` omits the `similar` link because
    /// `/similar` is deferred, a pre-existing divergence unrelated to these.)
    fn resp(total: usize) -> crate::ranking::SearchResponse {
        crate::ranking::SearchResponse {
            results: Vec::new(),
            total,
            query: crate::ranking::parse_query(""),
        }
    }

    /// Byte-identical to the Python `_render_results` for the pager + elapsed:
    /// the `news`/`files` verticals carry `type=` on every page link (`q`, `type`,
    /// `page` — the Python `_pg` insertion order), `web` carries none, and the
    /// meta line prints `%.3f` of the elapsed seconds handed in. Goldens emitted
    /// by driving the real Python module with `results=[]`.
    #[test]
    fn results_pager_and_elapsed_byte_identical_to_python() {
        // news: type= survives on both Prev and Next
        assert_eq!(render_results("cats", &resp(57), 3, "news", 0.012_345), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab active' href='/search?type=news&amp;q=cats'>News</a><a class='tab' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>About 57 results (0.012 seconds)</div><p class=empty>No pages matched <strong>cats</strong>. Try fewer or different terms.</p><div class=pager><a href='/search?q=cats&type=news&page=2'>&larr; Prev</a><span>Page 3 of 6</span><a href='/search?q=cats&type=news&page=4'>Next &rarr;</a></div><footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?q=cats'>JSON API</a></footer></div></main>");
        // files: same, with type=files
        assert_eq!(render_results("cats", &resp(57), 3, "files", 0.012_345), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab' href='/search?type=news&amp;q=cats'>News</a><a class='tab' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab active' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>About 57 results (0.012 seconds)</div><p class=empty>No pages matched <strong>cats</strong>. Try fewer or different terms.</p><div class=pager><a href='/search?q=cats&type=files&page=2'>&larr; Prev</a><span>Page 3 of 6</span><a href='/search?q=cats&type=files&page=4'>Next &rarr;</a></div><footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?q=cats'>JSON API</a></footer></div></main>");
        // web: no type= at all (the vertical-less default)
        assert_eq!(render_results("cats", &resp(57), 3, "web", 0.012_345), "<main><div class=wrap><div class=tabs><a class='tab active' href='/search?q=cats'>Web</a><a class='tab' href='/search?type=news&amp;q=cats'>News</a><a class='tab' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>About 57 results (0.012 seconds)</div><p class=empty>No pages matched <strong>cats</strong>. Try fewer or different terms.</p><div class=pager><a href='/search?q=cats&page=2'>&larr; Prev</a><span>Page 3 of 6</span><a href='/search?q=cats&page=4'>Next &rarr;</a></div><footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?q=cats'>JSON API</a></footer></div></main>");
        // first page (Next only), zero elapsed
        assert_eq!(render_results("cats", &resp(57), 1, "news", 0.0), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab active' href='/search?type=news&amp;q=cats'>News</a><a class='tab' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>About 57 results (0.000 seconds)</div><p class=empty>No pages matched <strong>cats</strong>. Try fewer or different terms.</p><div class=pager><span>Page 1 of 6</span><a href='/search?q=cats&type=news&page=2'>Next &rarr;</a></div><footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?q=cats'>JSON API</a></footer></div></main>");
        // last page (Prev only), elapsed rounded to 3 places
        assert_eq!(render_results("cats", &resp(57), 6, "files", 1.234_567_8), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab' href='/search?type=news&amp;q=cats'>News</a><a class='tab' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab active' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>About 57 results (1.235 seconds)</div><p class=empty>No pages matched <strong>cats</strong>. Try fewer or different terms.</p><div class=pager><a href='/search?q=cats&type=files&page=5'>&larr; Prev</a><span>Page 6 of 6</span></div><footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?q=cats'>JSON API</a></footer></div></main>");
        // a query needing percent-encoding, carried through every pager href
        assert_eq!(render_results("foo bar & baz", &resp(25), 2, "news", 0.5), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=foo+bar+%26+baz'>Web</a><a class='tab active' href='/search?type=news&amp;q=foo+bar+%26+baz'>News</a><a class='tab' href='/images?q=foo+bar+%26+baz'>Images</a><a class='tab' href='/videos?q=foo+bar+%26+baz'>Videos</a><a class='tab' href='/search?type=files&amp;q=foo+bar+%26+baz'>Files</a></div><div class=meta>About 25 results (0.500 seconds)</div><p class=empty>No pages matched <strong>foo bar &amp; baz</strong>. Try fewer or different terms.</p><div class=pager><a href='/search?q=foo+bar+%26+baz&type=news&page=1'>&larr; Prev</a><span>Page 2 of 3</span><a href='/search?q=foo+bar+%26+baz&type=news&page=3'>Next &rarr;</a></div><footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?q=foo+bar+%26+baz'>JSON API</a></footer></div></main>");
        // single page: no pager at all, singular "result"
        assert_eq!(render_results("cats", &resp(1), 1, "web", 0.001), "<main><div class=wrap><div class=tabs><a class='tab active' href='/search?q=cats'>Web</a><a class='tab' href='/search?type=news&amp;q=cats'>News</a><a class='tab' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>About 1 result (0.001 seconds)</div><p class=empty>No pages matched <strong>cats</strong>. Try fewer or different terms.</p><footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?q=cats'>JSON API</a></footer></div></main>");
        assert_eq!(render_results("cats", &resp(7), 1, "news", 0.25), "<main><div class=wrap><div class=tabs><a class='tab' href='/search?q=cats'>Web</a><a class='tab active' href='/search?type=news&amp;q=cats'>News</a><a class='tab' href='/images?q=cats'>Images</a><a class='tab' href='/videos?q=cats'>Videos</a><a class='tab' href='/search?type=files&amp;q=cats'>Files</a></div><div class=meta>About 7 results (0.250 seconds)</div><p class=empty>No pages matched <strong>cats</strong>. Try fewer or different terms.</p><footer><a href='/about'>About &amp; stats</a> &middot; <a href='/api/search?q=cats'>JSON API</a></footer></div></main>");
    }

    /// End to end through [`SearchServer::route`]: paging inside a vertical must
    /// stay in that vertical (every pager href keeps `type=`).
    #[test]
    fn route_pager_preserves_the_vertical() {
        // 12 docs => 2 pages of 10, so the pager renders. They are PDFs so they
        // survive the `files` vertical's downloadable-document filter too.
        let mut ix = Index::new();
        for i in 0..12 {
            ix.upsert_document(
                &format!("http://a/rust/{i}.pdf"),
                DocFields {
                    title: "Rust guide",
                    body: "learning rust programming today",
                    host: "a",
                    lang: "en",
                    fetched_at: 1_700_000_000.0,
                    http_status: 200,
                    content_type: "application/pdf",
                    ..DocFields::default()
                },
            );
        }
        let srv = SearchServer::new(Arc::new(Mutex::new(ix)), "http://x");

        for vertical in ["news", "files"] {
            let p1 = srv
                .route("GET", &format!("/search?q=rust&type={vertical}"))
                .body;
            assert!(
                p1.contains(&format!(
                    "href='/search?q=rust&type={vertical}&page=2'>Next"
                )),
                "page 1 of ?type={vertical} lost the vertical: {p1}"
            );
            // …and page 2 links back with it, so the vertical is never dropped.
            let p2 = srv
                .route("GET", &format!("/search?q=rust&type={vertical}&page=2"))
                .body;
            assert!(
                p2.contains(&format!(
                    "href='/search?q=rust&type={vertical}&page=1'>&larr; Prev"
                )),
                "page 2 of ?type={vertical} lost the vertical: {p2}"
            );
            assert!(
                !p1.contains("href='/search?q=rust&page="),
                "bare href leaked"
            );
        }
        // The plain web vertical still pages without a `type=`.
        let web = srv.route("GET", "/search?q=rust").body;
        assert!(web.contains("href='/search?q=rust&page=2'>Next"));
        assert!(!web.contains("type=news&page="));
    }

    /// The clock is real and reaches both outputs: the HTML meta line prints a
    /// `%.3f` number of seconds and the JSON carries a numeric
    /// `elapsed_seconds`, neither of them a constant zero.
    #[test]
    fn route_renders_measured_elapsed() {
        let srv = server_with_docs();
        let html = srv.route("GET", "/search?q=rust").body;
        let meta = html
            .split("<div class=meta>")
            .nth(1)
            .and_then(|s| s.split("</div>").next())
            .expect("meta line");
        // "About 1 result (D.DDD seconds)" — three decimals, from a real measurement.
        let secs = meta
            .rsplit('(')
            .next()
            .and_then(|s| s.split(" seconds)").next())
            .expect("elapsed");
        let (int, frac) = secs.split_once('.').expect("D.DDD");
        assert_eq!(frac.len(), 3, "meta={meta}");
        assert!(
            int.bytes().all(|b| b.is_ascii_digit()) && frac.bytes().all(|b| b.is_ascii_digit()),
            "meta={meta}"
        );
        assert!(secs.parse::<f64>().expect("a number") >= 0.0);

        let json = srv.route("GET", "/api/search?q=rust").body;
        let field = json
            .split("\"elapsed_seconds\":")
            .nth(1)
            .and_then(|s| s.split(',').next())
            .expect("elapsed_seconds");
        assert!(
            field.parse::<f64>().expect("a JSON number") >= 0.0,
            "json={json}"
        );
    }

    /// `%.3f`, member for member, against the Python format spec (both round the
    /// exact binary double, ties to even).
    #[test]
    fn elapsed_formatting_matches_python_percent_3f() {
        for (v, want) in [
            (0.0_f64, "0.000"),
            (0.000_4, "0.000"),
            (0.000_5, "0.001"), // 0.0005 is just above the tie in binary
            (0.001, "0.001"),
            (0.012_345, "0.012"),
            (0.25, "0.250"),
            (0.5, "0.500"),
            (1.234_567_8, "1.235"),
            (1.000_5, "1.000"), // an exact tie: to even
            (12.987_65, "12.988"),
        ] {
            assert_eq!(format!("{v:.3}"), want, "for {v}");
        }
    }

    // ---- /about frontier table (defect 2) ----------------------------------

    fn stats_fixture() -> Stats {
        Stats {
            docs: 3,
            hosts: 2,
            links: 5,
            oldest: Some(1_600_000_000.0),
            newest: Some(1_700_000_000.0),
            top_hosts: vec![("a.example".to_string(), 2), ("b.example".to_string(), 1)],
            languages: vec![("en".to_string(), 3)],
        }
    }

    fn counts(pairs: &[(&str, usize)]) -> BTreeMap<String, usize> {
        pairs.iter().map(|(k, v)| ((*k).to_string(), *v)).collect()
    }

    /// Byte-identical to the Python `_render_about`, with and without the
    /// Frontier section. Goldens emitted by driving the real Python module.
    #[test]
    fn about_frontier_table_byte_identical_to_python() {
        let st = stats_fixture();
        // Present: one row per status, ordered by status name, counts escaped.
        let fr = counts(&[
            ("done", 7),
            ("error", 1),
            ("leased", 2),
            ("queued", 4),
            ("skipped", 3),
        ]);
        assert_eq!(render_about(&st, Some(&fr)), "<main><div class=wrap><h1>Index statistics</h1><table class=stats><tr><td>Documents indexed</td><td>3</td></tr><tr><td>Distinct hosts</td><td>2</td></tr><tr><td>Link edges</td><td>5</td></tr><tr><td>Newest fetch</td><td>2023-11-14</td></tr><tr><td>Oldest fetch</td><td>2020-09-13</td></tr></table><h2>Top hosts</h2><table class=stats><tr><td>a.example</td><td>2</td></tr><tr><td>b.example</td><td>1</td></tr></table><h2>Languages</h2><table class=stats><tr><td>en</td><td>3</td></tr></table><h2>Frontier</h2><table class=stats><tr><td>done</td><td>7</td></tr><tr><td>error</td><td>1</td></tr><tr><td>leased</td><td>2</td></tr><tr><td>queued</td><td>4</td></tr><tr><td>skipped</td><td>3</td></tr></table><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
        // Absent (no handle) and EMPTY (a frontier with nothing in it) both omit
        // the section — the Python's falsy-empty-dict behaviour.
        let without = "<main><div class=wrap><h1>Index statistics</h1><table class=stats><tr><td>Documents indexed</td><td>3</td></tr><tr><td>Distinct hosts</td><td>2</td></tr><tr><td>Link edges</td><td>5</td></tr><tr><td>Newest fetch</td><td>2023-11-14</td></tr><tr><td>Oldest fetch</td><td>2020-09-13</td></tr></table><h2>Top hosts</h2><table class=stats><tr><td>a.example</td><td>2</td></tr><tr><td>b.example</td><td>1</td></tr></table><h2>Languages</h2><table class=stats><tr><td>en</td><td>3</td></tr></table><footer><a href='/'>&larr; Back to search</a></footer></div></main>";
        assert_eq!(render_about(&st, None), without);
        assert_eq!(render_about(&st, Some(&BTreeMap::new())), without);
        // A status name carrying markup is escaped, never rendered live.
        let nasty = counts(&[("a<b>&\"'", 1)]);
        let esc_st = Stats {
            top_hosts: vec![("<b>&x</b>".to_string(), 1)],
            languages: Vec::new(),
            ..stats_fixture()
        };
        assert_eq!(render_about(&esc_st, Some(&nasty)), "<main><div class=wrap><h1>Index statistics</h1><table class=stats><tr><td>Documents indexed</td><td>3</td></tr><tr><td>Distinct hosts</td><td>2</td></tr><tr><td>Link edges</td><td>5</td></tr><tr><td>Newest fetch</td><td>2023-11-14</td></tr><tr><td>Oldest fetch</td><td>2020-09-13</td></tr></table><h2>Top hosts</h2><table class=stats><tr><td>&lt;b&gt;&amp;x&lt;/b&gt;</td><td>1</td></tr></table><h2>Frontier</h2><table class=stats><tr><td>a&lt;b&gt;&amp;&quot;&#x27;</td><td>1</td></tr></table><footer><a href='/'>&larr; Back to search</a></footer></div></main>");
    }

    /// End to end through [`SearchServer::route`]: `/about` (and its `/stats`
    /// alias) renders the live [`Frontier::counts`] when the server holds a
    /// frontier, and omits the section when it does not.
    #[test]
    fn route_about_renders_the_live_frontier() {
        let mut fr = Frontier::new();
        fr.add("http://a/1", "a", 0);
        fr.add("http://a/2", "a", 0);
        fr.add("http://b/1", "b", 0);
        fr.complete("http://a/1", "done", None);
        fr.complete("http://b/1", "error", Some("boom"));
        let fr = Arc::new(Mutex::new(fr));

        let ix = Arc::new(Mutex::new(Index::new()));
        let with = SearchServer::with_frontier(ix.clone(), fr.clone(), "http://x");
        for path in ["/about", "/stats"] {
            let body = with.route("GET", path).body;
            assert!(body.contains("<h2>Frontier</h2>"), "{path}: {body}");
            assert!(body.contains("<tr><td>done</td><td>1</td></tr>"), "{body}");
            assert!(body.contains("<tr><td>error</td><td>1</td></tr>"), "{body}");
            assert!(
                body.contains("<tr><td>queued</td><td>1</td></tr>"),
                "{body}"
            );
        }
        // The table tracks the live frontier: queue one more and it moves.
        fr.lock().unwrap().add("http://c/1", "c", 0);
        assert!(with
            .route("GET", "/about")
            .body
            .contains("<tr><td>queued</td><td>2</td></tr>"));

        // A server built with `new` (the `websearch serve` path — a restored
        // snapshot carries no frontier) omits the section entirely.
        let without = SearchServer::new(ix, "http://x");
        let body = without.route("GET", "/about").body;
        assert!(!body.contains("Frontier"), "{body}");
        assert!(body.contains("Documents indexed"), "{body}");
    }

    /// An EMPTY live frontier omits the section too — matching the Python, where
    /// `stats(conn)["frontier"]` is a falsy empty dict before anything is queued.
    #[test]
    fn route_about_omits_an_empty_frontier() {
        let srv = SearchServer::with_frontier(
            Arc::new(Mutex::new(Index::new())),
            Arc::new(Mutex::new(Frontier::new())),
            "http://x",
        );
        assert!(!srv.route("GET", "/about").body.contains("Frontier"));
    }
}

#[cfg(test)]
mod audit_regression {
    use super::*;
    use crate::ranking::SearchResult;

    fn result_with_url(url: &str) -> SearchResult {
        SearchResult {
            url: url.to_string(),
            title: "Click me".to_string(),
            description: String::new(),
            snippet: "a snippet".to_string(),
            host: "evil.example".to_string(),
            fetched_at: 1_700_000_000.0,
            score: 1.0,
            lang: "en".to_string(),
            simhash: 0,
        }
    }

    /// `href`/`src` must be scheme-checked, not just HTML-escaped: escaping does
    /// nothing to a `javascript:` URL. Today's crawler only stores http(s), but
    /// `federation.rs` takes shard-supplied URLs as given, so the renderer has to
    /// defend itself.
    #[test]
    fn a_javascript_url_is_not_rendered_as_a_link() {
        for bad in [
            "javascript:alert(1)",
            "JavaScript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "vbscript:msgbox(1)",
            "file:///etc/passwd",
        ] {
            let row = result_row(&result_with_url(bad));
            assert!(
                !row.contains("<a href="),
                "{bad} was rendered as a link: {row}"
            );
            // The content survives — only the anchor is dropped.
            assert!(row.contains("Click me"), "{bad} lost its title: {row}");
            assert!(row.contains("a snippet"));
        }
        // An ordinary result is still a link, unchanged.
        let ok = result_row(&result_with_url("https://ex.com/p"));
        assert!(ok.contains("<h2><a href='https://ex.com/p'>Click me</a></h2>"));
    }

    /// The media verticals put remote URLs in `src` as well as `href`; both are
    /// gated, and a refused thumbnail degrades to the "no image" placeholder
    /// rather than taking the card with it.
    #[test]
    fn media_cards_refuse_non_http_srcs_but_keep_the_card() {
        let imgs = vec![ImageResult {
            src: "javascript:alert(1)".into(),
            alt: "pic".into(),
            title: String::new(),
            page_url: "javascript:alert(2)".into(),
            host: "evil.example".into(),
        }];
        let html = render_images("cats", &imgs);
        assert!(!html.contains("javascript:"), "{html}");
        assert!(html.contains("<div class='thumb noimg'>image</div>"));
        assert!(
            html.contains("pic"),
            "the caption was dropped with the link"
        );

        let vids = vec![VideoResult {
            video_url: String::new(),
            embed_url: String::new(),
            watch_url: String::new(),
            title: "clip".into(),
            thumbnail_url: "data:image/svg+xml,<svg onload=alert(1)>".into(),
            source: String::new(),
            duration: None,
            page_url: "javascript:alert(3)".into(),
            host: "evil.example".into(),
        }];
        let html = render_videos("dogs", &vids);
        assert!(
            !html.contains("javascript:") && !html.contains("data:"),
            "{html}"
        );
        assert!(html.contains("<div class='thumb noimg'>video</div>"));
        assert!(html.contains("clip"));
    }
}

/// Feature tests for the query language, the OpenSearch descriptor and the Atom
/// feeds — the three things a user can point a browser or a reader at.
#[cfg(test)]
mod feature_tests {
    use super::*;
    use crate::index::{DocFields, Index};

    fn server() -> SearchServer {
        let mut ix = Index::new();
        for (url, title, body, host, ct, fa) in [
            (
                "http://good.example/rust",
                "Rust guide",
                "learning rust programming today",
                "good.example",
                "text/html",
                1_700_000_000.0,
            ),
            (
                "http://blog.spam.example/rust",
                "Rust spam",
                "learning rust programming today",
                "blog.spam.example",
                "text/html",
                1_600_000_000.0,
            ),
            (
                "http://good.example/paper.pdf",
                "Rust paper",
                "a rust paper about programming",
                "good.example",
                "application/pdf",
                1_650_000_000.0,
            ),
        ] {
            ix.upsert_document(
                url,
                DocFields {
                    title,
                    body,
                    host,
                    lang: "en",
                    content_type: ct,
                    fetched_at: fa,
                    http_status: 200,
                    ..DocFields::default()
                },
            );
        }
        SearchServer::new(Arc::new(Mutex::new(ix)), "http://s.example/").with_site_name("Nodetest")
    }

    // ---- 9: the query language, end to end through the search box ----------

    #[test]
    fn the_search_box_accepts_the_operators() {
        let srv = server();

        // site: narrows to the host and its subdomains.
        let only_good = srv.route("GET", "/search?q=rust+site%3Agood.example");
        assert!(only_good.body.contains("http://good.example/rust"));
        assert!(!only_good.body.contains("http://blog.spam.example/rust"));

        // -site: removes a host (and everything under it) and leaves the rest.
        let no_spam = srv.route("GET", "/search?q=rust+-site%3Aspam.example");
        assert!(no_spam.body.contains("http://good.example/rust"));
        assert!(
            !no_spam.body.contains("http://blog.spam.example/rust"),
            "-site: did not exclude a subdomain of the named host"
        );

        // filetype: uses the recorded content type.
        let pdfs = srv.route("GET", "/search?q=rust+filetype%3Apdf");
        assert!(pdfs.body.contains("paper.pdf"));
        assert!(!pdfs.body.contains("http://good.example/rust\""));

        // A phrase must appear in order and adjacent.
        let phrase = srv.route("GET", "/search?q=%22rust+programming%22");
        assert!(phrase.body.contains("http://good.example/rust"));
        let absent = srv.route("GET", "/search?q=%22programming+rust%22");
        assert!(absent.body.contains("No pages matched"));

        // Date bounds are on the crawl date.
        let recent = srv.route("GET", "/search?q=rust+after%3A2023-01-01");
        assert!(recent.body.contains("http://good.example/rust"));
        assert!(!recent.body.contains("http://blog.spam.example/rust"));
    }

    /// The parse is shown back to the user. Without it, `-site:typo` looks
    /// exactly like a query that happened to find nothing.
    #[test]
    fn the_results_page_shows_the_active_filters() {
        let srv = server();
        let r = srv.route(
            "GET",
            "/search?q=rust+site%3Agood.example+-site%3Aspam.example+filetype%3Apdf+-java+%22rust+paper%22",
        );
        let b = &r.body;
        assert!(b.contains("Filters:"), "no filter line: {b}");
        assert!(b.contains("site:good.example"));
        assert!(b.contains("-site:spam.example"));
        assert!(b.contains("filetype:pdf"));
        assert!(
            b.contains("&quot;rust paper&quot;"),
            "phrase not shown: {b}"
        );
        assert!(b.contains("-java"));
        // A query with no operators shows no filter line at all.
        assert!(!srv.route("GET", "/search?q=rust").body.contains("Filters:"));
    }

    /// The box is repopulated with what was typed, operators and all, so the
    /// query can be edited rather than retyped.
    #[test]
    fn the_search_box_keeps_the_raw_query() {
        let srv = server();
        let r = srv.route("GET", "/search?q=rust+-site%3Aspam.example");
        assert!(
            r.body.contains("value='rust -site:spam.example'"),
            "{}",
            r.body
        );
    }

    /// The JSON API reports the negative host filter alongside the positive one.
    #[test]
    fn the_api_reports_the_parsed_filters() {
        let srv = server();
        let r = srv.route("GET", "/api/search?q=rust+-site%3Aspam.example");
        assert!(r.body.contains("\"site\":null"));
        assert!(r.body.contains("\"not_site\":[\"spam.example\"]"));
        assert!(!r.body.contains("blog.spam.example"));
    }

    // ---- 10: the OpenSearch descriptor --------------------------------------

    #[test]
    fn opensearch_is_complete_and_config_derived() {
        let srv = server();
        let r = srv.route("GET", "/opensearch.xml");
        assert_eq!(r.status, 200);
        assert_eq!(
            r.ctype,
            "application/opensearchdescription+xml; charset=utf-8"
        );
        let b = &r.body;
        assert!(b.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"));
        assert!(b.contains("<ShortName>Nodetest</ShortName>"), "{b}");
        // The base URL is the configured one, with its trailing slash normalised.
        assert!(
            b.contains("template=\"http://s.example/search?q={searchTerms}\""),
            "{b}"
        );
        assert!(b.contains("template=\"http://s.example/api/search?q={searchTerms}\""));
        // The suggestions endpoint the address bar completes from.
        assert!(
            b.contains(
                "<Url type=\"application/x-suggestions+json\" method=\"get\" \
template=\"http://s.example/suggest?q={searchTerms}\"/>"
            ),
            "no suggestions URL: {b}"
        );
        assert!(b.contains("type=\"application/atom+xml\""));
        assert!(b.ends_with("</OpenSearchDescription>\n"));
    }

    /// Every page links the descriptor with the right `rel`/`type`, which is how
    /// a browser discovers it — and the link's title is the configured name.
    #[test]
    fn every_page_links_the_descriptor() {
        let srv = server();
        for path in ["/", "/search?q=rust", "/about", "/images?q=rust", "/nope"] {
            let b = srv.route("GET", path).body;
            assert!(
                b.contains(
                    "<link rel=search type='application/opensearchdescription+xml' \
title='Nodetest' href=/opensearch.xml>"
                ),
                "{path} does not advertise the descriptor: {b}"
            );
        }
    }

    /// A site name with XML metacharacters can't break the descriptor: a `&` in
    /// the config value would otherwise make the document unparseable.
    #[test]
    fn a_hostile_site_name_cannot_break_the_descriptor() {
        let srv = SearchServer::new(Arc::new(Mutex::new(Index::new())), "http://s/&<>")
            .with_site_name("A & B </ShortName><script>");
        let b = srv.route("GET", "/opensearch.xml").body;
        assert!(!b.contains("<script>"), "{b}");
        assert!(b.contains("A &amp; B &lt;/ShortName&gt;&lt;script&gt;"));
        assert_eq!(b.matches("</OpenSearchDescription>").count(), 1);
    }

    // ---- 11: saved searches as Atom feeds -----------------------------------

    #[test]
    fn a_search_can_be_subscribed_to_as_atom() {
        let srv = server();
        let r = srv.route("GET", "/search?q=rust&format=atom");
        assert_eq!(r.status, 200);
        assert_eq!(r.ctype, "application/atom+xml; charset=utf-8");
        let b = &r.body;
        assert!(
            b.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<feed "),
            "{b}"
        );
        assert!(b.contains("<title>Nodetest — rust</title>"));
        // Absolute links: a reader has no page to resolve against.
        assert!(b.contains(
            "<link rel=\"self\" type=\"application/atom+xml\" \
href=\"http://s.example/search?q=rust&amp;format=atom\"/>"
        ));
        assert!(b.contains(
            "<link rel=\"alternate\" type=\"text/html\" href=\"http://s.example/search?q=rust\"/>"
        ));
        // One entry per result, each identified by its document URL.
        assert_eq!(b.matches("<entry>").count(), 3);
        assert!(b.contains("<id>http://good.example/rust</id>"));
        // <updated> is the newest crawled document, not now().
        assert!(b.contains("<updated>2023-11-14T22:13:20Z</updated>"));
        assert!(b.ends_with("</feed>\n"));
    }

    /// The feed honours the same query language and vertical as the HTML page —
    /// it is the same search, rendered differently.
    #[test]
    fn the_feed_is_the_same_search() {
        let srv = server();
        let html = srv.route("GET", "/search?q=rust+-site%3Aspam.example");
        let atom = srv.route("GET", "/search?q=rust+-site%3Aspam.example&format=atom");
        assert!(html.body.contains("http://good.example/rust"));
        assert!(atom.body.contains("<id>http://good.example/rust</id>"));
        assert!(!atom.body.contains("blog.spam.example"));

        // A vertical carries into the feed's own self link, so subscribing to
        // "Files" stays subscribed to Files.
        let files = srv.route("GET", "/search?q=rust&type=files&format=atom");
        assert!(files.body.contains("type=files"), "{}", files.body);
        assert!(files.body.contains("paper.pdf"));
        assert!(!files.body.contains("<id>http://good.example/rust</id>"));
    }

    /// A results page advertises its feed in `<head>`, which is how a no-JS
    /// browser or reader offers to subscribe.
    #[test]
    fn the_results_page_advertises_its_feed() {
        let srv = server();
        let b = srv.route("GET", "/search?q=rust").body;
        assert!(
            b.contains(
                "<link rel=alternate type='application/atom+xml' title='astrx search feed' \
href='/search?q=rust&amp;format=atom'>"
            ),
            "{b}"
        );
        // The home page has no query, so it advertises no feed.
        assert!(!srv.route("GET", "/").body.contains("application/atom+xml"));

        // …but a feed request for an empty query is still a feed, not the HTML
        // home page: an empty subscription must stay empty, not break.
        let empty = srv.route("GET", "/search?q=&format=atom");
        assert_eq!(empty.ctype, "application/atom+xml; charset=utf-8");
        assert!(empty.body.contains("<feed "));
        assert!(!empty.body.contains("<entry>"));
    }

    /// The two renderers are independent: HTML escaping in the page, XML escaping
    /// in the feed, and neither leaks the other's rules.
    #[test]
    fn the_html_and_atom_renderers_do_not_share_escaping() {
        let mut ix = Index::new();
        ix.upsert_document(
            "http://x.example/p?a=1&b=2",
            DocFields {
                title: "Tom & Jerry <b>\u{2}</b>",
                body: "rust content here",
                host: "x.example",
                lang: "en",
                fetched_at: 1_700_000_000.0,
                http_status: 200,
                ..DocFields::default()
            },
        );
        let srv = SearchServer::new(Arc::new(Mutex::new(ix)), "http://s.example");

        let html = srv.route("GET", "/search?q=rust").body;
        assert!(html.contains("Tom &amp; Jerry &lt;b&gt;"));
        assert!(!html.contains("<b>\u{2}</b>"));

        let atom = srv.route("GET", "/search?q=rust&format=atom").body;
        assert!(
            atom.contains("<title>Tom &amp; Jerry &lt;b&gt;&lt;/b&gt;</title>"),
            "{atom}"
        );
        // The C0 control is REMOVED, not escaped: XML has no way to carry it, and
        // a feed containing one is rejected outright by every reader.
        assert!(!atom.contains('\u{2}'));
        assert!(!atom.contains("&#x2;"));
        // HTML's `&#x27;` form never appears in the feed; XML's `&apos;` is used.
        assert!(!atom.contains("&#x27;"));
        assert!(atom.contains("<id>http://x.example/p?a=1&amp;b=2</id>"));
    }
    #[test]
    fn a_site_is_named_by_its_shortest_titled_page() {
        let mut ix = Index::new();
        for (url, title) in [
            ("https://a.example/", "  "),
            ("https://a.example/about", "About A"),
            ("https://a.example/a/much/longer", "Deep"),
            ("https://b.example/x", ""),
        ] {
            ix.upsert_document(
                url,
                DocFields {
                    title,
                    body: "words",
                    host: url.split('/').nth(2).unwrap_or(""),
                    fetched_at: 5.0,
                    http_status: 200,
                    ..DocFields::default()
                },
            );
        }
        let srv = SearchServer::new(Arc::new(Mutex::new(ix)), "");
        let body = srv.route("GET", "/api/hosts?sort=host").body;
        assert!(
            body.contains("{\"host\":\"a.example\",\"title\":\"About A\",\"pages\":3")
                && body.contains("{\"host\":\"b.example\",\"title\":\"\",\"pages\":1"),
            "{body}"
        );
    }

    #[test]
    fn the_admin_lists_the_index_and_takes_sites_out() {
        let base = std::env::temp_dir().join(format!("web-admin-index-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let mut ix = Index::new();
        for (url, title, t) in [
            (
                "https://www.reddit.com/r/lighthouses",
                "lighthouse photos",
                10.0,
            ),
            ("https://old.reddit.com/r/boats", "lighthouse boats", 11.0),
            ("https://reddit.com/", "front page lighthouse", 12.0),
            ("https://keepers.example/a", "lighthouse keepers", 13.0),
            ("https://keepers.example/b", "keepers' log", 14.0),
        ] {
            ix.upsert_document(
                url,
                DocFields {
                    title,
                    body: title,
                    host: url.split('/').nth(2).unwrap_or(""),
                    fetched_at: t,
                    http_status: 200,
                    ..DocFields::default()
                },
            );
        }
        let db = base.join("index");
        crawlcore::atomicfile::write_atomic(&db, &ix.snapshot()).unwrap();
        let seeds = base.join("seeds.txt");
        std::fs::write(
            &seeds,
            "# mine\nhttps://reddit.com/\nhttps://www.reddit.com/r/x\nhttps://keepers.example/\n",
        )
        .unwrap();
        let srv = SearchServer::new(Arc::new(Mutex::new(Index::new())), "")
            .with_store_path(db.to_str().unwrap(), false)
            .with_seed_inbox(&seeds);

        // what is in it
        let hosts = srv.route("GET", "/api/hosts").body;
        assert!(hosts.starts_with("{\"total\":4,\"page\":1,\"limit\":50,\"hosts\":[{\"host\":\"keepers.example\",\"title\":\"lighthouse keepers\",\"pages\":2,\"last_fetched\":14}"), "{hosts}");
        let by_name = srv
            .route("GET", "/api/hosts?sort=host&q=REDDIT&limit=1&page=2")
            .body;
        assert_eq!(by_name, "{\"total\":3,\"page\":2,\"limit\":1,\"hosts\":[{\"host\":\"reddit.com\",\"title\":\"front page lighthouse\",\"pages\":1,\"last_fetched\":12}]}");
        let pages = srv
            .route("GET", "/api/pages?host=keepers.example&q=LOG")
            .body;
        assert_eq!(pages, "{\"total\":1,\"page\":1,\"limit\":50,\"pages\":[{\"url\":\"https://keepers.example/b\",\"title\":\"keepers' log\",\"fetched_at\":14,\"status\":200}]}");
        assert!(srv
            .route("GET", "/api/pages")
            .body
            .starts_with("{\"total\":5,"));
        assert_eq!(srv.route("GET", "/api/seeds").body,
            "{\"seeds\":[\"https://reddit.com/\",\"https://www.reddit.com/r/x\",\"https://keepers.example/\"]}");

        // a seed out, comments kept
        assert_eq!(
            srv.route("POST", "/api/seeds/remove?url=https://keepers.example/")
                .body,
            "{\"removed\":1}"
        );
        assert_eq!(
            std::fs::read_to_string(&seeds).unwrap(),
            "# mine\nhttps://reddit.com/\nhttps://www.reddit.com/r/x\n"
        );

        // the site out: from every answer at once, its subdomains too, and its seeds
        let r = srv.route("POST", "/api/exclude?host=Reddit.com");
        assert_eq!(r.body, "{\"changed\":true,\"seeds_removed\":2}");
        assert_eq!(std::fs::read_to_string(&seeds).unwrap(), "# mine\n");
        assert!(srv
            .route("GET", "/api/hosts")
            .body
            .starts_with("{\"total\":1,"));
        let found = srv.route("GET", "/api/search?q=lighthouse").body;
        assert!(
            found.contains("keepers.example") && !found.contains("reddit"),
            "{found}"
        );
        assert_eq!(
            srv.route("GET", "/api/excluded").body,
            "{\"hosts\":[\"reddit.com\"],\"urls\":[]}"
        );
        // one page out
        assert_eq!(
            srv.route("POST", "/api/exclude?url=https://keepers.example/b")
                .body,
            "{\"changed\":true,\"seeds_removed\":0}"
        );
        assert!(srv
            .route("GET", "/api/pages")
            .body
            .starts_with("{\"total\":1,"));
        // bad requests
        assert_eq!(srv.route("POST", "/api/exclude?host=a&url=b").status, 400);
        assert_eq!(
            srv.route("POST", "/api/exclude?url=javascript:alert(1)")
                .status,
            400
        );
        // given back: the index on disk was never touched by serve
        assert_eq!(
            srv.route("POST", "/api/allow?host=reddit.com").body,
            "{\"changed\":true,\"seeds_removed\":0}"
        );
        assert_eq!(
            srv.route("POST", "/api/allow?host=reddit.com").body,
            "{\"changed\":false,\"seeds_removed\":0}"
        );
        assert!(srv
            .route("GET", "/api/hosts")
            .body
            .starts_with("{\"total\":4,"));
        assert!(
            srv.route("GET", "/api/pages")
                .body
                .starts_with("{\"total\":4,"),
            "the page excluded by address stays out"
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn two_installs_exchange_their_indexes() {
        use crate::exchange;
        let base = std::env::temp_dir().join(format!("web-exchange-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let doc = |ix: &mut Index, url: &str, text: &str, t: f64| {
            ix.upsert_document(
                url,
                DocFields {
                    title: text,
                    body: text,
                    host: url.split('/').nth(2).unwrap_or(""),
                    fetched_at: t,
                    http_status: 200,
                    ..DocFields::default()
                },
            );
        };
        // install A publishes; B pulls from A and searches both
        let seed_a = crawlcore::hash::sha256(b"install a");
        let mut a_ix = Index::new();
        doc(
            &mut a_ix,
            "https://a.example/lighthouse",
            "lighthouse keeper diary",
            10.0,
        );
        doc(
            &mut a_ix,
            "https://shared.example/",
            "harbour map from a",
            11.0,
        );
        let a_path = base.join("a.db");
        crawlcore::atomicfile::write_atomic(&a_path, &a_ix.snapshot()).unwrap();
        let a = SearchServer::new(Arc::new(Mutex::new(Index::new())), "")
            .with_store_path(a_path.to_str().unwrap(), false)
            .with_exchange_key(seed_a);
        let status = a.route("GET", "/api/exchange/status").body;
        let key_a = crawlcore::hash::to_hex(&crawlcore::ed25519::public_key(&seed_a));
        assert!(
            status.contains(&format!("\"publishing\":true,\"key\":\"{key_a}\"")),
            "{status}"
        );

        let mut b_ix = Index::new();
        doc(
            &mut b_ix,
            "https://shared.example/",
            "harbour map from b",
            12.0,
        );
        let b_path = base.join("b.db");
        crawlcore::atomicfile::write_atomic(&b_path, &b_ix.snapshot()).unwrap();
        let peers = base.join("peers");
        let list = exchange::parse_peers(&format!("{key_a} http://installa.onion Install A")).0;
        let fetch = |url: &str| -> Result<String, String> {
            let target = url.strip_prefix("http://installa.onion").unwrap();
            let r = a.route("GET", target);
            if r.status == 200 {
                Ok(r.body)
            } else {
                Err(format!("HTTP {}", r.status))
            }
        };
        let reports = exchange::pull(&peers, &list, 5, 100, &fetch);
        assert_eq!((reports[0].docs, reports[0].error.as_str()), (2, ""));

        let b = SearchServer::new(Arc::new(Mutex::new(Index::new())), "")
            .with_store_path(b_path.to_str().unwrap(), false)
            .with_peer_dir(&peers);
        let r = b.route("GET", "/api/search?q=lighthouse").body;
        assert!(
            r.contains("https://a.example/lighthouse") && r.contains("\"peer\":\"Install A\""),
            "{r}"
        );
        // our own copy of an address wins, and isn't marked
        let r = b.route("GET", "/api/search?q=harbour").body;
        assert!(
            r.contains("harbour map from b") && !r.contains("from a") && !r.contains("\"peer\""),
            "{r}"
        );
        // B doesn't publish, and wouldn't pass A's documents on
        assert_eq!(b.route("GET", "/api/exchange").status, 404);
        let b2 = SearchServer::new(Arc::new(Mutex::new(Index::new())), "")
            .with_store_path(b_path.to_str().unwrap(), false)
            .with_peer_dir(&peers)
            .with_exchange_key(crawlcore::hash::sha256(b"install b"));
        let _ = b2.route("GET", "/healthz");
        let batch = b2.route("GET", "/api/exchange?since=0").body;
        assert!(
            batch.contains("count 1\n") && !batch.contains("lighthouse"),
            "{batch}"
        );
        let st = b.route("GET", "/api/exchange/status").body;
        assert!(
            st.contains("\"publishing\":false,\"key\":null,\"pulling\":true")
                && st.contains("\"name\":\"Install A\",")
                && st.contains("\"docs\":2,"),
            "{st}"
        );
        // A drops out of the list: B forgets its documents at the next refresh
        exchange::pull(&peers, &[], 5, 200, &fetch);
        let r = b.route("GET", "/api/search?q=lighthouse").body;
        assert!(!r.contains("a.example"), "{r}");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn running_reader_adopts_blob_and_segment_publications() {
        for segmented in [false, true] {
            let path = std::env::temp_dir()
                .join(format!("web-refresh-{}-{segmented}", std::process::id()));
            let srv = SearchServer::new(Arc::new(Mutex::new(Index::new())), "")
                .with_store_path(path.to_str().unwrap(), segmented);
            assert_eq!(srv.route("GET", "/healthz").status, 200);
            let mut ix = Index::new();
            ix.upsert_document(
                "http://a/one",
                DocFields {
                    title: "publicationtest",
                    body: "publicationtest",
                    host: "a",
                    ..DocFields::default()
                },
            );
            if segmented {
                crate::segindex::SegmentedIndex::open(&path)
                    .unwrap()
                    .write_whole(&mut ix)
                    .unwrap();
            } else {
                crawlcore::atomicfile::write_atomic(&path, &ix.snapshot()).unwrap();
            }
            let reply = srv.route("GET", "/api/search?q=publicationtest");
            assert_eq!(reply.status, 200);
            assert!(reply.body.contains("http://a/one"), "{}", reply.body);
            let generation = srv.route("GET", "/api/storage").body;
            assert!(!generation.contains("null"));
            if segmented {
                // A higher corrupt publication must fail, not fall back or repair it.
                std::fs::write(
                    path.join("manifest-99999999999999999999"),
                    b"not a numeric u64",
                )
                .unwrap();
                std::fs::write(path.join("manifest-00000000000000000999"), b"broken").unwrap();
            } else {
                crawlcore::atomicfile::write_atomic(&path, b"broken").unwrap();
            }
            assert_eq!(
                srv.route("GET", "/api/search?q=publicationtest").status,
                503
            );
            if segmented {
                std::fs::remove_dir_all(path).unwrap();
            } else {
                std::fs::remove_file(path).unwrap();
            }
        }
    }
}
