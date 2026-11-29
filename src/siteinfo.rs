//! What the index knows about one site, and the stored text of one page.
//!
//! Two read-only reports for the JSON API, so a front-end can show:
//!
//! * a **site page**: how many of the host's pages are indexed and how fresh
//!   they are, its authority, its best-ranked pages, and which other hosts
//!   link to it and which it links to (`/api/site?host=`);
//! * a **cached copy**: the text of a page as it was when crawled, so a
//!   visitor can read it without visiting the site (`/api/cached?url=`).
//!
//! Both are built from what the crawl already stores (documents and the link
//! graph); nothing is fetched. The link counts walk the whole graph once per
//! request, which is linear in the number of edges and bounded by
//! [`MAX_EDGES_SCANNED`], so a huge index answers with partial counts (and
//! says so) rather than slowly.

use crate::canonical::host_of;
use crate::index::{Document, Index};
use std::collections::{BTreeMap, HashMap};

/// The most best-ranked pages listed.
pub const TOP_PAGES: usize = 20;
/// The most linking or linked hosts listed.
pub const TOP_HOSTS: usize = 20;
/// The most link edges looked at for one report.
pub const MAX_EDGES_SCANNED: usize = 5_000_000;
/// The most text a cached copy returns.
pub const CACHED_TEXT_MAX: usize = 200 * 1024;

/// One page in a site report.
#[derive(Clone, Debug, PartialEq)]
pub struct SitePage {
    pub url: String,
    pub title: String,
    pub fetched_at: f64,
}

/// What the index knows about one host.
#[derive(Clone, Debug, PartialEq)]
pub struct SiteReport {
    /// The host, lower-cased.
    pub host: String,
    /// Its indexed pages.
    pub pages: usize,
    /// The oldest and newest fetch among them.
    pub first_fetched: Option<f64>,
    pub last_fetched: Option<f64>,
    /// Cross-domain authority (0..1), when the ranking pass has run.
    pub authority: Option<f64>,
    /// The mean page quality ([`crate::quality`]) of its measured pages.
    pub quality: Option<f64>,
    /// Languages of its pages, most pages first.
    pub languages: Vec<(String, usize)>,
    /// Its best-ranked pages (internal PageRank, then incoming links).
    pub top_pages: Vec<SitePage>,
    /// Links to it from other hosts: total, and the hosts with the most.
    pub inbound_links: usize,
    pub linked_from: Vec<(String, usize)>,
    /// Links from it to other hosts: total, and the hosts it links to most.
    pub outbound_links: usize,
    pub links_to: Vec<(String, usize)>,
    /// True when the link graph was larger than [`MAX_EDGES_SCANNED`] and the
    /// link counts are therefore partial.
    pub partial: bool,
}

/// A page's stored text.
#[derive(Clone, Debug, PartialEq)]
pub struct CachedPage {
    pub url: String,
    pub title: String,
    pub description: String,
    pub text: String,
    pub truncated: bool,
    pub fetched_at: f64,
    pub lang: String,
    pub content_type: String,
}

/// Lower-cased, without a trailing dot or a port; empty for anything that
/// isn't a plain host name or address.
#[must_use]
pub fn normalize_host(raw: &str) -> String {
    let h = raw.trim().trim_end_matches('.').to_lowercase();
    let h = match h.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && port.chars().all(|c| c.is_ascii_digit()) => {
            name.to_string()
        }
        _ => h,
    };
    if h.is_empty()
        || h.len() > 253
        || !h
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_' | ':' | '[' | ']'))
    {
        return String::new();
    }
    h
}

/// The report for `host`, or `None` when none of its pages is indexed.
#[must_use]
pub fn site_report(ix: &Index, host: &str) -> Option<SiteReport> {
    let host = normalize_host(host);
    if host.is_empty() {
        return None;
    }
    let mut docs: Vec<&Document> = ix.all_docs().filter(|d| d.host == host).collect();
    if docs.is_empty() {
        return None;
    }
    let mut first: Option<f64> = None;
    let mut last: Option<f64> = None;
    let mut langs: BTreeMap<String, usize> = BTreeMap::new();
    for d in &docs {
        if d.fetched_at > 0.0 {
            first = Some(first.map_or(d.fetched_at, |m| m.min(d.fetched_at)));
            last = Some(last.map_or(d.fetched_at, |m| m.max(d.fetched_at)));
        }
        if !d.lang.is_empty() {
            *langs.entry(d.lang.clone()).or_insert(0) += 1;
        }
    }
    let pages = docs.len();
    let measured: Vec<f64> = docs
        .iter()
        .map(|d| d.quality)
        .filter(|q| *q >= 0.0)
        .collect();
    let quality =
        (!measured.is_empty()).then(|| measured.iter().sum::<f64>() / measured.len() as f64);
    docs.sort_by(|a, b| {
        b.rank
            .total_cmp(&a.rank)
            .then(b.incoming.cmp(&a.incoming))
            .then(a.url.len().cmp(&b.url.len()))
            .then(a.url.cmp(&b.url))
    });
    let top_pages = docs
        .iter()
        .take(TOP_PAGES)
        .map(|d| SitePage {
            url: d.url.clone(),
            title: d.title.clone(),
            fetched_at: d.fetched_at,
        })
        .collect();

    // Hosts are looked up once per distinct URL: the graph repeats them.
    let mut host_cache: HashMap<&str, String> = HashMap::new();
    let mut from: HashMap<String, usize> = HashMap::new();
    let mut to: HashMap<String, usize> = HashMap::new();
    let (mut inbound, mut outbound, mut scanned, mut partial) = (0usize, 0usize, 0usize, false);
    for (src, dst, _in_scope) in ix.link_edges() {
        if scanned == MAX_EDGES_SCANNED {
            partial = true;
            break;
        }
        scanned += 1;
        let src_host = host_cache
            .entry(src)
            .or_insert_with(|| host_of(src))
            .clone();
        let dst_host = host_cache
            .entry(dst)
            .or_insert_with(|| host_of(dst))
            .clone();
        if src_host == dst_host {
            continue;
        }
        if dst_host == host {
            inbound += 1;
            *from.entry(src_host).or_insert(0) += 1;
        } else if src_host == host {
            outbound += 1;
            *to.entry(dst_host).or_insert(0) += 1;
        }
    }

    Some(SiteReport {
        authority: ix.host_authority(&host),
        quality,
        host,
        pages,
        first_fetched: first,
        last_fetched: last,
        languages: top(langs.into_iter().collect(), 10),
        top_pages,
        inbound_links: inbound,
        linked_from: top(from.into_iter().collect(), TOP_HOSTS),
        outbound_links: outbound,
        links_to: top(to.into_iter().collect(), TOP_HOSTS),
        partial,
    })
}

/// The stored text of `url`, or `None` when it isn't indexed.
#[must_use]
pub fn cached_page(ix: &Index, url: &str) -> Option<CachedPage> {
    let d = ix.get_doc(url.trim())?;
    let (text, truncated) = cap(&d.body, CACHED_TEXT_MAX);
    Some(CachedPage {
        url: d.url.clone(),
        title: d.title.clone(),
        description: d.description.clone(),
        text,
        truncated,
        fetched_at: d.fetched_at,
        lang: d.lang.clone(),
        content_type: d.content_type.clone(),
    })
}

fn cap(s: &str, max: usize) -> (String, bool) {
    if s.len() <= max {
        return (s.to_string(), false);
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    (s[..end].to_string(), true)
}

/// Most first, ties by name.
fn top(mut v: Vec<(String, usize)>, n: usize) -> Vec<(String, usize)> {
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(n);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::DocFields;

    fn doc(ix: &mut Index, url: &str, host: &str, title: &str, lang: &str, at: f64) {
        ix.upsert_document(
            url,
            DocFields {
                title,
                body: "some body text",
                host,
                lang,
                fetched_at: at,
                http_status: 200,
                ..DocFields::default()
            },
        );
    }

    fn fixture() -> Index {
        let mut ix = Index::new();
        doc(
            &mut ix,
            "https://a.example/",
            "a.example",
            "A home",
            "en",
            100.0,
        );
        doc(
            &mut ix,
            "https://a.example/docs",
            "a.example",
            "A docs",
            "en",
            300.0,
        );
        doc(
            &mut ix,
            "https://a.example/it",
            "a.example",
            "A it",
            "it",
            200.0,
        );
        doc(&mut ix, "https://b.example/", "b.example", "B", "en", 50.0);
        ix.add_links(
            "https://a.example/",
            &[
                ("https://a.example/docs".into(), true),
                ("https://a.example/it".into(), true),
                ("https://b.example/".into(), false),
                ("https://c.example/x".into(), false),
                ("https://c.example/y".into(), false),
            ],
        );
        ix.add_links(
            "https://a.example/docs",
            &[("https://a.example/".into(), true)],
        );
        ix.add_links(
            "https://b.example/",
            &[
                ("https://a.example/".into(), false),
                ("https://a.example/docs".into(), false),
            ],
        );
        ix.add_links(
            "https://d.example/p",
            &[("https://a.example/".into(), false)],
        );
        ix.recompute_incoming();
        ix.finalize();
        ix
    }

    #[test]
    fn reports_pages_freshness_and_languages() {
        let r = site_report(&fixture(), "A.Example.").unwrap();
        assert_eq!(r.host, "a.example");
        assert_eq!(r.pages, 3);
        assert_eq!(r.first_fetched, Some(100.0));
        assert_eq!(r.last_fetched, Some(300.0));
        assert_eq!(r.languages, vec![("en".into(), 2), ("it".into(), 1)]);
        assert_eq!(r.top_pages.len(), 3);
    }

    #[test]
    fn counts_links_between_hosts_only() {
        let r = site_report(&fixture(), "a.example").unwrap();
        assert_eq!(r.inbound_links, 3);
        assert_eq!(
            r.linked_from,
            vec![("b.example".into(), 2), ("d.example".into(), 1)]
        );
        assert_eq!(r.outbound_links, 3);
        assert_eq!(
            r.links_to,
            vec![("c.example".into(), 2), ("b.example".into(), 1)]
        );
        assert!(!r.partial);
    }

    #[test]
    fn an_unknown_or_malformed_host_has_no_report() {
        let ix = fixture();
        assert!(site_report(&ix, "c.example").is_none());
        assert!(site_report(&ix, "").is_none());
        assert!(site_report(&ix, "a.example/../x").is_none());
        assert_eq!(normalize_host("A.example:8080"), "a.example");
        assert_eq!(normalize_host("[::1]"), "[::1]");
    }

    #[test]
    fn a_cached_copy_is_the_stored_text_capped() {
        let ix = fixture();
        let c = cached_page(&ix, "https://a.example/docs").unwrap();
        assert_eq!(c.title, "A docs");
        assert_eq!(c.text, "some body text");
        assert!(!c.truncated);
        assert!(cached_page(&ix, "https://nope.example/").is_none());
        let (s, t) = cap("aé", 2);
        assert_eq!((s.as_str(), t), ("a", true));
    }
}
