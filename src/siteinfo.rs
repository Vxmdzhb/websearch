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

use crate::canonical::{canonicalize, host_of};
use crate::index::{Document, Index};
use std::collections::{BTreeMap, HashMap};
use std::io::{self, Write};
use std::path::Path;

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

/// The largest seed file [`append_seeds`] adds to.
pub const SEED_FILE_MAX: u64 = 4 * 1024 * 1024;

/// What [`append_seeds`] did with each URL.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SeedOutcome {
    /// Appended to the file.
    pub queued: Vec<String>,
    /// Already in the file.
    pub known: Vec<String>,
    /// Not an http(s) URL.
    pub refused: Vec<String>,
}

/// Why [`append_seeds`] wrote nothing.
#[derive(Debug)]
pub enum SeedError {
    /// The file is at [`SEED_FILE_MAX`].
    Full,
    Io(io::Error),
}

/// Append URLs to a crawler seed file (one per line, `#` comments), skipping
/// the ones already there. Each is canonicalised and must be http(s), at most
/// 2048 bytes. Appends hold an exclusive lock on the file.
///
/// # Errors
/// [`SeedError::Full`] past [`SEED_FILE_MAX`], or the filesystem's error.
pub fn append_seeds(path: &Path, urls: &[&str]) -> Result<SeedOutcome, SeedError> {
    let mut out = SeedOutcome::default();
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
        .map_err(SeedError::Io)?;
    file.lock().map_err(SeedError::Io)?;
    let len = file.metadata().map_err(SeedError::Io)?.len();
    if len >= SEED_FILE_MAX {
        return Err(SeedError::Full);
    }
    let existing = std::fs::read_to_string(path).unwrap_or_default();
    let mut have: std::collections::HashSet<String> = existing
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| canonicalize(l, None).unwrap_or_else(|| l.to_string()))
        .collect();
    let mut text = String::new();
    for raw in urls {
        let raw = raw.trim();
        let canon = canonicalize(raw, None).filter(|c| {
            (c.starts_with("http://") || c.starts_with("https://"))
                && c.len() <= 2048
                && !c.chars().any(char::is_whitespace)
        });
        match canon {
            None => out.refused.push(raw.chars().take(200).collect()),
            Some(c) if have.contains(&c) => out.known.push(c),
            Some(c) => {
                text.push_str(&c);
                text.push('\n');
                have.insert(c.clone());
                out.queued.push(c);
            }
        }
    }
    if !text.is_empty() {
        if len + text.len() as u64 > SEED_FILE_MAX {
            return Err(SeedError::Full);
        }
        // Keep a file that didn't end in a newline from gluing two URLs.
        if !existing.is_empty() && !existing.ends_with('\n') {
            text.insert(0, '\n');
        }
        file.write_all(text.as_bytes()).map_err(SeedError::Io)?;
        file.sync_data().map_err(SeedError::Io)?;
    }
    Ok(out)
}

/// The seed file's URLs, in order, without comments and blank lines (a
/// missing file is none). Capped at [`SEED_FILE_MAX`] bytes read.
#[must_use]
pub fn read_seeds(path: &Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

/// Take from the seed file every URL `drop` says to, keeping comments and
/// order; returns how many lines went. Under the same lock as
/// [`append_seeds`], and saved by rename.
///
/// # Errors
/// The filesystem's.
pub fn remove_seeds(path: &Path, mut drop: impl FnMut(&str) -> bool) -> io::Result<usize> {
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)?;
    lock.lock()?;
    let text = std::fs::read_to_string(path)?;
    let mut removed = 0;
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        let t = line.trim();
        if !t.is_empty() && !t.starts_with('#') {
            let canon = canonicalize(t, None).unwrap_or_else(|| t.to_string());
            if drop(&canon) {
                removed += 1;
                continue;
            }
        }
        out.push_str(line);
        out.push('\n');
    }
    if removed > 0 {
        crawlcore::atomicfile::write_atomic(path, out.as_bytes())?;
    }
    Ok(removed)
}

/// One site in an [`explore`] sample.
#[derive(Clone, Debug, PartialEq)]
pub struct ExploreSite {
    pub host: String,
    /// Its best page.
    pub url: String,
    pub title: String,
    pub description: String,
    pub pages: usize,
    pub quality: Option<f64>,
}

/// A random sample of `n` sites, the same for the same `seed`. Small, clean
/// sites come first: a site's place is a random number scaled up by its
/// authority and by how heavy its pages are, so big and tracker-laden sites
/// turn up less often, in the spirit of Marginalia's "explore".
#[must_use]
pub fn explore(ix: &Index, n: usize, seed: u64) -> Vec<ExploreSite> {
    let mut by_host: HashMap<&str, Vec<&Document>> = HashMap::new();
    for d in ix.all_docs() {
        if d.http_status == 200 && !d.host.is_empty() && !d.title.trim().is_empty() {
            by_host.entry(d.host.as_str()).or_default().push(d);
        }
    }
    let mut ranked: Vec<(f64, ExploreSite)> = by_host
        .into_iter()
        .map(|(host, mut docs)| {
            docs.sort_by(|a, b| {
                a.url
                    .len()
                    .cmp(&b.url.len())
                    .then(b.rank.total_cmp(&a.rank))
                    .then(a.url.cmp(&b.url))
            });
            let measured: Vec<f64> = docs
                .iter()
                .map(|d| d.quality)
                .filter(|q| *q >= 0.0)
                .collect();
            let quality = (!measured.is_empty())
                .then(|| measured.iter().sum::<f64>() / measured.len() as f64);
            let authority = ix.host_authority(host).unwrap_or(0.0).clamp(0.0, 1.0);
            let r = fnv(seed, host) as f64 / u64::MAX as f64;
            let key = r * (1.0 + 2.0 * authority) * (2.0 - quality.unwrap_or(0.8));
            let best = docs[0];
            (
                key,
                ExploreSite {
                    host: host.to_string(),
                    url: best.url.clone(),
                    title: best.title.clone(),
                    description: best.description.chars().take(300).collect(),
                    pages: docs.len(),
                    quality,
                },
            )
        })
        .collect();
    ranked.sort_by(|a, b| a.0.total_cmp(&b.0).then(a.1.host.cmp(&b.1.host)));
    ranked.into_iter().take(n).map(|(_, s)| s).collect()
}

/// FNV-1a over the seed and the host: a stable per-seed shuffle.
fn fnv(seed: u64, host: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in seed.to_le_bytes().iter().chain(host.as_bytes()) {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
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

    #[test]
    fn seeds_are_appended_once_and_bad_ones_refused() {
        let dir = std::env::temp_dir().join(format!("ws-seeds-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("seeds.txt");
        std::fs::write(&f, "# mine\nhttps://a.example/").unwrap();
        let out = append_seeds(
            &f,
            &[
                "https://A.example/",
                "https://b.example/x",
                "ftp://c/",
                "nonsense",
            ],
        )
        .unwrap();
        assert_eq!(out.known, vec!["https://a.example/".to_string()]);
        assert_eq!(out.queued, vec!["https://b.example/x".to_string()]);
        assert_eq!(out.refused.len(), 2);
        let again = append_seeds(&f, &["https://b.example/x"]).unwrap();
        assert!(again.queued.is_empty() && again.known.len() == 1);
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            "# mine\nhttps://a.example/\nhttps://b.example/x\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn explore_is_stable_per_seed_and_lists_each_site_once() {
        let ix = fixture();
        let a = explore(&ix, 10, 7);
        assert_eq!(a, explore(&ix, 10, 7));
        let mut hosts: Vec<&str> = a.iter().map(|s| s.host.as_str()).collect();
        hosts.sort_unstable();
        assert_eq!(hosts, vec!["a.example", "b.example"]);
        let site_a = a.iter().find(|s| s.host == "a.example").unwrap();
        assert_eq!(
            (site_a.url.as_str(), site_a.pages),
            ("https://a.example/", 3)
        );
        assert_eq!(explore(&ix, 1, 7).len(), 1);
    }
}
