//! What the admin took out of the index, kept beside it as `<db>.excluded`.
//!
//! One rule per line, `#` comments allowed:
//!
//! ```text
//! host reddit.com            # the host and every subdomain of it
//! url  https://ex.com/page   # one page (canonical form)
//! ```
//!
//! Three places read the same file, so a removal holds everywhere:
//!
//! * `serve` drops matching pages from the index it answers from as soon as
//!   the file changes, so a removed site is gone from results at once;
//! * `crawl` deletes them from the stored index (a whole rewrite, since
//!   removals are rare and the segmented store has no document tombstones);
//! * the crawl's frontier never queues them again, so they don't come back
//!   from a link or a seed.
//!
//! "Allow again" is removing the line: the pages return on a later crawl.

use std::collections::BTreeSet;
use std::path::Path;

/// The file's size limit: a list an admin keeps by hand, not a blocklist feed.
pub const EXCLUDED_MAX_BYTES: u64 = 512 * 1024;

/// What kind of rule a line is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A host and its subdomains.
    Host,
    /// One canonical URL.
    Url,
}

/// The excluded hosts and URLs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exclusions {
    /// Lower-case hosts, no port, no trailing dot.
    pub hosts: BTreeSet<String>,
    /// Canonical URLs.
    pub urls: BTreeSet<String>,
}

/// A host as the list keeps it: lower-case, no port, no trailing dot, and
/// only the characters a host name or address can have. `None` for anything
/// else (so a line can't smuggle a pattern in).
#[must_use]
pub fn clean_host(raw: &str) -> Option<String> {
    let h = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = match h.rsplit_once(':') {
        // a port, not an IPv6 address
        Some((name, port)) if !name.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => {
            name.to_string()
        }
        _ => h,
    };
    let ok = !h.is_empty()
        && h.len() <= 253
        && h.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
        })
        && !h.starts_with('.')
        && !h.contains("..");
    ok.then_some(h)
}

impl Exclusions {
    /// Parse the file's text; lines that aren't rules are skipped.
    #[must_use]
    pub fn parse(text: &str) -> Self {
        let mut x = Exclusions::default();
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next(), parts.next()) {
                (Some("host"), Some(h), None) => {
                    if let Some(h) = clean_host(h) {
                        x.hosts.insert(h);
                    }
                }
                (Some("url"), Some(u), None) => {
                    if let Some(u) = crate::canonical::canonicalize(u, None) {
                        x.urls.insert(u);
                    }
                }
                _ => {}
            }
        }
        x
    }

    /// The file's text: hosts, then URLs, sorted, one per line.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out =
            String::from("# Taken out of the web index by the admin (Admin → Web search).\n");
        for h in &self.hosts {
            out.push_str("host ");
            out.push_str(h);
            out.push('\n');
        }
        for u in &self.urls {
            out.push_str("url ");
            out.push_str(u);
            out.push('\n');
        }
        out
    }

    /// Read `<db>.excluded`; a missing or unreadable file is an empty list.
    #[must_use]
    pub fn load(db: &str) -> Self {
        let path = path_for(db);
        match std::fs::metadata(&path) {
            Ok(m) if m.len() <= EXCLUDED_MAX_BYTES => std::fs::read_to_string(&path)
                .map(|t| Self::parse(&t))
                .unwrap_or_default(),
            _ => Exclusions::default(),
        }
    }

    /// Write `<db>.excluded` whole (atomically).
    ///
    /// # Errors
    /// The filesystem's, or `InvalidData` past [`EXCLUDED_MAX_BYTES`].
    pub fn save(&self, db: &str) -> std::io::Result<()> {
        let text = self.to_text();
        if text.len() as u64 > EXCLUDED_MAX_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the list is full",
            ));
        }
        crawlcore::atomicfile::write_atomic(path_for(db), text.as_bytes())
    }

    /// True when there is nothing to exclude.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hosts.is_empty() && self.urls.is_empty()
    }

    /// Whether `host` (any case, any port) is excluded: it is a listed host or
    /// a subdomain of one.
    #[must_use]
    pub fn host_excluded(&self, host: &str) -> bool {
        if self.hosts.is_empty() {
            return false;
        }
        let Some(h) = clean_host(host) else {
            return false;
        };
        let mut rest = h.as_str();
        loop {
            if self.hosts.contains(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, parent)) => rest = parent,
                None => return false,
            }
        }
    }

    /// Whether a page is excluded, by its URL or its host.
    #[must_use]
    pub fn excludes(&self, url: &str, host: &str) -> bool {
        self.urls.contains(url) || self.host_excluded(host)
    }

    /// Add a rule; `false` if the value isn't a host or an http(s) URL.
    pub fn add(&mut self, kind: Kind, value: &str) -> bool {
        match kind {
            Kind::Host => clean_host(value).is_some_and(|h| {
                self.hosts.insert(h);
                true
            }),
            Kind::Url => crate::canonical::canonicalize(value, None)
                .filter(|u| u.starts_with("http://") || u.starts_with("https://"))
                .is_some_and(|u| {
                    self.urls.insert(u);
                    true
                }),
        }
    }

    /// Remove a rule; `true` if it was there.
    pub fn remove(&mut self, kind: Kind, value: &str) -> bool {
        match kind {
            Kind::Host => clean_host(value).is_some_and(|h| self.hosts.remove(&h)),
            Kind::Url => {
                crate::canonical::canonicalize(value, None).is_some_and(|u| self.urls.remove(&u))
                    || self.urls.remove(value)
            }
        }
    }
}

/// `<db>.excluded`.
#[must_use]
pub fn path_for(db: &str) -> std::path::PathBuf {
    Path::new(&format!("{db}.excluded")).to_path_buf()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_cover_their_subdomains_and_nothing_else() {
        let x = Exclusions::parse("host Reddit.com.\n# a comment\nhost bad host\nurl https://Ex.com/a#frag\nnonsense line\n");
        assert_eq!(x.hosts.iter().collect::<Vec<_>>(), ["reddit.com"]);
        assert!(x.host_excluded("reddit.com"));
        assert!(x.host_excluded("OLD.reddit.com:443"));
        assert!(x.host_excluded("a.b.reddit.com"));
        assert!(!x.host_excluded("notreddit.com"));
        assert!(!x.host_excluded("reddit.com.evil.example"));
        assert!(!x.host_excluded("com"));
        assert_eq!(x.urls.len(), 1);
        let u = x.urls.iter().next().unwrap().clone();
        assert!(x.excludes(&u, "ex.com"), "{u}");
        assert!(!x.excludes("https://ex.com/b", "ex.com"));
    }

    #[test]
    fn add_remove_and_round_trip() {
        let mut x = Exclusions::default();
        assert!(x.add(Kind::Host, "WWW.Example.org:8080"));
        assert!(!x.add(Kind::Host, "a b"));
        assert!(!x.add(Kind::Host, "*.evil"));
        assert!(x.add(Kind::Url, "https://ex.com/p"));
        assert!(!x.add(Kind::Url, "javascript:alert(1)"));
        let back = Exclusions::parse(&x.to_text());
        assert_eq!(back, x);
        assert!(back.hosts.contains("www.example.org"));
        let mut y = back;
        assert!(y.remove(Kind::Host, "www.example.org"));
        assert!(!y.remove(Kind::Host, "www.example.org"));
        assert!(y.remove(Kind::Url, "https://ex.com/p"));
        assert!(y.is_empty());
    }

    #[test]
    fn load_and_save_beside_the_index() {
        let dir = std::env::temp_dir().join(format!("ws-excl-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("index").to_string_lossy().to_string();
        assert!(
            Exclusions::load(&db).is_empty(),
            "no file: nothing excluded"
        );
        let mut x = Exclusions::default();
        x.add(Kind::Host, "reddit.com");
        x.save(&db).unwrap();
        assert_eq!(Exclusions::load(&db), x);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
