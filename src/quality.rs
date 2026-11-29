//! How clean a page is: a score from 0 to 1 that ranking adds to relevance.
//!
//! In the spirit of Marginalia's and Kagi's small-web ranking, a page that
//! respects its reader ranks a little higher than one that doesn't, all else
//! equal. The crawler measures four things in the HTML it already parsed, so
//! nothing is fetched and nothing runs:
//!
//! * **trackers**: scripts, frames or embeds from known analytics and
//!   tracking hosts (Google Analytics and Tag Manager, Facebook's pixel,
//!   Hotjar, …), and from ad networks (DoubleClick, AdSense, Taboola, …);
//! * **script weight**: how many `<script>` elements the page has;
//! * **third parties**: scripts and frames from any other site;
//! * **text density**: visible text against the size of the HTML.
//!
//! Each takes a share off 1.0, so a plain page with words on it scores 1.0
//! and a page made of ads and trackers scores near 0. Ranking turns the score
//! into a small bonus or penalty (see `crate::ranking`), weaker than
//! relevance and authority: it breaks ties and pushes heavy pages down, it
//! never makes a clean but irrelevant page win.

use crate::canonical::host_of;
use crate::htmlparse::Extracted;

/// Hosts (and their subdomains) whose scripts track the reader.
pub const TRACKER_HOSTS: &[&str] = &[
    "google-analytics.com",
    "googletagmanager.com",
    "analytics.google.com",
    "connect.facebook.net",
    "facebook.com/tr",
    "hotjar.com",
    "segment.com",
    "segment.io",
    "mixpanel.com",
    "amplitude.com",
    "fullstory.com",
    "mouseflow.com",
    "clarity.ms",
    "quantserve.com",
    "scorecardresearch.com",
    "chartbeat.com",
    "newrelic.com",
    "nr-data.net",
    "matomo.cloud",
    "statcounter.com",
    "yandex.ru/metrika",
    "mc.yandex.ru",
    "bat.bing.com",
    "snap.licdn.com",
    "static.ads-twitter.com",
    "analytics.tiktok.com",
    "cdn.heapanalytics.com",
    "crazyegg.com",
    "optimizely.com",
    "branch.io",
];

/// Hosts (and their subdomains) that serve advertising.
pub const AD_HOSTS: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "amazon-adsystem.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "criteo.net",
    "adnxs.com",
    "pubmatic.com",
    "rubiconproject.com",
    "openx.net",
    "media.net",
    "moatads.com",
    "adsrvr.org",
    "carbonads.com",
    "buysellads.com",
    "propellerads.com",
    "popads.net",
];

/// The parts of the score, for the site report and the tests.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Signals {
    pub trackers: usize,
    pub ads: usize,
    pub scripts: usize,
    pub third_party: usize,
    /// Visible text bytes per HTML byte (0..1); 1.0 when the HTML size is unknown.
    pub density: f64,
}

/// What the page's HTML shows. `page_host` is the page's own host, so its own
/// scripts are not counted as third parties; `html_len` is the HTML's size.
#[must_use]
pub fn signals(ex: &Extracted, page_host: &str, html_len: usize) -> Signals {
    let page_host = page_host.to_ascii_lowercase();
    let mut s = Signals {
        scripts: ex.script_count,
        density: if html_len == 0 {
            1.0
        } else {
            (ex.text.len() as f64 / html_len as f64).min(1.0)
        },
        ..Signals::default()
    };
    for src in &ex.third_party_srcs {
        let low = src.trim().to_ascii_lowercase();
        // Relative addresses are the page's own.
        if !(low.starts_with("http://") || low.starts_with("https://") || low.starts_with("//")) {
            continue;
        }
        let url = if low.starts_with("//") {
            format!("https:{low}")
        } else {
            low.clone()
        };
        let host = host_of(&url);
        if host.is_empty() || same_site(&host, &page_host) {
            continue;
        }
        s.third_party += 1;
        if listed(&host, &url, TRACKER_HOSTS) {
            s.trackers += 1;
        } else if listed(&host, &url, AD_HOSTS) {
            s.ads += 1;
        }
    }
    s
}

/// The score, 0..1: 1.0 for a plain page.
#[must_use]
pub fn score(s: &Signals) -> f64 {
    let mut q: f64 = 1.0;
    q -= 0.20 * s.trackers.min(3) as f64;
    q -= 0.25 * s.ads.min(2) as f64;
    q -= match s.scripts {
        0..=3 => 0.0,
        4..=10 => 0.05,
        11..=25 => 0.10,
        _ => 0.20,
    };
    q -= match s.third_party {
        0..=2 => 0.0,
        3..=8 => 0.05,
        _ => 0.10,
    };
    if s.density < 0.02 {
        q -= 0.15;
    } else if s.density < 0.05 {
        q -= 0.05;
    }
    q.clamp(0.0, 1.0)
}

/// [`signals`] then [`score`].
#[must_use]
pub fn page_quality(ex: &Extracted, page_host: &str, html_len: usize) -> f64 {
    score(&signals(ex, page_host, html_len))
}

/// `a` and `b` are the same host, or one is a subdomain of the other's
/// registrable-looking parent (`cdn.example.com` beside `www.example.com`).
fn same_site(a: &str, b: &str) -> bool {
    if a == b {
        return true;
    }
    let base = |h: &str| -> String {
        let parts: Vec<&str> = h.split('.').collect();
        if parts.len() <= 2 {
            h.to_string()
        } else {
            parts[parts.len() - 2..].join(".")
        }
    };
    base(a) == base(b)
}

/// Is `host` (or the URL, for entries with a path) on `list`?
fn listed(host: &str, url: &str, list: &[&str]) -> bool {
    list.iter().any(|entry| {
        if let Some((h, path)) = entry.split_once('/') {
            (host == h || host.ends_with(&format!(".{h}"))) && url.contains(&format!("/{path}"))
        } else {
            host == *entry || host.ends_with(&format!(".{entry}"))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::htmlparse::extract;

    fn page(head: &str, body: &str) -> String {
        format!("<html><head><title>t</title>{head}</head><body>{body}</body></html>")
    }

    #[test]
    fn a_plain_page_scores_one() {
        let html = page(
            "",
            &"<p>Plain words about gardening, nothing else.</p>".repeat(20),
        );
        let ex = extract(&html);
        assert_eq!(page_quality(&ex, "example.org", html.len()), 1.0);
    }

    #[test]
    fn trackers_and_ads_cost_the_most() {
        let html = page(
            r#"<script async src="https://www.googletagmanager.com/gtag/js?id=G-1"></script>
               <script src="//connect.facebook.net/en_US/fbevents.js"></script>
               <script src="https://pagead2.googlesyndication.com/pagead/js/adsbygoogle.js"></script>"#,
            &"<p>Some article text that is long enough to read.</p>".repeat(20),
        );
        let ex = extract(&html);
        let s = signals(&ex, "news.example", html.len());
        assert_eq!((s.trackers, s.ads, s.third_party, s.scripts), (2, 1, 3, 3));
        let q = score(&s);
        assert!(q < 0.40, "{q}");
    }

    #[test]
    fn the_sites_own_scripts_and_relative_ones_are_not_third_parties() {
        let html = page(
            r#"<script src="/app.js"></script><script src="https://cdn.example.com/x.js"></script>
               <iframe src="https://www.example.com/embed"></iframe>"#,
            &"<p>words</p>".repeat(50),
        );
        let ex = extract(&html);
        let s = signals(&ex, "www.example.com", html.len());
        assert_eq!((s.third_party, s.trackers), (0, 0));
    }

    #[test]
    fn heavy_script_and_thin_text_lower_the_score() {
        let scripts = "<script>var a=1;</script>".repeat(30);
        let filler = "<div class=\"x\"></div>".repeat(2000);
        let html = page(&scripts, &format!("{filler}<p>hi</p>"));
        let ex = extract(&html);
        let s = signals(&ex, "example.org", html.len());
        assert_eq!(s.scripts, 30);
        assert!(s.density < 0.02);
        assert!((score(&s) - 0.65).abs() < 1e-9, "{}", score(&s));
    }

    #[test]
    fn a_path_entry_matches_only_that_path() {
        assert!(listed(
            "www.facebook.com",
            "https://www.facebook.com/tr?id=1",
            TRACKER_HOSTS
        ));
        assert!(!listed(
            "www.facebook.com",
            "https://www.facebook.com/somepage",
            TRACKER_HOSTS
        ));
        assert!(listed(
            "stats.g.doubleclick.net",
            "https://stats.g.doubleclick.net/x",
            AD_HOSTS
        ));
        assert!(!listed(
            "notdoubleclick.net",
            "https://notdoubleclick.net/",
            AD_HOSTS
        ));
    }
}
