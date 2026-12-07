//! Sitemap discovery: the `Sitemap:` lines of a robots.txt, and the `<loc>`
//! entries of a sitemap or a sitemap index (sitemaps.org protocol), so a
//! seed's pages are queued without waiting for links to reach them.
//!
//! Plain XML only (a `.xml.gz` sitemap is skipped); entities are decoded the
//! way the protocol requires (`&amp;` and friends).

/// The sitemap addresses a robots.txt names (`Sitemap: <url>`, any case).
#[must_use]
pub fn in_robots(robots: &str) -> Vec<String> {
    robots
        .lines()
        .filter_map(|l| {
            let l = l.split('#').next().unwrap_or("").trim();
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("sitemap")
                .then(|| v.trim().to_string())
                .filter(|v| v.starts_with("http://") || v.starts_with("https://"))
        })
        .collect()
}

/// A sitemap's entries: `(pages, sitemaps)`; a `<sitemapindex>` lists further
/// sitemaps, a `<urlset>` lists pages.
#[must_use]
pub fn locs(xml: &str) -> (Vec<String>, Vec<String>) {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(i) = rest.find("<loc>") {
        rest = &rest[i + 5..];
        let Some(j) = rest.find("</loc>") else { break };
        let v = unescape(rest[..j].trim());
        if v.starts_with("http://") || v.starts_with("https://") {
            out.push(v);
        }
        rest = &rest[j + 6..];
    }
    if xml.contains("<sitemapindex") {
        (Vec::new(), out)
    } else {
        (out, Vec::new())
    }
}

fn unescape(s: &str) -> String {
    let s = s
        .strip_prefix("<![CDATA[")
        .and_then(|x| x.strip_suffix("]]>"))
        .unwrap_or(s);
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn robots_lines_and_sitemap_entries() {
        let r = "User-agent: *\nDisallow: /x\nSitemap: https://a.example/s.xml\nsitemap:https://a.example/n.xml # news\nSitemap: ftp://nope\n";
        assert_eq!(
            in_robots(r),
            ["https://a.example/s.xml", "https://a.example/n.xml"]
        );
        let set = "<urlset><url><loc> https://a.example/p?a=1&amp;b=2 </loc></url><url><loc>javascript:x</loc></url><url><loc><![CDATA[https://a.example/q]]></loc></url></urlset>";
        assert_eq!(
            locs(set),
            (
                vec![
                    "https://a.example/p?a=1&b=2".to_string(),
                    "https://a.example/q".to_string()
                ],
                vec![]
            )
        );
        let idx =
            "<sitemapindex><sitemap><loc>https://a.example/s1.xml</loc></sitemap></sitemapindex>";
        assert_eq!(
            locs(idx),
            (vec![], vec!["https://a.example/s1.xml".to_string()])
        );
    }
}
