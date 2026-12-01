//! Index exchange: installs that trust each other share what they crawled.
//!
//! An install that **publishes** signs batches of its own documents with its
//! Ed25519 key and serves them at `GET /api/exchange?since=&after=&limit=` (`serve
//! --exchange-key FILE`). An install that **pulls** lists its peers by public
//! key and address (`exchange pull --peers FILE`), fetches their batches
//! (through Tor's SOCKS port with `--proxy`), checks each one against the key
//! listed for that peer, and keeps what it got in a store of its own per peer
//! (`<dir>/<key>.idx`). `serve --peer-dir DIR` searches those documents beside
//! its own, marked with the peer's name; a document it crawled itself wins over
//! a peer's copy of the same address.
//!
//! Only an install's own documents are exported, never what it pulled, so
//! nothing travels further than one hop: trusting a peer is trusting what that
//! peer crawled, not whom it trusts. Dropping a peer drops its store.
//!
//! # The batch format
//!
//! ```text
//! astrx-index-exchange 1
//! key <the publisher's public key, hex>
//! created <unix seconds>
//! since <fetched_at the batch starts after>
//! until <fetched_at of its last document: the next `since`>
//! count <documents>
//! more <1 when there are more after `until`>
//! body-sha256 <hex of the body>
//! signature <Ed25519 signature of every line above, newlines included, hex>
//!
//! <one JSON object per document, a line each>
//! ```
//!
//! A batch is cut at [`MAX_BATCH_BYTES`] and documents' text at
//! [`MAX_TEXT_CHARS`]. A pull reads at most [`MAX_BATCH_BYTES`] plus a little,
//! refuses a batch whose key, signature or body hash doesn't match, and takes
//! from a document only what the index stores, through the same field limits.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use crawlcore::ed25519;
use crawlcore::hash::{sha256, to_hex};

use crate::index::{DocFields, Index};

/// The format's first line.
pub const MAGIC: &str = "astrx-index-exchange 1";
/// The largest batch made or taken.
pub const MAX_BATCH_BYTES: usize = 8 * 1024 * 1024;
/// The most documents in one batch.
pub const MAX_BATCH_DOCS: usize = 2000;
/// The most of a document's text exported.
pub const MAX_TEXT_CHARS: usize = 50_000;
/// The most documents kept from one peer.
pub const MAX_PEER_DOCS: usize = 500_000;

/// A key file holds the 32-byte secret seed as hex (64 characters), and
/// optional comment lines starting with `#`.
///
/// # Errors
/// A message when the file can't be read or holds no seed.
pub fn read_key(path: &Path) -> Result<[u8; 32], String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the key {}: {e}", path.display()))?;
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .and_then(ed25519::from_hex::<32>)
        .ok_or_else(|| format!("{} holds no key (64 hex characters)", path.display()))
}

/// A new secret seed from the operating system's random source.
///
/// # Errors
/// A message when `/dev/urandom` can't be read.
pub fn new_seed() -> Result<[u8; 32], String> {
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut seed))
        .map_err(|e| format!("cannot read /dev/urandom: {e}"))?;
    Ok(seed)
}

/// A quoted JSON string.
fn json_str(s: &str) -> String {
    format!("\"{}\"", crate::serve::json_str(s))
}

fn cut(s: &str, max: usize) -> &str {
    match s.char_indices().nth(max) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

fn header_lines(
    key: &[u8; 32],
    created: u64,
    since: f64,
    until: f64,
    count: usize,
    more: bool,
    body: &str,
) -> String {
    format!(
        "{MAGIC}\nkey {}\ncreated {created}\nsince {since}\nuntil {until}\ncount {count}\nmore {}\nbody-sha256 {}\n",
        to_hex(key),
        u8::from(more),
        to_hex(&sha256(body.as_bytes()))
    )
}

/// A signed batch of `index`'s documents fetched after `since`, oldest first,
/// at most `limit`, leaving out the addresses in `skip` (what came from peers).
#[must_use]
pub fn export(
    index: &Index,
    seed: &[u8; 32],
    since: f64,
    limit: usize,
    skip: &HashSet<String>,
    created: u64,
) -> String {
    export_after(index, seed, since, None, limit, skip, created).unwrap_or_else(String::from)
}

/// Export after a timestamp and optional URL tie-breaker. The final document
/// in the signed body supplies both parts of the next cursor.
///
/// # Errors
/// A timestamp-only client cannot continue if a whole timestamp group does
/// not fit in one batch.
pub fn export_after(
    index: &Index,
    seed: &[u8; 32],
    since: f64,
    after: Option<&str>,
    limit: usize,
    skip: &HashSet<String>,
    created: u64,
) -> Result<String, &'static str> {
    let limit = limit.clamp(1, MAX_BATCH_DOCS);
    let mut docs: Vec<_> = index
        .all_docs()
        .filter(|d| {
            (d.fetched_at > since
                || (d.fetched_at == since && after.is_some_and(|url| d.url.as_str() > url)))
                && !skip.contains(&d.url)
                && d.http_status < 400
        })
        .collect();
    docs.sort_by(|a, b| {
        a.fetched_at
            .partial_cmp(&b.fetched_at)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.url.cmp(&b.url))
    });
    let mut lines: Vec<String> = Vec::new();
    let mut size = 0;
    for d in &docs {
        let line = format!(
            "{{\"url\":{},\"title\":{},\"description\":{},\"body\":{},\"lang\":{},\"fetched_at\":{},\"quality\":{},\"simhash\":{},\"content_type\":{}}}\n",
            json_str(&d.url),
            json_str(cut(&d.title, 1000)),
            json_str(cut(&d.description, 2000)),
            json_str(cut(&d.body, MAX_TEXT_CHARS)),
            json_str(cut(&d.lang, 16)),
            d.fetched_at,
            if d.quality.is_finite() { d.quality } else { 0.0 },
            d.simhash,
            json_str(cut(&d.content_type, 100)),
        );
        if lines.len() >= limit || size + line.len() > MAX_BATCH_BYTES - 4096 {
            break;
        }
        size += line.len();
        lines.push(line);
    }
    let more = lines.len() < docs.len();
    if after.is_none() && more && !lines.is_empty() {
        let next = docs[lines.len()].fetched_at;
        let keep = docs[..lines.len()].partition_point(|d| d.fetched_at < next);
        if keep == 0 {
            return Err("this timestamp needs a URL cursor; update the pulling peer to use after=");
        }
        lines.truncate(keep);
    }
    let until = lines
        .len()
        .checked_sub(1)
        .map_or(since, |i| docs[i].fetched_at);
    let count = lines.len();
    let body = lines.concat();
    let public = ed25519::public_key(seed);
    let head = header_lines(&public, created, since, until, count, more, &body);
    let sig = ed25519::sign(seed, head.as_bytes());
    Ok(format!("{head}signature {}\n\n{body}", to_hex(&sig)))
}

/// One document taken from a peer.
#[derive(Clone, Debug, PartialEq)]
pub struct PeerDoc {
    pub url: String,
    pub title: String,
    pub description: String,
    pub body: String,
    pub lang: String,
    pub fetched_at: f64,
    pub quality: Option<f64>,
    pub simhash: i64,
    pub content_type: String,
}

/// A checked batch.
#[derive(Clone, Debug, PartialEq)]
pub struct Batch {
    pub created: u64,
    pub until: f64,
    pub more: bool,
    pub docs: Vec<PeerDoc>,
}

/// Check a batch against the key listed for its peer and read it.
///
/// # Errors
/// A message for anything but a well-formed batch signed by `key`.
pub fn verify(text: &str, key: &[u8; 32]) -> Result<Batch, String> {
    let (head, body) = text
        .split_once("\n\n")
        .ok_or("not an exchange batch: no blank line after the header")?;
    let mut lines = head.lines();
    if lines.next() != Some(MAGIC) {
        return Err("not an exchange batch".into());
    }
    let mut field = |name: &str| -> Result<String, String> {
        lines
            .next()
            .and_then(|l| l.strip_prefix(name))
            .and_then(|v| v.strip_prefix(' '))
            .map(str::to_string)
            .ok_or_else(|| format!("the header has no {name}"))
    };
    let k = field("key")?;
    let created: u64 = field("created")?.parse().map_err(|_| "bad created")?;
    let since: f64 = field("since")?.parse().map_err(|_| "bad since")?;
    let until: f64 = field("until")?.parse().map_err(|_| "bad until")?;
    let count: usize = field("count")?.parse().map_err(|_| "bad count")?;
    let more = field("more")? == "1";
    let body_hash = field("body-sha256")?;
    let sig = field("signature")?;
    if k != to_hex(key) {
        return Err("signed with another key than the one listed for this peer".into());
    }
    let sig: [u8; 64] = ed25519::from_hex(&sig).ok_or("bad signature")?;
    if to_hex(&sha256(body.as_bytes())) != body_hash {
        return Err("the body does not match its hash".into());
    }
    let signed = header_lines(key, created, since, until, count, more, body);
    // the header is rebuilt from the values, so anything not in canonical form
    // fails here too
    let given = &head[..head.rfind("\nsignature ").map_or(0, |i| i + 1)];
    if given != signed || !ed25519::verify(key, signed.as_bytes(), &sig) {
        return Err("the signature does not match".into());
    }
    let mut docs = Vec::new();
    for line in body.lines().filter(|l| !l.is_empty()) {
        let v =
            crawlcore::json::parse(line).map_err(|e| format!("a document is not JSON: {e:?}"))?;
        let s = |k: &str, max: usize| {
            cut(v.get(k).and_then(|x| x.as_str()).unwrap_or(""), max).to_string()
        };
        let url = v
            .get("url")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            continue;
        }
        docs.push(PeerDoc {
            url,
            title: s("title", 1000),
            description: s("description", 2000),
            body: s("body", MAX_TEXT_CHARS),
            lang: s("lang", 16),
            fetched_at: v
                .get("fetched_at")
                .and_then(|x| x.as_f64())
                .filter(|f| f.is_finite())
                .unwrap_or(0.0),
            quality: v
                .get("quality")
                .and_then(|x| x.as_f64())
                .filter(|f| f.is_finite()),
            simhash: v.get("simhash").and_then(|x| x.as_i64()).unwrap_or(0),
            content_type: s("content_type", 100),
        });
    }
    if docs.len() > count || count > MAX_BATCH_DOCS {
        return Err("the batch holds more documents than it says".into());
    }
    Ok(Batch {
        created,
        until,
        more,
        docs,
    })
}

/// The host of an http(s) address.
fn host_of(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    rest.split(['/', '?', '#'])
        .next()
        .unwrap_or("")
        .rsplit('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
}

/// Put a batch's documents in a peer's index.
pub fn absorb(index: &mut Index, batch: &Batch) -> usize {
    let mut n = 0;
    for d in &batch.docs {
        let host = host_of(&d.url);
        index.upsert_document(
            &d.url,
            DocFields {
                title: &d.title,
                description: &d.description,
                body: &d.body,
                host: &host,
                lang: &d.lang,
                fetched_at: d.fetched_at,
                http_status: 200,
                content_type: &d.content_type,
                simhash: d.simhash,
                quality: d.quality,
                ..DocFields::default()
            },
        );
        n += 1;
    }
    n
}

// --------------------------------------------------------------------------
// Peers
// --------------------------------------------------------------------------

/// A peer, as listed by the operator: `<public key hex> <address> [name]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub key: [u8; 32],
    pub url: String,
    pub name: String,
}

impl Peer {
    #[must_use]
    pub fn key_hex(&self) -> String {
        to_hex(&self.key)
    }
}

/// Read a peers file: one peer a line, `#` comments. Lines that don't parse
/// are reported, not fatal.
#[must_use]
pub fn parse_peers(text: &str) -> (Vec<Peer>, Vec<String>) {
    let mut peers = Vec::new();
    let mut errors = Vec::new();
    for (n, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let key = parts.next().and_then(ed25519::from_hex::<32>);
        let url = parts.next().unwrap_or("").trim_end_matches('/').to_string();
        let name: String = parts.collect::<Vec<_>>().join(" ");
        match key {
            Some(key) if url.starts_with("http://") && url.len() <= 300 => {
                let name = if name.is_empty() {
                    host_of(&url)
                } else {
                    cut(&name, 60).to_string()
                };
                peers.push(Peer { key, url, name });
            }
            _ => errors.push(format!(
                "line {}: expected `<64-hex key> <http://address> [name]`",
                n + 1
            )),
        }
    }
    (peers, errors)
}

/// What a pull remembers about a peer, in `<dir>/<key>.state`.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PeerState {
    pub name: String,
    pub url: String,
    pub since: f64,
    pub after: String,
    pub docs: usize,
    pub last_try: u64,
    pub last_ok: u64,
    pub last_error: String,
}

impl PeerState {
    #[must_use]
    pub fn parse(text: &str) -> PeerState {
        let mut s = PeerState::default();
        for line in text.lines() {
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            match k {
                "name" => s.name = v.to_string(),
                "url" => s.url = v.to_string(),
                "since" => s.since = v.parse().unwrap_or(0.0),
                "after" => s.after = v.to_string(),
                "docs" => s.docs = v.parse().unwrap_or(0),
                "last_try" => s.last_try = v.parse().unwrap_or(0),
                "last_ok" => s.last_ok = v.parse().unwrap_or(0),
                "last_error" => s.last_error = v.to_string(),
                _ => {}
            }
        }
        // Older checkpoints used only a timestamp and may have missed ties.
        if !text.lines().any(|line| line.starts_with("after=")) {
            s.since = 0.0;
        }
        s
    }

    #[must_use]
    pub fn render(&self) -> String {
        let clean = |s: &str| s.replace(['\n', '\r'], " ");
        format!(
            "name={}\nurl={}\nsince={}\nafter={}\ndocs={}\nlast_try={}\nlast_ok={}\nlast_error={}\n",
            clean(&self.name),
            clean(&self.url),
            self.since,
            clean(&self.after),
            self.docs,
            self.last_try,
            self.last_ok,
            clean(cut(&self.last_error, 300))
        )
    }
}

/// `<dir>/<key>.idx` and `<dir>/<key>.state`.
#[must_use]
pub fn peer_paths(dir: &Path, key_hex: &str) -> (PathBuf, PathBuf) {
    (
        dir.join(format!("{key_hex}.idx")),
        dir.join(format!("{key_hex}.state")),
    )
}

/// Every peer store in `dir`: (key hex, state, index path).
#[must_use]
pub fn stored_peers(dir: &Path) -> Vec<(String, PeerState, PathBuf)> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let Some(key) = name.strip_suffix(".state") else {
            continue;
        };
        if ed25519::from_hex::<32>(key).is_none() {
            continue;
        }
        let state = PeerState::parse(&std::fs::read_to_string(e.path()).unwrap_or_default());
        out.push((key.to_string(), state, dir.join(format!("{key}.idx"))));
    }
    out.sort_by(|a, b| a.1.name.cmp(&b.1.name).then_with(|| a.0.cmp(&b.0)));
    out
}

/// What [`pull`] did for one peer.
#[derive(Clone, Debug, PartialEq)]
pub struct PullReport {
    pub name: String,
    pub batches: usize,
    pub docs: usize,
    pub error: String,
}

/// Fetch new batches from every listed peer, up to `max_batches` each, and
/// keep them. Peers no longer listed lose their stores. `fetch` gets a URL
/// and answers the body (see [`http_get`]).
pub fn pull(
    dir: &Path,
    peers: &[Peer],
    max_batches: usize,
    now: u64,
    fetch: &dyn Fn(&str) -> Result<String, String>,
) -> Vec<PullReport> {
    let lock = std::fs::create_dir_all(dir)
        .and_then(|()| crawlcore::storefile::WriterLease::acquire(dir.join("exchange")));
    let _lease = match lock {
        Ok(lease) => lease,
        Err(e) => {
            return vec![PullReport {
                name: "exchange".into(),
                batches: 0,
                docs: 0,
                error: format!("cannot lock peer stores: {e}"),
            }]
        }
    };
    let listed: HashSet<String> = peers.iter().map(Peer::key_hex).collect();
    for (key, _, idx) in stored_peers(dir) {
        if !listed.contains(&key) {
            let _ = std::fs::remove_file(&idx);
            let _ = std::fs::remove_file(peer_paths(dir, &key).1);
        }
    }
    let mut reports = Vec::new();
    for peer in peers {
        let key = peer.key_hex();
        let (idx_path, state_path) = peer_paths(dir, &key);
        let mut state = PeerState::parse(&std::fs::read_to_string(&state_path).unwrap_or_default());
        let saved = state.clone();
        let restored = (state.url == peer.url)
            .then(|| {
                std::fs::read(&idx_path)
                    .ok()
                    .and_then(|b| Index::restore(&b))
            })
            .flatten();
        if restored.is_none() {
            state = PeerState::default();
        }
        let mut index = restored.unwrap_or_default();
        state.name = peer.name.clone();
        state.url = peer.url.clone();
        state.last_try = now;
        let mut report = PullReport {
            name: peer.name.clone(),
            batches: 0,
            docs: 0,
            error: String::new(),
        };
        for _ in 0..max_batches.max(1) {
            let url = format!(
                "{}/api/exchange?since={}&limit={}&{}",
                peer.url,
                state.since,
                MAX_BATCH_DOCS,
                crawlcore::urlparse::urlencode(&[("after".to_string(), state.after.clone())])
            );
            let batch = fetch(&url).and_then(|text| verify(&text, &peer.key));
            match batch {
                Ok(b) => {
                    report.batches += 1;
                    report.docs += absorb(&mut index, &b);
                    if let Some(last) = b.docs.last() {
                        state.since = b.until;
                        state.after.clone_from(&last.url);
                    }
                    if !b.more || b.docs.is_empty() || index.all_docs().count() >= MAX_PEER_DOCS {
                        break;
                    }
                }
                Err(e) => {
                    report.error = e;
                    break;
                }
            }
        }
        if report.batches > 0
            && crawlcore::atomicfile::write_atomic(&idx_path, &index.snapshot()).is_ok()
        {
            state.last_ok = now;
            state.docs = index.all_docs().count();
        } else {
            if report.batches > 0 {
                report.error = "cannot write the peer's store".into();
                report.docs = 0;
            }
            state = saved;
            state.last_try = now;
        }
        state.last_error.clone_from(&report.error);
        if crawlcore::atomicfile::write_atomic(&state_path, state.render().as_bytes()).is_err() {
            report.error = "cannot write the peer's checkpoint".into();
        }
        reports.push(report);
    }
    reports
}

/// Load every peer store in `dir` into `index`, leaving documents `index`
/// already has alone. Returns the addresses added and the peer each came
/// from.
pub fn merge_peers(dir: &Path, index: &mut Index) -> std::collections::HashMap<String, String> {
    let own: HashSet<String> = index.all_docs().map(|d| d.url.clone()).collect();
    let mut from = std::collections::HashMap::new();
    for (_, state, idx) in stored_peers(dir) {
        let Some(peer) = std::fs::read(&idx).ok().and_then(|b| Index::restore(&b)) else {
            continue;
        };
        for d in peer.all_docs() {
            if own.contains(&d.url) || from.contains_key(&d.url) {
                continue;
            }
            index.upsert_document(
                &d.url,
                DocFields {
                    title: &d.title,
                    description: &d.description,
                    body: &d.body,
                    host: &d.host,
                    lang: &d.lang,
                    fetched_at: d.fetched_at,
                    http_status: d.http_status,
                    content_type: &d.content_type,
                    simhash: d.simhash,
                    quality: Some(d.quality),
                    ..DocFields::default()
                },
            );
            from.insert(d.url.clone(), state.name.clone());
        }
    }
    from
}

/// A token that changes whenever a peer store does.
#[must_use]
pub fn peers_revision(dir: &Path) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            if !name.ends_with(".idx") {
                continue;
            }
            if let Ok(m) = e.metadata() {
                let t = m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |d| d.as_nanos());
                parts.push(format!("{name}:{t}:{}", m.len()));
            }
        }
    }
    parts.sort();
    parts.join(",")
}

// --------------------------------------------------------------------------
// A small blocking HTTP GET, optionally through a SOCKS5 proxy
// --------------------------------------------------------------------------

/// GET an `http://` address and return the body, through the SOCKS5 proxy
/// `proxy` (`host:port`, which resolves the name itself, as Tor does) when
/// given. Plain HTTP only: peers are onion services, where Tor already
/// encrypts and authenticates the address.
///
/// # Errors
/// A message for a bad address, a connection or proxy failure, a status other
/// than 200, or a body over [`MAX_BATCH_BYTES`].
pub fn http_get(url: &str, proxy: Option<&str>, timeout: Duration) -> Result<String, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("only http:// addresses")?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "bad port")?),
        None => (authority, 80),
    };
    if host.is_empty()
        || host
            .bytes()
            .any(|b| !(b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return Err("bad host".into());
    }
    let mut stream = match proxy {
        Some(p) => {
            let addr = p
                .to_socket_addrs()
                .map_err(|e| format!("proxy: {e}"))?
                .next()
                .ok_or("proxy: no address")?;
            let mut s =
                TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("proxy: {e}"))?;
            s.set_read_timeout(Some(timeout)).ok();
            s.set_write_timeout(Some(timeout)).ok();
            socks5_connect(&mut s, host, port)?;
            s
        }
        None => {
            let addr = (host, port)
                .to_socket_addrs()
                .map_err(|e| format!("{host}: {e}"))?
                .next()
                .ok_or("no address")?;
            let s =
                TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("{host}: {e}"))?;
            s.set_read_timeout(Some(timeout)).ok();
            s.set_write_timeout(Some(timeout)).ok();
            s
        }
    };
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: astrx-websearch-exchange\r\nAccept: text/plain\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("send: {e}"))?;
    let cap = MAX_BATCH_BYTES + 64 * 1024;
    let mut raw = Vec::new();
    stream
        .take(cap as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| format!("read: {e}"))?;
    if raw.len() > cap {
        return Err("the answer is too long".into());
    }
    let at = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("no HTTP header")?;
    let (status_line, _) = raw.split_at(raw.iter().position(|&b| b == b'\n').unwrap_or(0));
    let (_, status, _) = crawlcore::http::parse_status_line(status_line).map_err(|e| e.0)?;
    let headers = crawlcore::http::parse_headers(&raw[..at]);
    let body = &raw[at + 4..];
    let body = if headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"))
    {
        crawlcore::http::decode_chunked(body, cap)
            .map_err(|e| e.0)?
            .0
    } else {
        body.to_vec()
    };
    if status != 200 {
        return Err(format!("HTTP {status}"));
    }
    String::from_utf8(body).map_err(|_| "the answer is not UTF-8".into())
}

/// The SOCKS5 handshake for `host:port`, no authentication, the name resolved
/// by the proxy.
fn socks5_connect(s: &mut TcpStream, host: &str, port: u16) -> Result<(), String> {
    let e = |what: &str| format!("proxy: {what}");
    s.write_all(&[5, 1, 0]).map_err(|_| e("write"))?;
    let mut reply = [0u8; 2];
    s.read_exact(&mut reply).map_err(|_| e("no greeting"))?;
    if reply != [5, 0] {
        return Err(e("refused the method"));
    }
    if host.len() > 255 {
        return Err(e("name too long"));
    }
    let mut req = vec![5, 1, 0, 3, host.len() as u8];
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req).map_err(|_| e("write"))?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head).map_err(|_| e("no answer"))?;
    if head[1] != 0 {
        return Err(e(&format!("could not connect (code {})", head[1])));
    }
    let skip = match head[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut n = [0u8; 1];
            s.read_exact(&mut n).map_err(|_| e("short answer"))?;
            usize::from(n[0])
        }
        _ => return Err(e("bad address type")),
    };
    let mut rest = vec![0u8; skip + 2];
    s.read_exact(&mut rest).map_err(|_| e("short answer"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seed(n: u8) -> [u8; 32] {
        sha256(&[n])
    }

    fn index_with(urls: &[(&str, f64)]) -> Index {
        let mut ix = Index::new();
        for (u, t) in urls {
            ix.upsert_document(
                u,
                DocFields {
                    title: "Title",
                    body: &format!("the text of {u}"),
                    host: &host_of(u),
                    fetched_at: *t,
                    http_status: 200,
                    ..DocFields::default()
                },
            );
        }
        ix
    }

    #[test]
    fn a_signed_batch_verifies_and_reads_back() {
        let ix = index_with(&[
            ("https://a.example/1", 10.0),
            ("https://b.example/2", 20.0),
            ("https://c.example/3", 30.0),
        ]);
        let skip: HashSet<String> = ["https://b.example/2".to_string()].into();
        let text = export(&ix, &seed(1), 5.0, 100, &skip, 1000);
        let key = ed25519::public_key(&seed(1));
        let b = verify(&text, &key).expect("verifies");
        assert_eq!(
            b.docs.iter().map(|d| d.url.as_str()).collect::<Vec<_>>(),
            ["https://a.example/1", "https://c.example/3"]
        );
        assert_eq!((b.until, b.more, b.created), (30.0, false, 1000));
        assert_eq!(b.docs[1].body, "the text of https://c.example/3");
        // since excludes what was already taken
        let b = verify(&export(&ix, &seed(1), 10.0, 100, &skip, 1), &key).unwrap();
        assert_eq!(b.docs.len(), 1);
    }

    #[test]
    fn batches_page_by_fetch_time() {
        let ix = index_with(&[
            ("https://a.example/1", 1.0),
            ("https://a.example/2", 2.0),
            ("https://a.example/3", 3.0),
        ]);
        let key = ed25519::public_key(&seed(2));
        let b = verify(&export(&ix, &seed(2), 0.0, 2, &HashSet::new(), 1), &key).unwrap();
        assert_eq!((b.docs.len(), b.until, b.more), (2, 2.0, true));
        let b = verify(&export(&ix, &seed(2), b.until, 2, &HashSet::new(), 1), &key).unwrap();
        assert_eq!((b.docs.len(), b.until, b.more), (1, 3.0, false));
    }

    #[test]
    fn tampering_and_other_keys_are_refused() {
        let ix = index_with(&[("https://a.example/1", 1.0)]);
        let text = export(&ix, &seed(3), 0.0, 10, &HashSet::new(), 1);
        let key = ed25519::public_key(&seed(3));
        assert!(verify(&text, &ed25519::public_key(&seed(4)))
            .unwrap_err()
            .contains("another key"));
        assert!(verify(&text.replace("the text of", "THE TEXT OF"), &key)
            .unwrap_err()
            .contains("hash"));
        assert!(verify(&text.replace("count 1", "count 9"), &key)
            .unwrap_err()
            .contains("signature"));
        assert!(verify(&text.replace("since 0\n", "since 0.0\n"), &key).is_err());
        assert!(verify("hello", &key).is_err());
        // a forged batch: right key line, signed by someone else
        let forged = export(&ix, &seed(4), 0.0, 10, &HashSet::new(), 1)
            .replace(&to_hex(&ed25519::public_key(&seed(4))), &to_hex(&key));
        assert!(verify(&forged, &key).is_err());
    }

    #[test]
    fn peers_files() {
        let k = to_hex(&ed25519::public_key(&seed(5)));
        let (peers, errors) = parse_peers(&format!(
            "# trusted installs\n{k} http://peerabc.onion/ Peer ABC\n{k} https://clear.example\nnot a key http://x.onion\n\n"
        ));
        assert_eq!(peers.len(), 1);
        assert_eq!(
            (peers[0].url.as_str(), peers[0].name.as_str()),
            ("http://peerabc.onion", "Peer ABC")
        );
        assert_eq!(errors.len(), 2);
    }

    #[test]
    fn pull_keeps_per_peer_stores_and_merge_prefers_our_own() {
        let dir = std::env::temp_dir().join(format!("ws-exchange-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let theirs = index_with(&[
            ("https://shared.example/", 1.0),
            ("https://only-theirs.example/", 2.0),
            ("https://x.example/3", 3.0),
        ]);
        let s = seed(6);
        let peer = Peer {
            key: ed25519::public_key(&s),
            url: "http://peer.onion".into(),
            name: "Peer".into(),
        };
        let calls = std::cell::RefCell::new(Vec::new());
        let fetch = |url: &str| -> Result<String, String> {
            calls.borrow_mut().push(url.to_string());
            let since: f64 = url
                .split("since=")
                .nth(1)
                .and_then(|v| v.split('&').next())
                .and_then(|v| v.parse().ok())
                .unwrap();
            Ok(export(&theirs, &s, since, 2, &HashSet::new(), 7))
        };
        let r = pull(&dir, std::slice::from_ref(&peer), 5, 100, &fetch);
        assert_eq!((r[0].batches, r[0].docs, r[0].error.as_str()), (2, 3, ""));
        let stored = stored_peers(&dir);
        assert_eq!(stored.len(), 1);
        assert_eq!(
            (stored[0].1.since, stored[0].1.docs, stored[0].1.last_ok),
            (3.0, 3, 100)
        );
        // nothing new: one batch, empty
        let r = pull(&dir, std::slice::from_ref(&peer), 5, 200, &fetch);
        assert_eq!((r[0].batches, r[0].docs), (1, 0));

        let mut own = index_with(&[("https://shared.example/", 9.0)]);
        let from = merge_peers(&dir, &mut own);
        assert_eq!(own.all_docs().count(), 3);
        assert_eq!(
            from.get("https://only-theirs.example/").map(String::as_str),
            Some("Peer")
        );
        assert!(
            !from.contains_key("https://shared.example/"),
            "our own copy wins"
        );

        // a bad signature is an error, and the store stays
        let wrong = |_: &str| -> Result<String, String> {
            Ok(export(&theirs, &seed(9), 0.0, 2, &HashSet::new(), 7))
        };
        let r = pull(&dir, std::slice::from_ref(&peer), 5, 300, &wrong);
        assert!(r[0].error.contains("another key"));
        assert_eq!(stored_peers(&dir)[0].1.docs, 3);
        assert!(stored_peers(&dir)[0].1.last_error.contains("another key"));
        // unlisted: dropped
        pull(&dir, &[], 5, 400, &fetch);
        assert!(stored_peers(&dir).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_get_over_socks() {
        use std::net::TcpListener;
        // a SOCKS5 proxy and the site behind it, in one: answer the handshake,
        // then the HTTP request
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let t = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            let mut g = [0u8; 3];
            c.read_exact(&mut g).unwrap();
            c.write_all(&[5, 0]).unwrap();
            let mut h = [0u8; 5];
            c.read_exact(&mut h).unwrap();
            let mut name = vec![0u8; usize::from(h[4]) + 2];
            c.read_exact(&mut name).unwrap();
            assert_eq!(&name[..name.len() - 2], b"peerxyz.onion");
            c.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut buf = [0u8; 1024];
            let n = c.read(&mut buf).unwrap();
            assert!(String::from_utf8_lossy(&buf[..n])
                .starts_with("GET /api/exchange?since=0 HTTP/1.1\r\nHost: peerxyz.onion\r\n"));
            c.write_all(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
            )
            .unwrap();
        });
        let body = http_get(
            "http://peerxyz.onion/api/exchange?since=0",
            Some(&format!("127.0.0.1:{port}")),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(body, "hello");
        t.join().unwrap();
        assert!(http_get("https://x.example/", None, Duration::from_secs(1)).is_err());
        assert!(http_get("http://bad host/", None, Duration::from_secs(1)).is_err());
    }
}
