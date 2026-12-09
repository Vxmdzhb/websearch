# websearch

Clearnet search engine: SSRF-safe crawler (the guard as a type), FTS + BM25/PageRank ranking, no-JS UI + JSON API, federation.

Part of the [astrx suite](https://github.com/Vxmdzhb/astrx-suite): one of its engines. The suite repository assembles every engine into the single `astrx` binary (`astrx websearch`) and deploys it.

## Build

    cargo build --release --features net   # the `websearch` binary
    cargo test --all-features

Features: `rand`, `net`. The default build uses the standard library only; `net` (and `rand`) add the suite's two vetted dependencies, tokio and getrandom. CI asserts the default build stays first-party.

## Sitemaps

Before each crawl, the crawler reads the seeds' sitemaps: the `Sitemap:`
lines of each seed host's robots.txt, or `/sitemap.xml`, opening a sitemap
index one level down. Up to 1000 pages a host, same host only, are queued at
depth 1, so a site is covered without waiting for links to reach its pages.
`--no-sitemaps` turns it off.

It is for sites the index barely knows: only seeds whose host has fewer than
50 pages indexed, the emptiest first, at most 20 hosts a run, and only pages
not indexed yet. A site already crawled is kept up to date by its links and
the recrawls.

## Recrawls

`crawl --recrawl` refetches the pages that are due. Each page has its own
interval, from how long it had gone unchanged when it was last fetched (its
`Last-Modified`): half that age, between a quarter of `--recrawl-interval`
and four times it. With the 7-day default, a page that changed the day before
is back in under two days, and one untouched for years waits four weeks.
Pages that send no `Last-Modified` keep the interval as it is.

## HTTPS

The standard library has no TLS, and a TLS crate would end the zero-dependency
build, so the crawler fetches HTTPS pages through the system's curl:

    websearch crawl --curl /usr/bin/curl …      # or WEBSEARCH_CURL=/usr/bin/curl

Without either, the crawler uses the first `curl` on `PATH` or in
`/run/current-system/sw/bin`, `/usr/bin`, `/bin` or `/usr/local/bin`, and hands
it the system's CA bundle unless `CURL_CA_BUNDLE` or `SSL_CERT_FILE` names one.
With no curl at all, HTTPS pages fail ("HTTPS needs curl"), which is most of the
web. The crawl report says which curl was used (`https_via`).
The SSRF guard still decides: the crawler resolves and vets the host itself and
pins curl to those addresses (`--resolve`); curl follows no redirect (each hop
comes back to be vetted), reads no `.curlrc` and uses no proxy.

## What the crawler did

Each `crawl` run leaves a report beside the index, `<db>.crawl.json`: when it
ran, what it fetched, indexed and failed, and the sites whose pages failed, with
an example and why. `serve` shows it at `/api/crawl`, with the number of seeds
waiting in `--seed-inbox`.

## What the admin sees and takes out

`serve` lists the index for the site's admin pages, on loopback only:
`/api/hosts?q=&sort=&page=&limit=` (each site, its title: of its shortest page that has one; its pages, when last fetched),
`/api/pages?host=&q=&page=&limit=` (the pages, by address) and `/api/seeds` (the
seed file); `POST /api/seeds/remove?url=` takes seeds out.

`POST /api/exclude?host=` (a site and its subdomains) or `?url=` (one page)
takes it out of the index, through `<db>.excluded`: `serve` drops it from every
answer at once, the next `crawl` deletes it from the stored index and never
queues it again, and a host's seeds leave the seed file. `POST /api/allow` with
the same parameter gives it back to the crawl; `/api/excluded` lists them.

`POST /api/crawl-now` asks for a run: it leaves `<db>.crawl-now` beside the
index, and the crawl removes it as it starts. Starting the run is the service
manager's job; with systemd, a path unit on that file starts the crawl service.

## Sharing an index with installs you trust

Installs can share what they crawl, each known by an Ed25519 public key:

```sh
websearch exchange keygen --out exchange.key        # prints the public key
websearch serve --exchange-key exchange.key …       # publishes /api/exchange
websearch exchange pull --dir peers --peers peers.txt --proxy 127.0.0.1:9050
websearch serve --peer-dir peers …                  # searches peers' pages too
```

`peers.txt` lists one peer a line: `<public key> <http://address> [name]`. A
batch whose signature doesn't match the key listed for that peer is refused.
Each peer's pages are kept apart, so dropping a peer from the list drops them.
Results from a peer say so (`"peer"` in `/api/search`), the install's own copy
of an address wins, and an install only ever passes on its own pages.

## History

This repository was split out of https://github.com/Vxmdzhb/astrx-suite with the full history of its files, each followed back through its renames. The cross-check goldens are explained in [GOLDENS.md](GOLDENS.md).

## License

Released under the [Do Whatever License](LICENSE), with a code of conduct
in the same spirit: [CODE_OF_CONDUCT](CODE_OF_CONDUCT).
