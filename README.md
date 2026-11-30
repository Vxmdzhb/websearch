# websearch

Clearnet search engine: SSRF-safe crawler (the guard as a type), FTS + BM25/PageRank ranking, no-JS UI + JSON API, federation.

Part of the [astrx suite](https://github.com/Vxmdzhb/astrx-suite): one of its engines. The suite repository assembles every engine into the single `astrx` binary (`astrx websearch`) and deploys it.

## Build

    cargo build --release --features net   # the `websearch` binary
    cargo test --all-features

Features: `rand`, `net`. The default build uses the standard library only; `net` (and `rand`) add the suite's two vetted dependencies, tokio and getrandom. CI asserts the default build stays first-party.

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
