use crawlcore::ed25519;
use std::{collections::HashSet, fs};
use websearch::{
    exchange::{self, Peer, PeerState},
    index::{DocFields, Index},
};
fn index() -> Index {
    let mut ix = Index::new();
    for url in [
        "https://one.example/",
        "https://two.example/",
        "https://three.example/",
    ] {
        ix.upsert_document(
            url,
            DocFields {
                host: "example",
                title: "Test",
                fetched_at: 20.0,
                http_status: 200,
                ..DocFields::default()
            },
        );
    }
    ix
}
#[test]
fn all_equal_time_docs_should_arrive() {
    let ix = index();
    let seed = [6; 32];
    let key = ed25519::public_key(&seed);
    let mut since = 0.0;
    let mut after = String::new();
    assert!(exchange::export_after(&ix, &seed, 0.0, None, 2, &HashSet::new(), 1).is_err());
    let mut urls = Vec::new();
    for _ in 0..3 {
        let b = exchange::verify(
            &exchange::export_after(&ix, &seed, since, Some(&after), 2, &HashSet::new(), 1)
                .unwrap(),
            &key,
        )
        .unwrap();
        if let Some(last) = b.docs.last() {
            after.clone_from(&last.url);
        }
        since = b.until;
        urls.extend(b.docs.into_iter().map(|d| d.url));
        if !b.more {
            break;
        }
    }
    assert_eq!(
        urls,
        [
            "https://one.example/",
            "https://three.example/",
            "https://two.example/"
        ]
    );
}
#[test]
fn a_failed_snapshot_must_preserve_previous_cursor() {
    let dir = std::env::temp_dir().join(format!("exchange-review-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let seed = [6; 32];
    let peer = Peer {
        key: ed25519::public_key(&seed),
        url: "http://peer.example".into(),
        name: "peer".into(),
    };
    let (idx, state) = exchange::peer_paths(&dir, &peer.key_hex());
    fs::create_dir(&idx).unwrap();
    let fetch = |_: &str| {
        Ok(exchange::export(
            &index(),
            &seed,
            0.0,
            10,
            &HashSet::new(),
            1,
        ))
    };
    let reports = exchange::pull(&dir, std::slice::from_ref(&peer), 1, 1, &fetch);
    assert!(reports[0].error.contains("write"));
    let saved = PeerState::parse(&fs::read_to_string(&state).unwrap());
    assert_eq!(saved.since, 0.0);
    fs::remove_dir(&idx).unwrap();
    let reports = exchange::pull(&dir, &[peer], 1, 2, &fetch);
    assert!(reports[0].error.is_empty());
    assert_eq!(
        Index::restore(&fs::read(idx).unwrap())
            .unwrap()
            .all_docs()
            .count(),
        3
    );
    assert_eq!(
        PeerState::parse(&fs::read_to_string(state).unwrap()).since,
        20.0
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn invalid_peer_file_preserves_cache_but_intentional_removal_prunes_it() {
    let dir = std::env::temp_dir().join(format!("websearch-peer-config-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    let file = dir.join("peers");
    let key = "01".repeat(32);
    let (idx, state) = exchange::peer_paths(&dir, &key);
    fs::write(&idx, b"saved snapshot").unwrap();
    fs::write(&state, b"saved state").unwrap();
    fs::write(&file, format!("{key} typo.example")).unwrap();
    let run = || {
        std::process::Command::new(env!("CARGO_BIN_EXE_websearch"))
            .args(["exchange", "pull", "--peers"])
            .arg(&file)
            .arg("--dir")
            .arg(&dir)
            .output()
            .unwrap()
            .status
    };
    assert!(!run().success());
    assert_eq!(fs::read(&idx).unwrap(), b"saved snapshot");
    assert_eq!(fs::read(&state).unwrap(), b"saved state");
    fs::write(&file, "# deliberately empty").unwrap();
    assert!(run().success());
    assert!(!idx.exists() && !state.exists());
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn url_cursor_survives_a_byte_limited_batch() {
    let mut ix = Index::new();
    let seed = [6; 32];
    let body = "x ".repeat(24_000);
    let urls: Vec<_> = (0..190)
        .map(|i| format!("https://example.test/{i:03}"))
        .collect();
    for url in &urls {
        ix.upsert_document(
            url,
            DocFields {
                host: "example.test",
                body: &body,
                fetched_at: 20.0,
                http_status: 200,
                ..DocFields::default()
            },
        );
    }
    let batch = |since, after: &str| {
        exchange::verify(
            &exchange::export_after(
                &ix,
                &seed,
                since,
                Some(after),
                exchange::MAX_BATCH_DOCS,
                &HashSet::new(),
                1,
            )
            .unwrap(),
            &ed25519::public_key(&seed),
        )
        .unwrap()
    };
    let first = batch(0.0, "");
    assert!(first.more);
    let next = batch(first.until, &first.docs.last().unwrap().url);
    assert!(!next.more);
    assert_eq!(
        first
            .docs
            .into_iter()
            .chain(next.docs)
            .map(|doc| doc.url)
            .collect::<Vec<_>>(),
        urls
    );
}
