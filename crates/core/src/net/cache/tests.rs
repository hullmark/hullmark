use super::*;

fn response() -> Response {
    Response {
        status: 200,
        headers: vec![
            ("content-type".to_owned(), "application/json".to_owned()),
            ("etag".to_owned(), "\"a\nb\"".to_owned()),
        ],
        body: b"{\"vulns\":[]}\nbody 3\n".to_vec(),
    }
}

#[test]
fn entries_round_trip() {
    let bytes = encode(1_700_000_000, &response());
    assert_eq!(decode(&bytes), Some((1_700_000_000, response())));
    let empty = Response {
        status: 204,
        ..Response::default()
    };
    assert_eq!(decode(&encode(0, &empty)), Some((0, empty)));
}

#[test]
fn unknown_and_oversized_headers_are_not_stored() {
    let mut r = response();
    r.headers.push(("set-cookie".to_owned(), "x".to_owned()));
    r.headers.push((
        "last-modified".to_owned(),
        "x".repeat(MAX_STORED_HEADER + 1),
    ));
    let (_, decoded) = decode(&encode(1, &r)).unwrap();
    assert_eq!(decoded.headers, response().headers);
}

#[test]
fn truncated_entries_are_rejected() {
    let bytes = encode(5, &response());
    for end in 0..bytes.len() {
        assert_eq!(decode(&bytes[..end]), None, "{end}");
    }
    let mut longer = bytes.clone();
    longer.push(b'x');
    assert_eq!(decode(&longer), None);
}

#[test]
fn damaged_or_foreign_entries_are_rejected() {
    let entry = |text: &str| decode(text.as_bytes());
    for text in [
        "",
        "hullmark-cache 2\nfetched 1\nstatus 200\nbody 0\n",
        "HULLMARK-CACHE 1\nfetched 1\nstatus 200\nbody 0\n",
        "hullmark-cache 1\nfetched -1\nstatus 200\nbody 0\n",
        "hullmark-cache 1\nfetched +1\nstatus 200\nbody 0\n",
        "hullmark-cache 1\nfetched 123456789012345678901\nstatus 200\nbody 0\n",
        "hullmark-cache 1\nfetched 99999999999999999999\nstatus 200\nbody 0\n",
        "hullmark-cache 1\nfetched 1\nstatus 404\nbody 0\n",
        "hullmark-cache 1\nfetched 1\nstatus 70000\nbody 0\n",
        "hullmark-cache 1\nstatus 200\nfetched 1\nbody 0\n",
        "hullmark-cache 1\nfetched 1\nstatus 200\nheader cookie 1\nx\nbody 0\n",
        "hullmark-cache 1\nfetched 1\nstatus 200\nheader etag 1\nx\nheader etag 1\ny\nbody 0\n",
        "hullmark-cache 1\nfetched 1\nstatus 200\nheader etag 2\nx\nbody 0\n",
        "hullmark-cache 1\nfetched 1\nstatus 200\nheader etag 99999999999\nx\nbody 0\n",
        "hullmark-cache 1\nfetched 1\nstatus 200\nbody 2\nx",
        "hullmark-cache 1\nfetched 1\nstatus 200\nbody  0\n",
    ] {
        assert_eq!(entry(text), None, "{text:?}");
    }
    let invalid_utf8 = b"hullmark-cache 1\nfetched 1\nstatus 200\nheader etag 1\n\xff\nbody 0\n";
    assert_eq!(decode(invalid_utf8), None);
    assert!(entry("hullmark-cache 1\nfetched 1\nstatus 200\nbody 0\n").is_some());
}

#[test]
fn keys_are_hex_and_differ_per_request() {
    let get = Request::get("https://api.osv.dev/v1/vulns/A");
    let k = key(&get);
    assert_eq!(k.len(), 64);
    assert!(
        k.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert_eq!(k, key(&get.clone()));
    let others = [
        Request::get("https://api.osv.dev/v1/vulns/B"),
        Request::post_json("https://api.osv.dev/v1/vulns/A", Vec::new()),
        Request::post_json("https://api.osv.dev/v1/query", b"{\"a\":1}".to_vec()),
        Request::post_json("https://api.osv.dev/v1/query", b"{\"a\":2}".to_vec()),
        // The same bytes split differently between URL and body.
        Request::post_json("https://api.osv.dev/v1/query{", b"\"a\":2}".to_vec()),
    ];
    let mut keys: Vec<String> = others.iter().map(key).collect();
    keys.push(k);
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), others.len() + 1);
}

#[cfg(not(any(windows, target_os = "macos")))]
#[test]
fn system_directory_follows_xdg_and_home() {
    fn env(vars: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<OsString> {
        move |name| {
            (vars.iter())
                .find(|(n, _)| *n == name)
                .map(|(_, v)| OsString::from(v))
        }
    }
    let dir = |vars| system_dir(&env(vars));
    assert_eq!(
        dir(&[("XDG_CACHE_HOME", "/x/cache"), ("HOME", "/u")]).unwrap(),
        PathBuf::from("/x/cache/hullmark")
    );
    assert_eq!(
        dir(&[("XDG_CACHE_HOME", "relative"), ("HOME", "/u")]).unwrap(),
        PathBuf::from("/u/.cache/hullmark")
    );
    for vars in [&[][..], &[("HOME", "")], &[("HOME", "u")]] {
        let err = dir(vars).unwrap_err();
        assert!(
            matches!(err, Error::NoCacheDir { variable: "HOME" }),
            "{err}"
        );
    }
}
