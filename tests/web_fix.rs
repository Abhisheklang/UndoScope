// Web dashboard regression tests for the 2026-12-26 deep audit
// (lane B): token auth, exact-origin posts, security headers,
// preview-before-destructive flows, store selector validation,
// parser hardening and notice spoofing. Each test talks raw HTTP to
// a real server, the way the probes in the audit did.

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use undoscope::capture::{capture_path, Outcome};
use undoscope::store::Store;
use undoscope::web::{serve_with_token, StoreSpot};

const TOKEN: &str = "test-token-0123456789abcdef0123456789";

fn tmpdir(tag: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("undoscope-webfix-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

fn start_server(tag: &str, port: u16) -> (PathBuf, PathBuf) {
    let base = tmpdir(tag);
    let root = base.join("watched");
    fs::create_dir_all(&root).unwrap();
    let store_dir = base.join("store");
    {
        let mut st = Store::open(&store_dir, true).unwrap();
        st.set_root(&root).unwrap();
        let file = root.join("a.py");
        fs::write(&file, "def greet(name):\n    return 'hello ' + name\n").unwrap();
        match capture_path(&mut st, &root, &file).unwrap() {
            Outcome::Captured(_) => {}
            other => panic!("expected a capture, got {other:?}"),
        }
        fs::write(&file, "def greet(name):\n    return 'hi ' + name\n").unwrap();
        match capture_path(&mut st, &root, &file).unwrap() {
            Outcome::Captured(_) => {}
            other => panic!("expected a capture, got {other:?}"),
        }
        st.add_moment("before change", 1).unwrap();
    }
    let spot = StoreSpot {
        dir: store_dir.clone(),
        key: None,
        label: root.display().to_string(),
    };
    std::thread::spawn(move || {
        let _ = serve_with_token(vec![spot], port, Some(TOKEN.to_string()));
    });
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    (root, store_dir)
}

fn http(port: u16, raw: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(raw.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn get(port: u16, path: &str) -> String {
    http(
        port,
        &format!(
            "GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: undoscope_token_{port}={TOKEN}\r\n\r\n"
        ),
    )
}

fn post(port: u16, path: &str, body: &str, origin: Option<&str>) -> String {
    let origin_line = match origin {
        Some(o) => format!("Origin: {o}\r\n"),
        None => String::new(),
    };
    http(
        port,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{origin_line}Cookie: undoscope_token_{port}={TOKEN}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
}

fn own_origin(port: u16) -> String {
    format!("http://127.0.0.1:{port}")
}

#[test]
fn pages_need_the_run_token() {
    let (_root, _dir) = start_server("token", 18301);
    let bare = http(18301, "GET / HTTP/1.1\r\nHost: 127.0.0.1:18301\r\n\r\n");
    assert!(bare.contains("403"), "no token was accepted: {bare:.80}");
    assert!(
        !bare.contains("unique chunks"),
        "store data leaked without the token"
    );
    let wrong = http(
        18301,
        "GET /?t=wrong-token-0123456789abcdef0123456 HTTP/1.1\r\nHost: 127.0.0.1:18301\r\n\r\n",
    );
    assert!(wrong.contains("403"), "a wrong token was accepted");
    // The printed link sets the cookie and redirects to the clean
    // address, so the token leaves the address bar.
    let link = http(
        18301,
        &format!("GET /?t={TOKEN} HTTP/1.1\r\nHost: 127.0.0.1:18301\r\n\r\n"),
    );
    assert!(
        link.contains("303"),
        "the token link did not redirect: {link:.80}"
    );
    assert!(link.contains("Set-Cookie: undoscope_token_18301="));
    assert!(link.contains("SameSite=Strict"));
    assert!(
        link.contains("Location: /\r\n"),
        "token stayed in the address: {link:.200}"
    );
    let page = get(18301, "/");
    assert!(page.contains("200") && page.contains("unique chunks"));
}

#[test]
fn posts_need_this_uis_exact_origin_and_the_form_token() {
    let (_root, store_dir) = start_server("origin", 18302);
    let body = format!("to=1&_t={TOKEN}");
    // Another local app on another port: loopback, but not this UI.
    let other_app = post(18302, "/pause", &body, Some("http://127.0.0.1:3000"));
    assert!(
        other_app.contains("403"),
        "another loopback origin posted: {other_app:.80}"
    );
    // The other loopback name is a different origin too.
    let other_name = post(18302, "/pause", &body, Some("http://localhost:18302"));
    assert!(other_name.contains("403"), "the other loopback name posted");
    // No Origin and no Referer at all.
    let headerless = post(18302, "/pause", &body, None);
    assert!(headerless.contains("403"), "a headerless post was accepted");
    // Right origin, missing form token.
    let no_form_token = post(18302, "/pause", "to=1", Some(&own_origin(18302)));
    assert!(
        no_form_token.contains("403"),
        "a post without the form token was accepted"
    );
    let store = Store::open(&store_dir, false).unwrap();
    assert!(!store.is_paused(), "a refused post still paused capture");
    let own = post(18302, "/pause", &body, Some(&own_origin(18302)));
    assert!(
        own.contains("303"),
        "the UI's own post was refused: {own:.80}"
    );
    assert!(store.is_paused());
}

#[test]
fn every_response_carries_the_security_headers() {
    let (_root, _dir) = start_server("headers", 18303);
    for raw in [
        get(18303, "/"),
        http(18303, "GET / HTTP/1.1\r\nHost: evil.example\r\n\r\n"),
        get(18303, "/no-such-page"),
    ] {
        for header in [
            "X-Frame-Options: DENY",
            "X-Content-Type-Options: nosniff",
            "Cache-Control: no-store",
            "Referrer-Policy: same-origin",
            "frame-ancestors 'none'",
            "script-src 'self'",
        ] {
            assert!(raw.contains(header), "missing {header} in: {raw:.200}");
        }
    }
    // No inline script anywhere: the CSP would refuse it, and the
    // pages must not carry one.
    let page = get(18303, "/");
    assert!(!page.contains("<script>"), "an inline script survived");
    assert!(page.contains("/app.js") && page.contains("/theme.js"));
    let favicon = http(
        18303,
        "GET /favicon.ico HTTP/1.1\r\nHost: 127.0.0.1:18303\r\n\r\n",
    );
    assert!(favicon.contains("200"), "the favicon still 404s");
}

#[test]
fn an_invalid_store_selector_is_refused_not_retargeted() {
    let (_root, store_dir) = start_server("selector", 18304);
    for path in [
        "/?s=9",
        "/?s=abc",
        "/?s=-1",
        "/timeline?s=99999999999999999999",
    ] {
        let page = get(18304, path);
        assert!(page.contains("400"), "{path} was not a 400: {page:.80}");
    }
    let body = format!("days=1&_t={TOKEN}");
    let prune = post(18304, "/prune?s=9", &body, Some(&own_origin(18304)));
    assert!(
        prune.contains("400"),
        "a prune aimed at store 9 was not refused"
    );
    let store = Store::open(&store_dir, false).unwrap();
    assert_eq!(
        store.stats().unwrap().versions,
        2,
        "the refused prune removed versions"
    );
}

#[test]
fn prune_and_rewind_preview_before_anything_is_removed() {
    let (root, store_dir) = start_server("preview", 18305);
    // Zero is refused with the form values kept, not executed.
    let zero = post(
        18305,
        "/prune",
        &format!("days=0&_t={TOKEN}"),
        Some(&own_origin(18305)),
    );
    assert!(
        zero.contains("zero is not accepted"),
        "days=0 was not refused: {zero:.200}"
    );
    assert!(zero.contains("value=\"0\""), "the typed value was lost");
    // The first prune post is a preview; versions survive it.
    let preview = post(
        18305,
        "/prune",
        &format!("days=1&_t={TOKEN}"),
        Some(&own_origin(18305)),
    );
    assert!(
        preview.contains("Prune preview"),
        "no prune preview: {preview:.200}"
    );
    let store = Store::open(&store_dir, false).unwrap();
    assert_eq!(store.stats().unwrap().versions, 2);
    // The first rewind post is a preview naming the files; the file
    // on disk is untouched until the confirm post.
    let before = fs::read_to_string(root.join("a.py")).unwrap();
    let preview = post(
        18305,
        "/rewind",
        &format!("moment=before+change&_t={TOKEN}"),
        Some(&own_origin(18305)),
    );
    assert!(
        preview.contains("Rewind preview"),
        "no rewind preview: {preview:.200}"
    );
    assert!(
        preview.contains("a.py"),
        "the preview does not name the file"
    );
    assert_eq!(fs::read_to_string(root.join("a.py")).unwrap(), before);
    // Confirming the previewed rewind (moment at millis 1, before
    // every version) removes the file and redirects to a result.
    let confirm = post(
        18305,
        "/rewind-confirm",
        &format!("at=1&moment=before+change&_t={TOKEN}"),
        Some(&own_origin(18305)),
    );
    assert!(
        confirm.contains("303"),
        "the confirm did not redirect: {confirm:.80}"
    );
    assert!(confirm.contains("Location: /rewound?r="));
    assert!(
        !root.join("a.py").exists(),
        "the confirmed rewind did not remove the file"
    );
}

#[test]
fn the_moments_link_preselects_and_unknown_moments_are_named() {
    let (_root, _dir) = start_server("moment-link", 18306);
    let home = get(18306, "/");
    assert!(
        home.contains("/rewind?moment=before%20change"),
        "the moments link does not carry the moment"
    );
    let form = get(18306, "/rewind?moment=before%20change");
    assert!(
        form.contains("name=\"moment\" value=\"before change\""),
        "the moment was not preselected: {form:.400}"
    );
    let unknown = get(18306, "/rewind?moment=nope");
    assert!(
        unknown.contains("No moment is named"),
        "an unknown moment was silently dropped"
    );
}

#[test]
fn a_crafted_msg_link_cannot_spoof_a_notice() {
    let (_root, _dir) = start_server("msg", 18307);
    let page = get(18307, "/?msg=Pruned%20900%20versions");
    assert!(
        !page.contains("Pruned 900 versions"),
        "a crafted msg rendered as an official notice"
    );
}

#[test]
fn the_parser_refuses_smuggling_shapes() {
    let (_root, _dir) = start_server("parser", 18308);
    let dup_host = http(
        18308,
        &format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:18308\r\nHost: evil.example\r\nCookie: undoscope_token_18308={TOKEN}\r\n\r\n"
        ),
    );
    assert!(
        dup_host.contains("400"),
        "duplicate Host was accepted: {dup_host:.80}"
    );
    let chunked = http(
        18308,
        &format!(
            "POST /pause HTTP/1.1\r\nHost: 127.0.0.1:18308\r\nOrigin: http://127.0.0.1:18308\r\nCookie: undoscope_token_18308={TOKEN}\r\nContent-Type: application/x-www-form-urlencoded\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nto=1\r\n0\r\n\r\n"
        ),
    );
    assert!(chunked.contains("400"), "chunked encoding was accepted");
    let plain = http(
        18308,
        &format!(
            "POST /pause HTTP/1.1\r\nHost: 127.0.0.1:18308\r\nOrigin: http://127.0.0.1:18308\r\nCookie: undoscope_token_18308={TOKEN}\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nto=1"
        ),
    );
    assert!(
        plain.contains("415"),
        "a text/plain post was parsed as a form"
    );
    let huge = http(
        18308,
        &format!(
            "POST /pause HTTP/1.1\r\nHost: 127.0.0.1:18308\r\nOrigin: http://127.0.0.1:18308\r\nCookie: undoscope_token_18308={TOKEN}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 999999\r\n\r\nto=1"
        ),
    );
    assert!(huge.contains("413"), "an oversized body was not a 413");
    let no_host = http(18308, "GET / HTTP/1.1\r\n\r\n");
    assert!(no_host.contains("400"), "a missing Host was accepted");
    let garbage = http(18308, "HELLO THERE\r\nHost: 127.0.0.1:18308\r\n\r\n");
    assert!(
        garbage.contains("400"),
        "a garbage request line was not a 400"
    );
    let wrong_method = http(
        18308,
        &format!(
            "DELETE / HTTP/1.1\r\nHost: 127.0.0.1:18308\r\nCookie: undoscope_token_18308={TOKEN}\r\n\r\n"
        ),
    );
    assert!(wrong_method.contains("405"), "a wrong method was not a 405");
    let head = http(
        18308,
        &format!(
            "HEAD / HTTP/1.1\r\nHost: 127.0.0.1:18308\r\nCookie: undoscope_token_18308={TOKEN}\r\n\r\n"
        ),
    );
    assert!(head.contains("200"), "HEAD failed: {head:.80}");
    assert!(!head.contains("unique chunks"), "HEAD returned a body");
}

#[test]
fn restore_confirm_rechecks_the_previewed_state() {
    let (root, _dir) = start_server("restore-fp", 18309);
    let preview = get(18309, "/restore-preview?version=1");
    assert!(
        preview.contains("Restore this version"),
        "no confirm offered: {preview:.200}"
    );
    // Pull the fingerprint out of the confirm form, then change the
    // file: the confirm must bounce back to a fresh preview.
    let fp = preview
        .split("name=\"fp\" value=\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .expect("the confirm form carries a fingerprint")
        .to_string();
    fs::write(
        root.join("a.py"),
        "def greet(name):\n    return 'changed'\n",
    )
    .unwrap();
    let stale = post(
        18309,
        "/restore",
        &format!("version=1&fp={fp}&_t={TOKEN}"),
        Some(&own_origin(18309)),
    );
    assert!(
        stale.contains("changed since the preview"),
        "a stale restore was not bounced: {stale:.200}"
    );
    assert!(
        fs::read_to_string(root.join("a.py"))
            .unwrap()
            .contains("changed"),
        "the stale restore wrote anyway"
    );
}

#[test]
fn prune_confirm_removes_what_the_preview_named() {
    let (_root, store_dir) = start_server("prune-confirm", 18310);
    {
        // An old non-latest version the age rule can take.
        let mut st = Store::open(&store_dir, false).unwrap();
        let hash = st.put_content(b"ancient\n").unwrap();
        st.add_version("old.txt", Some(&hash), 8, "created", None, None, 1)
            .unwrap();
        st.add_version(
            "old.txt",
            Some(&hash),
            8,
            "modified",
            None,
            None,
            9_999_999_999_999,
        )
        .unwrap();
    }
    let preview = post(
        18310,
        "/prune",
        &format!("days=1&_t={TOKEN}"),
        Some(&own_origin(18310)),
    );
    assert!(preview.contains("1 versions") || preview.contains("Prune preview"));
    assert!(
        preview.contains("Prune now"),
        "no confirm offered: {preview:.300}"
    );
    let confirm = post(
        18310,
        "/prune-confirm",
        &format!("days=1&maxmb=&_t={TOKEN}"),
        Some(&own_origin(18310)),
    );
    assert!(
        confirm.contains("303"),
        "prune confirm did not redirect: {confirm:.80}"
    );
    let store = Store::open(&store_dir, false).unwrap();
    // Two seeded versions plus the latest old.txt; the ancient one went.
    assert_eq!(store.stats().unwrap().versions, 3);
    // Zero on the confirm route is refused too, not just the preview.
    let zero = post(
        18310,
        "/prune-confirm",
        &format!("days=0&_t={TOKEN}"),
        Some(&own_origin(18310)),
    );
    assert!(zero.contains("400"), "confirm with days=0 was accepted");
}

#[test]
fn timeline_truncation_is_named_and_paged() {
    let (_root, store_dir) = start_server("truncation", 18311);
    {
        let mut st = Store::open(&store_dir, false).unwrap();
        for i in 0..105 {
            st.add_version("many.txt", None, 0, "deleted", None, None, 2_000_000 + i)
                .unwrap();
        }
    }
    let page = get(18311, "/timeline");
    assert!(
        page.contains("Older matches exist"),
        "truncation at 100 was silent"
    );
    assert!(page.contains("Next page"), "no pager past the first 100");
    let page2 = get(18311, "/timeline?off=1");
    assert!(page2.contains("many.txt"), "second page is empty");
}

#[test]
fn no_js_text_fallbacks_drive_the_pickers() {
    let (_root, _dir) = start_server("nojs", 18312);
    // The timeline kind typed into the noscript field filters, even
    // though the hidden field still says all kinds.
    let page = get(18312, "/timeline?kind=&kind__text=function-added");
    assert!(page.contains("200"), "fallback filter failed: {page:.80}");
    assert!(
        page.contains("value=\"function-added\"") || page.contains("function-added"),
        "the typed kind did not take"
    );
    // The rewind moment typed as text previews that moment.
    let preview = post(
        18312,
        "/rewind",
        &format!("moment=&at=2999-01-01T00%3A00%3A00&at__text=2020-01-01T00%3A00%3A00&_t={TOKEN}"),
        Some(&own_origin(18312)),
    );
    assert!(
        preview.contains("Rewind preview"),
        "typed moment did not preview"
    );
    assert!(
        preview.contains("before the oldest recorded version"),
        "the typed 2020 moment was not the one previewed: {preview:.300}"
    );
}

#[test]
fn connections_are_capped() {
    let (_root, _dir) = start_server("cap", 18313);
    let mut held = Vec::new();
    for _ in 0..16 {
        let mut s = TcpStream::connect(("127.0.0.1", 18313)).unwrap();
        // Half a request each: every connection holds a thread until
        // the request deadline.
        s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")
            .unwrap();
        held.push(s);
    }
    // The held connections are counted as the accept loop reaches
    // them, so poll briefly: once all sixteen are counted, the next
    // connection is refused instead of served.
    let mut excess = String::new();
    for _ in 0..60 {
        std::thread::sleep(Duration::from_millis(50));
        excess = get(18313, "/");
        if excess.contains("503") {
            break;
        }
    }
    assert!(
        excess.contains("503"),
        "the 17th connection was not refused: {excess:.80}"
    );
    drop(held);
}

#[test]
fn a_second_store_is_reachable_and_labelled() {
    let base = tmpdir("multi");
    let mut spots = Vec::new();
    for name in ["one", "two"] {
        let root = base.join(name);
        fs::create_dir_all(&root).unwrap();
        let store_dir = base.join(format!("{name}-store"));
        let mut st = Store::open(&store_dir, true).unwrap();
        st.set_root(&root).unwrap();
        drop(st);
        spots.push(StoreSpot {
            dir: store_dir,
            key: None,
            label: root.display().to_string(),
        });
    }
    std::thread::spawn(move || {
        let _ = serve_with_token(spots, 18314, Some(TOKEN.to_string()));
    });
    for _ in 0..100 {
        if TcpStream::connect(("127.0.0.1", 18314)).is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let second = get(18314, "/?s=1");
    assert!(second.contains("200"), "store 1 refused: {second:.80}");
    assert!(
        second.contains("two"),
        "the switcher does not label store 1"
    );
    assert!(
        second.contains("aria-current=\"page\""),
        "the selected store is not marked"
    );
    let bad = get(18314, "/?s=2");
    assert!(bad.contains("400"), "store 2 of 2 was accepted");
}

#[test]
fn prune_form_error_is_visible_at_the_top_of_the_page() {
    // The retention form sits below the fold and the re-rendered
    // home page starts at the top, so a zero-days error shown only
    // inline beside the form was invisible after submitting.
    let (_root, _dir) = start_server("pruneerr", 18315);
    let body = format!("_t={TOKEN}&days=0&maxmb=");
    let page = post(18315, "/prune", &body, Some(&own_origin(18315)));
    let top = page.find("zero is not accepted").expect("no prune error");
    let files = page.find("<h1>Files</h1>").expect("no home page");
    assert!(
        top < files + 400,
        "prune error is not near the top of the re-rendered page"
    );
    // Phone tables wrap instead of hiding columns behind a
    // horizontal scroll with no visible affordance.
    let css = get(18315, "/style.css");
    assert!(
        css.contains(".table-wrap table{min-width:0}"),
        "phone table wrap rule missing"
    );
}
