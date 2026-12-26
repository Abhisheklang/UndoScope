use crate::capture;
use crate::diff::{self, DiffLine};
use crate::semantic;
use crate::store::Store;
use crate::timefmt::{fmt_ts, human_bytes};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

// The web UI is served by the daemon itself, from the binary, with no
// build step and no assets on disk: the stylesheet, the script and
// every page are rendered here. The HTTP layer is a small hand-rolled
// one on std::net. This tool has exactly one user, on the same
// machine, so the server binds to 127.0.0.1 only.
//
// Loopback alone is not an access control: any local process, any
// other local user and any page the user visits can reach a loopback
// port. So each run mints a random token, prints it once in the UI
// link, and requires it on every page (as a SameSite=Strict cookie
// set from that link, plus a hidden field on every form post). The
// Host must be a loopback name (the DNS rebinding defence) and a
// post must carry this UI's own exact Origin, not just any loopback
// origin, so another local web app cannot drive the destructive
// routes either. Same-user processes that can read the terminal
// output remain trusted by definition.
//
// One server can front several stores (whole-machine mode). The store
// a page talks about is picked by the `s` query parameter, an index
// into the list the server was started with, and every link and form
// carries it along. With one store the parameter never appears. A
// present but invalid `s` is an error, never a silent fall back to
// store 0: a stale link must not retarget a prune at another folder.

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 64 * 1024;
const MAX_TARGET: usize = 8 * 1024;
// One absolute deadline for the whole request head and body, so a
// client dripping a byte at a time cannot hold a thread. A write
// deadline too, so a client that stops reading cannot pin one.
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
// Concurrent connections are capped; excess gets a plain 503 instead
// of another thread.
const MAX_CONNECTIONS: usize = 16;
// Work bounds for pages. Anything past a bound is named on the page,
// never silently dropped.
const PAGE_SIZE: usize = 100;
const MAX_CONTENT_SHOW: i64 = 8 * 1024 * 1024;
const MAX_ANALYSE: usize = 1024 * 1024;
const SEARCH_SCAN_BUDGET: i64 = 64 * 1024 * 1024;
const SEARCH_MAX_VERSIONS: usize = 20_000;
const COMPARE_OPTION_CAP: usize = 200;

// One store the server fronts: where it lives, the key if it is an
// encrypted store unlocked at startup, and the label the switcher
// shows (the watched folder's path).
pub struct StoreSpot {
    pub dir: PathBuf,
    pub key: Option<[u8; 32]>,
    pub label: String,
}

#[derive(Clone)]
struct RewindResult {
    sel: usize,
    at: i64,
    restored: usize,
    removed: usize,
    unchanged: usize,
    undo_at: i64,
}

struct Server {
    spots: Vec<StoreSpot>,
    token: String,
    port: u16,
    // One mutation at a time across every store this server fronts:
    // two rewinds, or a prune racing a restore, must not interleave
    // filesystem writes and chunk deletions.
    mutation: Mutex<()>,
    // One-time notice texts and rewind reports, keyed by an
    // unguessable code. The redirect URL carries only the code, so a
    // crafted link cannot put words in an official-looking notice.
    notices: Mutex<VecDeque<(String, String)>>,
    results: Mutex<VecDeque<(String, RewindResult)>>,
}

impl Server {
    fn cookie_name(&self) -> String {
        // Cookies ignore the port, so the name carries it: two
        // servers on one machine do not overwrite each other.
        format!("undoscope_token_{}", self.port)
    }
    fn token_field(&self) -> String {
        format!(
            "<input type=\"hidden\" name=\"_t\" value=\"{}\">",
            esc(&self.token)
        )
    }
    fn put_notice(&self, text: String) -> String {
        let code = random_hex(8);
        let mut notices = self.notices.lock().unwrap_or_else(|e| e.into_inner());
        notices.push_back((code.clone(), text));
        while notices.len() > 64 {
            notices.pop_front();
        }
        code
    }
    fn take_notice(&self, req: &Request) -> Option<String> {
        let code = get(&req.query, "msg")?;
        let mut notices = self.notices.lock().unwrap_or_else(|e| e.into_inner());
        let pos = notices.iter().position(|(c, _)| ct_eq(c, code))?;
        notices.remove(pos).map(|(_, text)| text)
    }
    fn put_result(&self, result: RewindResult) -> String {
        let code = random_hex(8);
        let mut results = self.results.lock().unwrap_or_else(|e| e.into_inner());
        results.push_back((code.clone(), result));
        while results.len() > 64 {
            results.pop_front();
        }
        code
    }
    fn get_result(&self, code: &str) -> Option<RewindResult> {
        let results = self.results.lock().unwrap_or_else(|e| e.into_inner());
        results
            .iter()
            .find(|(c, _)| ct_eq(c, code))
            .map(|(_, r)| r.clone())
    }
}

// Random hex from the operating system where it offers a device,
// with a hashed fallback. Used for the run token and notice codes.
fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    let filled = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok();
    if !filled {
        use std::collections::hash_map::RandomState;
        use std::hash::{BuildHasher, Hasher};
        let mut i = 0;
        while i < bytes {
            let mut hasher = RandomState::new().build_hasher();
            hasher.write_u64(crate::store::now_millis() as u64);
            hasher.write_u32(std::process::id());
            hasher.write_usize(i);
            let v = hasher.finish().to_le_bytes();
            let take = (bytes - i).min(8);
            buf[i..i + take].copy_from_slice(&v[..take]);
            i += take;
        }
    }
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

pub fn serve(spots: Vec<StoreSpot>, port: u16) -> io::Result<()> {
    serve_with_token(spots, port, None)
}

// The token is normally minted per run. A caller may supply one
// (the tests do, so they can act as the page); a short supplied
// token is refused rather than quietly weakening the gate.
pub fn serve_with_token(spots: Vec<StoreSpot>, port: u16, token: Option<String>) -> io::Result<()> {
    if spots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the web UI needs at least one store",
        ));
    }
    let token = match token {
        Some(t)
            if t.len() >= 32
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') =>
        {
            t
        }
        Some(_) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a supplied web token must be at least 32 plain characters",
            ))
        }
        None => random_hex(16),
    };
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    // Port 0 means the OS picked one; print the port actually bound,
    // in the link the user is told to open.
    let bound = listener.local_addr()?.port();
    for (i, spot) in spots.iter().enumerate() {
        let sel = if i == 0 {
            String::new()
        } else {
            format!("s={i}&")
        };
        println!(
            "undoscope: web UI at http://127.0.0.1:{bound}/?{sel}t={token} (folder {}, store {})",
            spot.label,
            spot.dir.display()
        );
    }
    println!("undoscope: listening on localhost only. The link above carries this run's access token; keep it private. Ctrl-C to stop");
    let server = Arc::new(Server {
        spots,
        token,
        port: bound,
        mutation: Mutex::new(()),
        notices: Mutex::new(VecDeque::new()),
        results: Mutex::new(VecDeque::new()),
    });
    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        match stream {
            Ok(mut s) => {
                if live.load(Ordering::SeqCst) >= MAX_CONNECTIONS {
                    let _ = s.set_write_timeout(Some(WRITE_TIMEOUT));
                    let resp = Response::new(
                        503,
                        "text/html; charset=utf-8",
                        error_page(503, "the web UI is busy; try again in a moment"),
                    );
                    let _ = write_response(&mut s, &server, &resp, false);
                    continue;
                }
                live.fetch_add(1, Ordering::SeqCst);
                let server = server.clone();
                let live = live.clone();
                thread::spawn(move || {
                    let _ = handle(s, &server);
                    live.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => eprintln!("undoscope: accept failed: {e}"),
        }
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    query: Vec<(String, String)>,
    form: Vec<(String, String)>,
    host: Option<String>,
    origin: Option<String>,
    referer: Option<String>,
    cookie: Option<String>,
}

struct Response {
    status: u16,
    body: String,
    ctype: &'static str,
    location: Option<String>,
    set_cookie: bool,
    allow: Option<&'static str>,
}

impl Response {
    fn new(status: u16, ctype: &'static str, body: String) -> Response {
        Response {
            status,
            body,
            ctype,
            location: None,
            set_cookie: false,
            allow: None,
        }
    }
}

// A handler failure. `sel` is filled in by the router once the store
// selection is known, so the error page can keep the page frame and
// the selected store instead of dropping the user at store 0.
struct Fail {
    code: u16,
    msg: String,
    sel: Option<usize>,
}

type Reply = Result<Response, Fail>;

fn fail(code: u16, msg: impl Into<String>) -> Fail {
    Fail {
        code,
        msg: msg.into(),
        sel: None,
    }
}

fn bad(msg: &str) -> Reply {
    Err(fail(400, msg.to_string()))
}

// Store and filesystem errors carry paths and internals. The detail
// goes to the server log, where the user who started it can read it;
// the page gets a plain sentence.
fn internal_err(e: &io::Error) -> Fail {
    eprintln!("undoscope: web request failed: {e}");
    fail(
        500,
        "the store could not be read or written. The detail was written to the server log in the terminal that started the web UI.",
    )
}

fn html(body: String) -> Reply {
    Ok(Response::new(200, "text/html; charset=utf-8", body))
}

// Post, redirect, get: a refresh of the result page repeats a GET,
// never the mutation. 303 is the status that says so.
fn redirect303(to: String) -> Reply {
    let mut resp = Response::new(
        303,
        "text/html; charset=utf-8",
        format!(
            "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>UndoScope</title></head><body><p><a href=\"{}\">Continue</a></p></body></html>",
            esc(&to)
        ),
    );
    resp.location = Some(to);
    Ok(resp)
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        303 => "See Other",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    }
}

fn write_response(
    stream: &mut TcpStream,
    server: &Server,
    resp: &Response,
    head_only: bool,
) -> io::Result<()> {
    // Every response, errors and redirects included, carries the
    // framing, sniffing, caching and referrer defences. Pages render
    // full file contents, so nothing here may be cached or framed.
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\
         X-Frame-Options: DENY\r\nX-Content-Type-Options: nosniff\r\n\
         Cache-Control: no-store\r\nReferrer-Policy: same-origin\r\n\
         Cross-Origin-Resource-Policy: same-origin\r\n\
         Permissions-Policy: camera=(), microphone=(), geolocation=()\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'self'; script-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'; connect-src 'none'\r\n",
        resp.status,
        reason(resp.status),
        resp.ctype,
        resp.body.len()
    );
    if let Some(location) = &resp.location {
        head.push_str(&format!("Location: {location}\r\n"));
    }
    if let Some(allow) = resp.allow {
        head.push_str(&format!("Allow: {allow}\r\n"));
    }
    if resp.set_cookie {
        head.push_str(&format!(
            "Set-Cookie: {}={}; HttpOnly; SameSite=Strict; Path=/\r\n",
            server.cookie_name(),
            server.token
        ));
    }
    head.push_str("\r\n");
    stream.write_all(head.as_bytes())?;
    if !head_only {
        stream.write_all(resp.body.as_bytes())?;
    }
    stream.flush()
}

fn handle(mut stream: TcpStream, server: &Server) -> io::Result<()> {
    let _ = stream.set_write_timeout(Some(WRITE_TIMEOUT));
    let resp = match read_request(&mut stream) {
        Parsed::Close => return Ok(()),
        Parsed::Fail(code, msg) => {
            Response::new(code, "text/html; charset=utf-8", error_page(code, &msg))
        }
        Parsed::Req(req) => {
            let head_only = req.method == "HEAD";
            let resp = route(&req, server);
            return write_response(&mut stream, server, &resp, head_only);
        }
    };
    write_response(&mut stream, server, &resp, false)
}

enum Parsed {
    Req(Request),
    // Nothing usable arrived; close without a word, as before, so a
    // held-open partial request simply times out.
    Close,
    Fail(u16, String),
}

fn read_request(stream: &mut TcpStream) -> Parsed {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEAD {
            return Parsed::Fail(431, "the request head is too large".to_string());
        }
        match read_more(stream, &mut buf, &mut chunk, deadline) {
            ReadStep::More => {}
            ReadStep::Eof => return Parsed::Close,
            ReadStep::Timeout => return Parsed::Close,
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let parts: Vec<&str> = first.split_whitespace().collect();
    if parts.len() != 3
        || parts[0].is_empty()
        || !parts[0].bytes().all(|b| b.is_ascii_uppercase())
        || !(parts[2] == "HTTP/1.1" || parts[2] == "HTTP/1.0")
        || !(parts[1].starts_with('/') || parts[1] == "*")
    {
        return Parsed::Fail(400, "the request line could not be read".to_string());
    }
    let method = parts[0].to_string();
    let target = parts[1].to_string();
    if target.len() > MAX_TARGET {
        return Parsed::Fail(414, "the address is too long".to_string());
    }
    let mut content_length: Option<usize> = None;
    let mut content_type: Option<String> = None;
    let mut host = None;
    let mut origin = None;
    let mut referer = None;
    let mut cookie = None;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else {
            return Parsed::Fail(400, "a request header could not be read".to_string());
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Parsed::Fail(400, "a request header could not be read".to_string());
        }
        // Singleton headers seen twice are refused, not resolved
        // last-wins: two Hosts or two lengths is a smuggling shape.
        let slot = match name.as_str() {
            "host" => &mut host,
            "origin" => &mut origin,
            "referer" => &mut referer,
            "cookie" => &mut cookie,
            "content-type" => &mut content_type,
            "transfer-encoding" => {
                return Parsed::Fail(
                    400,
                    "transfer-encoded requests are not accepted".to_string(),
                )
            }
            "content-length" => {
                if content_length.is_some() {
                    return Parsed::Fail(400, "duplicate Content-Length".to_string());
                }
                if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Parsed::Fail(400, "the Content-Length could not be read".to_string());
                }
                match value.parse::<usize>() {
                    Ok(n) if n > MAX_BODY => {
                        return Parsed::Fail(413, "the request body is too large".to_string())
                    }
                    Ok(n) => content_length = Some(n),
                    Err(_) => {
                        return Parsed::Fail(413, "the request body is too large".to_string())
                    }
                }
                continue;
            }
            _ => continue,
        };
        if slot.is_some() {
            return Parsed::Fail(400, format!("duplicate {name} header"));
        }
        *slot = Some(value);
    }
    if method == "POST" {
        // Form posts only, named as such. A text/plain simple request
        // from another site is refused before its body is parsed.
        let ok = content_type.as_deref().is_some_and(|ct| {
            let base = ct.split(';').next().unwrap_or("").trim();
            base.eq_ignore_ascii_case("application/x-www-form-urlencoded")
        });
        if !ok {
            return Parsed::Fail(
                415,
                "posts must be application/x-www-form-urlencoded".to_string(),
            );
        }
    }
    let content_length = content_length.unwrap_or(0);
    let mut body = buf.split_off(head_end);
    while body.len() < content_length {
        match read_more(stream, &mut body, &mut chunk, deadline) {
            ReadStep::More => {}
            ReadStep::Eof => return Parsed::Fail(400, "the request body ended early".to_string()),
            ReadStep::Timeout => return Parsed::Close,
        }
    }
    body.truncate(content_length);
    let (path, query_str) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    let query = parse_pairs(&query_str);
    let form = if method == "POST" {
        parse_pairs(&String::from_utf8_lossy(&body))
    } else {
        Vec::new()
    };
    if query.len() > 256 || form.len() > 256 {
        return Parsed::Fail(400, "too many fields in the request".to_string());
    }
    Parsed::Req(Request {
        method,
        path,
        query,
        form,
        host,
        origin,
        referer,
        cookie,
    })
}

enum ReadStep {
    More,
    Eof,
    Timeout,
}

fn read_more(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
    chunk: &mut [u8],
    deadline: Instant,
) -> ReadStep {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return ReadStep::Timeout;
    }
    let _ = stream.set_read_timeout(Some(remaining));
    match stream.read(chunk) {
        Ok(0) => ReadStep::Eof,
        Ok(n) => {
            buf.extend_from_slice(&chunk[..n]);
            ReadStep::More
        }
        Err(_) => ReadStep::Timeout,
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn parse_pairs(s: &str) -> Vec<(String, String)> {
    s.split('&')
        .filter(|p| !p.is_empty())
        .filter_map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Some((url_decode(k), url_decode(v)))
        })
        .collect()
}

fn get<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
}

// A field's value, honouring the no-JavaScript text fallback the
// custom pickers render inside <noscript>: a typed value there wins
// over the hidden field's default.
fn field<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    let fallback = format!("{key}__text");
    if let Some(v) = get(pairs, &fallback) {
        if !v.trim().is_empty() {
            return Some(v.trim());
        }
    }
    get(pairs, key)
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(b) => {
                        out.push(b);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

// Escape for HTML text and double-quoted attributes. Single quotes
// are escaped too, and control and bidi-override characters become
// the replacement character: a crafted filename must not be able to
// spoof the path it displays. Newlines and tabs survive here
// because file content in a <pre> needs them; esc_name is the
// stricter form for paths and names.
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' | '\t' => out.push(c),
            c if is_spoof_char(c) => out.push('\u{fffd}'),
            c => out.push(c),
        }
    }
    out
}

fn is_spoof_char(c: char) -> bool {
    matches!(c,
        '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}'
        | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        | '\u{2028}' | '\u{2029}' | '\u{feff}')
}

// esc() for a path, a name, a kind: no raw whitespace controls at
// all, so a newline in a filename cannot break a table or a title.
fn esc_name(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c == '\n' || c == '\t' || c == '\r' {
                '\u{fffd}'
            } else {
                c
            }
        })
        .collect();
    esc(&cleaned)
}

// The URL a link or form should use for `url` while store `sel` is
// selected. Store 0 is the default and keeps the plain URL, so a
// single-store server produces exactly the URLs it always did.
fn with_sel(sel: usize, url: &str) -> String {
    if sel == 0 {
        return url.to_string();
    }
    let (base, frag) = match url.split_once('#') {
        Some((b, f)) => (b, Some(f)),
        None => (url, None),
    };
    let joined = if base.contains('?') {
        format!("{base}&s={sel}")
    } else {
        format!("{base}?s={sel}")
    };
    match frag {
        Some(f) => format!("{joined}#{f}"),
        None => joined,
    }
}

// Normalise a Host-style authority to "name:port", or None when it
// is not a loopback one. The server binds IPv4 only, so ::1 is not
// claimed. One trailing dot on localhost is the same name. Userinfo
// and paths fail closed.
fn loopback_authority(value: &str, bound_port: u16) -> Option<String> {
    let v = value.trim().to_ascii_lowercase();
    if v.is_empty() || v.contains('@') || v.contains('/') || v.contains('[') {
        return None;
    }
    let (host, port) = match v.rsplit_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (h, p.parse::<u16>().ok()?)
        }
        None => (v.as_str(), bound_port),
    };
    let host = host.strip_suffix('.').unwrap_or(host);
    if matches!(host, "127.0.0.1" | "localhost") {
        Some(format!("{host}:{port}"))
    } else {
        None
    }
}

// An Origin or Referer value: an http URL whose authority is exactly
// this UI's own authority, name and port. Any other loopback origin
// (another local app, the other loopback name) is foreign here.
fn own_origin(value: &str, host_authority: &str, bound_port: u16) -> bool {
    let Some(rest) = value.strip_prefix("http://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    loopback_authority(authority, bound_port).as_deref() == Some(host_authority)
}

fn cookie_token(req: &Request, server: &Server) -> bool {
    let Some(cookie) = &req.cookie else {
        return false;
    };
    let name = server.cookie_name();
    cookie.split(';').any(|pair| {
        let pair = pair.trim();
        match pair.split_once('=') {
            Some((k, v)) => k == name && ct_eq(v, &server.token),
            None => false,
        }
    })
}

const GET_ROUTES: &[&str] = &[
    "/",
    "/timeline",
    "/search",
    "/file",
    "/version",
    "/restore-preview",
    "/compare",
    "/rewind",
    "/rewound",
    "/style.css",
    "/app.js",
    "/theme.js",
    "/favicon.ico",
];
const POST_ROUTES: &[&str] = &[
    "/restore",
    "/pin",
    "/unpin",
    "/rewind",
    "/rewind-confirm",
    "/prune",
    "/prune-confirm",
    "/pause",
];

fn route(req: &Request, server: &Server) -> Response {
    match route_inner(req, server) {
        Ok(resp) => resp,
        Err(f) => error_response(server, &f),
    }
}

fn route_inner(req: &Request, server: &Server) -> Reply {
    // Host first, for every route: a domain resolved to 127.0.0.1
    // (DNS rebinding) asks with its own name and is refused before
    // anything is read. A missing Host is refused too.
    let Some(host) = &req.host else {
        return Err(fail(400, "the request has no Host header"));
    };
    let Some(authority) = loopback_authority(host, server.port) else {
        return Err(fail(403, "this UI only answers to loopback hosts"));
    };
    let method = if req.method == "HEAD" {
        "GET"
    } else {
        req.method.as_str()
    };
    // The stylesheet, the script and the icon hold no store data and
    // the error pages need them, so they answer without the token.
    if method == "GET" {
        match req.path.as_str() {
            "/style.css" => {
                return Ok(Response::new(
                    200,
                    "text/css; charset=utf-8",
                    CSS.to_string(),
                ))
            }
            "/app.js" => {
                return Ok(Response::new(
                    200,
                    "text/javascript; charset=utf-8",
                    PAGE_JS.to_string(),
                ))
            }
            "/theme.js" => {
                return Ok(Response::new(
                    200,
                    "text/javascript; charset=utf-8",
                    THEME_JS.to_string(),
                ))
            }
            "/favicon.ico" => return Ok(Response::new(200, "image/svg+xml", FAVICON.to_string())),
            _ => {}
        }
    }
    // A post must come from this UI's own pages: an exact Origin (or
    // Referer) match, and one of the two must be present. A
    // headerless post is refused; the token check below is the
    // second lock, not a reason to leave the first open.
    if method == "POST" {
        let source = req.origin.as_deref().or(req.referer.as_deref());
        match source {
            Some(source) if own_origin(source, &authority, server.port) => {}
            _ => return Err(fail(403, "this UI only takes posts from its own pages")),
        }
    }
    // The token: the cookie set from the printed link, the link
    // itself on a first GET (which sets the cookie and redirects to
    // the clean address, so the token leaves the address bar), or
    // the hidden form field on a post.
    if method == "GET" {
        if let Some(t) = get(&req.query, "t") {
            if !ct_eq(t, &server.token) {
                return Err(fail(403, token_help()));
            }
            let mut clean = req.path.clone();
            let kept: Vec<String> = req
                .query
                .iter()
                .filter(|(k, _)| k != "t")
                .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
                .collect();
            if !kept.is_empty() {
                clean.push('?');
                clean.push_str(&kept.join("&"));
            }
            let mut resp = redirect303(clean)?;
            resp.set_cookie = true;
            return Ok(resp);
        }
    }
    let form_token =
        method == "POST" && get(&req.form, "_t").is_some_and(|t| ct_eq(t, &server.token));
    if !cookie_token(req, server) && !form_token {
        return Err(fail(403, token_help()));
    }
    if method == "POST" && !form_token {
        // The cookie alone is not the form's proof: every form this
        // UI renders carries the token field.
        return Err(fail(
            403,
            "this form is missing its access token; reload the page and try again",
        ));
    }
    // The store selection. Present and invalid is an error, never a
    // quiet fall back to the first folder.
    if req.query.iter().filter(|(k, _)| k == "s").count() > 1 {
        let mut f = fail(400, "the store selection appears twice");
        f.sel = Some(0);
        return Err(f);
    }
    let sel = match get(&req.query, "s") {
        None => 0,
        Some(raw) => match raw.parse::<usize>() {
            Ok(i) if i < server.spots.len() => i,
            _ => {
                // The frame falls back to the first folder so the
                // error keeps its nav and theme; the action itself
                // is refused, never retargeted.
                let mut f = fail(
                    400,
                    "that store selection does not name a folder this server fronts, so nothing was done",
                );
                f.sel = Some(0);
                return Err(f);
            }
        },
    };
    let dispatch = |req: &Request| -> Reply {
        match (method, req.path.as_str()) {
            ("GET", "/") => home(req, server, sel),
            ("GET", "/timeline") => timeline(req, server, sel),
            ("GET", "/search") => search_page(req, server, sel),
            ("GET", "/file") => file_page(req, server, sel),
            ("GET", "/version") => version_page(req, server, sel),
            ("GET", "/restore-preview") => restore_preview_page(req, server, sel, None),
            ("GET", "/compare") => compare_page(req, server, sel),
            ("GET", "/rewind") => rewind_form(req, server, sel),
            ("GET", "/rewound") => rewound_page(req, server, sel),
            ("POST", "/restore") => do_restore(req, server, sel),
            ("POST", "/pin") => do_pin(req, server, sel, true),
            ("POST", "/unpin") => do_pin(req, server, sel, false),
            ("POST", "/rewind") => rewind_preview(req, server, sel),
            ("POST", "/rewind-confirm") => do_rewind(req, server, sel),
            ("POST", "/prune") => prune_preview(req, server, sel),
            ("POST", "/prune-confirm") => do_prune(req, server, sel),
            ("POST", "/pause") => do_pause(req, server, sel),
            _ => {
                if req.method == "OPTIONS"
                    && (GET_ROUTES.contains(&req.path.as_str())
                        || POST_ROUTES.contains(&req.path.as_str()))
                {
                    let mut resp = Response::new(204, "text/plain; charset=utf-8", String::new());
                    resp.allow = Some("GET, HEAD, POST, OPTIONS");
                    Ok(resp)
                } else if GET_ROUTES.contains(&req.path.as_str())
                    || POST_ROUTES.contains(&req.path.as_str())
                {
                    let mut f = fail(405, "that method is not allowed on this page");
                    f.sel = Some(sel);
                    Err(f)
                } else {
                    Err(fail(404, "no such page"))
                }
            }
        }
    };
    // Mutations run one at a time. The two preview posts only read,
    // so they stay outside the lock; their confirm posts take it.
    let mutating = method == "POST"
        && matches!(
            req.path.as_str(),
            "/restore" | "/pin" | "/unpin" | "/rewind-confirm" | "/prune-confirm" | "/pause"
        );
    let result = if mutating {
        let _guard = server.mutation.lock().unwrap_or_else(|e| e.into_inner());
        dispatch(req)
    } else {
        dispatch(req)
    };
    result.map_err(|mut f| {
        if f.sel.is_none() {
            f.sel = Some(sel);
        }
        f
    })
}

fn token_help() -> &'static str {
    "this page needs the access token from the link printed in the terminal when the web UI started. Open that link once and the browser will remember it for this run."
}

fn error_response(server: &Server, f: &Fail) -> Response {
    // With a known store and a non-auth failure, keep the page frame
    // and the selected store. Auth and host failures get the plain
    // page: they must not learn the folder path.
    if f.code != 403 {
        if let Some(sel) = f.sel {
            if let Some(spot) = server.spots.get(sel) {
                if let Ok(store) = open_ro(spot) {
                    let body = format!(
                        "<h1>{}</h1><p role=\"alert\">{}</p><p><a href=\"{}\">Back to the file list</a></p>",
                        f.code,
                        esc(&f.msg),
                        esc(&with_sel(sel, "/"))
                    );
                    let mut resp = Response::new(
                        f.code,
                        "text/html; charset=utf-8",
                        page(server, sel, &store, "Error", "", None, &body),
                    );
                    if f.code == 405 {
                        resp.allow = Some("GET, HEAD, POST, OPTIONS");
                    }
                    return resp;
                }
            }
        }
    }
    let mut resp = Response::new(
        f.code,
        "text/html; charset=utf-8",
        error_page(f.code, &f.msg),
    );
    if f.code == 405 {
        resp.allow = Some("GET, HEAD, POST, OPTIONS");
    }
    resp
}

fn error_page(code: u16, msg: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{code} - UndoScope</title>\n<link rel=\"stylesheet\" href=\"/style.css\">\n<link rel=\"icon\" href=\"/favicon.ico\" type=\"image/svg+xml\">\n<script src=\"/theme.js\"></script>\n</head>\n<body>\n<main id=\"main\">\n<h1>{code}</h1><p role=\"alert\">{}</p><p><a href=\"/\">Back to the file list</a></p>\n</main>\n</body>\n</html>",
        esc(msg)
    )
}

const FAVICON: &str = "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 16 16\"><rect width=\"16\" height=\"16\" rx=\"3\" fill=\"#0e7490\"/><path d=\"M11 4H6.5a3 3 0 1 0 3 3\" fill=\"none\" stroke=\"#fff\" stroke-width=\"1.8\" stroke-linecap=\"round\"/><path d=\"M11 1.8v2.4H8.6\" fill=\"none\" stroke=\"#fff\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/></svg>";

fn open_spot(spot: &StoreSpot, create: bool) -> Result<Store, Fail> {
    let opened = match spot.key {
        Some(key) => Store::open_keyed(&spot.dir, create, key),
        None => Store::open(&spot.dir, create),
    };
    opened.map_err(|e| {
        eprintln!("undoscope: web request could not open a store: {e}");
        fail(
            500,
            "the store could not be opened. The detail was written to the server log in the terminal that started the web UI.",
        )
    })
}

// Read pages open with create=false. The store layer still runs its
// migration checks on open, so a read page is not yet provably
// write-free at the file level; the token gate means only this
// run's own browser can trigger one. A true read-only open belongs
// in the store layer.
fn open_ro(spot: &StoreSpot) -> Result<Store, Fail> {
    open_spot(spot, false)
}

fn open_rw(spot: &StoreSpot) -> Result<Store, Fail> {
    open_spot(spot, true)
}

// A page-number or offset parameter: absent means the start, present
// and unreadable is an error rather than a quiet reset.
fn page_param(req: &Request, name: &str) -> Result<usize, Fail> {
    match get(&req.query, name) {
        None => Ok(0),
        Some(raw) => raw
            .parse::<usize>()
            .ok()
            .filter(|n| *n <= 100_000)
            .ok_or_else(|| fail(400, format!("the {name} value could not be read"))),
    }
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

fn pager(sel: usize, base: &str, param: &str, page: usize, has_next: bool) -> String {
    if page == 0 && !has_next {
        return String::new();
    }
    let joiner = if base.contains('?') { "&" } else { "?" };
    let mut out = String::from("<p class=\"pager\">");
    if page > 0 {
        out.push_str(&format!(
            "<a href=\"{}\">Previous page</a> ",
            esc(&with_sel(
                sel,
                &format!("{base}{joiner}{param}={}", page - 1)
            ))
        ));
    }
    out.push_str(&format!("<span class=\"muted\">Page {}</span>", page + 1));
    if has_next {
        out.push_str(&format!(
            " <a href=\"{}\">Next page</a>",
            esc(&with_sel(
                sel,
                &format!("{base}{joiner}{param}={}", page + 1)
            ))
        ));
    }
    out.push_str("</p>");
    out
}

// The page frame every view shares: header with the folder path and
// the main links, an optional notice line, then the view itself. The
// theme script is a served file loaded in the head so a stored
// choice applies before paint and the CSP can refuse inline script.
// Pause lives on the Files page, not in this header: one misclick
// next to Theme must not silently stop capture. When capture is
// paused every page says so, with the way back.
fn page(
    server: &Server,
    sel: usize,
    store: &Store,
    title: &str,
    current: &str,
    notice: Option<&str>,
    body: &str,
) -> String {
    let root = store
        .root()
        .map(|r| r.display().to_string())
        .unwrap_or_else(|_| "(unknown folder)".to_string());
    let switcher = if server.spots.len() > 1 {
        let mut out = String::from("<div class=\"stores\"><div class=\"head-in\">");
        for (i, spot) in server.spots.iter().enumerate() {
            let (class, aria) = if i == sel {
                (" class=\"sel\"", " aria-current=\"page\"")
            } else {
                ("", "")
            };
            out.push_str(&format!(
                "<a href=\"{}\"{class}{aria}>{}</a>",
                esc(&with_sel(i, "/")),
                esc_name(&spot.label)
            ));
        }
        out.push_str("</div></div>");
        out
    } else {
        String::new()
    };
    let notice_html = match notice {
        Some(m) if !m.is_empty() => {
            format!("<p class=\"notice\" role=\"status\">{}</p>", esc(m))
        }
        _ => String::new(),
    };
    let paused_html = if store.is_paused() {
        format!(
            "<p class=\"notice\">Capture is paused. The watcher is running but recording nothing new. <a href=\"{}\">Resume it on the Files page</a>.</p>",
            esc(&with_sel(sel, "/#capture"))
        )
    } else {
        String::new()
    };
    let nav_link = |key: &str, url: &str, label: &str| -> String {
        let aria = if key == current {
            " aria-current=\"page\""
        } else {
            ""
        };
        format!("<a href=\"{}\"{aria}>{label}</a>", esc(&with_sel(sel, url)))
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{} - UndoScope</title>\n<link rel=\"stylesheet\" href=\"/style.css\">\n<link rel=\"icon\" href=\"/favicon.ico\" type=\"image/svg+xml\">\n<script src=\"/theme.js\"></script>\n<script src=\"/app.js\" defer></script>\n</head>\n<body>\n<a class=\"skip\" href=\"#main\">Skip to content</a>\n<header>\n<div class=\"head-in\">\n<a class=\"brand\" href=\"{}\">UndoScope</a>\n<span class=\"root\">{}</span>\n<nav aria-label=\"Main\">\n{}\n{}\n{}\n{}\n{}\n</nav>\n<button type=\"button\" id=\"theme\" aria-pressed=\"false\">Theme</button>\n</div>\n{}\n</header>\n<main id=\"main\" tabindex=\"-1\">\n<noscript><p class=\"notice\">JavaScript is off. The pickers below each carry a text field you can type into instead, and the theme follows your system setting.</p></noscript>\n{}\n{}\n{}\n</main>\n</body>\n</html>",
        esc_name(title),
        esc(&with_sel(sel, "/")),
        esc_name(&root),
        nav_link("files", "/", "Files"),
        nav_link("timeline", "/timeline", "Timeline"),
        nav_link("search", "/search", "Search"),
        nav_link("rewind", "/rewind", "Rewind"),
        nav_link("retention", "/#retention", "Retention"),
        switcher,
        paused_html,
        notice_html,
        body
    )
}

// A folded line diff as page markup. The caller decides the heading
// and the reason line when there is no diff to show, so a section is
// never rendered empty or with the wrong explanation.
fn diff_html(old: &[u8], new: &[u8]) -> Option<String> {
    let lines = diff::unified(old, new)?;
    let total = lines.len();
    let mut out = String::from("<div class=\"diff\" role=\"group\" aria-label=\"Line diff\">");
    for line in lines.into_iter().take(2000) {
        match line {
            DiffLine::Added(t) => {
                out.push_str(&format!("<span class=\"add\">+ {}</span>", esc(&t)))
            }
            DiffLine::Removed(t) => {
                out.push_str(&format!("<span class=\"del\">- {}</span>", esc(&t)))
            }
            DiffLine::Fold => out.push_str("<span class=\"fold\">...</span>"),
            DiffLine::Context(t) => out.push_str(&format!("<span>  {}</span>", esc(&t))),
        }
    }
    out.push_str("</div>");
    if total > 2000 {
        out.push_str(&format!(
            "<p class=\"muted\">The diff is longer than this page shows: the first 2000 of {total} lines are above.</p>"
        ));
    }
    Some(out)
}

// Why two contents have no diff, in plain words, or the diff itself
// under its heading. Identical, too large and not UTF-8 are three
// different states and are named as such.
fn diff_section(heading: &str, old: &[u8], new: &[u8]) -> String {
    if old == new {
        return format!(
            "<h2>{heading}</h2><p class=\"muted\">The two contents are identical, so there is no diff.</p>"
        );
    }
    if old.len() as i64 > MAX_CONTENT_SHOW || new.len() as i64 > MAX_CONTENT_SHOW {
        return format!(
            "<h2>{heading}</h2><p class=\"muted\">One side is larger than {}, so the diff is not shown. Both sides are stored and restorable.</p>",
            human_bytes(MAX_CONTENT_SHOW)
        );
    }
    match diff_html(old, new) {
        Some(rendered) => format!("<h2>{heading}</h2>{rendered}"),
        None => format!(
            "<h2>{heading}</h2><p class=\"muted\">One side is not UTF-8 text, so no line diff is shown.</p>"
        ),
    }
}

// Events computed between two contents (a preview, a comparison),
// rendered the way recorded events are. Analysis is capped: past
// the cap the page says so instead of running the engines over an
// unbounded file.
fn events_between_html(path: &str, old: &[u8], new: &[u8]) -> String {
    if old.len() > MAX_ANALYSE || new.len() > MAX_ANALYSE {
        return "<p class=\"muted\">The file is large, so the change summary was skipped. The diff and the restore itself are unaffected.</p>".to_string();
    }
    let events = capture::events_between(path, old, new);
    let mut out = String::new();
    for ev in &events {
        if ev.kind == "file-created" || ev.kind == "file-deleted" {
            continue;
        }
        if out.is_empty() {
            out.push_str("<ul class=\"events\">");
        }
        out.push_str(&format!("<li>{}</li>", esc(&semantic::sentence(ev))));
    }
    if !out.is_empty() {
        out.push_str("</ul>");
    }
    out
}

fn events_html(store: &Store, version_id: i64) -> String {
    let events = store.events_for_version(version_id).unwrap_or_default();
    let mut out = String::from("<ul class=\"events\">");
    for ev in events {
        if ev.kind == "file-created" || ev.kind == "file-deleted" {
            continue;
        }
        out.push_str(&format!("<li>{}</li>", esc(&semantic::sentence(&ev))));
    }
    out.push_str("</ul>");
    if out == "<ul class=\"events\"></ul>" {
        String::new()
    } else {
        out
    }
}

const THEME_JS: &str = "try{var t=localStorage.getItem('undoscope-theme');if(t==='dark'||t==='light')document.documentElement.dataset.theme=t;}catch(e){}\n";

const CSS: &str = "\
:root{
  --bg:#fdfdfd; --surface:#f5f5f5; --text:#171717; --muted:#595959;
  --border:#d9d9d9; --accent:#0e7490; --accent-text:#ffffff;
  --add-bg:rgba(22,163,74,.10); --del-bg:rgba(220,38,38,.10);
  --danger:#b91c1c;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme=\"light\"]){
    --bg:#111111; --surface:#1a1a1a; --text:#ededed; --muted:#b3b3b3;
    --border:#3a3a3a; --accent:#22d3ee; --accent-text:#082f38;
    --add-bg:rgba(34,197,94,.13); --del-bg:rgba(248,113,113,.13);
    --danger:#f87171;
  }
}
:root[data-theme=\"dark\"]{
  --bg:#111111; --surface:#1a1a1a; --text:#ededed; --muted:#b3b3b3;
  --border:#3a3a3a; --accent:#22d3ee; --accent-text:#082f38;
  --add-bg:rgba(34,197,94,.13); --del-bg:rgba(248,113,113,.13);
  --danger:#f87171;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font:14px/1.5 -apple-system,\"Segoe UI\",Roboto,\"Helvetica Neue\",Arial,sans-serif;}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
main a{text-decoration:underline;text-underline-offset:2px}
a:focus-visible{outline:2px solid var(--accent);outline-offset:2px}
.skip{position:absolute;left:-9999px;top:0;background:var(--bg);padding:8px 12px;z-index:50}
.skip:focus{left:8px;top:8px}
.sr-only{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap}
header{border-bottom:1px solid var(--border)}
.head-in{max-width:1080px;margin:0 auto;padding:8px 24px;display:flex;gap:8px 16px;align-items:center;flex-wrap:wrap}
.brand{font-size:16px;font-weight:600;color:var(--text);display:inline-flex;align-items:center;min-height:44px}
.root{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;color:var(--muted);overflow-wrap:anywhere;min-width:0;flex:1 1 160px}
nav{display:flex;gap:4px 16px;margin-left:auto;flex-wrap:wrap}
nav a{color:var(--text);display:inline-flex;align-items:center;min-height:44px}
nav a[aria-current=\"page\"]{font-weight:700;text-decoration:underline;text-underline-offset:4px}
.stores{border-top:1px solid var(--border)}
.stores .head-in{padding-top:4px;padding-bottom:4px;gap:4px 16px}
.stores a{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;color:var(--muted);
  display:inline-flex;align-items:center;min-height:44px;overflow-wrap:anywhere;min-width:0}
.stores a.sel{color:var(--accent);font-weight:700}
header form{margin:0}
main{max-width:1080px;margin:0 auto;padding:24px;min-width:0}
h1{font-size:20px;font-weight:600;margin:0 0 16px}
h1.mono{overflow-wrap:anywhere;min-width:0}
h2{font-size:16px;font-weight:600;margin:24px 0 8px}
p{margin:8px 0;overflow-wrap:anywhere}
.muted{color:var(--muted)} .small{font-size:13px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
p.mono{overflow-wrap:anywhere;min-width:0}
.notice{border:1px solid var(--border);background:var(--surface);border-radius:6px;padding:8px 12px;overflow-wrap:anywhere}
.error{border:1px solid var(--danger);border-radius:6px;padding:8px 12px;color:var(--danger)}
.table-wrap{overflow-x:auto;max-width:100%}
.table-wrap table{min-width:600px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere;min-width:0}
th{font-weight:600;color:var(--muted);font-size:13px}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
td.when{white-space:nowrap}
td a{display:inline-flex;align-items:center;min-height:44px;overflow-wrap:anywhere;min-width:0}
.version{border-bottom:1px solid var(--border);padding:12px 0}
.version .meta{display:flex;gap:4px 12px;flex-wrap:wrap;align-items:center;min-width:0}
.version .meta a{display:inline-flex;align-items:center;min-height:44px;overflow-wrap:anywhere;min-width:0}
.kind{font-weight:600}
.events{margin:8px 0 0;padding-left:20px;color:var(--muted)}
.events li{overflow-wrap:anywhere;min-width:0}
button{display:inline-block;border:1px solid var(--border);background:var(--bg);color:var(--text);
  border-radius:6px;padding:6px 12px;font:inherit;font-size:13px;cursor:pointer;min-height:44px}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-text);font-weight:600}
button.danger{color:var(--danger);font-weight:600}
button[disabled]{opacity:.55;cursor:wait}
input{border:1px solid var(--border);background:var(--bg);color:var(--text);
  border-radius:6px;padding:6px 8px;font:inherit;font-size:16px;min-height:44px;max-width:100%}
label,.field-label{display:block;margin:12px 0 4px;font-weight:600;font-size:13px}
button:focus-visible,input:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.picker{position:relative;display:inline-block;max-width:100%}
.picker-btn{display:flex;align-items:center;gap:16px;justify-content:space-between;
  min-width:220px;max-width:100%;text-align:left;padding:6px 8px}
.picker-label{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.picker-chev{flex:none;width:7px;height:7px;border-right:1.5px solid var(--muted);
  border-bottom:1.5px solid var(--muted);transform:rotate(45deg) translateY(-2px)}
.picker.open .picker-chev{transform:rotate(225deg) translateY(-2px)}
.picker-panel{position:absolute;top:calc(100% + 4px);left:0;z-index:30;width:max-content;
  min-width:100%;max-width:min(440px,calc(100vw - 48px));max-height:280px;overflow:auto;
  margin:0;padding:4px;list-style:none;background:var(--bg);border:1px solid var(--border);
  border-radius:6px;box-shadow:0 8px 24px rgba(0,0,0,.14)}
.picker-panel[hidden]{display:none}
.picker-panel [role=option]{padding:6px 8px;border-radius:4px;font-size:13px;cursor:pointer;min-height:44px;display:flex;align-items:center;overflow-wrap:anywhere}
.picker-panel [role=option]:hover{background:var(--surface)}
.picker-panel [role=option]:focus{background:var(--surface);outline:2px solid var(--accent);outline-offset:-2px}
.picker-panel [role=option][aria-selected=true]{color:var(--accent);font-weight:700}
.dt-panel{width:292px;max-height:none;padding:12px;overflow:visible}
.dt-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.dt-month{font-weight:600;font-size:13px}
.dt-nav{padding:2px 10px;min-width:44px}
.dt-week,.dt-grid{display:grid;grid-template-columns:repeat(7,1fr);gap:2px}
.dt-week span{text-align:center;font-size:11px;color:var(--muted);padding:2px 0}
.dt-day{border-color:transparent;padding:5px 0;text-align:center;min-height:44px}
.dt-day:hover{background:var(--surface)}
.dt-day.today{border-color:var(--muted)}
.dt-day.sel{background:var(--accent);border-color:var(--accent);color:var(--accent-text);font-weight:700}
.dt-time{display:flex;gap:8px;margin-top:12px;flex-wrap:wrap}
.dt-field{display:flex;flex-direction:column;gap:2px;font-size:11px;color:var(--muted)}
.dt-field input{width:64px;text-align:center}
.dt-field input[aria-invalid=true]{border-color:var(--danger);outline:2px solid var(--danger)}
.dt-error{color:var(--danger);font-size:13px;margin:8px 0 0}
.dt-actions{display:flex;justify-content:space-between;margin-top:12px}
.pager a{display:inline-flex;align-items:center;min-height:44px}
@media (max-width:560px){.picker{display:block}.picker-btn{width:100%;min-width:0}
  .dt-panel{width:min(292px,calc(100vw - 32px))}
  .head-in{padding:4px 16px}nav{margin-left:0;gap:0 14px;width:100%}
  main{padding:16px}th,td{padding:6px 4px}
  .table-wrap table{min-width:0}td.when{white-space:normal}
  .stats{gap:16px}.stats div{min-width:calc(50% - 8px)}
  input{width:100%}.dt-field input{width:64px}}
pre{border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;max-width:100%;
  font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--surface)}
.diff{border:1px solid var(--border);border-radius:8px;padding:8px 0;overflow:auto;max-width:100%;
  font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--bg)}
.diff span{display:block;padding:0 12px;white-space:pre}
.diff .add{background:var(--add-bg)}
.diff .del{background:var(--del-bg)}
.diff .fold{color:var(--muted);text-align:center}
.stats{display:flex;gap:24px;flex-wrap:wrap;margin:0}
.stats div{min-width:120px;display:flex;flex-direction:column-reverse}
.stats dt{color:var(--muted);font-size:13px}
.stats dd{margin:0;font-size:20px;font-weight:600}
";

// A custom dropdown in the page's own design: a button that opens a
// listbox, with the chosen value carried by a hidden field, so the
// form submits the same name and value a native control would. The
// behaviour (arrows, enter, escape, click outside) lives in PAGE_JS.
// The visible label is tied to the button and the listbox with
// aria-labelledby, and a <noscript> text field keeps the control
// usable with JavaScript off: a typed value there wins on submit.
fn dropdown(
    id: &str,
    name: &str,
    label_id: &str,
    options: &[(String, String)],
    selected: &str,
) -> String {
    let current = options
        .iter()
        .find(|(value, _)| value == selected)
        .or_else(|| options.first());
    let (cur_value, cur_label) = match current {
        Some((value, label)) => (value.as_str(), label.as_str()),
        None => ("", ""),
    };
    let mut items = String::new();
    for (value, label) in options {
        items.push_str(&format!(
            "<li role=\"option\" tabindex=\"-1\" data-value=\"{}\" aria-selected=\"{}\">{}</li>",
            esc(value),
            if value == cur_value { "true" } else { "false" },
            esc_name(label)
        ));
    }
    let hint: Vec<String> = options
        .iter()
        .take(12)
        .map(|(value, _)| {
            if value.is_empty() {
                "(empty)".to_string()
            } else {
                esc_name(value)
            }
        })
        .collect();
    let more = if options.len() > 12 {
        format!(" and {} more", options.len() - 12)
    } else {
        String::new()
    };
    format!(
        "<div class=\"picker\" data-picker>\
         <button type=\"button\" class=\"picker-btn\" id=\"{}\" aria-haspopup=\"listbox\" \
         aria-expanded=\"false\" aria-controls=\"{}-list\" aria-labelledby=\"{} {}\">\
         <span class=\"picker-label\">{}</span>\
         <span class=\"picker-chev\" aria-hidden=\"true\"></span></button>\
         <input type=\"hidden\" name=\"{}\" value=\"{}\">\
         <ul class=\"picker-panel\" id=\"{}-list\" role=\"listbox\" aria-labelledby=\"{}\" hidden>{items}</ul>\
         <noscript><label>Type a value instead: <input type=\"text\" name=\"{}__text\" value=\"\"></label>\
         <span class=\"muted small\">Values: {}{more}. Leave it empty to keep \"{}\".</span></noscript></div>",
        esc(id),
        esc(id),
        esc(label_id),
        esc(id),
        esc_name(cur_label),
        esc(name),
        esc(cur_value),
        esc(id),
        esc(label_id),
        esc(name),
        hint.join(", "),
        esc_name(cur_label)
    )
}

// A custom date and time picker for the rewind form: a calendar grid
// plus hour, minute and second fields, all in UTC, with the moment
// carried by a hidden field in the same YYYY-MM-DDTHH:MM:SS shape the
// form has always sent. `now` arrives in that shape.
fn datetime_picker(now: &str, label_id: &str) -> String {
    let (date, time) = now.split_once('T').unwrap_or((now, "00:00:00"));
    let mut parts = time.split(':');
    let hour = parts.next().unwrap_or("00");
    let minute = parts.next().unwrap_or("00");
    let second = parts.next().unwrap_or("00");
    let display = format!("{date} {time}");
    format!(
        "<div class=\"picker\" data-datetime>\
         <button type=\"button\" class=\"picker-btn\" id=\"at\" aria-haspopup=\"dialog\" \
         aria-expanded=\"false\" aria-controls=\"at-panel\" aria-labelledby=\"{} at\">\
         <span class=\"picker-label\">{}</span>\
         <span class=\"picker-chev\" aria-hidden=\"true\"></span></button>\
         <input type=\"hidden\" name=\"at\" value=\"{}\">\
         <div class=\"picker-panel dt-panel\" id=\"at-panel\" role=\"dialog\" \
         aria-labelledby=\"{}\" hidden>\
         <div class=\"dt-head\">\
         <button type=\"button\" class=\"dt-nav\" data-dt-prev aria-label=\"Previous month\">&lt;</button>\
         <span class=\"dt-month\" data-dt-month aria-live=\"polite\"></span>\
         <button type=\"button\" class=\"dt-nav\" data-dt-next aria-label=\"Next month\">&gt;</button></div>\
         <div class=\"dt-week\" aria-hidden=\"true\"><span>Su</span><span>Mo</span><span>Tu</span>\
         <span>We</span><span>Th</span><span>Fr</span><span>Sa</span></div>\
         <div class=\"dt-grid\" data-dt-grid></div>\
         <div class=\"dt-time\">\
         <span class=\"dt-field\"><span>Hour (UTC)</span>\
         <input data-dt-hour type=\"text\" inputmode=\"numeric\" maxlength=\"2\" value=\"{}\" aria-label=\"Hour in UTC\"></span>\
         <span class=\"dt-field\"><span>Minute</span>\
         <input data-dt-minute type=\"text\" inputmode=\"numeric\" maxlength=\"2\" value=\"{}\" aria-label=\"Minute\"></span>\
         <span class=\"dt-field\"><span>Second</span>\
         <input data-dt-second type=\"text\" inputmode=\"numeric\" maxlength=\"2\" value=\"{}\" aria-label=\"Second\"></span>\
         </div>\
         <p class=\"dt-error\" data-dt-error role=\"alert\" hidden></p>\
         <div class=\"dt-actions\">\
         <button type=\"button\" data-dt-now>Now</button>\
         <button type=\"button\" class=\"primary\" data-dt-done>Done</button></div>\
         </div>\
         <noscript><label>Type the moment instead, as YYYY-MM-DDTHH:MM:SS in UTC: \
         <input type=\"text\" name=\"at__text\" value=\"\"></label>\
         <span class=\"muted small\">Leave it empty to keep {}.</span></noscript></div>",
        esc(label_id),
        esc_name(&display),
        esc(now),
        esc(label_id),
        esc(hour),
        esc(minute),
        esc(second),
        esc_name(&display)
    )
}

// The one script every page carries, served as /app.js so the CSP
// can refuse inline script: the theme toggle, the custom dropdowns,
// the custom date and time picker, and a submit guard so a double
// click cannot double-fire a mutation. No native picker is used
// anywhere; these controls submit through hidden fields.
const PAGE_JS: &str = r#"
(function(){
var themeBtn=document.getElementById('theme');
function themeState(){
  var t=document.documentElement.dataset.theme;
  return t==='dark'||t==='light'?t:'system';
}
function paintTheme(){
  if(!themeBtn)return;
  var state=themeState();
  var label=state.charAt(0).toUpperCase()+state.slice(1);
  themeBtn.textContent='Theme: '+label;
  themeBtn.setAttribute('aria-pressed',state==='dark'?'true':'false');
  var next=state==='system'?'dark':state==='dark'?'light':'system';
  themeBtn.setAttribute('aria-label','Theme: '+label+'. Activate to switch to '+next+'.');
}
if(themeBtn){
  paintTheme();
  themeBtn.addEventListener('click',function(){
    var state=themeState();
    var next=state==='system'?'dark':state==='dark'?'light':'system';
    if(next==='system'){delete document.documentElement.dataset.theme;}
    else{document.documentElement.dataset.theme=next;}
    try{
      if(next==='system')localStorage.removeItem('undoscope-theme');
      else localStorage.setItem('undoscope-theme',next);
    }catch(e){}
    paintTheme();
  });
}
document.querySelectorAll('form').forEach(function(form){
  form.addEventListener('submit',function(){
    if(form.dataset.sent){return;}
    form.dataset.sent='1';
    form.setAttribute('aria-busy','true');
    form.querySelectorAll('button[type="submit"]').forEach(function(b){
      b.disabled=true;
    });
  });
});
function closePickers(except){
  document.querySelectorAll('[data-picker],[data-datetime]').forEach(function(p){
    if(p===except||!p.classList.contains('open'))return;
    p.classList.remove('open');
    p.querySelector('.picker-panel').hidden=true;
    p.querySelector('.picker-btn').setAttribute('aria-expanded','false');
  });
}
document.addEventListener('click',function(e){
  if(!e.target.isConnected)return;
  if(!e.target.closest('[data-picker],[data-datetime]'))closePickers(null);
});
document.querySelectorAll('[data-picker]').forEach(function(p){
  var btn=p.querySelector('.picker-btn');
  var list=p.querySelector('.picker-panel');
  var hidden=p.querySelector('input[type="hidden"]');
  var label=p.querySelector('.picker-label');
  var opts=Array.prototype.slice.call(list.querySelectorAll('[role=option]'));
  function isOpen(){return p.classList.contains('open');}
  function open(focusCurrent){
    closePickers(p);
    p.classList.add('open');list.hidden=false;
    btn.setAttribute('aria-expanded','true');
    if(focusCurrent){
      var cur=list.querySelector('[aria-selected="true"]')||opts[0];
      if(cur)cur.focus();
    }
  }
  function close(){
    p.classList.remove('open');list.hidden=true;
    btn.setAttribute('aria-expanded','false');
  }
  function choose(o){
    opts.forEach(function(x){x.setAttribute('aria-selected',x===o?'true':'false');});
    hidden.value=o.getAttribute('data-value');
    label.textContent=o.textContent;
    close();btn.focus();
    hidden.dispatchEvent(new Event('change',{bubbles:true}));
  }
  btn.addEventListener('click',function(){if(isOpen())close();else open(false);});
  btn.addEventListener('keydown',function(e){
    if(e.key==='Escape'&&isOpen()){e.preventDefault();close();}
    else if(e.key==='ArrowDown'||e.key==='ArrowUp'){
      e.preventDefault();open(true);
      if(e.key==='ArrowUp'){
        var cur=list.querySelector('[aria-selected="true"]');
        var i=opts.indexOf(cur);
        (opts[i-1]||opts[opts.length-1]).focus();
      }
    }
  });
  opts.forEach(function(o,i){
    o.addEventListener('click',function(){choose(o);});
    o.addEventListener('keydown',function(e){
      if(e.key==='ArrowDown'){e.preventDefault();(opts[i+1]||opts[0]).focus();}
      else if(e.key==='ArrowUp'){e.preventDefault();(opts[i-1]||opts[opts.length-1]).focus();}
      else if(e.key==='Home'){e.preventDefault();opts[0].focus();}
      else if(e.key==='End'){e.preventDefault();opts[opts.length-1].focus();}
      else if(e.key==='Enter'||e.key===' '){e.preventDefault();choose(o);}
      else if(e.key==='Escape'){e.preventDefault();close();btn.focus();}
      else if(e.key==='Tab'){close();}
      else if(e.key.length===1){
        var ch=e.key.toLowerCase();
        for(var n=1;n<=opts.length;n++){
          var cand=opts[(i+n)%opts.length];
          if(cand.textContent.trim().toLowerCase().indexOf(ch)===0){cand.focus();break;}
        }
      }
    });
  });
  p.addEventListener('focusout',function(){
    setTimeout(function(){
      if(!p.contains(document.activeElement))close();
    },0);
  });
});
document.querySelectorAll('[data-datetime]').forEach(function(p){
  var btn=p.querySelector('.picker-btn');
  var panel=p.querySelector('.picker-panel');
  var hidden=p.querySelector('input[type="hidden"]');
  var label=p.querySelector('.picker-label');
  var monthEl=p.querySelector('[data-dt-month]');
  var grid=p.querySelector('[data-dt-grid]');
  var hourEl=p.querySelector('[data-dt-hour]');
  var minuteEl=p.querySelector('[data-dt-minute]');
  var secondEl=p.querySelector('[data-dt-second]');
  var errorEl=p.querySelector('[data-dt-error]');
  var MONTHS=['January','February','March','April','May','June','July',
    'August','September','October','November','December'];
  function pad(n){return (n<10?'0':'')+n;}
  function parse(v){
    var m=/^(\d+)-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d))?$/.exec(v||'');
    if(!m)return new Date();
    return new Date(Date.UTC(+m[1],+m[2]-1,+m[3],+m[4],+m[5],+(m[6]||0)));
  }
  var sel=parse(hidden.value);
  var viewY=sel.getUTCFullYear(),viewM=sel.getUTCMonth();
  function sync(){
    var stamp=sel.getUTCFullYear()+'-'+pad(sel.getUTCMonth()+1)+'-'+pad(sel.getUTCDate())
      +'T'+pad(sel.getUTCHours())+':'+pad(sel.getUTCMinutes())+':'+pad(sel.getUTCSeconds());
    hidden.value=stamp;
    label.textContent=stamp.replace('T',' ');
    hourEl.value=pad(sel.getUTCHours());
    minuteEl.value=pad(sel.getUTCMinutes());
    secondEl.value=pad(sel.getUTCSeconds());
  }
  function render(){
    monthEl.textContent=MONTHS[viewM]+' '+viewY;
    var first=new Date(Date.UTC(viewY,viewM,1)).getUTCDay();
    var days=new Date(Date.UTC(viewY,viewM+1,0)).getUTCDate();
    var today=new Date();
    var html='';
    for(var i=0;i<first;i++)html+='<span></span>';
    for(var d=1;d<=days;d++){
      var cls='dt-day';
      var isSel=viewY===sel.getUTCFullYear()&&viewM===sel.getUTCMonth()&&d===sel.getUTCDate();
      var isToday=viewY===today.getUTCFullYear()&&viewM===today.getUTCMonth()&&d===today.getUTCDate();
      if(isSel)cls+=' sel';
      if(isToday)cls+=' today';
      html+='<button type="button" class="'+cls+'" data-day="'+d+'" aria-pressed="'
        +(isSel?'true':'false')+'"'
        +(isToday?' aria-current="date"':'')
        +' aria-label="'+d+' '+MONTHS[viewM]+' '+viewY+(isSel?' (selected)':'')
        +(isToday?' (today)':'')+'">'+d+'</button>';
    }
    grid.innerHTML=html;
  }
  function focusDay(d){
    var el=grid.querySelector('[data-day="'+d+'"]');
    if(el)el.focus();
  }
  function isOpen(){return p.classList.contains('open');}
  function open(){
    closePickers(p);
    viewY=sel.getUTCFullYear();viewM=sel.getUTCMonth();
    render();
    p.classList.add('open');panel.hidden=false;
    btn.setAttribute('aria-expanded','true');
    focusDay(sel.getUTCDate());
  }
  function close(){
    p.classList.remove('open');panel.hidden=true;
    btn.setAttribute('aria-expanded','false');
  }
  btn.addEventListener('click',function(){if(isOpen())close();else open();});
  btn.addEventListener('keydown',function(e){
    if(e.key==='ArrowDown'){e.preventDefault();open();}
  });
  p.querySelector('[data-dt-prev]').addEventListener('click',function(){
    viewM--;if(viewM<0){viewM=11;viewY--;}render();
  });
  p.querySelector('[data-dt-next]').addEventListener('click',function(){
    viewM++;if(viewM>11){viewM=0;viewY++;}render();
  });
  grid.addEventListener('click',function(e){
    var dayBtn=e.target.closest('[data-day]');
    if(!dayBtn)return;
    var d=+dayBtn.getAttribute('data-day');
    sel=new Date(Date.UTC(viewY,viewM,d,
      sel.getUTCHours(),sel.getUTCMinutes(),sel.getUTCSeconds()));
    render();sync();focusDay(d);
  });
  grid.addEventListener('keydown',function(e){
    var dayBtn=e.target.closest('[data-day]');
    if(!dayBtn)return;
    var delta={ArrowLeft:-1,ArrowRight:1,ArrowUp:-7,ArrowDown:7}[e.key];
    if(delta===undefined)return;
    e.preventDefault();
    var target=new Date(Date.UTC(viewY,viewM,+dayBtn.getAttribute('data-day')+delta));
    viewY=target.getUTCFullYear();viewM=target.getUTCMonth();
    render();focusDay(target.getUTCDate());
  });
  function readTime(){
    var fields=[
      {el:hourEl,max:23,name:'Hour'},
      {el:minuteEl,max:59,name:'Minute'},
      {el:secondEl,max:59,name:'Second'}
    ];
    var values=[];
    for(var i=0;i<fields.length;i++){
      var f=fields[i];
      var raw=f.el.value.trim();
      var n=/^\d+$/.test(raw)?parseInt(raw,10):NaN;
      if(isNaN(n)||n>f.max){
        f.el.setAttribute('aria-invalid','true');
        errorEl.textContent=f.name+' must be a whole number from 0 to '+f.max+'. Nothing was changed.';
        errorEl.hidden=false;
        f.el.focus();
        return false;
      }
      f.el.removeAttribute('aria-invalid');
      values.push(n);
    }
    errorEl.hidden=true;
    errorEl.textContent='';
    sel=new Date(Date.UTC(sel.getUTCFullYear(),sel.getUTCMonth(),sel.getUTCDate(),
      values[0],values[1],values[2]));
    sync();
    return true;
  }
  [hourEl,minuteEl,secondEl].forEach(function(el){
    el.addEventListener('change',readTime);
    el.addEventListener('keydown',function(e){
      if(e.key==='Enter'){e.preventDefault();if(readTime()){close();btn.focus();}}
    });
  });
  p.querySelector('[data-dt-now]').addEventListener('click',function(){
    sel=new Date();sel.setUTCMilliseconds(0);
    viewY=sel.getUTCFullYear();viewM=sel.getUTCMonth();
    errorEl.hidden=true;
    render();sync();
  });
  p.querySelector('[data-dt-done]').addEventListener('click',function(){
    if(readTime()){close();btn.focus();}
  });
  p.addEventListener('keydown',function(e){
    if(e.key==='Escape'&&isOpen()){e.preventDefault();close();btn.focus();}
  });
  p.addEventListener('focusout',function(){
    setTimeout(function(){
      if(!p.contains(document.activeElement))close();
    },0);
  });
  render();sync();
});
})();
"#;

struct PruneForm {
    days: String,
    maxmb: String,
    error: Option<String>,
}

fn home(req: &Request, server: &Server, sel: usize) -> Reply {
    render_home(
        req,
        server,
        sel,
        PruneForm {
            days: String::new(),
            maxmb: String::new(),
            error: None,
        },
    )
}

fn render_home(req: &Request, server: &Server, sel: usize, form: PruneForm) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let stats = store.stats().map_err(|e| internal_err(&e))?;
    let files = store.file_summaries().map_err(|e| internal_err(&e))?;
    let paused = store.is_paused();
    let ratio = if stats.stored_bytes > 0 {
        stats.raw_bytes as f64 / stats.stored_bytes as f64
    } else {
        1.0
    };
    let fp = page_param(req, "fp")?;
    let mut body = String::new();
    body.push_str("<h1>Files</h1>");
    body.push_str(&format!(
        "<dl class=\"stats\">\
         <div><dt>files</dt><dd>{}</dd></div>\
         <div><dt>versions</dt><dd>{}</dd></div>\
         <div><dt>unique chunks</dt><dd>{}</dd></div>\
         <div><dt>stored ({:.2}x dedup)</dt><dd>{}</dd></div>\
         </dl>",
        stats.files,
        stats.versions,
        stats.chunks,
        ratio,
        human_bytes(stats.stored_bytes)
    ));
    if files.is_empty() {
        body.push_str("<p>No files recorded yet. The watcher adds them as they change.</p>");
    } else {
        let start = fp.saturating_mul(PAGE_SIZE).min(files.len());
        let shown = &files[start..(start + PAGE_SIZE).min(files.len())];
        if files.len() > PAGE_SIZE {
            body.push_str(&format!(
                "<p class=\"muted\">Showing {} to {} of {} files.</p>",
                if shown.is_empty() { 0 } else { start + 1 },
                start + shown.len(),
                files.len()
            ));
        }
        body.push_str("<div class=\"table-wrap\"><table><caption class=\"sr-only\">Recorded files</caption><thead><tr><th scope=\"col\">Path</th><th scope=\"col\">Latest change</th><th scope=\"col\" class=\"num\">Versions</th><th scope=\"col\" class=\"num\">Size</th></tr></thead><tbody>");
        for f in shown {
            let pin = if f.pinned {
                " <span class=\"muted small\">pinned</span>"
            } else {
                ""
            };
            body.push_str(&format!(
                "<tr><td class=\"mono\"><a href=\"{}\">{}</a>{}</td><td class=\"when\">{} <span class=\"muted small\">{}</span></td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                esc(&with_sel(sel, &format!("/file?path={}", url_encode(&f.path)))),
                esc_name(&f.path),
                pin,
                esc_name(&f.latest_kind),
                esc(&fmt_ts(f.latest_at)),
                f.versions,
                human_bytes(f.latest_size)
            ));
        }
        body.push_str("</tbody></table></div>");
        body.push_str(&pager(
            sel,
            "/",
            "fp",
            fp,
            start + shown.len() < files.len(),
        ));
    }
    // Named moments, the labels a rewind can be aimed at. They are
    // recorded from the command line and offered as targets on the
    // rewind page; the link carries the moment so the form opens
    // already aimed at it.
    let moments = store.moments().map_err(|e| internal_err(&e))?;
    body.push_str("<h2>Moments</h2>");
    if moments.is_empty() {
        body.push_str("<p class=\"muted\">No moments recorded yet. Record one from the command line with <span class=\"mono\">undoscope moment &lt;name&gt;</span>, then a rewind can be aimed at it by name.</p>");
    } else {
        body.push_str("<div class=\"table-wrap\"><table><caption class=\"sr-only\">Saved moments</caption><thead><tr><th scope=\"col\">Name</th><th scope=\"col\">Recorded</th><th scope=\"col\">Action</th></tr></thead><tbody>");
        for (name, at) in moments.iter().take(PAGE_SIZE) {
            body.push_str(&format!(
                "<tr><td>{}</td><td class=\"muted mono when\">{}</td><td><a href=\"{}\">Rewind to this moment</a></td></tr>",
                esc_name(name),
                esc(&fmt_ts(*at)),
                esc(&with_sel(
                    sel,
                    &format!("/rewind?moment={}", url_encode(name))
                ))
            ));
        }
        body.push_str("</tbody></table></div>");
        if moments.len() > PAGE_SIZE {
            body.push_str(&format!(
                "<p class=\"muted\">Showing the first {PAGE_SIZE} of {} moments.</p>",
                moments.len()
            ));
        }
    }
    // Capture pause lives here, with words around it, not as a bare
    // header button one misclick from Theme.
    let (pause_to, pause_label, pause_note) = if paused {
        (
            "0",
            "Resume capture",
            "Capture is paused. The watcher is running but recording nothing new.",
        )
    } else {
        (
            "1",
            "Pause capture",
            "Pausing stops the watcher recording new versions until you resume. Nothing already recorded is touched.",
        )
    };
    body.push_str(&format!(
        "<h2 id=\"capture\">Capture</h2><p class=\"muted\">{pause_note}</p>\
         <form method=\"post\" action=\"{}\">{}<input type=\"hidden\" name=\"to\" value=\"{pause_to}\">\
         <button type=\"submit\">{pause_label}</button></form>",
        esc(&with_sel(sel, "/pause")),
        server.token_field()
    ));
    let form_error = match &form.error {
        Some(e) => format!("<p class=\"error\" role=\"alert\">{}</p>", esc(e)),
        None => String::new(),
    };
    body.push_str(&format!(
        "<h2 id=\"retention\">Retention</h2>\
         <p class=\"muted\">Pruning removes old versions and the chunks only they used. \
         The latest version of every file is always kept, whatever the rules say, and a pinned file keeps its whole history. \
         Leave a field empty to switch that rule off. Zero is not accepted: it would prune everything the rules allow. \
         The next page shows what would go before anything is removed.</p>{form_error}\
         <form method=\"post\" action=\"{}\">{}\
         <label for=\"days\">Remove versions older than (days)</label>\
         <input id=\"days\" name=\"days\" type=\"text\" inputmode=\"numeric\" value=\"{}\">\
         <label for=\"maxmb\">Keep the store under (MB)</label>\
         <input id=\"maxmb\" name=\"maxmb\" type=\"text\" inputmode=\"numeric\" value=\"{}\">\
         <p><button type=\"submit\" class=\"danger\">Preview prune</button></p></form>",
        esc(&with_sel(sel, "/prune")),
        server.token_field(),
        esc(&form.days),
        esc(&form.maxmb)
    ));
    // A prune form error also rides the top notice: the form sits
    // below the fold, and the re-rendered page starts at the top,
    // so the inline error alone was invisible after submitting.
    let notice = form.error.clone().or_else(|| server.take_notice(req));
    html(page(
        server,
        sel,
        &store,
        "Files",
        "files",
        notice.as_deref(),
        &body,
    ))
}

fn kind_options(
    base: &[(String, String)],
    kinds: &[String],
    selected: &str,
) -> Vec<(String, String)> {
    let mut options: Vec<(String, String)> = base.to_vec();
    for k in kinds {
        if !options.iter().any(|(v, _)| v == k) {
            options.push((k.clone(), k.clone()));
        }
    }
    // An unknown requested kind stays visible as the selected value
    // instead of the picker claiming "all kinds" while filtering by
    // something else.
    if !selected.is_empty() && !options.iter().any(|(v, _)| v == selected) {
        options.push((
            selected.to_string(),
            format!("{selected} (not in this store)"),
        ));
    }
    options
}

fn timeline(req: &Request, server: &Server, sel: usize) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let kind = field(&req.query, "kind").unwrap_or("");
    if kind.chars().count() > 200 {
        return bad("that event kind is too long");
    }
    let off = page_param(req, "off")?;
    let want = off.saturating_mul(PAGE_SIZE);
    let fetch = (want + PAGE_SIZE + 1) as i64;
    let mut versions = if kind.is_empty() {
        store
            .recent_versions(None, fetch)
            .map_err(|e| internal_err(&e))?
    } else {
        store
            .versions_with_event_kind(kind, fetch)
            .map_err(|e| internal_err(&e))?
    };
    let has_more = versions.len() > want + PAGE_SIZE;
    let shown: Vec<_> = versions.drain(..).skip(want).take(PAGE_SIZE).collect();
    let kinds = store.event_kinds().map_err(|e| internal_err(&e))?;
    let options = kind_options(&[(String::new(), "all kinds".to_string())], &kinds, kind);
    let kind_picker = dropdown("kind", "kind", "kind-label", &options, kind);
    let sel_field = if sel > 0 {
        format!("<input type=\"hidden\" name=\"s\" value=\"{sel}\">")
    } else {
        String::new()
    };
    let mut body = format!(
        "<h1>Timeline</h1>\
         <form method=\"get\" action=\"/timeline\">{sel_field}\
         <span class=\"field-label\" id=\"kind-label\">Show only versions with an event of this kind</span>\
         {kind_picker}\
         <p><button type=\"submit\">Filter</button></p></form>"
    );
    if shown.is_empty() {
        if kind.is_empty() && off == 0 {
            body.push_str("<p>No versions recorded yet.</p>");
        } else if off > 0 {
            body.push_str("<p>No versions on this page.</p>");
        } else {
            body.push_str(&format!(
                "<p>No versions carry a {} event.</p>",
                esc_name(kind)
            ));
        }
    } else if has_more {
        body.push_str(&format!(
            "<p class=\"muted\">Showing {} versions, newest first. Older matches exist on the next page.</p>",
            shown.len()
        ));
    }
    for v in &shown {
        let counts = match (v.lines_added, v.lines_removed) {
            (Some(a), Some(r)) => format!(" <span class=\"muted\">+{a} -{r}</span>"),
            _ => String::new(),
        };
        body.push_str(&format!(
            "<div class=\"version\"><div class=\"meta\"><span class=\"muted mono\">{}</span><span class=\"kind\">{}</span><a class=\"mono\" href=\"{}\">{}</a><span class=\"muted\">{}</span>{}</div>{}</div>",
            esc(&fmt_ts(v.captured_at)),
            esc_name(&v.kind),
            esc(&with_sel(sel, &format!("/version?id={}", v.id))),
            esc_name(&v.path),
            human_bytes(v.size),
            counts,
            events_html(&store, v.id)
        ));
    }
    let base = if kind.is_empty() {
        "/timeline".to_string()
    } else {
        format!("/timeline?kind={}", url_encode(kind))
    };
    body.push_str(&pager(sel, &base, "off", off, has_more));
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        &store,
        "Timeline",
        "timeline",
        notice.as_deref(),
        &body,
    ))
}

// The event kinds the search form offers even before the store holds
// one. Kinds the store actually holds are added, so the list cannot
// drift away from what the engines emit.
const SEARCH_KINDS: &[&str] = &[
    "function-added",
    "function-removed",
    "function-renamed",
    "signature-changed",
    "body-changed",
    "type-added",
    "type-removed",
    "import-changed",
    "block-moved",
    "block-moved-across-files",
    "file-renamed",
    "heading-added",
    "heading-removed",
    "heading-renamed",
    "section-moved",
    "paragraph-added",
    "paragraph-removed",
    "paragraph-edited",
    "paragraph-moved",
];

struct ContentSearch {
    hits: Vec<(i64, String, i64, String)>, // version id, path, captured_at, snippet
    has_more: bool,
    stopped_early: Option<String>,
}

// Content search done here, not in the store, so the work is bounded
// before content is read: each version's recorded size is checked
// first, oversized contents are skipped unread, and the total bytes
// scanned have a budget the page reports when it is spent.
fn search_content_bounded(
    store: &Store,
    text: &str,
    skip: usize,
    want: usize,
) -> Result<ContentSearch, Fail> {
    let needle = text.to_lowercase();
    let mut versions: Vec<crate::store::Version> = Vec::new();
    let paths = store.all_paths().map_err(|e| internal_err(&e))?;
    for path in &paths {
        let mut vs = store.versions_for(path).map_err(|e| internal_err(&e))?;
        versions.append(&mut vs);
        if versions.len() > SEARCH_MAX_VERSIONS * 2 {
            break;
        }
    }
    versions.sort_by_key(|v| std::cmp::Reverse(v.id));
    let total_versions = versions.len();
    let mut by_hash: std::collections::HashMap<String, Option<String>> =
        std::collections::HashMap::new();
    let mut hits = Vec::new();
    let mut scanned: i64 = 0;
    let mut examined = 0usize;
    let mut skipped_large = 0usize;
    let mut stopped_early = None;
    for v in &versions {
        if hits.len() >= skip + want + 1 {
            break;
        }
        let Some(hash) = &v.hash else { continue };
        examined += 1;
        if examined > SEARCH_MAX_VERSIONS {
            stopped_early = Some(format!(
                "The content search stopped after examining {SEARCH_MAX_VERSIONS} versions, so older versions were not searched."
            ));
            break;
        }
        if v.size > MAX_CONTENT_SHOW {
            skipped_large += 1;
            continue;
        }
        if !by_hash.contains_key(hash) {
            if scanned + v.size > SEARCH_SCAN_BUDGET {
                stopped_early = Some(format!(
                    "The content search stopped after scanning {} of recorded content, so older versions were not searched.",
                    human_bytes(SEARCH_SCAN_BUDGET)
                ));
                break;
            }
            scanned += v.size.max(0);
            let snippet = store.read_content(hash).ok().and_then(|bytes| {
                let content = String::from_utf8(bytes).ok()?;
                content
                    .lines()
                    .find(|line| line.to_lowercase().contains(&needle))
                    .map(|line| {
                        let line = line.trim();
                        if line.chars().count() > 120 {
                            let cut: String = line.chars().take(117).collect();
                            format!("{cut}...")
                        } else {
                            line.to_string()
                        }
                    })
            });
            by_hash.insert(hash.clone(), snippet);
        }
        if let Some(Some(snippet)) = by_hash.get(hash) {
            hits.push((v.id, v.path.clone(), v.captured_at, snippet.clone()));
        }
    }
    if stopped_early.is_none() && total_versions > SEARCH_MAX_VERSIONS * 2 {
        stopped_early = Some(
            "The store holds more versions than one search examines, so the oldest were not searched."
                .to_string(),
        );
    }
    if skipped_large > 0 {
        let note = format!(
            "{} larger than {} {} skipped unread.",
            plural(skipped_large, "version", "versions"),
            human_bytes(MAX_CONTENT_SHOW),
            if skipped_large == 1 { "was" } else { "were" }
        );
        stopped_early = Some(match stopped_early {
            Some(prev) => format!("{prev} {note}"),
            None => note,
        });
    }
    let has_more = hits.len() > skip + want;
    let hits: Vec<_> = hits.into_iter().skip(skip).take(want).collect();
    Ok(ContentSearch {
        hits,
        has_more,
        stopped_early,
    })
}

fn search_page(req: &Request, server: &Server, sel: usize) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let q = get(&req.query, "q").unwrap_or("");
    let kind = field(&req.query, "kind").unwrap_or("");
    if q.chars().count() > 500 {
        return bad("that search text is too long; keep it under 500 characters");
    }
    if kind.chars().count() > 200 {
        return bad("that event kind is too long");
    }
    let off = page_param(req, "off")?;
    let skip = off.saturating_mul(PAGE_SIZE);
    let store_kinds = store.event_kinds().map_err(|e| internal_err(&e))?;
    let mut offered: Vec<String> = SEARCH_KINDS.iter().map(|k| k.to_string()).collect();
    for k in &store_kinds {
        if !offered.contains(k) {
            offered.push(k.clone());
        }
    }
    let options = kind_options(&[(String::new(), "any kind".to_string())], &offered, kind);
    let kind_picker = dropdown("kind", "kind", "kind-label", &options, kind);
    let sel_field = if sel > 0 {
        format!("<input type=\"hidden\" name=\"s\" value=\"{sel}\">")
    } else {
        String::new()
    };
    let mut body = format!(
        "<h1>Search the history</h1>\
         <p class=\"muted\">The text matches event subjects and details, and the content of recorded versions. \
         The kind filter lists events of one kind, with or without a text.</p>\
         <form method=\"get\" action=\"/search\">{sel_field}\
         <label for=\"q\">Text</label>\
         <input id=\"q\" name=\"q\" type=\"text\" value=\"{}\">\
         <span class=\"field-label\" id=\"kind-label\">Event kind</span>\
         {kind_picker}\
         <p><button type=\"submit\" class=\"primary\">Search</button></p></form>",
        esc(q)
    );
    let mut any_more = false;
    if !q.is_empty() || !kind.is_empty() {
        let kind_filter = if kind.is_empty() { None } else { Some(kind) };
        let text_filter = if q.is_empty() { None } else { Some(q) };
        let mut events = store
            .search_events(kind_filter, text_filter, (skip + PAGE_SIZE + 1) as i64)
            .map_err(|e| internal_err(&e))?;
        let events_more = events.len() > skip + PAGE_SIZE;
        any_more |= events_more;
        let shown_events: Vec<_> = events.drain(..).skip(skip).take(PAGE_SIZE).collect();
        body.push_str("<h2>Events</h2>");
        if shown_events.is_empty() {
            body.push_str(if off > 0 {
                "<p>No events on this page.</p>"
            } else {
                "<p>No events match.</p>"
            });
        } else if events_more {
            body.push_str(&format!(
                "<p class=\"muted\">Showing {} events, newest first. Older matches exist on the next page.</p>",
                shown_events.len()
            ));
        }
        for hit in &shown_events {
            body.push_str(&format!(
                "<div class=\"version\"><div class=\"meta\"><span class=\"muted mono\">{}</span><a class=\"mono\" href=\"{}\">{}</a><span class=\"muted\">version #{}</span></div><ul class=\"events\"><li>{}</li></ul></div>",
                esc(&fmt_ts(hit.captured_at)),
                esc(&with_sel(sel, &format!("/version?id={}", hit.version_id))),
                esc_name(&hit.path),
                hit.version_id,
                esc(&semantic::sentence(&hit.event))
            ));
        }
        if !q.is_empty() {
            let content = search_content_bounded(&store, q, skip, PAGE_SIZE)?;
            any_more |= content.has_more;
            body.push_str("<h2>Content matches</h2>");
            if content.hits.is_empty() {
                body.push_str(if off > 0 {
                    "<p>No content matches on this page.</p>"
                } else {
                    "<p>No recorded version contains that text.</p>"
                });
            } else if content.has_more {
                body.push_str(&format!(
                    "<p class=\"muted\">Showing {} content matches, newest first. Older matches exist on the next page.</p>",
                    content.hits.len()
                ));
            }
            if let Some(note) = &content.stopped_early {
                body.push_str(&format!("<p class=\"notice\">{}</p>", esc(note)));
            }
            for (version_id, path, captured_at, snippet) in &content.hits {
                body.push_str(&format!(
                    "<div class=\"version\"><div class=\"meta\"><span class=\"muted mono\">{}</span><a class=\"mono\" href=\"{}\">{}</a><span class=\"muted\">version #{}</span></div><p class=\"mono small\">{}</p></div>",
                    esc(&fmt_ts(*captured_at)),
                    esc(&with_sel(sel, &format!("/version?id={version_id}"))),
                    esc_name(path),
                    version_id,
                    esc(snippet)
                ));
            }
        }
        let mut base = String::from("/search?");
        let mut params = Vec::new();
        if !q.is_empty() {
            params.push(format!("q={}", url_encode(q)));
        }
        if !kind.is_empty() {
            params.push(format!("kind={}", url_encode(kind)));
        }
        base.push_str(&params.join("&"));
        body.push_str(&pager(sel, &base, "off", off, any_more));
    }
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        &store,
        "Search",
        "search",
        notice.as_deref(),
        &body,
    ))
}

fn file_page(req: &Request, server: &Server, sel: usize) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let path = get(&req.query, "path").unwrap_or("");
    if path.is_empty() {
        return bad("the file page needs a path");
    }
    if path.chars().count() > 4096 {
        return bad("that path is too long");
    }
    let versions = store.versions_for(path).map_err(|e| internal_err(&e))?;
    let vp = page_param(req, "vp")?;
    let mut body = format!("<h1 class=\"mono\">{}</h1>", esc_name(path));
    if versions.is_empty() {
        body.push_str("<p>No versions recorded for this file.</p>");
    } else {
        let pinned = store.is_pinned(path).map_err(|e| internal_err(&e))?;
        let (action, label, note) = if pinned {
            (
                "/unpin",
                "Unpin this file",
                "This file is pinned: prune keeps its whole history.",
            )
        } else {
            (
                "/pin",
                "Pin this file",
                "Pinning protects this file's whole history from prune.",
            )
        };
        body.push_str(&format!(
            "<p class=\"muted\">{note}</p><form method=\"post\" action=\"{}\">{}<input type=\"hidden\" name=\"path\" value=\"{}\"><button type=\"submit\">{label}</button></form>",
            esc(&with_sel(sel, action)),
            server.token_field(),
            esc(path)
        ));
        if versions.len() >= 2 {
            let sel_field = if sel > 0 {
                format!("<input type=\"hidden\" name=\"s\" value=\"{sel}\">")
            } else {
                String::new()
            };
            // The picker offers the newest versions; an older pair
            // can still be compared by address, and the page says
            // when the list was cut.
            let offered = &versions[..versions.len().min(COMPARE_OPTION_CAP)];
            let options: Vec<(String, String)> = offered
                .iter()
                .map(|v| {
                    (
                        v.id.to_string(),
                        format!("version #{} - {} - {}", v.id, v.kind, fmt_ts(v.captured_at)),
                    )
                })
                .collect();
            let from_picker = dropdown(
                "from",
                "from",
                "from-label",
                &options,
                &offered[offered.len() - 1].id.to_string(),
            );
            let to_picker = dropdown("to", "to", "to-label", &options, &offered[0].id.to_string());
            let cut_note = if versions.len() > COMPARE_OPTION_CAP {
                format!(
                    "<p class=\"muted\">The pickers list the newest {COMPARE_OPTION_CAP} of {} versions.</p>",
                    versions.len()
                )
            } else {
                String::new()
            };
            body.push_str(&format!(
                "<h2>Compare two versions</h2>{cut_note}\
                 <form method=\"get\" action=\"/compare\">{sel_field}<input type=\"hidden\" name=\"path\" value=\"{}\">\
                 <span class=\"field-label\" id=\"from-label\">From</span>{from_picker}\
                 <span class=\"field-label\" id=\"to-label\">To</span>{to_picker}\
                 <p><button type=\"submit\">Compare</button></p></form>",
                esc(path)
            ));
        }
    }
    let start = vp.saturating_mul(PAGE_SIZE).min(versions.len());
    let shown = &versions[start..(start + PAGE_SIZE).min(versions.len())];
    if versions.len() > PAGE_SIZE {
        body.push_str(&format!(
            "<p class=\"muted\">Showing versions {} to {} of {}, newest first.</p>",
            if shown.is_empty() { 0 } else { start + 1 },
            start + shown.len(),
            versions.len()
        ));
    }
    for v in shown {
        body.push_str(&format!(
            "<div class=\"version\"><div class=\"meta\"><span class=\"muted mono\">{}</span><span class=\"kind\">{}</span><span class=\"muted\">version #{}</span><span class=\"muted\">{}</span><a href=\"{}\">View</a></div>{}</div>",
            esc(&fmt_ts(v.captured_at)),
            esc_name(&v.kind),
            v.id,
            human_bytes(v.size),
            esc(&with_sel(sel, &format!("/version?id={}", v.id))),
            events_html(&store, v.id)
        ));
    }
    body.push_str(&pager(
        sel,
        &format!("/file?path={}", url_encode(path)),
        "vp",
        vp,
        start + shown.len() < versions.len(),
    ));
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        &store,
        path,
        "files",
        notice.as_deref(),
        &body,
    ))
}

fn version_page(req: &Request, server: &Server, sel: usize) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let id: i64 = get(&req.query, "id")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| fail(400, "the version page needs a numeric id"))?;
    let v = store
        .version_by_id(id)
        .map_err(|e| internal_err(&e))?
        .ok_or_else(|| fail(404, "no such version"))?;
    let history = store.versions_for(&v.path).map_err(|e| internal_err(&e))?;
    let prev = history.iter().filter(|o| o.id < v.id).max_by_key(|o| o.id);

    let mut body = format!(
        "<h1 class=\"mono\">{}</h1><p class=\"muted\">Version #{} - {} - {} - {}</p>",
        esc_name(&v.path),
        v.id,
        esc_name(&v.kind),
        esc(&fmt_ts(v.captured_at)),
        human_bytes(v.size)
    );
    let ev = events_html(&store, v.id);
    if !ev.is_empty() {
        body.push_str(&format!("<h2>What changed</h2>{ev}"));
    }
    // The diff against the previous version. Sizes are checked from
    // the index before any content is read, and each state (first
    // version, previous was a deletion, this is a deletion, too
    // large, not UTF-8, identical) is named as itself.
    match (prev, &v.hash) {
        (None, _) => {
            body.push_str("<p class=\"muted\">This is the first recorded version of the file, so there is nothing to diff against.</p>");
        }
        (Some(p), _) if p.hash.is_none() && v.hash.is_none() => {
            body.push_str("<p class=\"muted\">The previous version also records a deletion, so the file was absent at both points.</p>");
        }
        (Some(p), _) => {
            if p.size > MAX_CONTENT_SHOW || v.size > MAX_CONTENT_SHOW {
                body.push_str(&format!(
                    "<h2>Diff against the previous version</h2><p class=\"muted\">One side is larger than {}, so the diff is not shown. Both sides are stored and restorable.</p>",
                    human_bytes(MAX_CONTENT_SHOW)
                ));
            } else {
                let old = match &p.hash {
                    Some(h) => store.read_content(h).unwrap_or_default(),
                    None => Vec::new(),
                };
                let new = match &v.hash {
                    Some(h) => store.read_content(h).unwrap_or_default(),
                    None => Vec::new(),
                };
                if p.hash.is_none() {
                    body.push_str("<p class=\"muted\">The previous version records a deletion: the file did not exist then, so this diff starts from nothing.</p>");
                }
                if v.hash.is_none() {
                    body.push_str("<p class=\"muted\">This version records a deletion, so this diff ends at nothing.</p>");
                }
                body.push_str(&diff_section(
                    "Diff against the previous version",
                    &old,
                    &new,
                ));
            }
        }
    }
    match &v.hash {
        Some(h) => {
            if v.size > MAX_CONTENT_SHOW {
                body.push_str(&format!(
                    "<p class=\"muted\">This version is {} of content, larger than the {} this page shows. It is stored and restorable, just not displayed.</p>",
                    human_bytes(v.size),
                    human_bytes(MAX_CONTENT_SHOW)
                ));
            } else {
                let bytes = store.read_content(h).map_err(|e| internal_err(&e))?;
                match std::str::from_utf8(&bytes) {
                    Ok(text) => {
                        body.push_str(&format!("<h2>Content</h2><pre>{}</pre>", esc(text)));
                    }
                    Err(_) => body.push_str(&format!(
                        "<p class=\"muted\">This version is not UTF-8 text ({}), so it is stored and restorable but not shown.</p>",
                        human_bytes(bytes.len() as i64)
                    )),
                }
            }
        }
        None => body.push_str(
            "<p>This version records a deletion: the file did not exist at this point.</p>",
        ),
    }
    let sel_field = if sel > 0 {
        format!("<input type=\"hidden\" name=\"s\" value=\"{sel}\">")
    } else {
        String::new()
    };
    body.push_str(&format!(
        "<h2>Restore</h2><p>The state it is in now is captured as a snapshot version first, so this restore can itself be undone. Nothing is written until you have seen the preview and confirmed it.</p>\
         <form method=\"get\" action=\"/restore-preview\">{sel_field}<input type=\"hidden\" name=\"version\" value=\"{}\"><button type=\"submit\" class=\"primary\">Preview this restore</button></form>",
        v.id
    ));
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        &store,
        &v.path,
        "files",
        notice.as_deref(),
        &body,
    ))
}

// The on-disk path a recorded file maps to, with the escapes closed
// off the same way the capture layer closes them: normal components
// only, and no symlinked parent directory. The web layer needs the
// path itself for previews and fingerprints; the write still goes
// through the capture layer's own checks.
fn safe_target(root: &Path, rel: &str) -> Result<PathBuf, Fail> {
    let escapes = || {
        fail(
            400,
            "the recorded path would land outside the watched folder, so this page will not touch it",
        )
    };
    let mut abs = root.to_path_buf();
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(part) => {
                parts.push(part);
                abs.push(part);
            }
            Component::CurDir => {}
            _ => return Err(escapes()),
        }
    }
    if parts.is_empty() {
        return Err(escapes());
    }
    let mut cur = root.to_path_buf();
    for part in &parts[..parts.len() - 1] {
        cur.push(part);
        if let Ok(md) = std::fs::symlink_metadata(&cur) {
            if md.file_type().is_symlink() {
                return Err(escapes());
            }
        }
    }
    Ok(abs)
}

enum DiskState {
    Absent,
    Link,
    File {
        size: i64,
        hash: String,
        bytes: Option<Vec<u8>>,
        hardlinked: bool,
    },
}

impl DiskState {
    // A fingerprint of exactly what was previewed, carried in the
    // confirm form and rechecked before the write, so a file that
    // changed after the preview gets a fresh preview instead of a
    // restore confirmed against a stale diff.
    fn fingerprint(&self) -> String {
        match self {
            DiskState::Absent => "absent".to_string(),
            DiskState::Link => "link".to_string(),
            DiskState::File { hash, .. } => format!("file:{hash}"),
        }
    }
}

fn disk_state(abs: &Path) -> DiskState {
    let Ok(md) = std::fs::symlink_metadata(abs) else {
        return DiskState::Absent;
    };
    if md.file_type().is_symlink() {
        return DiskState::Link;
    }
    if !md.is_file() {
        return DiskState::Absent;
    }
    let size = md.len() as i64;
    // Hash by streaming, so a huge current file is fingerprinted
    // without being loaded. Bytes are kept only when small enough
    // to diff.
    let mut hasher = blake3::Hasher::new();
    let mut bytes = if size <= MAX_CONTENT_SHOW {
        Some(Vec::new())
    } else {
        None
    };
    match std::fs::File::open(abs) {
        Ok(mut f) => {
            let mut buf = [0u8; 64 * 1024];
            loop {
                match f.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        hasher.update(&buf[..n]);
                        if let Some(b) = &mut bytes {
                            b.extend_from_slice(&buf[..n]);
                        }
                    }
                    Err(_) => break,
                }
            }
        }
        Err(_) => return DiskState::Absent,
    }
    #[cfg(unix)]
    let hardlinked = {
        use std::os::unix::fs::MetadataExt;
        md.nlink() > 1
    };
    #[cfg(not(unix))]
    let hardlinked = false;
    DiskState::File {
        size,
        hash: hasher.finalize().to_hex().to_string(),
        bytes,
        hardlinked,
    }
}

struct PreviewData {
    version: crate::store::Version,
    current: DiskState,
    target_bytes: Option<Vec<u8>>,
    target_large: bool,
}

fn preview_data(store: &Store, version_id: i64) -> Result<PreviewData, Fail> {
    let version = store
        .version_by_id(version_id)
        .map_err(|e| internal_err(&e))?
        .ok_or_else(|| fail(404, "no such version"))?;
    let root = store.root().map_err(|e| internal_err(&e))?;
    let abs = safe_target(&root, &version.path)?;
    let current = disk_state(&abs);
    let target_large = version.size > MAX_CONTENT_SHOW;
    let target_bytes = match &version.hash {
        Some(h) if !target_large => Some(store.read_content(h).map_err(|e| internal_err(&e))?),
        _ => None,
    };
    Ok(PreviewData {
        version,
        current,
        target_bytes,
        target_large,
    })
}

fn restore_preview_page(
    req: &Request,
    server: &Server,
    sel: usize,
    warning: Option<&str>,
) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let id: i64 = get(&req.query, "version")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| fail(400, "the restore preview needs a numeric version id"))?;
    render_restore_preview(req, server, sel, &store, id, warning)
}

fn render_restore_preview(
    req: &Request,
    server: &Server,
    sel: usize,
    store: &Store,
    id: i64,
    warning: Option<&str>,
) -> Reply {
    let preview = preview_data(store, id)?;
    let v = &preview.version;
    let mut body = format!(
        "<h1 class=\"mono\">{}</h1><p class=\"muted\">Restore preview: version #{} - {} - {}</p>",
        esc_name(&v.path),
        v.id,
        esc_name(&v.kind),
        esc(&fmt_ts(v.captured_at))
    );
    if let Some(w) = warning {
        body.push_str(&format!("<p class=\"error\" role=\"alert\">{}</p>", esc(w)));
    }
    let unchanged = match (&preview.current, &v.hash) {
        (DiskState::Absent, None) => true,
        (DiskState::File { hash, .. }, Some(target)) => hash == target,
        _ => false,
    };
    let hardlinked = matches!(
        preview.current,
        DiskState::File {
            hardlinked: true,
            ..
        }
    );
    match (&preview.current, &v.hash) {
        _ if unchanged => {
            body.push_str("<p>The file is already in the state this version records, so restoring it changes nothing.</p>");
        }
        (DiskState::Link, _) => {
            body.push_str("<p>The path is a symbolic link now. Restoring replaces the link with a real file holding this version; the link target is not written through.</p>");
        }
        (DiskState::Absent, Some(_)) => {
            body.push_str(&format!(
                "<p>The file is not on disk now. Restoring creates it with {} of content.</p>",
                human_bytes(v.size)
            ));
            if let Some(tgt) = &preview.target_bytes {
                body.push_str(&events_between_html(&v.path, &[], tgt));
                body.push_str(&diff_section("What would change", &[], tgt));
            } else if preview.target_large {
                body.push_str(&format!(
                    "<p class=\"muted\">The version is larger than {}, so no diff is shown.</p>",
                    human_bytes(MAX_CONTENT_SHOW)
                ));
            }
        }
        (DiskState::File { bytes, size, .. }, None) => {
            body.push_str(&format!(
                "<p>This version records a deletion. Restoring removes the file, which currently holds {}.</p>",
                human_bytes(*size)
            ));
            if let Some(cur) = bytes {
                body.push_str(&diff_section("What would change", cur, &[]));
            }
        }
        (DiskState::File { bytes, size, .. }, Some(_)) => match (bytes, &preview.target_bytes) {
            (Some(cur), Some(tgt)) => {
                body.push_str("<h2>What would change</h2>");
                body.push_str(&events_between_html(&v.path, cur, tgt));
                let rendered = diff_section("Diff", cur, tgt);
                body.push_str(&rendered);
            }
            _ => {
                body.push_str(&format!(
                        "<h2>What would change</h2><p class=\"muted\">The file now holds {} and the version holds {}. One side is larger than {}, so no diff is shown; the restore still writes exactly the recorded version.</p>",
                        human_bytes(*size),
                        human_bytes(v.size),
                        human_bytes(MAX_CONTENT_SHOW)
                    ));
            }
        },
        (DiskState::Absent, None) => unreachable!("covered by unchanged"),
    }
    if hardlinked && !unchanged {
        body.push_str("<p class=\"error\" role=\"alert\">The file on disk is hardlinked to another path, so writing it in place would change that other file too. Break the link first, then preview again. Nothing was written.</p>");
    } else if !unchanged {
        body.push_str(&format!(
            "<p>The state the file is in now is captured as a snapshot version first, so this restore can itself be undone.</p>\
             <form method=\"post\" action=\"{}\">{}<input type=\"hidden\" name=\"version\" value=\"{}\">\
             <input type=\"hidden\" name=\"fp\" value=\"{}\">\
             <button type=\"submit\" class=\"primary\">Restore this version</button></form>",
            esc(&with_sel(sel, "/restore")),
            server.token_field(),
            v.id,
            esc(&preview.current.fingerprint())
        ));
    }
    body.push_str(&format!(
        "<p><a href=\"{}\">Back to the version</a></p>",
        esc(&with_sel(sel, &format!("/version?id={}", v.id)))
    ));
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        store,
        &v.path,
        "files",
        notice.as_deref(),
        &body,
    ))
}

fn compare_page(req: &Request, server: &Server, sel: usize) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let path = get(&req.query, "path").unwrap_or("");
    let from_id: i64 = field(&req.query, "from")
        .and_then(|s| s.parse().ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| fail(400, "the compare page needs a from version id"))?;
    let to_id: i64 = field(&req.query, "to")
        .and_then(|s| s.parse().ok())
        .filter(|id| *id > 0)
        .ok_or_else(|| fail(400, "the compare page needs a to version id"))?;
    // Validated and bounded here, from the index sizes, before any
    // content is read or analysed.
    let from = store
        .version_by_id(from_id)
        .map_err(|e| internal_err(&e))?
        .ok_or_else(|| fail(400, format!("there is no version {from_id}")))?;
    let to = store
        .version_by_id(to_id)
        .map_err(|e| internal_err(&e))?
        .ok_or_else(|| fail(400, format!("there is no version {to_id}")))?;
    if from.path != path || to.path != path {
        return bad("those versions are not both versions of this file");
    }
    if from.id == to.id {
        return bad("pick two different versions to compare");
    }
    if from.id > to.id {
        return Err(fail(
            400,
            format!(
                "version {from_id} is newer than version {to_id}; swap them to compare in the order they happened"
            ),
        ));
    }
    let mut body = format!(
        "<h1 class=\"mono\">{}</h1><p class=\"muted\">Version #{} ({}) to version #{} ({})</p>",
        esc_name(path),
        from.id,
        esc(&fmt_ts(from.captured_at)),
        to.id,
        esc(&fmt_ts(to.captured_at))
    );
    if from.hash.is_none() {
        body.push_str(&format!(
            "<p class=\"muted\">Version #{} records a deletion: the file did not exist then.</p>",
            from.id
        ));
    }
    if to.hash.is_none() {
        body.push_str(&format!(
            "<p class=\"muted\">Version #{} records a deletion: the file did not exist then.</p>",
            to.id
        ));
    }
    if from.hash.is_some() && from.hash == to.hash {
        body.push_str(
            "<p>The two versions hold identical content, so there is nothing to diff.</p>",
        );
    } else if from.size > MAX_CONTENT_SHOW || to.size > MAX_CONTENT_SHOW {
        body.push_str(&format!(
            "<p class=\"muted\">One side is larger than {} ({} and {}), so the diff and the change summary are not shown. Both versions are stored and restorable.</p>",
            human_bytes(MAX_CONTENT_SHOW),
            human_bytes(from.size),
            human_bytes(to.size)
        ));
    } else {
        let old = match &from.hash {
            Some(h) => store.read_content(h).map_err(|e| internal_err(&e))?,
            None => Vec::new(),
        };
        let new = match &to.hash {
            Some(h) => store.read_content(h).map_err(|e| internal_err(&e))?,
            None => Vec::new(),
        };
        if !(from.hash.is_none() && to.hash.is_none()) {
            let events = events_between_html(path, &old, &new);
            if !events.is_empty() {
                body.push_str(&format!("<h2>What changed</h2>{events}"));
            }
        }
        body.push_str(&diff_section("Diff", &old, &new));
    }
    body.push_str(&format!(
        "<p><a href=\"{}\">Back to the file</a></p>",
        esc(&with_sel(sel, &format!("/file?path={}", url_encode(path))))
    ));
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        &store,
        path,
        "files",
        notice.as_deref(),
        &body,
    ))
}

fn rewind_form(req: &Request, server: &Server, sel: usize) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let wanted = get(&req.query, "moment").unwrap_or("");
    render_rewind_form(req, server, sel, &store, wanted, None, None)
}

fn render_rewind_form(
    req: &Request,
    server: &Server,
    sel: usize,
    store: &Store,
    wanted_moment: &str,
    at_value: Option<&str>,
    error: Option<&str>,
) -> Reply {
    let now = fmt_ts(crate::store::now_millis()).replace(' ', "T");
    let moments = store.moments().map_err(|e| internal_err(&e))?;
    // A moment named in the address (the Moments table link) opens
    // the form already aimed at it. An unknown name is said out
    // loud, never silently replaced with the current time.
    let known = moments.iter().any(|(name, _)| name == wanted_moment);
    let mut body = String::from(
        "<h1>Rewind the folder</h1>\
         <p>Every recorded file goes back to the newest version captured at or before the moment you pick. \
         A file with no version that far back is removed, because as far as the history knows it did not exist yet. \
         Files that were never recorded are left alone.</p>\
         <p>Before anything changes, the current state of every file is captured as a snapshot version, \
         and the next page shows exactly what would be restored and removed before you confirm.</p>",
    );
    if let Some(e) = error {
        body.push_str(&format!("<p class=\"error\" role=\"alert\">{}</p>", esc(e)));
    }
    if !wanted_moment.is_empty() && !known {
        body.push_str(&format!(
            "<p class=\"error\" role=\"alert\">No moment is named \"{}\", so nothing was preselected. Pick a moment or a time below.</p>",
            esc_name(wanted_moment)
        ));
    }
    let moment_field = if moments.is_empty() {
        "<p class=\"muted\">No moments recorded yet. Record one from the command line with <span class=\"mono\">undoscope moment &lt;name&gt;</span>, then it can be picked here by name.</p>".to_string()
    } else {
        let mut options: Vec<(String, String)> =
            vec![(String::new(), "use the time below".to_string())];
        for (name, at) in moments.iter().take(PAGE_SIZE) {
            options.push((name.clone(), format!("{name} - {}", fmt_ts(*at))));
        }
        if known && !options.iter().any(|(v, _)| v == wanted_moment) {
            if let Some((name, at)) = moments.iter().find(|(n, _)| n == wanted_moment) {
                options.push((name.clone(), format!("{name} - {}", fmt_ts(*at))));
            }
        }
        let cut = if moments.len() > PAGE_SIZE {
            format!(
                "<p class=\"muted\">The picker lists the first {PAGE_SIZE} of {} moments.</p>",
                moments.len()
            )
        } else {
            String::new()
        };
        format!(
            "<span class=\"field-label\" id=\"moment-label\">Or a saved moment</span>{}{cut}",
            dropdown(
                "moment",
                "moment",
                "moment-label",
                &options,
                if known { wanted_moment } else { "" }
            )
        )
    };
    let at_picker = datetime_picker(at_value.unwrap_or(&now), "at-label");
    body.push_str(&format!(
        "<form method=\"post\" action=\"{}\">{}{moment_field}\
         <span class=\"field-label\" id=\"at-label\">Rewind to (UTC)</span>\
         {at_picker}\
         <p><button type=\"submit\" class=\"primary\">Preview rewind</button></p></form>",
        esc(&with_sel(sel, "/rewind")),
        server.token_field()
    ));
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        store,
        "Rewind",
        "rewind",
        notice.as_deref(),
        &body,
    ))
}

struct RewindPlan {
    restored: Vec<String>,
    removed: Vec<String>,
    unchanged: usize,
    oldest: Option<i64>,
    blocked: Vec<String>,
}

// What a rewind to `at` would do, worked out without writing: the
// same decision the capture layer makes, per recorded file, with
// the disk state hashed by streaming so large files stay bounded.
fn rewind_plan(store: &Store, at: i64) -> Result<RewindPlan, Fail> {
    let root = store.root().map_err(|e| internal_err(&e))?;
    let paths = store.all_paths().map_err(|e| internal_err(&e))?;
    let mut plan = RewindPlan {
        restored: Vec::new(),
        removed: Vec::new(),
        unchanged: 0,
        oldest: None,
        blocked: Vec::new(),
    };
    for path in &paths {
        let versions = store.versions_for(path).map_err(|e| internal_err(&e))?;
        if let Some(first) = versions.iter().map(|v| v.captured_at).min() {
            plan.oldest = Some(plan.oldest.map_or(first, |o: i64| o.min(first)));
        }
        let abs = match safe_target(&root, path) {
            Ok(abs) => abs,
            Err(_) => {
                plan.blocked.push(path.clone());
                continue;
            }
        };
        let disk = disk_state(&abs);
        let hardlinked = matches!(
            disk,
            DiskState::File {
                hardlinked: true,
                ..
            }
        );
        let disk_hash = match &disk {
            DiskState::File { hash, .. } => Some(hash.as_str()),
            _ => None,
        };
        let target = store.version_at(path, at).map_err(|e| internal_err(&e))?;
        match target {
            Some(t) => {
                if disk_hash == t.hash.as_deref() && !matches!(disk, DiskState::Link) {
                    plan.unchanged += 1;
                } else if t.hash.is_none() {
                    if matches!(disk, DiskState::Absent) {
                        plan.unchanged += 1;
                    } else {
                        plan.removed.push(path.clone());
                    }
                } else if hardlinked {
                    plan.blocked.push(path.clone());
                } else {
                    plan.restored.push(path.clone());
                }
            }
            None => {
                let latest = store.latest_version(path).map_err(|e| internal_err(&e))?;
                let recorded = latest.map(|l| l.hash.is_some()).unwrap_or(false);
                if recorded && !matches!(disk, DiskState::Absent) {
                    plan.removed.push(path.clone());
                } else {
                    plan.unchanged += 1;
                }
            }
        }
    }
    Ok(plan)
}

fn plan_list(heading: &str, paths: &[String]) -> String {
    if paths.is_empty() {
        return String::new();
    }
    let mut out = format!("<h2>{heading} ({})</h2><ul class=\"events\">", paths.len());
    for path in paths.iter().take(PAGE_SIZE) {
        out.push_str(&format!("<li class=\"mono\">{}</li>", esc_name(path)));
    }
    out.push_str("</ul>");
    if paths.len() > PAGE_SIZE {
        out.push_str(&format!(
            "<p class=\"muted\">And {} more, not listed.</p>",
            paths.len() - PAGE_SIZE
        ));
    }
    out
}

fn resolve_rewind_target(req: &Request, store: &Store) -> Result<(i64, String), String> {
    let moment = field(&req.form, "moment").unwrap_or("");
    if !moment.is_empty() {
        match store.moment_at(moment) {
            Ok(Some(at)) => Ok((at, moment.to_string())),
            Ok(None) => Err(format!("no moment is named '{moment}'")),
            Err(e) => {
                eprintln!("undoscope: web request failed: {e}");
                Err("the moment could not be read from the store".to_string())
            }
        }
    } else {
        let at_raw = field(&req.form, "at").unwrap_or("");
        match parse_moment(at_raw) {
            Some(at) => Ok((at, String::new())),
            None => Err(
                "the rewind time could not be read. Use the picker, or type it as YYYY-MM-DDTHH:MM:SS in UTC."
                    .to_string(),
            ),
        }
    }
}

// The first rewind post only previews. The confirm post is the one
// that writes, and it carries the previewed moment in millis.
fn rewind_preview(req: &Request, server: &Server, sel: usize) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let (at, moment) = match resolve_rewind_target(req, &store) {
        Ok(v) => v,
        Err(msg) => {
            let wanted = field(&req.form, "moment").unwrap_or("").to_string();
            let at_raw = field(&req.form, "at").unwrap_or("").to_string();
            let at_value = if parse_moment(&at_raw).is_some() && at_raw.contains('T') {
                Some(at_raw.as_str())
            } else {
                None
            };
            return render_rewind_form(req, server, sel, &store, &wanted, at_value, Some(&msg));
        }
    };
    let plan = rewind_plan(&store, at)?;
    let now = crate::store::now_millis();
    let mut body = format!(
        "<h1>Rewind preview</h1><p>Rewinding to <strong>{}</strong> UTC{} would restore {}, remove {}, and leave {} already there.</p>",
        esc(&fmt_ts(at)),
        if moment.is_empty() {
            String::new()
        } else {
            format!(" (moment \"{}\")", esc_name(&moment))
        },
        plural(plan.restored.len(), "file", "files"),
        plural(plan.removed.len(), "file", "files"),
        plan.unchanged
    );
    if at > now {
        body.push_str("<p class=\"error\" role=\"alert\">That moment is in the future. Rewinding there restores the newest recorded state of every file and snapshots the current one first; it cannot bring back anything from the future.</p>");
    }
    if let Some(oldest) = plan.oldest {
        if at < oldest {
            body.push_str(&format!(
                "<p class=\"error\" role=\"alert\">That moment is before the oldest recorded version ({}). Every recorded file that exists now would be removed, because none of them existed in the history yet.</p>",
                esc(&fmt_ts(oldest))
            ));
        }
    }
    if !plan.blocked.is_empty() {
        body.push_str(&plan_list("Blocked files", &plan.blocked));
        body.push_str("<p class=\"error\" role=\"alert\">The rewind will not run: a blocked file either has a recorded path that escapes the watched folder, or is hardlinked to another path and rewriting it in place would change that other file too. Nothing was written.</p>");
    }
    body.push_str(&plan_list("Files that would be restored", &plan.restored));
    body.push_str(&plan_list("Files that would be removed", &plan.removed));
    if plan.blocked.is_empty() {
        if plan.restored.is_empty() && plan.removed.is_empty() {
            body.push_str("<p>Nothing would change, so there is nothing to confirm.</p>");
        } else {
            body.push_str(&format!(
                "<p>The current state of every file is captured as a snapshot version first, so this rewind can itself be undone from the result page.</p>\
                 <form method=\"post\" action=\"{}\">{}<input type=\"hidden\" name=\"at\" value=\"{at}\">\
                 <input type=\"hidden\" name=\"moment\" value=\"{}\">\
                 <button type=\"submit\" class=\"primary\">Rewind now</button></form>",
                esc(&with_sel(sel, "/rewind-confirm")),
                server.token_field(),
                esc(&moment)
            ));
        }
    }
    body.push_str(&format!(
        "<p><a href=\"{}\">Back to the rewind form</a></p>",
        esc(&with_sel(sel, "/rewind"))
    ));
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        &store,
        "Rewind preview",
        "rewind",
        notice.as_deref(),
        &body,
    ))
}

fn do_rewind(req: &Request, server: &Server, sel: usize) -> Reply {
    let mut store = open_rw(&server.spots[sel])?;
    let at: i64 = get(&req.form, "at")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| fail(400, "the rewind confirmation needs the previewed moment"))?;
    // If the preview was aimed by moment name, the name must still
    // mean the previewed time; a moment moved since the preview
    // sends the user back to a fresh preview.
    let moment = get(&req.form, "moment").unwrap_or("");
    if !moment.is_empty() {
        let current = store.moment_at(moment).map_err(|e| internal_err(&e))?;
        if current != Some(at) {
            return Err(fail(
                409,
                "that moment changed since the preview, so nothing was rewound. Preview again to see the new target.",
            ));
        }
    }
    let plan = rewind_plan(&store, at)?;
    if !plan.blocked.is_empty() {
        return Err(fail(
            400,
            "a blocked file stopped the rewind: a recorded path escapes the watched folder, or a file is hardlinked to another path",
        ));
    }
    let root = store.root().map_err(|e| internal_err(&e))?;
    let report = capture::rewind_folder(&mut store, &root, at).map_err(|e| internal_err(&e))?;
    let code = server.put_result(RewindResult {
        sel,
        at,
        restored: report.restored,
        removed: report.removed,
        unchanged: report.unchanged,
        undo_at: report.started_at - 1,
    });
    redirect303(with_sel(sel, &format!("/rewound?r={code}")))
}

fn rewound_page(req: &Request, server: &Server, sel: usize) -> Reply {
    let store = open_ro(&server.spots[sel])?;
    let code = get(&req.query, "r").unwrap_or("");
    let result = server
        .get_result(code)
        .filter(|r| r.sel == sel)
        .ok_or_else(|| {
            fail(
                404,
                "that rewind result is no longer held by this server run",
            )
        })?;
    let body = format!(
        "<h1>Rewound to {}</h1><p>{} restored, {} removed, {} already there.</p>\
         <p>The state before this rewind was captured as snapshot versions. \
         Rewinding to just before this rewind began ({}) undoes it; that goes through the same preview first.</p>\
         <form method=\"post\" action=\"{}\">{}<input type=\"hidden\" name=\"at\" value=\"{}\">\
         <button type=\"submit\">Preview undoing this rewind</button></form>\
         <p><a href=\"{}\">See the timeline</a></p>",
        esc(&fmt_ts(result.at)),
        plural(result.restored, "file", "files"),
        result.removed,
        result.unchanged,
        esc(&fmt_ts(result.undo_at)),
        esc(&with_sel(sel, "/rewind")),
        server.token_field(),
        result.undo_at,
        esc(&with_sel(sel, "/timeline"))
    );
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        &store,
        "Rewound",
        "rewind",
        notice.as_deref(),
        &body,
    ))
}

fn parse_prune(req: &Request) -> Result<(Option<i64>, Option<i64>), String> {
    let parse_field = |name: &str| -> Result<Option<i64>, String> {
        match get(&req.form, name)
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            None => Ok(None),
            Some(s) => s
                .parse::<i64>()
                .map(Some)
                .map_err(|_| "retention rules need whole numbers: days, or MB".to_string()),
        }
    };
    let days = parse_field("days")?;
    let max_mb = parse_field("maxmb")?;
    if days.is_none() && max_mb.is_none() {
        return Err(
            "set at least one retention rule: an age in days, or a size cap in MB".to_string(),
        );
    }
    if days.is_some_and(|d| d < 0) || max_mb.is_some_and(|m| m < 0) {
        return Err("retention rules cannot be negative".to_string());
    }
    if days == Some(0) || max_mb == Some(0) {
        return Err(
            "zero is not accepted: an age of 0 days or a cap of 0 MB would prune everything the rules allow. Leave the field empty to switch that rule off."
                .to_string(),
        );
    }
    Ok((days, max_mb))
}

fn prune_form_values(req: &Request, error: String) -> PruneForm {
    PruneForm {
        days: get(&req.form, "days").unwrap_or("").to_string(),
        maxmb: get(&req.form, "maxmb").unwrap_or("").to_string(),
        error: Some(error),
    }
}

// The first prune post only previews. Age-rule counts are exact
// from the index. The size rule frees chunks, and which chunks a
// version solely owns is store-internal, so the preview gives the
// honest range for that rule instead of inventing a number.
fn prune_preview(req: &Request, server: &Server, sel: usize) -> Reply {
    let (days, max_mb) = match parse_prune(req) {
        Ok(v) => v,
        Err(msg) => return render_home(req, server, sel, prune_form_values(req, msg)),
    };
    let store = open_ro(&server.spots[sel])?;
    let stats = store.stats().map_err(|e| internal_err(&e))?;
    let pinned = store.pinned_paths().map_err(|e| internal_err(&e))?;
    let now = crate::store::now_millis();
    let cutoff = days.map(|d| crate::store::age_cutoff(d, now));
    let cap = max_mb.map(crate::store::mb_cap);
    let mut age_doomed = 0i64;
    let mut kept_pinned = 0i64;
    // Non-latest, unpinned versions the size rule could take, oldest
    // first, with their recorded sizes.
    let mut size_candidates: Vec<(i64, i64)> = Vec::new();
    for path in store.all_paths().map_err(|e| internal_err(&e))? {
        let versions = store.versions_for(&path).map_err(|e| internal_err(&e))?;
        let latest_id = versions.iter().map(|v| v.id).max();
        for v in &versions {
            if Some(v.id) == latest_id {
                continue;
            }
            let age_hit = cutoff.is_some_and(|c| v.captured_at < c);
            if pinned.contains(&path) {
                if age_hit {
                    kept_pinned += 1;
                }
                continue;
            }
            if age_hit {
                age_doomed += 1;
            } else if cap.is_some() {
                size_candidates.push((v.captured_at, v.size.max(0)));
            }
        }
    }
    size_candidates.sort();
    let mut body = String::from("<h1>Prune preview</h1>");
    if let Some(d) = days {
        body.push_str(&format!(
            "<p>Age rule: <strong>{age_doomed} versions</strong> older than {d} days would be removed, with the chunks only they use.</p>"
        ));
    }
    let mut size_min = 0i64;
    let mut size_max = 0i64;
    if let (Some(mb), Some(cap_bytes)) = (max_mb, cap) {
        if stats.stored_bytes <= cap_bytes {
            body.push_str(&format!(
                "<p>Size rule: the store holds {}, already under the {mb} MB cap, so this rule removes nothing.</p>",
                human_bytes(stats.stored_bytes)
            ));
        } else {
            // Fewest: assume every removed version frees its full
            // recorded size. Most: every candidate goes and the
            // store may still be over the cap, because the latest
            // version of each file is always kept.
            let mut freed = 0i64;
            for (_, size) in &size_candidates {
                if stats.stored_bytes - freed <= cap_bytes {
                    break;
                }
                freed += size;
                size_min += 1;
            }
            size_max = size_candidates.len() as i64;
            body.push_str(&format!(
                "<p>Size rule: the store holds {} and the cap is {mb} MB. Between <strong>{size_min} and {size_max} versions</strong> would be removed, oldest first, until the store fits or only protected versions remain. The exact count and bytes freed depend on chunk sharing and are reported after the prune.</p>",
                human_bytes(stats.stored_bytes)
            ));
        }
    }
    if kept_pinned > 0 {
        body.push_str(&format!(
            "<p>{kept_pinned} versions the age rule would have removed are kept because their files are pinned.</p>"
        ));
    }
    body.push_str("<p class=\"muted\">The latest version of every file is always kept. Counts can move if the watcher records more before you confirm. Pruning cannot be undone.</p>");
    let nothing = age_doomed == 0 && size_max == 0;
    if nothing {
        body.push_str("<p>Nothing would be removed, so there is nothing to confirm.</p>");
    } else {
        body.push_str(&format!(
            "<form method=\"post\" action=\"{}\">{}<input type=\"hidden\" name=\"days\" value=\"{}\">\
             <input type=\"hidden\" name=\"maxmb\" value=\"{}\">\
             <button type=\"submit\" class=\"danger\">Prune now</button></form>",
            esc(&with_sel(sel, "/prune-confirm")),
            server.token_field(),
            esc(&days.map(|d| d.to_string()).unwrap_or_default()),
            esc(&max_mb.map(|m| m.to_string()).unwrap_or_default())
        ));
    }
    body.push_str(&format!(
        "<p><a href=\"{}\">Back to retention</a></p>",
        esc(&with_sel(sel, "/#retention"))
    ));
    let notice = server.take_notice(req);
    html(page(
        server,
        sel,
        &store,
        "Prune preview",
        "retention",
        notice.as_deref(),
        &body,
    ))
}

fn do_prune(req: &Request, server: &Server, sel: usize) -> Reply {
    let (days, max_mb) = match parse_prune(req) {
        Ok(v) => v,
        Err(msg) => return Err(fail(400, msg)),
    };
    let mut store = open_rw(&server.spots[sel])?;
    let older_than = days.map(|d| crate::store::age_cutoff(d, crate::store::now_millis()));
    let cap = max_mb.map(crate::store::mb_cap);
    let report = store.prune(older_than, cap).map_err(|e| internal_err(&e))?;
    let kept = if report.kept_pinned > 0 {
        format!(
            " Kept {} versions because their files are pinned.",
            report.kept_pinned
        )
    } else {
        String::new()
    };
    let code = server.put_notice(format!(
        "Pruned {} versions and {} chunks, freeing {}.{}",
        report.versions_removed,
        report.chunks_removed,
        human_bytes(report.bytes_freed),
        kept
    ));
    redirect303(with_sel(sel, &format!("/?msg={code}")))
}

fn do_restore(req: &Request, server: &Server, sel: usize) -> Reply {
    let mut store = open_rw(&server.spots[sel])?;
    let id: i64 = get(&req.form, "version")
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| fail(400, "restore needs a version id"))?;
    // The previewed current state must still be the current state.
    // If the file moved since the preview, show a fresh preview
    // instead of writing against a diff the user never saw.
    let preview = preview_data(&store, id)?;
    let fp = get(&req.form, "fp").unwrap_or("");
    if fp != preview.current.fingerprint() {
        return render_restore_preview(
            req,
            server,
            sel,
            &store,
            id,
            Some("The file changed since the preview, so nothing was restored. This is a fresh preview of what would change now."),
        );
    }
    if matches!(
        preview.current,
        DiskState::File {
            hardlinked: true,
            ..
        }
    ) {
        return render_restore_preview(
            req,
            server,
            sel,
            &store,
            id,
            Some("The file on disk is hardlinked to another path, so nothing was restored."),
        );
    }
    let path = capture::restore_version(&mut store, id).map_err(|e| internal_err(&e))?;
    let code = server.put_notice(format!(
        "Restored {path} to version {id}. The state before the restore was captured as a snapshot."
    ));
    redirect303(with_sel(
        sel,
        &format!("/file?path={}&msg={code}", url_encode(&path)),
    ))
}

fn do_pin(req: &Request, server: &Server, sel: usize, pinned: bool) -> Reply {
    let mut store = open_rw(&server.spots[sel])?;
    // The path is a form value and stays data: it is only ever an
    // index key here, never a filesystem path.
    let path = get(&req.form, "path").unwrap_or("");
    if path.is_empty()
        || store
            .versions_for(path)
            .map_err(|e| internal_err(&e))?
            .is_empty()
    {
        return Err(fail(404, "no recorded file at that path"));
    }
    store
        .set_pinned(path, pinned)
        .map_err(|e| internal_err(&e))?;
    let code = server.put_notice(
        if pinned {
            "Pinned. Prune will keep this file's whole history."
        } else {
            "Unpinned. Prune may remove this file's old versions again."
        }
        .to_string(),
    );
    redirect303(with_sel(
        sel,
        &format!("/file?path={}&msg={code}", url_encode(path)),
    ))
}

fn do_pause(req: &Request, server: &Server, sel: usize) -> Reply {
    let mut store = open_rw(&server.spots[sel])?;
    let to = match get(&req.form, "to") {
        Some("1") => true,
        Some("0") => false,
        _ => return bad("the pause form needs a to value of 0 or 1"),
    };
    store.set_paused(to).map_err(|e| internal_err(&e))?;
    let code = server.put_notice(
        if to {
            "Capture paused."
        } else {
            "Capture resumed."
        }
        .to_string(),
    );
    redirect303(with_sel(sel, &format!("/?msg={code}")))
}

// Reads the moment a rewind form sends: either raw unix millis, or the
// YYYY-MM-DDTHH:MM shape with optional seconds, as UTC.
pub fn parse_moment(s: &str) -> Option<i64> {
    let s = s.trim();
    if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse().ok();
    }
    let (date, time) = s.split_once(['T', ' '])?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: i64 = d.next()?.parse().ok()?;
    let day: i64 = d.next()?.parse().ok()?;
    if d.next().is_some() {
        return None;
    }
    let mut t = time.split(':');
    let hour: i64 = t.next()?.parse().ok()?;
    let min: i64 = t.next()?.parse().ok()?;
    let sec: i64 = t.next().and_then(|v| v.parse().ok()).unwrap_or(0);
    if t.next().is_some() {
        return None;
    }
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&min)
        || !(0..60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let millis = (days * 86_400 + (hour * 3600 + min * 60 + sec) as i128) * 1000;
    i64::try_from(millis).ok()
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
            if leap {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i128 {
    let y = if m <= 2 { y - 1 } else { y } as i128;
    let m = m as i128;
    let d = d as i128;
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn moment_parsing_round_trips() {
        assert_eq!(parse_moment("1795996800000"), Some(1_795_996_800_000));
        assert_eq!(parse_moment("2026-11-30T00:00"), Some(1_795_996_800_000));
        assert_eq!(parse_moment("2026-11-30T00:00:05"), Some(1_795_996_805_000));
        assert_eq!(parse_moment("not a date"), None);
    }

    #[test]
    fn moment_parsing_rejects_impossible_dates_and_times() {
        assert_eq!(parse_moment("2026-13-40T25:99"), None);
        assert_eq!(parse_moment("2026-00-00T00:00"), None);
        assert_eq!(parse_moment("2026-02-30T00:00"), None);
        assert_eq!(parse_moment("2026-11-30T24:00"), None);
        assert_eq!(parse_moment("2026-11-30T00:60"), None);
        assert!(parse_moment("2028-02-29T00:00").is_some());
        assert_eq!(parse_moment("2026-02-29T00:00"), None);
        assert_eq!(parse_moment("2100-02-29T00:00"), None);
    }

    #[test]
    fn moment_parsing_rejects_moments_outside_the_i64_range() {
        assert_eq!(parse_moment("999999999-01-01T00:00"), None);
        assert_eq!(parse_moment("9223372036854775807-01-01T00:00"), None);
        assert!(parse_moment("9999-12-31T23:59").is_some());
    }

    #[test]
    fn pickers_are_custom_and_submit_through_hidden_fields() {
        let options = vec![
            (String::new(), "all kinds".to_string()),
            ("modified".to_string(), "modified".to_string()),
        ];
        let html = dropdown("kind", "kind", "kind-label", &options, "modified");
        assert!(!html.contains(concat!("<", "select")));
        assert!(html.contains("<input type=\"hidden\" name=\"kind\" value=\"modified\">"));
        assert!(html.contains("aria-selected=\"true\">modified</li>"));
        assert!(html.contains("<span class=\"picker-label\">modified</span>"));
        // The label is programmatically tied to button and listbox,
        // and a no-JS text fallback rides along.
        assert!(html.contains("aria-labelledby=\"kind-label kind\""));
        assert!(html.contains("role=\"listbox\" aria-labelledby=\"kind-label\""));
        assert!(html.contains("name=\"kind__text\""));
        let html = dropdown("kind", "kind", "kind-label", &options, "nope");
        assert!(html.contains("name=\"kind\" value=\"\""));
        assert!(html.contains("<span class=\"picker-label\">all kinds</span>"));

        let html = datetime_picker("2026-11-30T10:20:30", "at-label");
        assert!(!html.contains(concat!("datetime", "-local")));
        assert!(html.contains("<input type=\"hidden\" name=\"at\" value=\"2026-11-30T10:20:30\">"));
        assert!(html.contains("<span class=\"picker-label\">2026-11-30 10:20:30</span>"));
        assert!(html.contains("value=\"10\" aria-label=\"Hour in UTC\""));
        assert!(html.contains("aria-labelledby=\"at-label at\""));
        assert!(html.contains("name=\"at__text\""));
        assert!(html.contains("aria-live=\"polite\""));
    }

    #[test]
    fn decoding_and_escaping() {
        assert_eq!(url_decode("a%20b+c%2Fd"), "a b c/d");
        assert_eq!(
            esc("<a & \"b\" 'c'>"),
            "&lt;a &amp; &quot;b&quot; &#39;c&#39;&gt;"
        );
        // Bidi overrides and controls cannot spoof a displayed name;
        // content keeps its newlines and tabs.
        assert_eq!(esc_name("a\u{202e}b\nc"), "a\u{fffd}b\u{fffd}c");
        assert_eq!(esc("a\nb\tc"), "a\nb\tc");
        assert_eq!(esc("a\u{202e}b"), "a\u{fffd}b");
    }

    #[test]
    fn loopback_authority_is_exact_about_names_and_ports() {
        assert_eq!(
            loopback_authority("127.0.0.1:7878", 7878).as_deref(),
            Some("127.0.0.1:7878")
        );
        assert_eq!(
            loopback_authority("LOCALHOST.:7878", 7878).as_deref(),
            Some("localhost:7878")
        );
        assert_eq!(
            loopback_authority("localhost", 7878).as_deref(),
            Some("localhost:7878")
        );
        assert_eq!(loopback_authority("[::1]:7878", 7878), None);
        assert_eq!(loopback_authority("127.0.0.1.evil.example", 7878), None);
        assert_eq!(loopback_authority("user@127.0.0.1:7878", 7878), None);
        assert_eq!(loopback_authority("127.0.0.1:99999", 7878), None);
        assert_eq!(loopback_authority("127.0.0.1:", 7878), None);
    }

    #[test]
    fn origin_must_be_this_uis_own() {
        let host = "127.0.0.1:7878";
        assert!(own_origin("http://127.0.0.1:7878", host, 7878));
        assert!(own_origin("http://127.0.0.1:7878/rewind", host, 7878));
        // Another local app, the other loopback name, another scheme
        // and the sandboxed-frame null origin are all foreign.
        assert!(!own_origin("http://127.0.0.1:3000", host, 7878));
        assert!(!own_origin("http://localhost:7878", host, 7878));
        assert!(!own_origin("https://127.0.0.1:7878", host, 7878));
        assert!(!own_origin("ftp://127.0.0.1:7878", host, 7878));
        assert!(!own_origin("null", host, 7878));
    }

    #[test]
    fn unknown_kind_stays_visible_in_the_picker() {
        let options = kind_options(
            &[(String::new(), "all kinds".to_string())],
            &["modified".to_string()],
            "nope",
        );
        assert!(options
            .iter()
            .any(|(v, l)| v == "nope" && l.contains("not in this store")));
    }

    #[test]
    fn token_compare_is_exact() {
        assert!(ct_eq("abc", "abc"));
        assert!(!ct_eq("abc", "abd"));
        assert!(!ct_eq("abc", "abcd"));
    }
}
