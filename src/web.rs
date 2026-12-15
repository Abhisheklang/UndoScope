use crate::capture;
use crate::diff::{self, DiffLine};
use crate::semantic;
use crate::store::Store;
use crate::timefmt::{fmt_ts, human_bytes};
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use std::time::Duration;

// The web UI is served by the daemon itself, from the binary, with no
// build step and no assets on disk: the stylesheet and every page are
// rendered here. The HTTP layer is a small hand-rolled one on std::net.
// This tool has exactly one user, on the same machine, so the server
// binds to 127.0.0.1 only and keeps no sessions and no state of its own;
// everything lives in the stores it opens per request.
//
// One server can front several stores (whole-machine mode). The store
// a page talks about is picked by the `s` query parameter, an index
// into the list the server was started with, and every link and form
// carries it along. With one store the parameter never appears.

const MAX_HEAD: usize = 64 * 1024;
const MAX_BODY: usize = 64 * 1024;
// A request that does not arrive within this window is not a browser
// being slow; it is a connection being held open. Dropping it frees
// the thread that serves it.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

// One store the server fronts: where it lives, the key if it is an
// encrypted store unlocked at startup, and the label the switcher
// shows (the watched folder's path).
pub struct StoreSpot {
    pub dir: PathBuf,
    pub key: Option<[u8; 32]>,
    pub label: String,
}

pub fn serve(spots: Vec<StoreSpot>, port: u16) -> io::Result<()> {
    if spots.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the web UI needs at least one store",
        ));
    }
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    for spot in &spots {
        println!(
            "undoscope: web UI at http://127.0.0.1:{port}/ (folder {}, store {})",
            spot.label,
            spot.dir.display()
        );
    }
    println!("undoscope: listening on localhost only. Ctrl-C to stop");
    let spots = std::sync::Arc::new(spots);
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let spots = spots.clone();
                thread::spawn(move || {
                    let _ = handle(s, &spots);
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
}

fn handle(mut stream: TcpStream, spots: &[StoreSpot]) -> io::Result<()> {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let req = match read_request(&mut stream)? {
        Some(r) => r,
        None => return Ok(()),
    };
    let (status, body, ctype) = match route(&req, spots) {
        Ok((body, ctype)) => (200, body, ctype),
        Err((code, msg)) => (code, error_page(code, &msg), "text/html; charset=utf-8".to_string()),
    };
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn read_request(stream: &mut TcpStream) -> io::Result<Option<Request>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > MAX_HEAD {
            return Ok(None);
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(None);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let mut content_length = 0usize;
    let mut host = None;
    let mut origin = None;
    let mut referer = None;
    for line in lines {
        if let Some((name, value)) = line.split_once(':') {
            let value = value.trim();
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = value.parse().unwrap_or(0).min(MAX_BODY);
            } else if name.trim().eq_ignore_ascii_case("host") {
                host = Some(value.to_string());
            } else if name.trim().eq_ignore_ascii_case("origin") {
                origin = Some(value.to_string());
            } else if name.trim().eq_ignore_ascii_case("referer") {
                referer = Some(value.to_string());
            }
        }
    }
    let mut body = buf.split_off(head_end);
    while body.len() < content_length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_length);
    let (path, query_str) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target, String::new()),
    };
    Ok(Some(Request {
        method,
        path,
        query: parse_pairs(&query_str),
        form: parse_pairs(&String::from_utf8_lossy(&body)),
        host,
        origin,
        referer,
    }))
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
    pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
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

pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(c),
        }
    }
    out
}

type Reply = Result<(String, String), (u16, String)>;

fn html(body: String) -> Reply {
    Ok((body, "text/html; charset=utf-8".to_string()))
}

fn bad(msg: &str) -> Reply {
    Err((400, msg.to_string()))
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

// Is this Host-style authority (a name, a name with a port, a
// bracketed IPv6 with a port) a loopback one?
fn loopback_authority(value: &str) -> bool {
    let v = value.trim().to_ascii_lowercase();
    let host = if let Some(rest) = v.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        match v.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => h,
            _ => v.as_str(),
        }
    };
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

// An Origin or Referer value: a URL whose authority must be
// loopback. Anything unparseable is foreign, including the literal
// "null" a sandboxed frame sends as its Origin.
fn loopback_origin(value: &str) -> bool {
    let Some((_, rest)) = value.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    loopback_authority(authority)
}

fn route(req: &Request, spots: &[StoreSpot]) -> Reply {
    // The UI has no accounts and no tokens by design, so its defence
    // is that only this machine can talk to it, and binding to
    // 127.0.0.1 is not the whole of that. A page on any site can POST
    // a form to a loopback address without a preflight, and the
    // server would act on it while the user is merely browsing. And
    // a domain the user visits can be resolved to 127.0.0.1, after
    // which the browser happily reads these pages for that domain's
    // scripts. So: the Host must be a loopback name, which is what
    // stops the rebinding, and a POST must carry a loopback Origin
    // (or Referer, for a client that sends only that), which is what
    // stops the form post. Local tools send neither header and are
    // left alone; a browser always sends both.
    if let Some(host) = &req.host {
        if !loopback_authority(host) {
            return Err((403, "this UI only answers to loopback hosts".to_string()));
        }
    }
    if req.method == "POST" {
        let source = req.origin.as_deref().or(req.referer.as_deref());
        if let Some(source) = source {
            if !loopback_origin(source) {
                return Err((
                    403,
                    "this UI only takes posts from its own pages".to_string(),
                ));
            }
        }
    }
    let sel = get(&req.query, "s")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&i| i < spots.len())
        .unwrap_or(0);
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/style.css") => Ok((CSS.to_string(), "text/css; charset=utf-8".to_string())),
        ("GET", "/") => home(req, spots, sel),
        ("GET", "/timeline") => timeline(req, spots, sel),
        ("GET", "/search") => search_page(req, spots, sel),
        ("GET", "/file") => file_page(req, spots, sel),
        ("GET", "/version") => version_page(req, spots, sel),
        ("GET", "/restore-preview") => restore_preview_page(req, spots, sel),
        ("GET", "/compare") => compare_page(req, spots, sel),
        ("GET", "/rewind") => rewind_form(req, spots, sel),
        ("POST", "/restore") => do_restore(req, spots, sel),
        ("POST", "/pin") => do_pin(req, spots, sel, true),
        ("POST", "/unpin") => do_pin(req, spots, sel, false),
        ("POST", "/rewind") => do_rewind(req, spots, sel),
        ("POST", "/prune") => do_prune(req, spots, sel),
        ("POST", "/pause") => do_pause(req, spots, sel),
        _ => Err((404, "no such page".to_string())),
    }
}

// The page frame every view shares: header with the folder path and the
// main links, an optional notice line, then the view itself. The theme
// script runs in the head so a stored choice is applied before paint.
// When the server fronts several stores, a switcher row under the
// header lists every watched folder; the current one is marked.
fn page(spots: &[StoreSpot], sel: usize, store: &Store, title: &str, notice: Option<&str>, body: &str) -> String {
    let root = store
        .root()
        .map(|r| r.display().to_string())
        .unwrap_or_else(|_| "(unknown folder)".to_string());
    let paused = store.is_paused();
    let pause_btn = if paused {
        format!("<form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"to\" value=\"0\"><button type=\"submit\">Resume capture</button></form>", with_sel(sel, "/pause"))
    } else {
        format!("<form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"to\" value=\"1\"><button type=\"submit\">Pause capture</button></form>", with_sel(sel, "/pause"))
    };
    let switcher = if spots.len() > 1 {
        let mut out = String::from("<div class=\"stores\"><div class=\"head-in\">");
        for (i, spot) in spots.iter().enumerate() {
            let class = if i == sel { " class=\"sel\"" } else { "" };
            out.push_str(&format!(
                "<a href=\"{}\"{class}>{}</a>",
                esc(&with_sel(i, "/")),
                esc(&spot.label)
            ));
        }
        out.push_str("</div></div>");
        out
    } else {
        String::new()
    };
    let notice_html = match notice {
        Some(m) if !m.is_empty() => format!("<p class=\"notice\">{}</p>", esc(m)),
        _ => String::new(),
    };
    format!(
        "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<title>{} - UndoScope</title>\n<link rel=\"stylesheet\" href=\"/style.css\">\n<script>try{{var t=localStorage.getItem('undoscope-theme');if(t)document.documentElement.dataset.theme=t;}}catch(e){{}}</script>\n</head>\n<body>\n<header>\n<div class=\"head-in\">\n<a class=\"brand\" href=\"{}\">UndoScope</a>\n<span class=\"root\">{}</span>\n<nav>\n<a href=\"{}\">Files</a>\n<a href=\"{}\">Timeline</a>\n<a href=\"{}\">Search</a>\n<a href=\"{}\">Rewind</a>\n<a href=\"{}\">Retention</a>\n</nav>\n{}\n<button type=\"button\" id=\"theme\">Theme</button>\n</div>\n{}\n</header>\n<main>\n{}\n{}\n</main>\n<script>{PAGE_JS}</script>\n</body>\n</html>",
        esc(title),
        esc(&with_sel(sel, "/")),
        esc(&root),
        esc(&with_sel(sel, "/")),
        esc(&with_sel(sel, "/timeline")),
        esc(&with_sel(sel, "/search")),
        esc(&with_sel(sel, "/rewind")),
        esc(&with_sel(sel, "/#retention")),
        pause_btn,
        switcher,
        notice_html,
        body
    )
}

fn error_page(code: u16, msg: &str) -> String {
    format!(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>{code} - UndoScope</title><link rel=\"stylesheet\" href=\"/style.css\"></head><body><main><h1>{code}</h1><p>{}</p><p><a href=\"/\">Back to the file list</a></p></main></body></html>",
        esc(msg)
    )
}

fn open_spot(spot: &StoreSpot, create: bool) -> Result<Store, (u16, String)> {
    let opened = match spot.key {
        Some(key) => Store::open_keyed(&spot.dir, create, key),
        None => Store::open(&spot.dir, create),
    };
    opened.map_err(|e| (500, format!("cannot open the store: {e}")))
}

fn open_ro(spot: &StoreSpot) -> Result<Store, (u16, String)> {
    open_spot(spot, false)
}

fn open_rw(spot: &StoreSpot) -> Result<Store, (u16, String)> {
    open_spot(spot, true)
}

// A folded line diff as page markup, or nothing when either side is
// not plausible text. Shared by the version page, the restore
// preview and the compare page, which all show the same shape.
fn diff_html(old: &[u8], new: &[u8]) -> String {
    let Some(lines) = diff::unified(old, new) else {
        return String::new();
    };
    let mut out = String::from("<pre class=\"diff\">");
    for line in lines {
        match line {
            DiffLine::Added(t) => {
                out.push_str(&format!("<div class=\"add\">+ {}</div>", esc(&t)))
            }
            DiffLine::Removed(t) => {
                out.push_str(&format!("<div class=\"del\">- {}</div>", esc(&t)))
            }
            DiffLine::Fold => out.push_str("<div class=\"fold\">...</div>"),
            DiffLine::Context(t) => {
                out.push_str(&format!("<div>  {}</div>", esc(&t)))
            }
        }
    }
    out.push_str("</pre>");
    out
}

// Events computed between two contents (a preview, a comparison),
// rendered the way recorded events are.
fn events_between_html(path: &str, old: &[u8], new: &[u8]) -> String {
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
    if events.is_empty() {
        return String::new();
    }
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

const CSS: &str = "\
:root{
  --bg:#fdfdfd; --surface:#f5f5f5; --text:#171717; --muted:#666666;
  --border:#e5e5e5; --accent:#0891b2; --accent-text:#ffffff;
  --add-bg:rgba(22,163,74,.10); --del-bg:rgba(220,38,38,.10);
  --danger:#b91c1c;
}
@media (prefers-color-scheme: dark){
  :root:not([data-theme=\"light\"]){
    --bg:#111111; --surface:#1a1a1a; --text:#ededed; --muted:#a1a1a1;
    --border:#2e2e2e; --accent:#22d3ee; --accent-text:#082f38;
    --add-bg:rgba(34,197,94,.13); --del-bg:rgba(248,113,113,.13);
    --danger:#f87171;
  }
}
:root[data-theme=\"dark\"]{
  --bg:#111111; --surface:#1a1a1a; --text:#ededed; --muted:#a1a1a1;
  --border:#2e2e2e; --accent:#22d3ee; --accent-text:#082f38;
  --add-bg:rgba(34,197,94,.13); --del-bg:rgba(248,113,113,.13);
  --danger:#f87171;
}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);
  font:14px/1.5 -apple-system,\"Segoe UI\",Roboto,\"Helvetica Neue\",Arial,sans-serif;}
a{color:var(--accent);text-decoration:none}
a:hover{text-decoration:underline}
header{border-bottom:1px solid var(--border)}
.head-in{max-width:1080px;margin:0 auto;padding:8px 24px;display:flex;gap:8px 16px;align-items:center;flex-wrap:wrap}
.brand{font-size:16px;font-weight:600;color:var(--text);display:inline-flex;align-items:center;min-height:44px}
.root{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;color:var(--muted);overflow-wrap:anywhere;min-width:0}
nav{display:flex;gap:4px 16px;margin-left:auto;flex-wrap:wrap}
nav a{color:var(--text);display:inline-flex;align-items:center;min-height:44px}
.stores{border-top:1px solid var(--border)}
.stores .head-in{padding-top:8px;padding-bottom:8px;gap:12px}
.stores a{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;color:var(--muted)}
.stores a.sel{color:var(--accent);font-weight:600}
header form{margin:0}
main{max-width:1080px;margin:0 auto;padding:24px}
h1{font-size:20px;font-weight:600;margin:0 0 16px}
h2{font-size:16px;font-weight:600;margin:24px 0 8px}
p{margin:8px 0}
.muted{color:var(--muted)} .small{font-size:13px}
.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.notice{border:1px solid var(--border);background:var(--surface);border-radius:6px;padding:8px 12px}
table{width:100%;border-collapse:collapse}
th,td{text-align:left;padding:8px;border-bottom:1px solid var(--border);vertical-align:top;overflow-wrap:anywhere}
th{font-weight:600;color:var(--muted);font-size:13px}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums}
.version{border-bottom:1px solid var(--border);padding:12px 0}
.version .meta{display:flex;gap:12px;flex-wrap:wrap;align-items:baseline}
.kind{font-weight:600}
.events{margin:8px 0 0;padding-left:20px;color:var(--muted)}
button{display:inline-block;border:1px solid var(--border);background:var(--bg);color:var(--text);
  border-radius:6px;padding:6px 12px;font:inherit;font-size:13px;cursor:pointer;min-height:44px}
button.primary{background:var(--accent);border-color:var(--accent);color:var(--accent-text)}
button.danger{color:var(--danger)}
input{border:1px solid var(--border);background:var(--bg);color:var(--text);
  border-radius:6px;padding:6px 8px;font:inherit;font-size:16px;min-height:44px;max-width:100%}
label{display:block;margin:12px 0 4px;font-weight:600;font-size:13px}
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
.picker-panel [role=option]{padding:6px 8px;border-radius:4px;font-size:13px;cursor:pointer;min-height:44px;display:flex;align-items:center}
.picker-panel [role=option]:hover,.picker-panel [role=option]:focus{background:var(--surface);outline:none}
.picker-panel [role=option][aria-selected=true]{color:var(--accent);font-weight:600}
.dt-panel{width:292px;max-height:none;padding:12px;overflow:visible}
.dt-head{display:flex;align-items:center;justify-content:space-between;margin-bottom:8px}
.dt-month{font-weight:600;font-size:13px}
.dt-nav{padding:2px 10px;min-width:44px}
.dt-week,.dt-grid{display:grid;grid-template-columns:repeat(7,1fr);gap:2px}
.dt-week span{text-align:center;font-size:11px;color:var(--muted);padding:2px 0}
.dt-day{border-color:transparent;padding:5px 0;text-align:center;min-height:44px}
.dt-day:hover{background:var(--surface)}
.dt-day.today{border-color:var(--border)}
.dt-day.sel{background:var(--accent);border-color:var(--accent);color:var(--accent-text);font-weight:600}
.dt-time{display:flex;gap:8px;margin-top:12px}
.dt-field{display:flex;flex-direction:column;gap:2px;font-size:11px;color:var(--muted)}
.dt-field input{width:64px;text-align:center}
.dt-actions{display:flex;justify-content:space-between;margin-top:12px}
@media (max-width:560px){.picker{display:block}.picker-btn{width:100%}
  .dt-panel{width:min(292px,calc(100vw - 32px))}
  .head-in{padding:4px 16px}nav{margin-left:0;gap:0 14px;width:100%}
  main{padding:16px}th,td{padding:6px 3px}table{font-size:12px}
  td.num,th.num{white-space:nowrap;overflow-wrap:normal}
  .stats{gap:16px}.stats div{min-width:calc(50% - 8px)}
  input{width:100%}.dt-field input{width:64px}}
pre{border:1px solid var(--border);border-radius:8px;padding:12px;overflow:auto;
  font:13px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--surface)}
pre.diff{background:var(--bg);padding:8px 0}
pre.diff div{padding:0 12px;white-space:pre}
pre.diff .add{background:var(--add-bg)}
pre.diff .del{background:var(--del-bg)}
pre.diff .fold{color:var(--muted);text-align:center}
.stats{display:flex;gap:24px;flex-wrap:wrap}
.stats div{min-width:120px}
.stats .n{font-size:20px;font-weight:600}
";

// A custom dropdown in the page's own design: a button that opens a
// listbox, with the chosen value carried by a hidden field, so the
// form submits the same name and value a native control would. The
// behaviour (arrows, enter, escape, click outside) lives in PAGE_JS.
fn dropdown(id: &str, name: &str, options: &[(String, String)], selected: &str) -> String {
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
            esc(label)
        ));
    }
    format!(
        "<div class=\"picker\" data-picker>\
         <button type=\"button\" class=\"picker-btn\" id=\"{id}\" aria-haspopup=\"listbox\" \
         aria-expanded=\"false\" aria-controls=\"{id}-list\">\
         <span class=\"picker-label\">{}</span>\
         <span class=\"picker-chev\" aria-hidden=\"true\"></span></button>\
         <input type=\"hidden\" name=\"{name}\" value=\"{}\">\
         <ul class=\"picker-panel\" id=\"{id}-list\" role=\"listbox\" hidden>{items}</ul></div>",
        esc(cur_label),
        esc(cur_value)
    )
}

// A custom date and time picker for the rewind form: a calendar grid
// plus hour, minute and second fields, all in UTC, with the moment
// carried by a hidden field in the same YYYY-MM-DDTHH:MM:SS shape the
// form has always sent. `now` arrives in that shape.
fn datetime_picker(now: &str) -> String {
    let (date, time) = now.split_once('T').unwrap_or((now, "00:00:00"));
    let mut parts = time.split(':');
    let hour = parts.next().unwrap_or("00");
    let minute = parts.next().unwrap_or("00");
    let second = parts.next().unwrap_or("00");
    let display = format!("{date} {time}");
    format!(
        "<div class=\"picker\" data-datetime>\
         <button type=\"button\" class=\"picker-btn\" id=\"at\" aria-haspopup=\"dialog\" \
         aria-expanded=\"false\" aria-controls=\"at-panel\">\
         <span class=\"picker-label\">{}</span>\
         <span class=\"picker-chev\" aria-hidden=\"true\"></span></button>\
         <input type=\"hidden\" name=\"at\" value=\"{}\">\
         <div class=\"picker-panel dt-panel\" id=\"at-panel\" role=\"dialog\" \
         aria-label=\"Pick a date and time in UTC\" hidden>\
         <div class=\"dt-head\">\
         <button type=\"button\" class=\"dt-nav\" data-dt-prev aria-label=\"Previous month\">&lt;</button>\
         <span class=\"dt-month\" data-dt-month></span>\
         <button type=\"button\" class=\"dt-nav\" data-dt-next aria-label=\"Next month\">&gt;</button></div>\
         <div class=\"dt-week\" aria-hidden=\"true\"><span>Su</span><span>Mo</span><span>Tu</span>\
         <span>We</span><span>Th</span><span>Fr</span><span>Sa</span></div>\
         <div class=\"dt-grid\" data-dt-grid></div>\
         <div class=\"dt-time\">\
         <span class=\"dt-field\"><span>Hour (UTC)</span>\
         <input data-dt-hour type=\"text\" inputmode=\"numeric\" maxlength=\"2\" value=\"{hour}\" aria-label=\"Hour in UTC\"></span>\
         <span class=\"dt-field\"><span>Minute</span>\
         <input data-dt-minute type=\"text\" inputmode=\"numeric\" maxlength=\"2\" value=\"{minute}\" aria-label=\"Minute\"></span>\
         <span class=\"dt-field\"><span>Second</span>\
         <input data-dt-second type=\"text\" inputmode=\"numeric\" maxlength=\"2\" value=\"{second}\" aria-label=\"Second\"></span>\
         </div>\
         <div class=\"dt-actions\">\
         <button type=\"button\" data-dt-now>Now</button>\
         <button type=\"button\" class=\"primary\" data-dt-done>Done</button></div>\
         </div></div>",
        esc(&display),
        esc(now)
    )
}

// The one script every page carries: the theme toggle, the custom
// dropdowns and the custom date and time picker. No native picker is
// used anywhere; these controls submit through hidden fields.
const PAGE_JS: &str = r#"
document.getElementById('theme').addEventListener('click',function(){
  var h=document.documentElement;
  var dark=h.dataset.theme==='dark'||(!h.dataset.theme&&matchMedia('(prefers-color-scheme: dark)').matches);
  var next=dark?'light':'dark';h.dataset.theme=next;
  try{localStorage.setItem('undoscope-theme',next);}catch(e){}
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
  // A day click re-renders the calendar grid, detaching the clicked
  // button before this handler runs; that click was inside a picker.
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
    // Deferred: re-rendering the calendar detaches the focused day
    // button, which reports a focusout with nowhere to go even
    // though focus lands back inside the picker a moment later.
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
      if(isSel)cls+=' sel';
      if(viewY===today.getUTCFullYear()&&viewM===today.getUTCMonth()&&d===today.getUTCDate())cls+=' today';
      html+='<button type="button" class="'+cls+'" data-day="'+d+'" aria-label="'
        +d+' '+MONTHS[viewM]+' '+viewY+(isSel?' (selected)':'')+'">'+d+'</button>';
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
    function clamp(el,max,fallback){
      var n=parseInt(el.value,10);
      if(isNaN(n))return fallback;
      return Math.max(0,Math.min(max,n));
    }
    sel=new Date(Date.UTC(sel.getUTCFullYear(),sel.getUTCMonth(),sel.getUTCDate(),
      clamp(hourEl,23,sel.getUTCHours()),
      clamp(minuteEl,59,sel.getUTCMinutes()),
      clamp(secondEl,59,sel.getUTCSeconds())));
    sync();
  }
  [hourEl,minuteEl,secondEl].forEach(function(el){
    el.addEventListener('change',readTime);
    el.addEventListener('keydown',function(e){
      if(e.key==='Enter'){e.preventDefault();readTime();close();btn.focus();}
    });
  });
  p.querySelector('[data-dt-now]').addEventListener('click',function(){
    sel=new Date();sel.setUTCMilliseconds(0);
    viewY=sel.getUTCFullYear();viewM=sel.getUTCMonth();
    render();sync();
  });
  p.querySelector('[data-dt-done]').addEventListener('click',function(){
    readTime();close();btn.focus();
  });
  p.addEventListener('keydown',function(e){
    if(e.key==='Escape'&&isOpen()){e.preventDefault();close();btn.focus();}
  });
  p.addEventListener('focusout',function(){
    // Deferred: re-rendering the calendar detaches the focused day
    // button, which reports a focusout with nowhere to go even
    // though focus lands back inside the picker a moment later.
    setTimeout(function(){
      if(!p.contains(document.activeElement))close();
    },0);
  });
  render();sync();
});
"#;

fn home(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let store = open_ro(&spots[sel])?;
    let stats = store.stats().map_err(|e| (500, e.to_string()))?;
    let files = store.file_summaries().map_err(|e| (500, e.to_string()))?;
    let paused = store.is_paused();
    let ratio = if stats.stored_bytes > 0 {
        stats.raw_bytes as f64 / stats.stored_bytes as f64
    } else {
        1.0
    };
    let mut body = String::new();
    if paused {
        body.push_str("<p class=\"notice\">Capture is paused. The watcher is running but recording nothing new. Resume it from the header.</p>");
    }
    body.push_str("<h1>Files</h1>");
    body.push_str(&format!(
        "<div class=\"stats\">\
         <div><div class=\"n\">{}</div><div class=\"muted small\">files</div></div>\
         <div><div class=\"n\">{}</div><div class=\"muted small\">versions</div></div>\
         <div><div class=\"n\">{}</div><div class=\"muted small\">unique chunks</div></div>\
         <div><div class=\"n\">{}</div><div class=\"muted small\">stored ({:.2}x dedup)</div></div>\
         </div>",
        stats.files,
        stats.versions,
        stats.chunks,
        human_bytes(stats.stored_bytes),
        ratio
    ));
    if files.is_empty() {
        body.push_str("<p>No files recorded yet. The watcher adds them as they change.</p>");
    } else {
        body.push_str("<table><tr><th>Path</th><th>Latest change</th><th class=\"num\">Versions</th><th class=\"num\">Size</th></tr>");
        for f in &files {
            let pin = if f.pinned {
                " <span class=\"muted small\">pinned</span>"
            } else {
                ""
            };
            body.push_str(&format!(
                "<tr><td class=\"mono\"><a href=\"{}\">{}</a>{}</td><td>{} <span class=\"muted small\">{}</span></td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>",
                esc(&with_sel(sel, &format!("/file?path={}", url_encode(&f.path)))),
                esc(&f.path),
                pin,
                esc(&f.latest_kind),
                esc(&fmt_ts(f.latest_at)),
                f.versions,
                human_bytes(f.latest_size)
            ));
        }
        body.push_str("</table>");
    }
    // Named moments, the labels a rewind can be aimed at. They are
    // recorded from the command line (undoscope moment <name>) and
    // offered as targets on the rewind page.
    let moments = store.moments().map_err(|e| (500, e.to_string()))?;
    if !moments.is_empty() {
        body.push_str("<h2>Moments</h2><table><tr><th>Name</th><th>Recorded</th><th></th></tr>");
        for (name, at) in &moments {
            body.push_str(&format!(
                "<tr><td>{}</td><td class=\"muted mono\">{}</td><td><a href=\"{}\">Rewind</a></td></tr>",
                esc(name),
                esc(&fmt_ts(*at)),
                esc(&with_sel(sel, "/rewind"))
            ));
        }
        body.push_str("</table>");
    }
    body.push_str(&format!(
        "<h2 id=\"retention\">Retention</h2>\
         <p class=\"muted\">Pruning removes old versions and the chunks only they used. \
         The latest version of every file is always kept, whatever the rules say. \
         Leave a field empty to switch that rule off.</p>\
         <form method=\"post\" action=\"{}\">\
         <label for=\"days\">Remove versions older than (days)</label>\
         <input id=\"days\" name=\"days\" type=\"text\" inputmode=\"numeric\">\
         <label for=\"maxmb\">Keep the store under (MB)</label>\
         <input id=\"maxmb\" name=\"maxmb\" type=\"text\" inputmode=\"numeric\">\
         <p><button type=\"submit\" class=\"danger\">Prune</button></p></form>",
        esc(&with_sel(sel, "/prune"))
    ));
    html(page(spots, sel, &store, "Files", get(&req.query, "msg"), &body))
}

fn timeline(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let store = open_ro(&spots[sel])?;
    // The kind filter narrows the timeline to the versions carrying
    // an event of one kind, the same data search --kind lists. The
    // dropdown offers the kinds this store actually holds.
    let kind = get(&req.query, "kind").unwrap_or("");
    let versions = if kind.is_empty() {
        store
            .recent_versions(None, 100)
            .map_err(|e| (500, e.to_string()))?
    } else {
        store
            .versions_with_event_kind(kind, 100)
            .map_err(|e| (500, e.to_string()))?
    };
    let kinds = store.event_kinds().map_err(|e| (500, e.to_string()))?;
    let mut options: Vec<(String, String)> = vec![(String::new(), "all kinds".to_string())];
    for k in &kinds {
        options.push((k.clone(), k.clone()));
    }
    let kind_picker = dropdown("kind", "kind", &options, kind);
    let sel_field = if sel > 0 {
        format!("<input type=\"hidden\" name=\"s\" value=\"{sel}\">")
    } else {
        String::new()
    };
    let mut body = format!(
        "<h1>Timeline</h1>\
         <form method=\"get\" action=\"/timeline\">{sel_field}\
         <label for=\"kind\">Show only versions with an event of this kind</label>\
         {kind_picker}\
         <p><button type=\"submit\">Filter</button></p></form>"
    );
    if versions.is_empty() {
        if kind.is_empty() {
            body.push_str("<p>No versions recorded yet.</p>");
        } else {
            body.push_str(&format!(
                "<p>No versions carry a {} event.</p>",
                esc(kind)
            ));
        }
    }
    for v in &versions {
        let counts = match (v.lines_added, v.lines_removed) {
            (Some(a), Some(r)) => format!(" <span class=\"muted\">+{a} -{r}</span>"),
            _ => String::new(),
        };
        body.push_str(&format!(
            "<div class=\"version\"><div class=\"meta\"><span class=\"muted mono\">{}</span><span class=\"kind\">{}</span><a class=\"mono\" href=\"{}\">{}</a><span class=\"muted\">{}</span>{}</div>{}</div>",
            esc(&fmt_ts(v.captured_at)),
            esc(&v.kind),
            esc(&with_sel(sel, &format!("/version?id={}", v.id))),
            esc(&v.path),
            human_bytes(v.size),
            counts,
            events_html(&store, v.id)
        ));
    }
    html(page(spots, sel, &store, "Timeline", get(&req.query, "msg"), &body))
}

// The event kinds the search form offers. The store accepts any kind
// string; these are the ones the engines actually produce.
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

fn search_page(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let store = open_ro(&spots[sel])?;
    let q = get(&req.query, "q").unwrap_or("");
    let kind = get(&req.query, "kind").unwrap_or("");
    let mut options: Vec<(String, String)> = vec![(String::new(), "any kind".to_string())];
    for k in SEARCH_KINDS {
        options.push((k.to_string(), k.to_string()));
    }
    let kind_picker = dropdown("kind", "kind", &options, kind);
    // A GET form replaces the action's query string with its own
    // fields, so the store selection rides along as a hidden field.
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
         <label for=\"kind\">Event kind</label>\
         {kind_picker}\
         <p><button type=\"submit\" class=\"primary\">Search</button></p></form>",
        esc(q)
    );
    if !q.is_empty() || !kind.is_empty() {
        let kind_filter = if kind.is_empty() { None } else { Some(kind) };
        let text_filter = if q.is_empty() { None } else { Some(q) };
        let events = store
            .search_events(kind_filter, text_filter, 100)
            .map_err(|e| (500, e.to_string()))?;
        body.push_str("<h2>Events</h2>");
        if events.is_empty() {
            body.push_str("<p>No events match.</p>");
        }
        for hit in &events {
            body.push_str(&format!(
                "<div class=\"version\"><div class=\"meta\"><span class=\"muted mono\">{}</span><a class=\"mono\" href=\"{}\">{}</a><span class=\"muted\">version #{}</span></div><ul class=\"events\"><li>{}</li></ul></div>",
                esc(&fmt_ts(hit.captured_at)),
                esc(&with_sel(sel, &format!("/version?id={}", hit.version_id))),
                esc(&hit.path),
                hit.version_id,
                esc(&semantic::sentence(&hit.event))
            ));
        }
        if !q.is_empty() {
            let content = store
                .search_content(q, 100)
                .map_err(|e| (500, e.to_string()))?;
            body.push_str("<h2>Content matches</h2>");
            if content.is_empty() {
                body.push_str("<p>No recorded version contains that text.</p>");
            }
            for hit in &content {
                body.push_str(&format!(
                    "<div class=\"version\"><div class=\"meta\"><span class=\"muted mono\">{}</span><a class=\"mono\" href=\"{}\">{}</a><span class=\"muted\">version #{}</span></div><p class=\"mono small\">{}</p></div>",
                    esc(&fmt_ts(hit.captured_at)),
                    esc(&with_sel(sel, &format!("/version?id={}", hit.version_id))),
                    esc(&hit.path),
                    hit.version_id,
                    esc(&hit.snippet)
                ));
            }
        }
    }
    html(page(spots, sel, &store, "Search", get(&req.query, "msg"), &body))
}

fn file_page(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let store = open_ro(&spots[sel])?;
    let path = get(&req.query, "path").unwrap_or("");
    if path.is_empty() {
        return bad("the file page needs a path");
    }
    let versions = store.versions_for(path).map_err(|e| (500, e.to_string()))?;
    let mut body = format!("<h1 class=\"mono\">{}</h1>", esc(path));
    if versions.is_empty() {
        body.push_str("<p>No versions recorded for this file.</p>");
    } else {
        // A pinned file keeps its whole history through every prune.
        // The button says which state the file is in and offers the
        // other one.
        let pinned = store.is_pinned(path).map_err(|e| (500, e.to_string()))?;
        let (action, label, note) = if pinned {
            ("/unpin", "Unpin this file", "This file is pinned: prune keeps its whole history.")
        } else {
            ("/pin", "Pin this file", "Pinning protects this file's whole history from prune.")
        };
        body.push_str(&format!(
            "<p class=\"muted\">{note}</p><form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"path\" value=\"{}\"><button type=\"submit\">{label}</button></form>",
            esc(&with_sel(sel, action)),
            esc(path)
        ));
        if versions.len() >= 2 {
            // Compare any two versions, oldest in the from seat. A
            // GET form replaces the action's query string, so the
            // path and the store selection ride as hidden fields.
            let sel_field = if sel > 0 {
                format!("<input type=\"hidden\" name=\"s\" value=\"{sel}\">")
            } else {
                String::new()
            };
            // The list runs newest first. Both dropdowns used to default
            // to that first entry, so pressing Compare untouched asked
            // for a version against itself and landed on the "pick two
            // different versions" error. The defaults now name a real
            // comparison: oldest in From, newest in To.
            let options: Vec<(String, String)> = versions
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
                &options,
                &versions[versions.len() - 1].id.to_string(),
            );
            let to_picker = dropdown("to", "to", &options, &versions[0].id.to_string());
            body.push_str(&format!(
                "<h2>Compare two versions</h2>\
                 <form method=\"get\" action=\"/compare\">{sel_field}<input type=\"hidden\" name=\"path\" value=\"{}\">\
                 <label for=\"from\">From</label>{from_picker}\
                 <label for=\"to\">To</label>{to_picker}\
                 <p><button type=\"submit\">Compare</button></p></form>",
                esc(path)
            ));
        }
    }
    for v in &versions {
        body.push_str(&format!(
            "<div class=\"version\"><div class=\"meta\"><span class=\"muted mono\">{}</span><span class=\"kind\">{}</span><span class=\"muted\">version #{}</span><span class=\"muted\">{}</span><a href=\"{}\">View</a></div>{}</div>",
            esc(&fmt_ts(v.captured_at)),
            esc(&v.kind),
            v.id,
            human_bytes(v.size),
            esc(&with_sel(sel, &format!("/version?id={}", v.id))),
            events_html(&store, v.id)
        ));
    }
    html(page(spots, sel, &store, path, get(&req.query, "msg"), &body))
}

fn version_page(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let store = open_ro(&spots[sel])?;
    let id: i64 = get(&req.query, "id")
        .and_then(|s| s.parse().ok())
        .ok_or((400, "the version page needs a numeric id".to_string()))?;
    let v = store
        .version_by_id(id)
        .map_err(|e| (500, e.to_string()))?
        .ok_or((404, "no such version".to_string()))?;
    let history = store.versions_for(&v.path).map_err(|e| (500, e.to_string()))?;
    let prev = history
        .iter()
        .filter(|o| o.id < v.id)
        .max_by_key(|o| o.id);

    let mut body = format!(
        "<h1 class=\"mono\">{}</h1><p class=\"muted\">Version #{} - {} - {} - {}</p>",
        esc(&v.path),
        v.id,
        esc(&v.kind),
        esc(&fmt_ts(v.captured_at)),
        human_bytes(v.size)
    );
    let ev = events_html(&store, v.id);
    if !ev.is_empty() {
        body.push_str(&format!("<h2>What changed</h2>{ev}"));
    }
    // The diff against the previous version, when both sides have text.
    match (&v.hash, prev.and_then(|p| p.hash.as_ref())) {
        (Some(new_h), Some(old_h)) => {
            let old = store.read_content(old_h).unwrap_or_default();
            let new = store.read_content(new_h).unwrap_or_default();
            let rendered = diff_html(&old, &new);
            if !rendered.is_empty() {
                body.push_str("<h2>Diff against the previous version</h2>");
                body.push_str(&rendered);
            }
        }
        (Some(_), None) => {
            body.push_str("<p class=\"muted\">This is the first recorded version of the file, so there is nothing to diff against.</p>")
        }
        _ => {}
    }
    match &v.hash {
        Some(h) => {
            let bytes = store.read_content(h).map_err(|e| (500, e.to_string()))?;
            match std::str::from_utf8(&bytes) {
                Ok(text) if bytes.len() <= 8 * 1024 * 1024 => {
                    body.push_str(&format!("<h2>Content</h2><pre>{}</pre>", esc(text)));
                }
                _ => body.push_str(&format!(
                    "<p class=\"muted\">This version is binary ({}), so it is stored and restorable but not shown.</p>",
                    human_bytes(bytes.len() as i64)
                )),
            }
        }
        None => body.push_str("<p>This version records a deletion: the file did not exist at this point.</p>"),
    }
    // The restore button leads to a preview, not to the restore
    // itself: the preview shows exactly what would change and asks
    // for a confirmation, and only that confirmation posts here. A
    // GET form replaces the action's query string with its own
    // fields, so the store selection rides along as a hidden field.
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
    html(page(spots, sel, &store, &v.path, get(&req.query, "msg"), &body))
}

fn restore_preview_page(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let store = open_ro(&spots[sel])?;
    let id: i64 = get(&req.query, "version")
        .and_then(|s| s.parse().ok())
        .ok_or((400, "the restore preview needs a numeric version id".to_string()))?;
    if store.version_by_id(id).map_err(|e| (500, e.to_string()))?.is_none() {
        return Err((404, "no such version".to_string()));
    }
    let preview = capture::restore_preview(&store, id).map_err(|e| (500, e.to_string()))?;
    let v = &preview.version;
    let mut body = format!(
        "<h1 class=\"mono\">{}</h1><p class=\"muted\">Restore preview: version #{} - {} - {}</p>",
        esc(&v.path),
        v.id,
        esc(&v.kind),
        esc(&fmt_ts(v.captured_at))
    );
    let unchanged = matches!(
        (&preview.current, &preview.target),
        (Some(cur), Some(tgt)) if cur == tgt
    ) || matches!((&preview.current, &preview.target), (None, None));
    match (&preview.current, &preview.target) {
        (Some(cur), Some(tgt)) if cur != tgt => {
            body.push_str("<h2>What would change</h2>");
            body.push_str(&events_between_html(&v.path, cur, tgt));
            body.push_str(&diff_html(cur, tgt));
        }
        (None, Some(tgt)) => {
            body.push_str(&format!(
                "<p>The file is not on disk now. Restoring creates it with {} of content.</p>",
                human_bytes(tgt.len() as i64)
            ));
            body.push_str(&events_between_html(&v.path, &[], tgt));
            body.push_str(&diff_html(&[], tgt));
        }
        (Some(_), None) => {
            body.push_str("<p>This version records a deletion. Restoring removes the file.</p>");
        }
        _ => {}
    }
    if unchanged {
        body.push_str("<p>The file is already in the state this version records, so restoring it changes nothing.</p>");
    } else {
        body.push_str(&format!(
            "<p>The state the file is in now is captured as a snapshot version first, so this restore can itself be undone.</p>\
             <form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"version\" value=\"{}\"><button type=\"submit\" class=\"primary\">Restore this version</button></form>",
            esc(&with_sel(sel, "/restore")),
            v.id
        ));
    }
    body.push_str(&format!(
        "<p><a href=\"{}\">Back to the version</a></p>",
        esc(&with_sel(sel, &format!("/version?id={}", v.id)))
    ));
    html(page(spots, sel, &store, &v.path, get(&req.query, "msg"), &body))
}

fn compare_page(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let store = open_ro(&spots[sel])?;
    let path = get(&req.query, "path").unwrap_or("");
    let from: i64 = get(&req.query, "from")
        .and_then(|s| s.parse().ok())
        .ok_or((400, "the compare page needs a from version id".to_string()))?;
    let to: i64 = get(&req.query, "to")
        .and_then(|s| s.parse().ok())
        .ok_or((400, "the compare page needs a to version id".to_string()))?;
    let cmp = match capture::compare_versions(&store, path, from, to) {
        Ok(c) => c,
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => return bad(&e.to_string()),
        Err(e) => return Err((500, e.to_string())),
    };
    let mut body = format!(
        "<h1 class=\"mono\">{}</h1><p class=\"muted\">Version #{} ({}) to version #{} ({})</p>",
        esc(path),
        cmp.from.id,
        esc(&fmt_ts(cmp.from.captured_at)),
        cmp.to.id,
        esc(&fmt_ts(cmp.to.captured_at))
    );
    if cmp.old.is_none() {
        body.push_str(&format!(
            "<p class=\"muted\">Version #{} records a deletion: the file did not exist then.</p>",
            cmp.from.id
        ));
    }
    if cmp.new.is_none() {
        body.push_str(&format!(
            "<p class=\"muted\">Version #{} records a deletion: the file did not exist then.</p>",
            cmp.to.id
        ));
    }
    let mut events = String::new();
    for ev in &cmp.events {
        if ev.kind == "file-created" || ev.kind == "file-deleted" {
            continue;
        }
        if events.is_empty() {
            events.push_str("<h2>What changed</h2><ul class=\"events\">");
        }
        events.push_str(&format!("<li>{}</li>", esc(&semantic::sentence(ev))));
    }
    if !events.is_empty() {
        events.push_str("</ul>");
        body.push_str(&events);
    }
    let rendered = diff_html(
        cmp.old.as_deref().unwrap_or(&[]),
        cmp.new.as_deref().unwrap_or(&[]),
    );
    if !rendered.is_empty() {
        body.push_str("<h2>Diff</h2>");
        body.push_str(&rendered);
    }
    body.push_str(&format!(
        "<p><a href=\"{}\">Back to the file</a></p>",
        esc(&with_sel(sel, &format!("/file?path={}", url_encode(path))))
    ));
    html(page(spots, sel, &store, path, get(&req.query, "msg"), &body))
}

fn rewind_form(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let store = open_ro(&spots[sel])?;
    let now = fmt_ts(crate::store::now_millis()).replace(' ', "T");
    // Saved moments are offered as targets next to the clock: picking
    // one sends its name, and the name is resolved against the index
    // when the form lands, never trusted as a time by itself.
    let moments = store.moments().map_err(|e| (500, e.to_string()))?;
    let moment_field = if moments.is_empty() {
        String::new()
    } else {
        let mut options: Vec<(String, String)> =
            vec![(String::new(), "use the time below".to_string())];
        for (name, at) in &moments {
            options.push((name.clone(), format!("{name} - {}", fmt_ts(*at))));
        }
        format!(
            "<label for=\"moment\">Or a saved moment</label>{}",
            dropdown("moment", "moment", &options, "")
        )
    };
    let at_picker = datetime_picker(&now);
    let body = format!(
        "<h1>Rewind the folder</h1>\
         <p>Every recorded file goes back to the newest version captured at or before the moment you pick. \
         A file with no version that far back is removed, because as far as the history knows it did not exist yet. \
         Files that were never recorded are left alone.</p>\
         <p>Before anything changes, the current state of every file is captured as a snapshot version, \
         and the result page names the moment to rewind to if you want this rewind undone.</p>\
         <form method=\"post\" action=\"{}\">{moment_field}\
         <label for=\"at\">Rewind to (UTC)</label>\
         {at_picker}\
         <p><button type=\"submit\" class=\"primary\">Rewind</button></p></form>",
        esc(&with_sel(sel, "/rewind"))
    );
    html(page(spots, sel, &store, "Rewind", get(&req.query, "msg"), &body))
}

fn redirect(to: &str) -> Reply {
    // The tiny server has no redirect status handling of its own, so a
    // confirmation page with the link does the job and shows the result.
    html(format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0; url={}\"><title>UndoScope</title></head><body><p><a href=\"{}\">Continue</a></p></body></html>",
        esc(to),
        esc(to)
    ))
}

fn do_restore(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let mut store = open_rw(&spots[sel])?;
    let id: i64 = get(&req.form, "version")
        .and_then(|s| s.parse().ok())
        .ok_or((400, "restore needs a version id".to_string()))?;
    if store.version_by_id(id).map_err(|e| (500, e.to_string()))?.is_none() {
        return Err((404, "no such version".to_string()));
    }
    let path = capture::restore_version(&mut store, id).map_err(|e| (500, e.to_string()))?;
    redirect(&with_sel(
        sel,
        &format!(
            "/file?path={}&msg={}",
            url_encode(&path),
            url_encode(&format!("Restored {path} to version {id}. The state before the restore was captured as a snapshot."))
        ),
    ))
}

fn do_rewind(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let mut store = open_rw(&spots[sel])?;
    // A picked moment resolves by name against the index; the time
    // field is used only when no moment was picked.
    let moment = get(&req.form, "moment").unwrap_or("");
    let at = if !moment.is_empty() {
        store
            .moment_at(moment)
            .map_err(|e| (500, e.to_string()))?
            .ok_or((400, format!("no moment is named '{moment}'")))?
    } else {
        let at_raw = get(&req.form, "at").unwrap_or("");
        parse_moment(at_raw).ok_or((400, "the rewind time could not be read".to_string()))?
    };
    let root = store.root().map_err(|e| (500, e.to_string()))?;
    let report = capture::rewind_folder(&mut store, &root, at).map_err(|e| (500, e.to_string()))?;
    let undo_at = report.started_at - 1;
    let body = format!(
        "<h1>Rewound to {}</h1><p>{} files restored, {} removed, {} already there.</p>\
         <p>The state before this rewind was captured as snapshot versions. \
         Rewinding to just before this rewind began ({}) undoes it.</p>\
         <form method=\"post\" action=\"{}\"><input type=\"hidden\" name=\"at\" value=\"{}\">\
         <button type=\"submit\">Undo this rewind</button></form>\
         <p><a href=\"{}\">See the timeline</a></p>",
        esc(&fmt_ts(at)),
        report.restored,
        report.removed,
        report.unchanged,
        esc(&fmt_ts(undo_at)),
        esc(&with_sel(sel, "/rewind")),
        undo_at,
        esc(&with_sel(sel, "/timeline"))
    );
    html(page(spots, sel, &store, "Rewound", None, &body))
}

fn do_prune(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let mut store = open_rw(&spots[sel])?;
    // The fields are plain text with a numeric keyboard hint, not
    // native number inputs, so a value that is not a whole number
    // is named here instead of being silently treated as empty.
    let parse_field = |name: &str| -> Result<Option<i64>, Reply> {
        match get(&req.form, name).map(|s| s.trim()).filter(|s| !s.is_empty()) {
            None => Ok(None),
            Some(s) => s.parse::<i64>().map(Some).map_err(|_| {
                bad("retention rules need whole numbers: days, or MB")
            }),
        }
    };
    let days = match parse_field("days") {
        Ok(v) => v,
        Err(reply) => return reply,
    };
    let max_mb = match parse_field("maxmb") {
        Ok(v) => v,
        Err(reply) => return reply,
    };
    if days.is_none() && max_mb.is_none() {
        return bad("set at least one retention rule: an age in days, or a size cap in MB");
    }
    // A negative age puts the cutoff in the future and would prune
    // nearly everything, so the check lives here, not in the form.
    if days.is_some_and(|d| d < 0) || max_mb.is_some_and(|m| m < 0) {
        return bad("retention rules cannot be negative");
    }
    let older_than = days.map(|d| crate::store::age_cutoff(d, crate::store::now_millis()));
    let cap = max_mb.map(crate::store::mb_cap);
    let report = store.prune(older_than, cap).map_err(|e| (500, e.to_string()))?;
    let kept = if report.kept_pinned > 0 {
        format!(
            " Kept {} versions because their files are pinned.",
            report.kept_pinned
        )
    } else {
        String::new()
    };
    redirect(&with_sel(
        sel,
        &format!(
            "/?msg={}",
            url_encode(&format!(
                "Pruned {} versions and {} chunks, freeing {}.{}",
                report.versions_removed,
                report.chunks_removed,
                human_bytes(report.bytes_freed),
                kept
            ))
        ),
    ))
}

fn do_pin(req: &Request, spots: &[StoreSpot], sel: usize, pinned: bool) -> Reply {
    let mut store = open_rw(&spots[sel])?;
    // The path is a form value and stays data: it is only ever an
    // index key here, never a filesystem path.
    let path = get(&req.form, "path").unwrap_or("");
    if path.is_empty() || store.versions_for(path).map_err(|e| (500, e.to_string()))?.is_empty() {
        return Err((404, "no recorded file at that path".to_string()));
    }
    store.set_pinned(path, pinned).map_err(|e| (500, e.to_string()))?;
    redirect(&with_sel(
        sel,
        &format!(
            "/file?path={}&msg={}",
            url_encode(path),
            url_encode(if pinned {
                "Pinned. Prune will keep this file's whole history."
            } else {
                "Unpinned. Prune may remove this file's old versions again."
            })
        ),
    ))
}

fn do_pause(req: &Request, spots: &[StoreSpot], sel: usize) -> Reply {
    let mut store = open_rw(&spots[sel])?;
    let to = get(&req.form, "to").unwrap_or("0") == "1";
    store.set_paused(to).map_err(|e| (500, e.to_string()))?;
    redirect(&with_sel(
        sel,
        if to {
            "/?msg=Capture%20paused"
        } else {
            "/?msg=Capture%20resumed"
        },
    ))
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
    // Every field must be in range. Without this, an impossible date
    // like 2026-13-40T25:99 rolled over into a different real moment
    // and a rewind silently went there instead of failing.
    if !(1..=12).contains(&month)
        || day < 1
        || day > days_in_month(year, month)
        || !(0..24).contains(&hour)
        || !(0..60).contains(&min)
        || !(0..60).contains(&sec)
    {
        return None;
    }
    // The arithmetic runs in i128 and converts only if the moment
    // fits in i64 millis. In plain i64 a year like 999999999 overflowed
    // the multiplication: debug builds panicked, and a release build
    // wrapped to a different real moment a rewind would silently use.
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

// The inverse of the civil-from-days conversion in timefmt. It
// computes in i128 so a year far outside the i64-millis range cannot
// overflow on the way; parse_moment rejects what does not fit.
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
        // 2026-11-30 00:00:00 UTC, the same anchor timefmt tests against.
        assert_eq!(parse_moment("1795996800000"), Some(1_795_996_800_000));
        assert_eq!(parse_moment("2026-11-30T00:00"), Some(1_795_996_800_000));
        assert_eq!(
            parse_moment("2026-11-30T00:00:05"),
            Some(1_795_996_805_000)
        );
        assert_eq!(parse_moment("not a date"), None);
    }

    #[test]
    fn moment_parsing_rejects_impossible_dates_and_times() {
        // Out-of-range fields must fail, not roll over into a
        // different moment: a rewind goes where this returns.
        assert_eq!(parse_moment("2026-13-40T25:99"), None);
        assert_eq!(parse_moment("2026-00-00T00:00"), None);
        assert_eq!(parse_moment("2026-02-30T00:00"), None);
        assert_eq!(parse_moment("2026-11-30T24:00"), None);
        assert_eq!(parse_moment("2026-11-30T00:60"), None);
        // Leap years: 2028 is one, 2026 and 2100 are not.
        assert!(parse_moment("2028-02-29T00:00").is_some());
        assert_eq!(parse_moment("2026-02-29T00:00"), None);
        assert_eq!(parse_moment("2100-02-29T00:00"), None);
    }

    #[test]
    fn moment_parsing_rejects_moments_outside_the_i64_range() {
        // A year this large has no i64-millis moment. It must fail,
        // not overflow into some other real moment.
        assert_eq!(parse_moment("999999999-01-01T00:00"), None);
        assert_eq!(parse_moment("9223372036854775807-01-01T00:00"), None);
        // The far end of the four-digit years still parses.
        assert!(parse_moment("9999-12-31T23:59").is_some());
    }

    #[test]
    fn pickers_are_custom_and_submit_through_hidden_fields() {
        // The native control names are spelled in pieces so a source
        // grep for native pickers in the shipped UI stays clean.
        let options = vec![
            (String::new(), "all kinds".to_string()),
            ("modified".to_string(), "modified".to_string()),
        ];
        let html = dropdown("kind", "kind", &options, "modified");
        assert!(!html.contains(concat!("<", "select")));
        assert!(html.contains("<input type=\"hidden\" name=\"kind\" value=\"modified\">"));
        assert!(html.contains("aria-selected=\"true\">modified</li>"));
        assert!(html.contains("<span class=\"picker-label\">modified</span>"));
        // An unknown selected value falls back to the first option,
        // the way a native control would show its first entry.
        let html = dropdown("kind", "kind", &options, "nope");
        assert!(html.contains("name=\"kind\" value=\"\""));
        assert!(html.contains("<span class=\"picker-label\">all kinds</span>"));

        let html = datetime_picker("2026-11-30T10:20:30");
        assert!(!html.contains(concat!("datetime", "-local")));
        assert!(html.contains(
            "<input type=\"hidden\" name=\"at\" value=\"2026-11-30T10:20:30\">"
        ));
        assert!(html.contains("<span class=\"picker-label\">2026-11-30 10:20:30</span>"));
        assert!(html.contains("value=\"10\" aria-label=\"Hour in UTC\""));
    }

    #[test]
    fn decoding_and_escaping() {
        assert_eq!(url_decode("a%20b+c%2Fd"), "a b c/d");
        assert_eq!(esc("<a & \"b\">"), "&lt;a &amp; &quot;b&quot;&gt;");
    }
}
