#!/usr/bin/env python3
"""Builds the v0.5 eval corpus from real source files.

Each case takes a real file from one of the user's repos, applies one
scripted edit, and records the ground truth the edit is known to produce.
Nothing here is hand-written test code: the before side is the file as it
ships, the after side is the file with one real edit applied.

Run: python3 eval/gen_cases.py
Output: eval/cases/<name>/before.<ext>, after.<ext>, truth.json

The source files come from sibling checkouts by default
(../quarry and ../pointgoblin next to this repo). Point the
UNDOSCOPE_EVAL_QUARRY and UNDOSCOPE_EVAL_POINTGOBLIN environment
variables at those checkouts if they live somewhere else. The
generated cases are committed, so this script only needs to run
when the corpus itself changes.
"""

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES_DIR = os.path.join(ROOT, "eval", "cases")
QUARRY_DIR = os.environ.get(
    "UNDOSCOPE_EVAL_QUARRY", os.path.join(os.path.dirname(ROOT), "quarry"))
POINTGOBLIN_DIR = os.environ.get(
    "UNDOSCOPE_EVAL_POINTGOBLIN",
    os.path.join(os.path.dirname(ROOT), "pointgoblin"))
QUARRY = os.path.join(QUARRY_DIR, "src", "crawler.ts")
TEXT_TS = os.path.join(QUARRY_DIR, "src", "text.ts")
QUARRY_README = os.path.join(QUARRY_DIR, "README.md")
EVENTS = os.path.join(POINTGOBLIN_DIR, "backend", "app", "events.py")
ERRORS = os.path.join(POINTGOBLIN_DIR, "backend", "app", "errors.py")
TIMEFMT = os.path.join(ROOT, "src", "timefmt.rs")
DIFF = os.path.join(ROOT, "src", "diff.rs")
STORE = os.path.join(ROOT, "src", "store.rs")


def read(path):
    with open(path) as f:
        return f.read()


def write_case(name, ext, before, after, source, expected, group=None):
    d = os.path.join(CASES_DIR, name)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, f"before.{ext}"), "w") as f:
        f.write(before)
    with open(os.path.join(d, f"after.{ext}"), "w") as f:
        f.write(after)
    truth = {"language": {"ts": "typescript", "py": "python", "rs": "rust",
                          "md": "markdown", "txt": "text",
                          "js": "javascript", "tsx": "tsx"}[ext],
             "source": source, "expected": expected}
    if group:
        truth["group"] = group
    with open(os.path.join(d, "truth.json"), "w") as f:
        json.dump(truth, f, indent=2)
        f.write("\n")


def excerpt(text):
    """How the prose engine names a paragraph: whitespace flattened,
    then the first 60 characters, cut at 57 with an ellipsis. Mirrors
    excerpt() in src/prose.rs; the two must agree or every prose
    subject in this corpus is wrong."""
    flat = " ".join(text.split())
    if len(flat) > 60:
        return flat[:57] + "..."
    return flat


def para_containing(text, anchor):
    """The blank-line-separated chunk of a document holding anchor."""
    for chunk in text.split("\n\n"):
        if anchor in chunk:
            return chunk
    raise SystemExit(f"paragraph not found: {anchor[:50]!r}")


def write_xf_case(name, ext, from_name, to_name, from_before, from_after,
                  to_before, to_after, source, expected):
    """A cross-file case: two files, before and after. to_before can be
    None, for a move into a file that does not exist yet."""
    d = os.path.join(CASES_DIR, name)
    os.makedirs(d, exist_ok=True)
    files = {"from-before": from_before, "from-after": from_after,
             "to-after": to_after}
    if to_before is not None:
        files["to-before"] = to_before
    for stem, content in files.items():
        with open(os.path.join(d, f"{stem}.{ext}"), "w") as f:
            f.write(content)
    truth = {"language": {"ts": "typescript", "py": "python", "rs": "rust"}[ext],
             "source": source, "group": "cross-file",
             "from_name": from_name, "to_name": to_name, "expected": expected}
    with open(os.path.join(d, "truth.json"), "w") as f:
        json.dump(truth, f, indent=2)
        f.write("\n")


def replace_once(text, old, new, what):
    if text.count(old) != 1:
        raise SystemExit(f"{what}: anchor found {text.count(old)} times, expected 1: {old[:60]!r}")
    return text.replace(old, new)


def rename_word(text, old, new, what):
    n = len(re.findall(rf"\b{re.escape(old)}\b", text))
    if n == 0:
        raise SystemExit(f"{what}: no occurrence of {old!r}")
    return re.sub(rf"\b{re.escape(old)}\b", new, text), n


def brace_block(text, start_marker):
    """Span of a brace-delimited block starting at start_marker.

    Skips braces inside strings and comments, so format strings with
    {} in them do not end the block early. Returns (start, end) where
    end is just past the closing brace.
    """
    start = text.find(start_marker)
    if start < 0:
        raise SystemExit(f"marker not found: {start_marker[:60]!r}")
    i = text.find("{", start)
    if i < 0:
        raise SystemExit(f"no opening brace after: {start_marker[:60]!r}")
    depth = 0
    in_str = None
    esc = False
    j = i
    while j < len(text):
        c = text[j]
        if in_str:
            if esc:
                esc = False
            elif c == "\\":
                esc = True
            elif c == in_str:
                in_str = None
        elif c in "\"'`":
            in_str = c
        elif c == "/" and j + 1 < len(text) and text[j + 1] == "/":
            j = text.find("\n", j)
            if j < 0:
                break
            continue
        elif c == "/" and j + 1 < len(text) and text[j + 1] == "*":
            j = text.find("*/", j + 2)
            if j < 0:
                break
            j += 1
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return start, j + 1
        j += 1
    raise SystemExit(f"unbalanced braces after: {start_marker[:60]!r}")


def cut_block(text, start_marker):
    """Cut a brace-delimited block out of text, returning (new_text, block)."""
    s, e = brace_block(text, start_marker)
    block = text[s:e]
    rest = text[:s] + text[e:]
    # Tidy the double blank line the cut leaves behind.
    rest = rest.replace("\n\n\n", "\n\n")
    return rest, block


def py_block(text, def_marker):
    """Span of a top-level Python def or class block (indent based)."""
    lines = text.split("\n")
    start = None
    for i, line in enumerate(lines):
        if line.startswith(def_marker):
            start = i
            break
    if start is None:
        raise SystemExit(f"marker not found: {def_marker!r}")
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() == "":
            end += 1
            continue
        if not line.startswith((" ", "\t")):
            break
        end += 1
    # Trailing blank lines belong to the gap, not the block.
    while end > start + 1 and lines[end - 1].strip() == "":
        end -= 1
    return "\n".join(lines[start:end]), start, end


def cut_py_block(text, def_marker):
    block, start, end = py_block(text, def_marker)
    lines = text.split("\n")
    rest = "\n".join(lines[:start] + lines[end:])
    rest = rest.replace("\n\n\n", "\n\n")
    return rest, block


def main():
    crawler = read(QUARRY)
    events = read(EVENTS)
    errors = read(ERRORS)
    timefmt = read(TIMEFMT)
    diff = read(DIFF)
    store = read(STORE)

    # ---- TypeScript, from quarry/src/crawler.ts ----

    after, _ = rename_word(crawler, "linkBase", "resolveLinkBase", "ts-rename-fn")
    write_case("ts-rename-fn", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "function-renamed", "subject": "linkBase", "to": "resolveLinkBase"}])

    after, _ = rename_word(crawler, "normalizeUrl", "normaliseUrl", "ts-rename-edit-1")
    after = replace_once(after,
        'u.hostname = u.hostname.toLowerCase();',
        'u.hostname = u.hostname.toLowerCase().replace(/^www\\./, "");',
        "ts-rename-edit-1")
    write_case("ts-rename-edit-1", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "function-renamed", "subject": "normalizeUrl", "to": "normaliseUrl"}],
               group="rename-plus-edit")

    after, _ = rename_word(crawler, "encodeRobotsPattern", "encodePattern", "ts-rename-edit-2")
    after = replace_once(after,
        'out += "%" + pattern.slice(i + 1, i + 3).toUpperCase();',
        'const hex = pattern.slice(i + 1, i + 3).toUpperCase();\n      out += "%" + hex;',
        "ts-rename-edit-2")
    write_case("ts-rename-edit-2", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "function-renamed", "subject": "encodeRobotsPattern", "to": "encodePattern"}],
               group="rename-plus-edit")

    after = replace_once(crawler,
        "export function linkBase(rawUrl: string): string {",
        "export function linkBase(rawUrl: string, strict: boolean = false): string {",
        "ts-add-param")
    write_case("ts-add-param", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "signature-changed", "subject": "linkBase"}])

    after, _block = cut_block(crawler, "function robotsPatternMatches")
    write_case("ts-remove-fn", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "function-removed", "subject": "robotsPatternMatches"}])

    _s, e = brace_block(crawler, "export function linkBase")
    new_fn = ('\nexport function isAbsoluteUrl(raw: string): boolean {\n'
              '  return raw.startsWith("http://") || raw.startsWith("https://");\n}\n')
    after = crawler[:e] + "\n" + new_fn + crawler[e:]
    write_case("ts-add-fn", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "function-added", "subject": "isAbsoluteUrl"}])

    _s, e = brace_block(crawler, "export interface CrawledPage")
    new_iface = ('\nexport interface CrawlStats {\n  pages: number;\n  errors: number;\n}\n')
    after = crawler[:e] + "\n" + new_iface + crawler[e:]
    write_case("ts-add-type", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "type-added", "subject": "CrawlStats"}])

    after, _block = cut_block(crawler, "export interface Source")
    write_case("ts-remove-type", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "type-removed", "subject": "Source"}])

    after = replace_once(crawler,
        'import { extractPage } from "./text.ts";',
        'import { extractPage, cleanText } from "./text.ts";',
        "ts-change-import")
    write_case("ts-change-import", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "import-changed", "subject": 'import { extractPage } from "./text.ts";'},
                {"kind": "import-changed", "subject": 'import { extractPage, cleanText } from "./text.ts";'}])

    rest, block = cut_block(crawler, "export function normalizeUrl")
    _s, e = brace_block(rest, "function encodeRobotsPattern")
    after = rest[:e] + "\n\n" + block + rest[e:]
    write_case("ts-move-fn", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "block-moved", "subject": "normalizeUrl"}])

    after = replace_once(crawler,
        'if (!last.includes(".")) {',
        'if (!last.includes(".") && last.length > 0) {',
        "ts-body-change")
    write_case("ts-body-change", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "body-changed", "subject": "linkBase"}])

    after = replace_once(crawler,
        "    return longestAllow >= longestDisallow;\n  }\n}",
        "    return longestAllow >= longestDisallow;\n  }\n\n"
        "  ruleCount(): number {\n"
        "    return this.disallow.length + this.allow.length;\n  }\n}",
        "ts-add-method")
    write_case("ts-add-method", "ts", crawler, after, "quarry/src/crawler.ts",
               [{"kind": "function-added", "subject": "Robots::ruleCount"}])

    # ---- Python, from pointgoblin/backend/app/events.py and errors.py ----

    after, _ = rename_word(events, "display_id", "public_id", "py-rename-fn")
    write_case("py-rename-fn", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "function-renamed", "subject": "display_id", "to": "public_id"}])

    after, _ = rename_word(events, "_put_bounded", "_enqueue_bounded", "py-rename-edit-1")
    after = replace_once(after,
        "        self.dropped += 1\n",
        '        self.dropped += 1\n        logger.debug("dropping a message for %s", self.channel)\n',
        "py-rename-edit-1")
    write_case("py-rename-edit-1", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "function-renamed", "subject": "Subscription::_put_bounded", "to": "Subscription::_enqueue_bounded"}],
               group="rename-plus-edit")

    after, _ = rename_word(events, "deliver", "send", "py-rename-edit-2")
    after = replace_once(after,
        "        if self.loop.is_closed():\n            return\n",
        "        if self.loop.is_closed():\n            return\n        if not message:\n            return\n",
        "py-rename-edit-2")
    write_case("py-rename-edit-2", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "function-renamed", "subject": "Subscription::deliver", "to": "Subscription::send"}],
               group="rename-plus-edit")

    after = replace_once(events,
        "def display_id(key: str) -> str:",
        'def display_id(key: str, tag: str = "") -> str:',
        "py-add-param")
    write_case("py-add-param", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "signature-changed", "subject": "display_id"}])

    after, _block = cut_py_block(events, "def display_id")
    write_case("py-remove-fn", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "function-removed", "subject": "display_id"}])

    block, start, end = py_block(events, "def display_id")
    new_fn = ('\ndef channel_key(room_code: str) -> str:\n    return f"room:{room_code}"\n')
    lines = events.split("\n")
    after = "\n".join(lines[:end]) + new_fn + "\n".join(lines[end:])
    write_case("py-add-fn", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "function-added", "subject": "channel_key"}])

    new_cls = ('\nclass PresenceEntry:\n'
               '    """One participant\'s presence record for a room."""\n\n'
               '    key: str = ""\n    name: str = ""\n')
    after = replace_once(events, "\nclass EventBus:", new_cls + "\nclass EventBus:", "py-add-type")
    write_case("py-add-type", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "type-added", "subject": "PresenceEntry"}])

    after, _block = cut_py_block(errors, "class AppError")
    write_case("py-remove-type", "py", errors, after, "pointgoblin/backend/app/errors.py",
               [{"kind": "type-removed", "subject": "AppError"},
                {"kind": "function-removed", "subject": "AppError::__init__"}])

    after = replace_once(events,
        "from typing import Any",
        "from typing import Any, Optional",
        "py-change-import")
    write_case("py-change-import", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "import-changed", "subject": "from typing import Any"},
                {"kind": "import-changed", "subject": "from typing import Any, Optional"}])

    rest, block = cut_py_block(events, "def display_id")
    after = rest.rstrip("\n") + "\n\n\n" + block + "\n"
    write_case("py-move-fn", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "block-moved", "subject": "display_id"}])

    after = replace_once(events,
        "hexdigest()[:16]",
        "hexdigest()[:12]",
        "py-body-change")
    write_case("py-body-change", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "body-changed", "subject": "display_id"}])

    new_method = ('\n    def flush(self) -> None:\n'
                  '        while not self.queue.empty():\n'
                  '            try:\n'
                  '                self.queue.get_nowait()\n'
                  '            except asyncio.QueueEmpty:\n'
                  '                break\n')
    after = replace_once(events, "\n\nclass EventBus:", new_method + "\nclass EventBus:", "py-add-method")
    write_case("py-add-method", "py", events, after, "pointgoblin/backend/app/events.py",
               [{"kind": "function-added", "subject": "Subscription::flush"}])

    # ---- Rust, from this repo's own sources ----

    after, _ = rename_word(timefmt, "fmt_ts", "format_ts", "rs-rename-fn")
    write_case("rs-rename-fn", "rs", timefmt, after, "undoscope/src/timefmt.rs",
               [{"kind": "function-renamed", "subject": "fmt_ts", "to": "format_ts"}])

    after, _ = rename_word(timefmt, "human_bytes", "format_bytes", "rs-rename-edit-1")
    after = replace_once(after,
        'format!("{} B", n as i64)',
        'format!("{} bytes", n as i64)',
        "rs-rename-edit-1")
    write_case("rs-rename-edit-1", "rs", timefmt, after, "undoscope/src/timefmt.rs",
               [{"kind": "function-renamed", "subject": "human_bytes", "to": "format_bytes"}],
               group="rename-plus-edit")

    after, _ = rename_word(diff, "line_counts", "count_lines", "rs-rename-edit-2")
    after = after.replace("let mut added = 0i64;", "let mut added_lines = 0i64;")
    after = after.replace("ChangeTag::Insert => added += 1,", "ChangeTag::Insert => added_lines += 1,")
    after = after.replace("Some((added, removed))", "Some((added_lines, removed))")
    write_case("rs-rename-edit-2", "rs", diff, after, "undoscope/src/diff.rs",
               [{"kind": "function-renamed", "subject": "line_counts", "to": "count_lines"}],
               group="rename-plus-edit")

    after = replace_once(timefmt,
        "pub fn human_bytes(n: i64) -> String {",
        "pub fn human_bytes(n: i64, _unit: &str) -> String {",
        "rs-add-param")
    write_case("rs-add-param", "rs", timefmt, after, "undoscope/src/timefmt.rs",
               [{"kind": "signature-changed", "subject": "human_bytes"}])

    after, _block = cut_block(timefmt, "fn civil_from_days")
    write_case("rs-remove-fn", "rs", timefmt, after, "undoscope/src/timefmt.rs",
               [{"kind": "function-removed", "subject": "civil_from_days"}])

    _s, e = brace_block(timefmt, "pub fn human_bytes")
    new_fn = ('\npub fn days_since(millis: i64) -> i64 {\n    millis.div_euclid(86_400_000)\n}\n')
    after = timefmt[:e] + "\n" + new_fn + timefmt[e:]
    write_case("rs-add-fn", "rs", timefmt, after, "undoscope/src/timefmt.rs",
               [{"kind": "function-added", "subject": "days_since"}])

    after = replace_once(diff,
        "const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;",
        "const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;\n\npub struct ByteSize {\n    pub bytes: i64,\n}",
        "rs-add-type")
    write_case("rs-add-type", "rs", diff, after, "undoscope/src/diff.rs",
               [{"kind": "type-added", "subject": "ByteSize"}])

    after, _block = cut_block(store, "#[derive(Debug, Clone)]\npub struct Version")
    write_case("rs-remove-type", "rs", store, after, "undoscope/src/store.rs",
               [{"kind": "type-removed", "subject": "Version"}])

    after = replace_once(diff,
        "use similar::{ChangeTag, TextDiff};",
        "use similar::{Algorithm, ChangeTag, TextDiff};",
        "rs-change-import")
    write_case("rs-change-import", "rs", diff, after, "undoscope/src/diff.rs",
               [{"kind": "import-changed", "subject": "use similar::{ChangeTag, TextDiff};"},
                {"kind": "import-changed", "subject": "use similar::{Algorithm, ChangeTag, TextDiff};"}])

    rest, block = cut_block(timefmt, "pub fn human_bytes")
    _s, e = brace_block(rest, "pub fn fmt_ts")
    # human_bytes moves above fmt_ts: insert before the fmt_ts comment block.
    insert_at = rest.rfind("// Timestamps are stored", 0, e)
    after = rest[:insert_at] + block + "\n\n" + rest[insert_at:]
    write_case("rs-move-fn", "rs", timefmt, after, "undoscope/src/timefmt.rs",
               [{"kind": "block-moved", "subject": "human_bytes"}])

    after = replace_once(timefmt,
        'format!("{} B", n as i64)',
        'format!("{} bytes", n as i64)',
        "rs-body-change")
    write_case("rs-body-change", "rs", timefmt, after, "undoscope/src/timefmt.rs",
               [{"kind": "body-changed", "subject": "human_bytes"}])

    after = replace_once(store,
        "    pub fn dir(&self) -> &Path {\n        &self.dir\n    }\n",
        "    pub fn dir(&self) -> &Path {\n        &self.dir\n    }\n\n"
        "    pub fn blob_count(&self) -> io::Result<i64> {\n"
        "        self.conn\n"
        '            .query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get(0))\n'
        "            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))\n"
        "    }\n",
        "rs-add-method")
    write_case("rs-add-method", "rs", store, after, "undoscope/src/store.rs",
               [{"kind": "function-added", "subject": "Store::blob_count"}])

    # ---- Prose, from quarry/README.md (v1.1) ----

    readme = read(QUARRY_README)

    after = replace_once(readme,
        "## Why build a search engine from scratch?",
        "## Why build a search engine yourself?",
        "md-heading-rename")
    write_case("md-heading-rename", "md", readme, after, "quarry/README.md",
               [{"kind": "heading-renamed", "subject": "Why build a search engine from scratch?",
                 "to": "Why build a search engine yourself?"}])

    # No word survives this rename; only the position can pair them.
    after = replace_once(readme, "## Roadmap", "## Plans", "md-heading-rename-full")
    write_case("md-heading-rename-full", "md", readme, after, "quarry/README.md",
               [{"kind": "heading-renamed", "subject": "Roadmap", "to": "Plans"}])

    new_section = ("## Contributing\n\n"
                   "Open an issue before a large change so the shape of it can be agreed first.\n\n")
    after = replace_once(readme, "## Licence", new_section + "## Licence", "md-heading-add")
    write_case("md-heading-add", "md", readme, after, "quarry/README.md",
               [{"kind": "heading-added", "subject": "Contributing"},
                {"kind": "paragraph-added",
                 "subject": excerpt("Open an issue before a large change so the shape of it can be agreed first.")}])

    licence_para = para_containing(readme, "MIT — see [LICENSE](LICENSE)")
    after = readme[:readme.index("## Licence")].rstrip("\n") + "\n"
    write_case("md-heading-remove", "md", readme, after, "quarry/README.md",
               [{"kind": "heading-removed", "subject": "Licence"},
                {"kind": "paragraph-removed", "subject": excerpt(licence_para)}])

    what_para = para_containing(readme, "Quarry is a search engine built from scratch")
    after = replace_once(readme,
        "scoped to one territory instead of the whole web",
        "scoped to one territory rather than the whole web",
        "md-paragraph-edit")
    write_case("md-paragraph-edit", "md", readme, after, "quarry/README.md",
               [{"kind": "paragraph-edited", "subject": excerpt(what_para)}])

    corpus_para = para_containing(readme, "A deliberately fenced allowlist")
    new_para = ("The allowlist is also what keeps a crawl finishable: four sources, "
                "each with a hard cap, instead of an open-ended walk of the web.")
    after = replace_once(readme, corpus_para, corpus_para + "\n\n" + new_para, "md-paragraph-add")
    write_case("md-paragraph-add", "md", readme, after, "quarry/README.md",
               [{"kind": "paragraph-added", "subject": excerpt(new_para)}])

    after = replace_once(readme,
        "Then open <http://localhost:3000>, or query the API:\n\n", "",
        "md-paragraph-remove")
    write_case("md-paragraph-remove", "md", readme, after, "quarry/README.md",
               [{"kind": "paragraph-removed",
                 "subject": "Then open <http://localhost:3000>, or query the API:"}])

    rerun_para = para_containing(readme, "Re-running `node src/crawl.ts --live` resumes")
    after = readme.replace(rerun_para + "\n\n", "", 1)
    after = after.replace("## The corpus", rerun_para + "\n\n## The corpus", 1)
    write_case("md-paragraph-move", "md", readme, after, "quarry/README.md",
               [{"kind": "paragraph-moved", "subject": excerpt(rerun_para)}])

    # Roadmap moves a long way up the file, past most of the document.
    # (Moving it one place down, past the two-block Licence section,
    # is genuinely ambiguous: order alone cannot say which of the two
    # sections was cut, and the engine blames the smaller one.)
    r_idx = readme.index("## Roadmap")
    l_idx = readme.index("## Licence")
    section = readme[r_idx:l_idx].strip("\n")
    rest = readme[:r_idx] + readme[l_idx:]
    after = rest.replace("## What is Quarry?", section + "\n\n## What is Quarry?", 1)
    write_case("md-section-move", "md", readme, after, "quarry/README.md",
               [{"kind": "section-moved", "subject": "Roadmap"}])

    snippets_item = "**Snippets** — cut around the first match, query terms highlighted"
    after = replace_once(readme,
        "- " + snippets_item,
        "- **Snippets** — cut around the first match, with the query terms highlighted",
        "md-list-edit")
    write_case("md-list-edit", "md", readme, after, "quarry/README.md",
               [{"kind": "paragraph-edited", "subject": excerpt(snippets_item)}])

    json_item = ("**JSON API** — `GET /api/search?q=...` and `GET /api/stats`; "
                 "the web UI is just one client of the engine")
    after = replace_once(readme, "- " + json_item + "\n", "", "md-list-remove")
    write_case("md-list-remove", "md", readme, after, "quarry/README.md",
               [{"kind": "paragraph-removed", "subject": excerpt(json_item)}])

    new_item = "**Request log** — every crawl and search is written to a local log you can replay"
    after = replace_once(readme, "- " + json_item, "- " + json_item + "\n- " + new_item, "md-list-add")
    write_case("md-list-add", "md", readme, after, "quarry/README.md",
               [{"kind": "paragraph-added", "subject": excerpt(new_item)}])

    bm25_para = para_containing(readme, "What is BM25?")
    new_para = ("**How are snippets built?**\n"
                "When a page matches, the engine finds the first position where a query term lands "
                "and cuts a window of text around it, so the result shows the term in context "
                "rather than the start of the page.")
    after = replace_once(readme, bm25_para, new_para, "md-paragraph-rewrite")
    write_case("md-paragraph-rewrite", "md", readme, after, "quarry/README.md",
               [{"kind": "paragraph-removed", "subject": excerpt(bm25_para)},
                {"kind": "paragraph-added", "subject": excerpt(new_para)}])

    # ---- Plain text, a small hand-written notes file (v1.1) ----

    notes = (
        "The workshop runs on Saturday morning at the library hall on the second floor.\n"
        "\n"
        "Bring a laptop with the toolchain installed, and a charger that fits the wall sockets there.\n"
        "\n"
        "We will pair up for the exercises after the first talk, and swap pairs halfway through.\n"
        "\n"
        "Notes from last time are in the shared folder, next to the recordings.\n"
    )
    after = notes.replace("Saturday", "Sunday")
    write_case("txt-paragraph-edit", "txt", notes, after, "hand-written notes fixture",
               [{"kind": "paragraph-edited",
                 "subject": excerpt("The workshop runs on Saturday morning at the library hall on the second floor.")}])

    paras = notes.strip("\n").split("\n\n")
    after = "\n\n".join([paras[2], paras[0], paras[1], paras[3]]) + "\n"
    write_case("txt-paragraph-move", "txt", notes, after, "hand-written notes fixture",
               [{"kind": "paragraph-moved", "subject": excerpt(paras[2])}])

    # ---- Cross-file moves (v1.1) ----

    text_ts = read(TEXT_TS)

    rest, block = cut_py_block(events, "def display_id")
    write_xf_case("xf-move-py", "py", "events.py", "errors.py",
                  events, rest, errors, errors.rstrip("\n") + "\n\n\n" + block + "\n",
                  "pointgoblin/backend/app/events.py -> errors.py",
                  [{"kind": "block-moved-across-files", "subject": "display_id",
                    "side": "from", "to": "errors.py"},
                   {"kind": "block-moved-across-files", "subject": "display_id",
                    "side": "to", "to": "events.py"}])

    edited_block = block.replace("hexdigest()[:16]", "hexdigest()[:12]")
    write_xf_case("xf-move-edit-py", "py", "events.py", "errors.py",
                  events, rest, errors, errors.rstrip("\n") + "\n\n\n" + edited_block + "\n",
                  "pointgoblin/backend/app/events.py -> errors.py",
                  [{"kind": "block-moved-across-files", "subject": "display_id",
                    "side": "from", "to": "errors.py"},
                   {"kind": "block-moved-across-files", "subject": "display_id",
                    "side": "to", "to": "events.py"}])

    rest2, block2 = cut_py_block(events, "def create_bus")
    write_xf_case("xf-move-newfile-py", "py", "events.py", "bus.py",
                  events, rest2, None, block2 + "\n",
                  "pointgoblin/backend/app/events.py -> new file bus.py",
                  [{"kind": "block-moved-across-files", "subject": "create_bus",
                    "side": "from", "to": "bus.py"},
                   {"kind": "block-moved-across-files", "subject": "create_bus",
                    "side": "to", "to": "events.py"}])

    rest3, block3 = cut_block(timefmt, "pub fn human_bytes")
    write_xf_case("xf-move-rs", "rs", "timefmt.rs", "diff.rs",
                  timefmt, rest3, diff, diff.rstrip("\n") + "\n\n" + block3 + "\n",
                  "undoscope/src/timefmt.rs -> diff.rs",
                  [{"kind": "block-moved-across-files", "subject": "human_bytes",
                    "side": "from", "to": "diff.rs"},
                   {"kind": "block-moved-across-files", "subject": "human_bytes",
                    "side": "to", "to": "timefmt.rs"}])

    rest4, block4 = cut_block(crawler, "export function normalizeUrl")
    write_xf_case("xf-move-ts", "ts", "crawler.ts", "text.ts",
                  crawler, rest4, text_ts, text_ts.rstrip("\n") + "\n\n" + block4 + "\n",
                  "quarry/src/crawler.ts -> text.ts",
                  [{"kind": "block-moved-across-files", "subject": "normalizeUrl",
                    "side": "from", "to": "text.ts"},
                   {"kind": "block-moved-across-files", "subject": "normalizeUrl",
                    "side": "to", "to": "crawler.ts"}])

    rest5, block5 = cut_block(text_ts, "export function stem")
    renamed_block = block5.replace("export function stem(", "export function stemWord(", 1)
    write_xf_case("xf-move-rename-ts", "ts", "text.ts", "crawler.ts",
                  text_ts, rest5, crawler, crawler.rstrip("\n") + "\n\n" + renamed_block + "\n",
                  "quarry/src/text.ts -> crawler.ts",
                  [{"kind": "block-moved-across-files", "subject": "stem",
                    "side": "from", "to": "crawler.ts"},
                   {"kind": "block-moved-across-files", "subject": "stemWord",
                    "side": "to", "to": "text.ts"}])

    # A false friend: display_id leaves events.py and a different
    # function with a passing resemblance (a string in, a string out)
    # arrives in errors.py in the same batch. No move may be reported.
    friend = "\n\ndef room_label(code: str) -> str:\n    return f\"room:{code}\"\n"
    write_xf_case("xf-false-friend-py", "py", "events.py", "errors.py",
                  events, rest, errors, errors.rstrip("\n") + friend,
                  "pointgoblin/backend/app/events.py, errors.py",
                  [])

    print("wrote", len(os.listdir(CASES_DIR)), "cases to", CASES_DIR)


if __name__ == "__main__":
    main()
