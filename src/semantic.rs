use std::collections::{HashMap, HashSet, VecDeque};
use tree_sitter::{Language, Node, Parser};

// The semantic engine: for two versions of a code file it compares syntax
// trees and reports what changed as named events, instead of a line diff.
// A rename is a similarity judgement, never a certainty, so rename and
// move events carry a similarity score and are marked detected in the output.

const MAX_TEXT_BYTES: usize = 8 * 1024 * 1024;

// A rename needs the two bodies to look alike even after an edit, but two
// unrelated functions must not pair up. The score blends signature shape
// (minus the name) with body tokens, and pairing also needs a minimum
// body overlap unless the signatures match almost exactly.
const RENAME_SCORE: f64 = 0.5;
const RENAME_BODY_MIN: f64 = 0.3;
const RENAME_SHAPE_MIN: f64 = 0.8;
// A move is only claimed when the content is byte-for-byte identical.
const MOVE_CONFIDENCE: f64 = 0.9;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    Rust,
    TypeScript,
    // .tsx needs the TSX grammar: the plain TypeScript grammar
    // cannot parse JSX, so every .tsx file with JSX in it used to
    // fail extraction and silently produce no events at all.
    Tsx,
    JavaScript,
    Python,
}

impl Lang {
    // Languages whose functions can plausibly move between each
    // other. A Python function disappearing and a Rust function
    // appearing with similar tokens is not a move.
    fn family(&self) -> u8 {
        match self {
            Lang::Rust => 0,
            Lang::Python => 1,
            Lang::TypeScript | Lang::Tsx | Lang::JavaScript => 2,
        }
    }
}

pub fn language_for(path: &str) -> Option<Lang> {
    // The extension is what follows the last dot in the last path
    // component, matched case-insensitively. A file literally named
    // "rs" has no extension and is not Rust.
    let name = path.rsplit(['/', '\\']).next()?;
    let (_, ext) = name.rsplit_once('.')?;
    if ext.is_empty() {
        return None;
    }
    match ext.to_ascii_lowercase().as_str() {
        "rs" => Some(Lang::Rust),
        "ts" | "mts" | "cts" => Some(Lang::TypeScript),
        "tsx" => Some(Lang::Tsx),
        "js" | "jsx" | "mjs" | "cjs" => Some(Lang::JavaScript),
        "py" => Some(Lang::Python),
        _ => None,
    }
}

fn language_of(lang: Lang) -> Language {
    match lang {
        Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
        Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
        Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
        Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
        Lang::Python => tree_sitter_python::LANGUAGE.into(),
    }
}

// Every event kind the engines can produce, for validating a
// --kind filter instead of silently matching nothing.
pub const EVENT_KINDS: &[&str] = &[
    "function-added",
    "function-removed",
    "function-renamed",
    "signature-changed",
    "body-changed",
    "type-added",
    "type-removed",
    "import-changed",
    "file-created",
    "file-deleted",
    "file-renamed",
    "block-moved",
    "block-moved-across-files",
    "heading-added",
    "heading-removed",
    "heading-renamed",
    "section-moved",
    "paragraph-added",
    "paragraph-removed",
    "paragraph-edited",
    "paragraph-moved",
    "code-block-added",
    "code-block-removed",
    "code-block-edited",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum ItemKind {
    Function,
    Type,
    Import,
}

// One structural item in a file: a function, a type, or an import. The
// signature is the declaration header, the body is everything the item
// does or contains. Both are whitespace-normalised so formatting alone
// never reads as a change.
#[derive(Debug, Clone)]
struct Item {
    kind: ItemKind,
    name: String,
    signature: String,
    body: String,
    shape_tokens: HashSet<String>,
    body_tokens: HashSet<String>,
    start_byte: usize,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SemEvent {
    pub kind: String,
    pub subject: String,
    pub detail: String,
    pub confidence: Option<f64>,
    pub detected: bool,
}

impl SemEvent {
    pub(crate) fn plain(kind: &str, subject: &str) -> SemEvent {
        SemEvent {
            kind: kind.to_string(),
            subject: subject.to_string(),
            detail: String::new(),
            confidence: None,
            detected: false,
        }
    }

    pub(crate) fn detected(kind: &str, subject: &str, detail: &str, confidence: f64) -> SemEvent {
        SemEvent {
            kind: kind.to_string(),
            subject: subject.to_string(),
            detail: detail.to_string(),
            confidence: Some((confidence * 100.0).round() / 100.0),
            detected: true,
        }
    }
}

// One line of the timeline for a semantic event. Detected events say so
// in plain words. The number is a similarity score between the two
// versions, not a calibrated probability, and it is named that way.
pub fn sentence(ev: &SemEvent) -> String {
    match ev.kind.as_str() {
        "function-added" => format!("added function `{}`", ev.subject),
        "function-removed" => format!("removed function `{}`", ev.subject),
        "function-renamed" => format!(
            "renamed `{}` to {} (detected, {:.2} similarity)",
            ev.subject,
            ev.detail,
            ev.confidence.unwrap_or(0.0)
        ),
        "signature-changed" => format!("changed the signature of `{}`", ev.subject),
        "body-changed" => format!("changed the body of `{}`", ev.subject),
        "type-added" => format!("added type `{}`", ev.subject),
        "type-removed" => format!("removed type `{}`", ev.subject),
        "import-changed" => format!("{} import `{}`", ev.detail, ev.subject),
        "file-created" => "created this file".to_string(),
        "file-deleted" => "deleted this file".to_string(),
        "file-renamed" => format!("renamed from `{}` (detected)", ev.detail),
        // A move's stored number is a fixed marker, not a measured
        // score, so the sentence does not print it as one.
        "block-moved" => format!("moved `{}` within the file (detected)", ev.subject),
        "block-moved-across-files" => format!(
            "moved `{}` {} (detected, {:.2} similarity)",
            ev.subject,
            ev.detail,
            ev.confidence.unwrap_or(0.0)
        ),
        "heading-added" => format!("added the heading `{}`", ev.subject),
        "heading-removed" => format!("removed the heading `{}`", ev.subject),
        "heading-renamed" => format!(
            "renamed the heading `{}` to {} (detected, {:.2} similarity)",
            ev.subject,
            ev.detail,
            ev.confidence.unwrap_or(0.0)
        ),
        "section-moved" => format!("moved the section `{}` (detected)", ev.subject),
        "paragraph-added" => format!("added a paragraph: `{}`", ev.subject),
        "paragraph-removed" => format!("removed a paragraph: `{}`", ev.subject),
        "paragraph-edited" => format!(
            "edited the paragraph `{}` (detected, {:.2} similarity)",
            ev.subject,
            ev.confidence.unwrap_or(0.0)
        ),
        "paragraph-moved" => format!("moved the paragraph `{}` (detected)", ev.subject),
        "code-block-added" => "added a code block".to_string(),
        "code-block-removed" => "removed a code block".to_string(),
        "code-block-edited" => format!(
            "edited a code block (detected, {:.2} similarity)",
            ev.confidence.unwrap_or(0.0)
        ),
        _ => format!("{} {}", ev.kind, ev.subject),
    }
}

pub fn file_created() -> SemEvent {
    SemEvent::plain("file-created", "")
}

pub fn file_deleted() -> SemEvent {
    SemEvent::plain("file-deleted", "")
}

pub fn file_renamed(from: &str) -> SemEvent {
    SemEvent::detected("file-renamed", "", from, 1.0)
}

pub(crate) fn normalize(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(crate) fn tokens(s: &str) -> HashSet<String> {
    s.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

pub(crate) fn jaccard(a: &HashSet<String>, b: &HashSet<String>) -> f64 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let inter = a.intersection(b).count() as f64;
    let union = a.union(b).count() as f64;
    inter / union
}

fn node_text<'a>(source: &'a [u8], node: Node) -> &'a str {
    std::str::from_utf8(&source[node.start_byte()..node.end_byte()]).unwrap_or("")
}

fn make_item(
    kind: ItemKind,
    name: String,
    signature: String,
    body: String,
    start_byte: usize,
) -> Item {
    let name_tokens: HashSet<String> = tokens(&name);
    let shape_tokens: HashSet<String> = tokens(&signature)
        .difference(&name_tokens)
        .cloned()
        .collect();
    let body_tokens = tokens(&body);
    Item {
        kind,
        name,
        signature,
        body,
        shape_tokens,
        body_tokens,
        start_byte,
    }
}

// The ordered tokens of a body, for telling a real body change from a
// rename echo: a caller that only differs by a renamed identifier has
// the same token sequence once the rename is applied.
fn token_seq(s: &str) -> Vec<String> {
    s.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|t| !t.is_empty())
        .map(|t| t.to_string())
        .collect()
}

fn bare_name(name: &str) -> &str {
    name.rsplit("::").next().unwrap_or(name)
}

struct Collector<'a> {
    source: &'a [u8],
    lang: Lang,
    items: Vec<Item>,
    // Enclosing class or impl names, so a method reads as Class::method.
    containers: Vec<String>,
    // Decorator text waiting to join the next item's signature, so
    // adding or removing a decorator reads as a signature change.
    prefix: Option<String>,
}

impl<'a> Collector<'a> {
    fn name_field(&self, node: Node) -> Option<String> {
        node.child_by_field_name("name")
            .map(|n| node_text(self.source, n).to_string())
    }

    fn qualified(&self, name: &str) -> String {
        // The full container path, not just the innermost name:
        // a::foo and b::foo are different functions and must not
        // pair up as one.
        if self.containers.is_empty() {
            name.to_string()
        } else {
            format!("{}::{name}", self.containers.join("::"))
        }
    }

    // A function-like node: the header is everything before the body
    // block, the body is the block itself. A declaration without a body
    // keeps the whole text as its signature.
    fn fn_item(&mut self, node: Node, name: String) {
        if node.has_error() {
            return;
        }
        let (signature, body) = match node.child_by_field_name("body") {
            Some(b) => (
                normalize(&node_text(self.source, node)[..b.start_byte() - node.start_byte()]),
                normalize(node_text(self.source, b)),
            ),
            None => (normalize(node_text(self.source, node)), String::new()),
        };
        let signature = match self.prefix.take() {
            Some(prefix) => format!("{prefix} {signature}"),
            None => signature,
        };
        self.items.push(make_item(
            ItemKind::Function,
            self.qualified(&name),
            signature,
            body,
            node.start_byte(),
        ));
    }

    // A type-like node: the header runs to the first brace or semicolon,
    // the rest is the body.
    fn type_item(&mut self, node: Node, name: String) {
        if node.has_error() {
            return;
        }
        let text = node_text(self.source, node);
        let cut = text
            .char_indices()
            .find(|(_, c)| *c == '{' || *c == ';')
            .map(|(i, _)| i)
            .unwrap_or(text.len());
        self.items.push(make_item(
            ItemKind::Type,
            self.qualified(&name),
            normalize(&text[..cut]),
            normalize(&text[cut..]),
            node.start_byte(),
        ));
    }

    fn import_item(&mut self, node: Node) {
        if node.has_error() {
            return;
        }
        let text = normalize(node_text(self.source, node));
        self.items.push(make_item(
            ItemKind::Import,
            text.clone(),
            text,
            String::new(),
            node.start_byte(),
        ));
    }

    // Walks the tree and collects every structural item. Containers are
    // tracked so methods are named after the class or impl they belong to.
    // Extraction is deliberately shallow about what it understands: an
    // unrecognised node shape is skipped, never guessed at.
    fn visit(&mut self, node: Node) {
        let kind = node.kind();
        match self.lang {
            Lang::Rust => match kind {
                "mod_item" => {
                    if let Some(name) = self.name_field(node) {
                        self.containers.push(name);
                        self.visit_children(node);
                        self.containers.pop();
                        return;
                    }
                }
                "impl_item" => {
                    let container = node
                        .child_by_field_name("type")
                        .map(|n| node_text(self.source, n).to_string());
                    if let Some(c) = container {
                        self.containers.push(c);
                        self.visit_children(node);
                        self.containers.pop();
                        return;
                    }
                }
                "function_item" => {
                    if let Some(name) = self.name_field(node) {
                        self.fn_item(node, name.clone());
                        self.containers.push(name);
                        self.visit_children(node);
                        self.containers.pop();
                        return;
                    }
                }
                "struct_item" | "enum_item" | "type_item" | "trait_item" | "union_item" => {
                    if let Some(name) = self.name_field(node) {
                        self.type_item(node, name);
                    }
                }
                "use_declaration" => self.import_item(node),
                _ => {}
            },
            Lang::Python => match kind {
                "decorated_definition" => {
                    let mut cursor = node.walk();
                    let decorators: Vec<String> = node
                        .children(&mut cursor)
                        .filter(|c| c.kind() == "decorator")
                        .map(|c| normalize(node_text(self.source, c)))
                        .collect();
                    if !decorators.is_empty() {
                        self.prefix = Some(decorators.join(" "));
                    }
                    self.visit_children(node);
                    self.prefix = None;
                    return;
                }
                "class_definition" => {
                    if let Some(name) = self.name_field(node) {
                        // The class itself is a type item, but its body is
                        // deliberately empty: the methods inside are items
                        // of their own, and a method edit must not also
                        // read as a class body change.
                        let text = node_text(self.source, node);
                        let signature = match node.child_by_field_name("body") {
                            Some(b) => normalize(&text[..b.start_byte() - node.start_byte()]),
                            None => normalize(text),
                        };
                        let qualified = self.qualified(&name);
                        self.items.push(make_item(
                            ItemKind::Type,
                            qualified,
                            signature,
                            String::new(),
                            node.start_byte(),
                        ));
                        self.containers.push(name);
                        self.visit_children(node);
                        self.containers.pop();
                        return;
                    }
                }
                "function_definition" => {
                    if let Some(name) = self.name_field(node) {
                        self.fn_item(node, name.clone());
                        self.containers.push(name);
                        self.visit_children(node);
                        self.containers.pop();
                        return;
                    }
                }
                "import_statement" | "import_from_statement" => self.import_item(node),
                _ => {}
            },
            Lang::TypeScript | Lang::Tsx | Lang::JavaScript => match kind {
                "class_declaration" | "abstract_class_declaration" => {
                    if let Some(name) = self.name_field(node) {
                        // Same rule as Python classes: the header is the
                        // item, the methods are items of their own.
                        let text = node_text(self.source, node);
                        let signature = match node.child_by_field_name("body") {
                            Some(b) => normalize(&text[..b.start_byte() - node.start_byte()]),
                            None => normalize(text),
                        };
                        self.items.push(make_item(
                            ItemKind::Type,
                            name.clone(),
                            signature,
                            String::new(),
                            node.start_byte(),
                        ));
                        self.containers.push(name);
                        self.visit_children(node);
                        self.containers.pop();
                        return;
                    }
                }
                "function_declaration" | "method_definition" => {
                    if let Some(name) = self.name_field(node) {
                        self.fn_item(node, name.clone());
                        self.containers.push(name);
                        self.visit_children(node);
                        self.containers.pop();
                        return;
                    }
                }
                "interface_declaration" | "type_alias_declaration" | "enum_declaration" => {
                    if let Some(name) = self.name_field(node) {
                        self.type_item(node, name);
                    }
                }
                "import_statement" => self.import_item(node),
                "variable_declarator" => {
                    // const f = () => {...} is a function named f.
                    if let Some(value) = node.child_by_field_name("value") {
                        if matches!(value.kind(), "arrow_function" | "function_expression") {
                            if let Some(name) = self.name_field(node) {
                                self.fn_item(value, name);
                            }
                        }
                    }
                }
                _ => {}
            },
        }
        self.visit_children(node);
    }

    fn visit_children(&mut self, node: Node) {
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            self.visit(child);
        }
    }
}

// Extraction is partial on a parse error: items whose own subtree
// parses cleanly are still collected, and the error is reported
// alongside so the caller can refuse add/remove claims it cannot
// support. All-or-nothing meant one syntax error silenced the
// whole file, and the fix-up save after it compared against the
// broken version and named nothing either.
fn extract(lang: Lang, source: &[u8]) -> Option<(Vec<Item>, bool)> {
    let mut parser = Parser::new();
    parser.set_language(&language_of(lang)).ok()?;
    let tree = parser.parse(source, None)?;
    let has_error = tree.root_node().has_error();
    let mut collector = Collector {
        source,
        lang,
        items: Vec::new(),
        containers: Vec::new(),
        prefix: None,
    };
    collector.visit(tree.root_node());
    Some((collector.items, has_error))
}

// How much two items look like the same item under a new name. The
// signature is compared without the name token, so a pure rename scores
// a full shape match, and the body carries the rest.
fn rename_score(old: &Item, new: &Item) -> (f64, f64, f64) {
    let body = jaccard(&old.body_tokens, &new.body_tokens);
    let shape = jaccard(&old.shape_tokens, &new.shape_tokens);
    let combined = if old.body_tokens.is_empty() && new.body_tokens.is_empty() {
        shape
    } else {
        0.5 * shape + 0.5 * body
    };
    (combined, body, shape)
}

// A rename claim needs evidence in the body. Two empty bodies, two
// `pass` bodies, or two one-line getters share almost no tokens,
// and pairing them at full similarity was a false positive factory:
// any deleted stub plus any added stub read as a rename. The claim
// needs at least three distinct shared body tokens, and a short
// body caps the reported similarity instead of printing 1.00.
fn rename_plausible(old: &Item, new: &Item, score: f64, body: f64, shape: f64) -> Option<f64> {
    if score < RENAME_SCORE || (body < RENAME_BODY_MIN && shape < RENAME_SHAPE_MIN) {
        return None;
    }
    let shared = old.body_tokens.intersection(&new.body_tokens).count();
    // A short body can still carry a rename when it is byte-identical
    // and the signature shape is distinctive (a return type, typed
    // parameters). An empty body, a bare `pass`, or a plain getter
    // signature has neither, and stays unclaimed.
    let exact_short = shared >= 1
        && old.body == new.body
        && shape >= RENAME_SHAPE_MIN
        && old.shape_tokens.len() >= 3;
    if shared < 3 && !exact_short {
        return None;
    }
    let capped = if shared < 8 { score.min(0.85) } else { score };
    Some(capped)
}

struct MatchedPair {
    old_idx: usize,
    new_idx: usize,
    identical: bool,
}

// Longest increasing subsequence, used to tell a real move from the
// ordinary reshuffling a neighbouring add or delete causes. Items outside
// the subsequence are the ones that actually moved.
pub(crate) fn longest_increasing_subsequence(seq: &[usize]) -> Vec<bool> {
    let n = seq.len();
    let mut prev = vec![usize::MAX; n];
    let mut tails: Vec<usize> = Vec::new();
    let mut tail_idx: Vec<usize> = Vec::new();
    for (i, &v) in seq.iter().enumerate() {
        let pos = match tails.binary_search(&v) {
            Ok(p) => p,
            Err(p) => p,
        };
        if pos == tails.len() {
            tails.push(v);
            tail_idx.push(i);
        } else {
            tails[pos] = v;
            tail_idx[pos] = i;
        }
        prev[i] = if pos > 0 { tail_idx[pos - 1] } else { usize::MAX };
    }
    let mut in_lis = vec![false; n];
    if let Some(&last) = tail_idx.last() {
        let mut i = last;
        loop {
            in_lis[i] = true;
            if prev[i] == usize::MAX {
                break;
            }
            i = prev[i];
        }
    }
    in_lis
}

fn compare(old_items: Vec<Item>, new_items: Vec<Item>, allow_unpaired: bool) -> Vec<SemEvent> {
    let mut events = Vec::new();

    // Pair items up by (kind, name), in file order. Duplicate names pair
    // in order, so two methods with the same name do not cross-match.
    let mut old_by_key: HashMap<(ItemKind, String), VecDeque<usize>> = HashMap::new();
    let mut new_by_key: HashMap<(ItemKind, String), VecDeque<usize>> = HashMap::new();
    for (i, item) in old_items.iter().enumerate() {
        old_by_key
            .entry((item.kind, item.name.clone()))
            .or_default()
            .push_back(i);
    }
    for (i, item) in new_items.iter().enumerate() {
        new_by_key
            .entry((item.kind, item.name.clone()))
            .or_default()
            .push_back(i);
    }

    let mut old_left: Vec<usize> = Vec::new();
    let mut new_left: Vec<usize> = Vec::new();
    let mut matched: Vec<MatchedPair> = Vec::new();
    let mut used_new: HashSet<usize> = HashSet::new();
    for (i, item) in old_items.iter().enumerate() {
        let key = (item.kind, item.name.clone());
        match new_by_key.get_mut(&key).and_then(|q| q.pop_front()) {
            Some(j) => {
                used_new.insert(j);
                let other = &new_items[j];
                let sig_same = item.signature == other.signature;
                let body_same = item.body == other.body;
                if !sig_same {
                    events.push(SemEvent::plain("signature-changed", &item.name));
                }
                if !body_same {
                    events.push(SemEvent::plain("body-changed", &item.name));
                }
                matched.push(MatchedPair {
                    old_idx: i,
                    new_idx: j,
                    identical: sig_same && body_same,
                });
            }
            None => old_left.push(i),
        }
    }
    for (j, _) in new_items.iter().enumerate() {
        if !used_new.contains(&j) {
            new_left.push(j);
        }
    }

    // A move shows up as an identical item whose order among the
    // surviving items changed. Additions and removals do not disturb
    // that order, so they never read as moves. When two neighbours swap
    // places the order alone cannot say which one moved, so the blame
    // goes to the one whose byte position travelled further: the block
    // that was cut and pasted moves past the other, not the reverse.
    let identical: Vec<&MatchedPair> = matched.iter().filter(|p| p.identical).collect();
    if identical.len() > 1 {
        let mut by_new: Vec<&MatchedPair> = identical.clone();
        by_new.sort_by_key(|p| p.new_idx);
        let seq: Vec<usize> = by_new.iter().map(|p| p.old_idx).collect();
        let in_lis = longest_increasing_subsequence(&seq);
        let mut flagged: HashSet<usize> = HashSet::new();
        for (k, _) in by_new.iter().enumerate() {
            if !in_lis[k] {
                flagged.insert(k);
            }
        }
        for k in 0..by_new.len().saturating_sub(1) {
            if seq[k] < seq[k + 1] {
                continue; // not an inversion, nothing swapped here
            }
            let (a, b) = (k, k + 1);
            if flagged.contains(&a) == flagged.contains(&b) {
                continue; // both or neither flagged; nothing to decide
            }
            let disp = |p: &MatchedPair| {
                (new_items[p.new_idx].start_byte as i64 - old_items[p.old_idx].start_byte as i64)
                    .unsigned_abs()
            };
            let (flagged_idx, other_idx) = if flagged.contains(&a) { (a, b) } else { (b, a) };
            if disp(by_new[other_idx]) > disp(by_new[flagged_idx]) {
                flagged.remove(&flagged_idx);
                flagged.insert(other_idx);
            }
        }
        for k in flagged {
            let pair = by_new[k];
            events.push(SemEvent::detected(
                "block-moved",
                &old_items[pair.old_idx].name,
                "",
                MOVE_CONFIDENCE,
            ));
        }
    }

    // When either side failed to parse, unpaired items prove
    // nothing: the missing function may be inside the broken
    // region. Matched-pair changes above still stand.
    let (old_left, new_left) = if allow_unpaired {
        (old_left, new_left)
    } else {
        (Vec::new(), Vec::new())
    };

    // Unpaired items: try renames for functions, then report the rest
    // as plain additions and removals. Types are not rename-matched;
    // a renamed type reads as a removal plus an addition, honestly.
    let mut scored: Vec<(f64, usize, usize)> = Vec::new();
    for &o in &old_left {
        if old_items[o].kind != ItemKind::Function {
            continue;
        }
        for &n in &new_left {
            if new_items[n].kind != ItemKind::Function {
                continue;
            }
            let (score, body, shape) = rename_score(&old_items[o], &new_items[n]);
            if let Some(score) = rename_plausible(&old_items[o], &new_items[n], score, body, shape)
            {
                scored.push((score, o, n));
            }
        }
    }
    scored.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
    let mut paired_old: HashSet<usize> = HashSet::new();
    let mut paired_new: HashSet<usize> = HashSet::new();
    let mut renames: Vec<(String, String)> = Vec::new();
    for (score, o, n) in scored {
        if paired_old.contains(&o) || paired_new.contains(&n) {
            continue;
        }
        paired_old.insert(o);
        paired_new.insert(n);
        renames.push((old_items[o].name.clone(), new_items[n].name.clone()));
        events.push(SemEvent::detected(
            "function-renamed",
            &old_items[o].name,
            &format!("`{}`", new_items[n].name),
            score,
        ));
    }

    for &o in &old_left {
        if paired_old.contains(&o) {
            continue;
        }
        let item = &old_items[o];
        match item.kind {
            ItemKind::Function => events.push(SemEvent::plain("function-removed", &item.name)),
            ItemKind::Type => events.push(SemEvent::plain("type-removed", &item.name)),
            ItemKind::Import => events.push(SemEvent {
                kind: "import-changed".to_string(),
                subject: item.name.clone(),
                detail: "removed".to_string(),
                confidence: None,
                detected: false,
            }),
        }
    }
    for &n in &new_left {
        if paired_new.contains(&n) {
            continue;
        }
        let item = &new_items[n];
        match item.kind {
            ItemKind::Function => events.push(SemEvent::plain("function-added", &item.name)),
            ItemKind::Type => events.push(SemEvent::plain("type-added", &item.name)),
            ItemKind::Import => events.push(SemEvent {
                kind: "import-changed".to_string(),
                subject: item.name.clone(),
                detail: "added".to_string(),
                confidence: None,
                detected: false,
            }),
        }
    }

    // Rename echo: renaming a function rewrites the bodies of its
    // callers, and only the renamed tokens change. That is not a body
    // change of the caller, so drop any body-changed event whose old
    // body, with the renames applied token by token, equals the new one.
    // A caller that also changed something else keeps its event.
    if !renames.is_empty() {
        let mut bodies: HashMap<&str, (&str, &str)> = HashMap::new();
        let mut signatures: HashMap<&str, (&str, &str)> = HashMap::new();
        for p in &matched {
            bodies.insert(
                old_items[p.old_idx].name.as_str(),
                (&old_items[p.old_idx].body, &new_items[p.new_idx].body),
            );
            signatures.insert(
                old_items[p.old_idx].name.as_str(),
                (
                    &old_items[p.old_idx].signature,
                    &new_items[p.new_idx].signature,
                ),
            );
        }
        events.retain(|ev| {
            // A signature that only changed by the renamed token is
            // the same echo in the header.
            let pair = match ev.kind.as_str() {
                "body-changed" => bodies.get(ev.subject.as_str()),
                "signature-changed" => signatures.get(ev.subject.as_str()),
                _ => return true,
            };
            let Some((old_body, new_body)) = pair else {
                return true;
            };
            let renamed: Vec<String> = token_seq(old_body)
                .into_iter()
                .map(|t| {
                    renames
                        .iter()
                        .find(|(o, _)| bare_name(o) == t)
                        .map(|(_, n)| bare_name(n).to_string())
                        .unwrap_or(t)
                })
                .collect();
            renamed != token_seq(new_body)
        });
    }

    // File order for the timeline: an event sits where its item sat
    // in the old file, additions where they sit in the new one,
    // after the old items. Collection order (signature, moves,
    // renames, removals, additions) is not file order and no longer
    // leaks into the output.
    let position = |ev: &SemEvent| -> usize {
        if let Some(i) = old_items.iter().position(|item| item.name == ev.subject) {
            return i;
        }
        if let Some(j) = new_items.iter().position(|item| item.name == ev.subject) {
            return old_items.len() + j;
        }
        usize::MAX
    };
    events.sort_by_key(|ev| position(ev));
    events
}

// Compares two versions of one file. Returns an empty list when the
// file is not a supported language or is too large; the caller then
// falls back to the line diff. A parse error on either side limits
// the report to matched-pair changes (see extract).
pub fn analyze(path: &str, old: &[u8], new: &[u8]) -> Vec<SemEvent> {
    let lang = match language_for(path) {
        Some(l) => l,
        None => return Vec::new(),
    };
    if old.len() > MAX_TEXT_BYTES || new.len() > MAX_TEXT_BYTES {
        return Vec::new();
    }
    let (old_items, old_error) = match extract(lang, old) {
        Some(pair) => pair,
        None => return Vec::new(),
    };
    let (new_items, new_error) = match extract(lang, new) {
        Some(pair) => pair,
        None => return Vec::new(),
    };
    compare(old_items, new_items, !old_error && !new_error)
}

// A function lifted out of its file: name, normalised signature and body.
// Cross-file move detection works on these, because the function it is
// looking for is by definition not in the file being compared.
#[derive(Debug, Clone)]
pub struct LooseFn {
    pub name: String,
    pub signature: String,
    pub body: String,
    pub lang: Lang,
}

// Every function in a file, in file order. Empty for unsupported
// languages, oversized files and files that fail to parse.
pub fn functions_in(path: &str, source: &[u8]) -> Vec<LooseFn> {
    let lang = match language_for(path) {
        Some(l) => l,
        None => return Vec::new(),
    };
    if source.len() > MAX_TEXT_BYTES {
        return Vec::new();
    }
    match extract(lang, source) {
        Some((items, _)) => items
            .into_iter()
            .filter(|i| i.kind == ItemKind::Function)
            .map(|i| LooseFn {
                name: i.name,
                signature: i.signature,
                body: i.body,
                lang,
            })
            .collect(),
        None => Vec::new(),
    }
}

// Would the rename matcher pair these two up? Returns the similarity if
// so. Cross-file moves use exactly the rename thresholds: a function
// that moved house is a rename whose name stayed and whose file changed,
// and it can survive a light edit on the way for the same reason.
pub fn rename_match(a: &LooseFn, b: &LooseFn) -> Option<f64> {
    if a.lang.family() != b.lang.family() {
        return None;
    }
    let ia = make_item(
        ItemKind::Function,
        a.name.clone(),
        a.signature.clone(),
        a.body.clone(),
        0,
    );
    let ib = make_item(
        ItemKind::Function,
        b.name.clone(),
        b.signature.clone(),
        b.body.clone(),
        0,
    );
    let (score, body, shape) = rename_score(&ia, &ib);
    rename_plausible(&ia, &ib, score, body, shape)
        .map(|score| (score * 100.0).round() / 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn events_for(lang: Lang, old: &str, new: &str) -> Vec<SemEvent> {
        let path = match lang {
            Lang::Rust => "a.rs",
            Lang::TypeScript => "a.ts",
            Lang::Tsx => "a.tsx",
            Lang::JavaScript => "a.js",
            Lang::Python => "a.py",
        };
        analyze(path, old.as_bytes(), new.as_bytes())
    }

    fn kinds(evs: &[SemEvent]) -> Vec<String> {
        evs.iter().map(|e| e.kind.clone()).collect()
    }

    #[test]
    fn rust_rename_is_a_rename() {
        let old = "fn greet(name: &str) -> String {\n    format!(\"hi {name}\")\n}\n";
        let new = "fn welcome(name: &str) -> String {\n    format!(\"hi {name}\")\n}\n";
        let evs = events_for(Lang::Rust, old, new);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, "function-renamed");
        assert_eq!(evs[0].subject, "greet");
        assert!(evs[0].detected);
    }

    #[test]
    fn rust_rename_with_body_edit_still_reads_as_rename() {
        // The Mnemosyne weakness: a rename in the same save as an edit.
        let old = "fn greet(name: &str) -> String {\n    format!(\"hi {name}\")\n}\n";
        let new = "fn welcome(name: &str) -> String {\n    let msg = format!(\"hi {name}\");\n    msg.to_uppercase()\n}\n";
        let evs = events_for(Lang::Rust, old, new);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].kind, "function-renamed");
        assert_eq!(evs[0].subject, "greet");
    }

    #[test]
    fn rust_delete_plus_unrelated_add_is_not_a_rename() {
        let old = "fn greet(name: &str) -> String {\n    format!(\"hi {name}\")\n}\n";
        let new = "fn tally(items: &[i64]) -> i64 {\n    items.iter().sum()\n}\n";
        let evs = events_for(Lang::Rust, old, new);
        assert!(evs.iter().any(|e| e.kind == "function-removed"));
        assert!(evs.iter().any(|e| e.kind == "function-added"));
        assert!(!evs.iter().any(|e| e.kind == "function-renamed"));
    }

    #[test]
    fn rust_signature_and_body_changes_are_separate_events() {
        let old = "fn add(a: i64, b: i64) -> i64 {\n    a + b\n}\n";
        let new = "fn add(a: i64, b: i64, c: i64) -> i64 {\n    a + b + c\n}\n";
        let evs = events_for(Lang::Rust, old, new);
        assert!(evs.iter().any(|e| e.kind == "signature-changed"));
        assert!(evs.iter().any(|e| e.kind == "body-changed"));
    }

    #[test]
    fn rust_move_is_detected_and_adds_are_not_moves() {
        let old = "fn one() {}\nfn two() {}\nfn three() {}\n";
        let new = "fn two() {}\nfn three() {}\nfn one() {}\n";
        let evs = events_for(Lang::Rust, old, new);
        let moved: Vec<&SemEvent> = evs
            .iter()
            .filter(|e| e.kind == "block-moved")
            .collect();
        assert_eq!(moved.len(), 1);
        assert_eq!(moved[0].subject, "one");
    }

    #[test]
    fn rust_adding_a_function_above_does_not_move_the_rest() {
        let old = "fn one() {}\nfn two() {}\n";
        let new = "fn zero() {}\nfn one() {}\nfn two() {}\n";
        let evs = events_for(Lang::Rust, old, new);
        assert!(!evs.iter().any(|e| e.kind == "block-moved"));
        assert!(evs.iter().any(|e| e.kind == "function-added"));
    }

    #[test]
    fn python_rename_and_class_method() {
        let old = "def greet(name):\n    return f\"hi {name}\"\n\nclass Box:\n    def open(self):\n        return True\n";
        let new = "def welcome(name):\n    return f\"hi {name}\"\n\nclass Box:\n    def open(self):\n        return True\n";
        let evs = events_for(Lang::Python, old, new);
        assert_eq!(kinds(&evs), vec!["function-renamed"]);
        assert_eq!(evs[0].subject, "greet");
    }

    #[test]
    fn typescript_interface_add_and_import_change() {
        let old = "import { a } from \"./x\";\n\nexport interface Shape {\n  w: number;\n}\n";
        let new = "import { a, b } from \"./x\";\n\nexport interface Shape {\n  w: number;\n}\n\nexport interface Colored {\n  color: string;\n}\n";
        let evs = events_for(Lang::TypeScript, old, new);
        assert!(evs.iter().any(|e| e.kind == "import-changed"));
        assert!(evs
            .iter()
            .any(|e| e.kind == "type-added" && e.subject == "Colored"));
    }

    #[test]
    fn unparseable_side_makes_no_add_or_remove_claims() {
        // The old side does not parse, so the engine cannot know
        // whether `broken` is new. It says nothing rather than
        // claiming an addition.
        let old = "fn broken( {\n";
        let new = "fn broken() {}\n";
        let evs = events_for(Lang::Rust, old, new);
        assert!(evs.is_empty(), "{evs:?}");
    }

    #[test]
    fn empty_functions_do_not_rename_into_each_other() {
        let evs = events_for(Lang::Rust, "fn a() {}\n", "fn b() {}\n");
        assert!(evs.iter().any(|e| e.kind == "function-removed"), "{evs:?}");
        assert!(evs.iter().any(|e| e.kind == "function-added"), "{evs:?}");
        assert!(!evs.iter().any(|e| e.kind == "function-renamed"), "{evs:?}");
        let evs = events_for(
            Lang::Python,
            "def a():\n    pass\n",
            "def b():\n    pass\n",
        );
        assert!(!evs.iter().any(|e| e.kind == "function-renamed"), "{evs:?}");
    }

    #[test]
    fn cross_language_lookalikes_do_not_pair_as_moves() {
        let py = functions_in(
            "a.py",
            b"def tally(items):\n    total = 0\n    for item in items:\n        total += item.price\n    return total\n",
        );
        let rs = functions_in(
            "a.rs",
            b"fn tally(items: &[Item]) -> i64 { let mut total = 0; for item in items { total += item.price; } total }\n",
        );
        assert_eq!(py.len(), 1);
        assert_eq!(rs.len(), 1);
        assert!(rename_match(&py[0], &rs[0]).is_none());
    }

    #[test]
    fn tsx_jsx_parses_and_extension_case_is_ignored() {
        let old = "export function App() { return <div className=\"x\">hello world</div>; }\n";
        let new = "export function Root() { return <div className=\"x\">hello world</div>; }\n";
        let evs = analyze("App.TSX", old.as_bytes(), new.as_bytes());
        assert!(
            evs.iter().any(|e| e.kind == "function-renamed"),
            "{evs:?}"
        );
        assert_eq!(language_for("notes.RS"), Some(Lang::Rust));
        assert_eq!(language_for("rs"), None);
        assert_eq!(language_for("archive.tar.gz"), None);
    }

    #[test]
    fn unsupported_language_falls_back_to_nothing() {
        let evs = analyze("notes.md", b"# hi\n".as_slice(), b"# hi there\n".as_slice());
        assert!(evs.is_empty());
    }
}
