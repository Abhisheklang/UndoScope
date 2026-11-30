use crate::semantic::SemEvent;
use rusqlite::{params, Connection, OptionalExtension};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

// A store is a directory holding two things: blobs/ with one file per unique
// piece of content (named by its BLAKE3 hash), and index.db, a SQLite file
// that remembers which file had which content when.

#[derive(Debug, Clone)]
pub struct Version {
    pub id: i64,
    pub path: String,
    pub hash: Option<String>,
    pub size: i64,
    pub captured_at: i64, // unix millis
    pub kind: String,     // created, modified, deleted, snapshot
    pub lines_added: Option<i64>,
    pub lines_removed: Option<i64>,
}

// One row of the file list: a path and the shape of its latest version.
#[derive(Debug)]
pub struct FileSummary {
    pub path: String,
    pub versions: i64,
    pub latest_kind: String,
    pub latest_size: i64,
    pub latest_at: i64,
}

// One search result: an event, with the version it belongs to.
#[derive(Debug)]
pub struct EventHit {
    pub path: String,
    pub version_id: i64,
    pub captured_at: i64,
    pub event: SemEvent,
}

// One search result: a version whose content contains the searched
// text, with the first matching line as the snippet.
#[derive(Debug)]
pub struct ContentHit {
    pub path: String,
    pub version_id: i64,
    pub captured_at: i64,
    pub snippet: String,
}

// What a prune removed. Bytes freed counts blob files actually deleted.
#[derive(Debug, Default)]
pub struct PruneReport {
    pub versions_removed: i64,
    pub blobs_removed: i64,
    pub bytes_freed: i64,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub files: i64,
    pub versions: i64,
    pub blobs: i64,
    pub raw_bytes: i64,    // sum of every version's size, duplicates counted
    pub stored_bytes: i64, // sum of unique blobs actually on disk
}

pub struct Store {
    dir: PathBuf,
    conn: Connection,
}

impl Store {
    pub fn open(dir: &Path, create: bool) -> io::Result<Store> {
        if create {
            fs::create_dir_all(dir.join("blobs"))?;
        } else if !dir.join("index.db").exists() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no undoscope store at {}", dir.display()),
            ));
        }
        let conn = Connection::open(dir.join("index.db"))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             CREATE TABLE IF NOT EXISTS meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS files (
                 id INTEGER PRIMARY KEY,
                 path TEXT NOT NULL UNIQUE
             );
             CREATE TABLE IF NOT EXISTS blobs (
                 hash TEXT PRIMARY KEY,
                 size INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS versions (
                 id INTEGER PRIMARY KEY,
                 file_id INTEGER NOT NULL REFERENCES files(id),
                 hash TEXT,
                 size INTEGER NOT NULL,
                 captured_at INTEGER NOT NULL,
                 kind TEXT NOT NULL,
                 lines_added INTEGER,
                 lines_removed INTEGER
             );
             CREATE INDEX IF NOT EXISTS versions_file ON versions(file_id, id);
             -- v0.5: one row per semantic event attached to a version.
             -- CREATE TABLE IF NOT EXISTS is the whole migration: a v0.1
             -- store gains this table the first time it is opened, and
             -- nothing already in it is touched.
             CREATE TABLE IF NOT EXISTS events (
                 id INTEGER PRIMARY KEY,
                 version_id INTEGER NOT NULL REFERENCES versions(id),
                 kind TEXT NOT NULL,
                 subject TEXT NOT NULL,
                 detail TEXT NOT NULL,
                 confidence REAL,
                 detected INTEGER NOT NULL DEFAULT 0
             );
             CREATE INDEX IF NOT EXISTS events_version ON events(version_id);",
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(Store {
            dir: dir.to_path_buf(),
            conn,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn blob_count(&self) -> io::Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM blobs", [], |r| r.get(0))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    pub fn set_root(&mut self, root: &Path) -> io::Result<()> {
        self.conn
            .execute(
                "INSERT INTO meta(key, value) VALUES ('root', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![root.to_string_lossy()],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(())
    }

    pub fn root(&self) -> io::Result<PathBuf> {
        let root: Option<String> = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'root'", [], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        root.map(PathBuf::from)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "store has no root folder"))
    }

    fn blob_path(&self, hash: &str) -> PathBuf {
        self.dir.join("blobs").join(&hash[..2]).join(hash)
    }

    // Writes the blob if it is new and returns the content hash. The write
    // goes to a temp name first so a crash mid-write never leaves a truncated
    // blob under its final name.
    pub fn put_blob(&mut self, bytes: &[u8]) -> io::Result<String> {
        let hash = blake3::hash(bytes).to_hex().to_string();
        let path = self.blob_path(&hash);
        if !path.exists() {
            fs::create_dir_all(path.parent().unwrap())?;
            let tmp = path.with_extension("part");
            fs::write(&tmp, bytes)?;
            fs::rename(&tmp, &path)?;
        }
        self.conn
            .execute(
                "INSERT OR IGNORE INTO blobs(hash, size) VALUES (?1, ?2)",
                params![hash, bytes.len() as i64],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(hash)
    }

    pub fn read_blob(&self, hash: &str) -> io::Result<Vec<u8>> {
        fs::read(self.blob_path(hash))
    }

    pub fn add_version(
        &mut self,
        path: &str,
        hash: Option<&str>,
        size: i64,
        kind: &str,
        lines_added: Option<i64>,
        lines_removed: Option<i64>,
        captured_at: i64,
    ) -> io::Result<i64> {
        self.conn
            .execute(
                "INSERT OR IGNORE INTO files(path) VALUES (?1)",
                params![path],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.conn
            .execute(
                "INSERT INTO versions(file_id, hash, size, captured_at, kind, lines_added, lines_removed)
                 VALUES ((SELECT id FROM files WHERE path = ?1), ?2, ?3, ?4, ?5, ?6, ?7)",
                params![path, hash, size, captured_at, kind, lines_added, lines_removed],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(self.conn.last_insert_rowid())
    }

    fn row_to_version(row: &rusqlite::Row) -> rusqlite::Result<Version> {
        Ok(Version {
            id: row.get(0)?,
            path: row.get(1)?,
            hash: row.get(2)?,
            size: row.get(3)?,
            captured_at: row.get(4)?,
            kind: row.get(5)?,
            lines_added: row.get(6)?,
            lines_removed: row.get(7)?,
        })
    }

    const VERSION_COLS: &'static str =
        "v.id, f.path, v.hash, v.size, v.captured_at, v.kind, v.lines_added, v.lines_removed";

    pub fn latest_version(&self, path: &str) -> io::Result<Option<Version>> {
        let sql = format!(
            "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
             WHERE f.path = ?1 ORDER BY v.id DESC LIMIT 1",
            Self::VERSION_COLS
        );
        self.conn
            .query_row(&sql, params![path], Self::row_to_version)
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    pub fn version_by_id(&self, id: i64) -> io::Result<Option<Version>> {
        let sql = format!(
            "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id WHERE v.id = ?1",
            Self::VERSION_COLS
        );
        self.conn
            .query_row(&sql, params![id], Self::row_to_version)
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    pub fn versions_for(&self, path: &str) -> io::Result<Vec<Version>> {
        let sql = format!(
            "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
             WHERE f.path = ?1 ORDER BY v.id DESC",
            Self::VERSION_COLS
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map(params![path], Self::row_to_version)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    // Recent versions across the store, optionally only under a path prefix.
    pub fn recent_versions(&self, prefix: Option<&str>, limit: i64) -> io::Result<Vec<Version>> {
        let (sql, bind) = match prefix {
            Some(p) => (
                format!(
                    "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
                     WHERE f.path = ?1 OR f.path LIKE ?2 ORDER BY v.id DESC LIMIT ?3",
                    Self::VERSION_COLS
                ),
                (p.to_string(), format!("{}/%", p.trim_end_matches('/')), limit),
            ),
            None => (
                format!(
                    "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
                     ORDER BY v.id DESC LIMIT ?3",
                    Self::VERSION_COLS
                ),
                (String::new(), String::new(), limit),
            ),
        };
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map(params![bind.0, bind.1, bind.2], Self::row_to_version)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    pub fn add_events(&self, version_id: i64, events: &[SemEvent]) -> io::Result<()> {
        for ev in events {
            self.conn
                .execute(
                    "INSERT INTO events(version_id, kind, subject, detail, confidence, detected)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                    params![
                        version_id,
                        ev.kind,
                        ev.subject,
                        ev.detail,
                        ev.confidence,
                        if ev.detected { 1 } else { 0 },
                    ],
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        Ok(())
    }

    pub fn events_for_version(&self, version_id: i64) -> io::Result<Vec<SemEvent>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT kind, subject, detail, confidence, detected
                 FROM events WHERE version_id = ?1 ORDER BY id",
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map(params![version_id], |row| {
                Ok(SemEvent {
                    kind: row.get(0)?,
                    subject: row.get(1)?,
                    detail: row.get(2)?,
                    confidence: row.get(3)?,
                    detected: row.get::<_, i64>(4)? != 0,
                })
            })
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    // Removes one event row matching kind and subject on a version.
    // Cross-file move detection uses it to take back a function-removed
    // or function-added event once the pair has been matched across
    // files and replaced with a move event.
    pub fn delete_event(&self, version_id: i64, kind: &str, subject: &str) -> io::Result<()> {
        self.conn
            .execute(
                "DELETE FROM events WHERE id = (
                     SELECT id FROM events
                     WHERE version_id = ?1 AND kind = ?2 AND subject = ?3
                     ORDER BY id LIMIT 1)",
                params![version_id, kind, subject],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(())
    }

    // Events matching a kind, a piece of text in the subject or detail,
    // or both. Either filter can be off. Newest first, capped: a history
    // search is for finding a change, not for exporting the index.
    pub fn search_events(
        &self,
        kind: Option<&str>,
        text: Option<&str>,
        limit: i64,
    ) -> io::Result<Vec<EventHit>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT f.path, e.version_id, v.captured_at,
                        e.kind, e.subject, e.detail, e.confidence, e.detected
                 FROM events e
                 JOIN versions v ON v.id = e.version_id
                 JOIN files f ON f.id = v.file_id
                 WHERE (?1 IS NULL OR e.kind = ?1)
                   AND (?2 IS NULL OR e.subject LIKE ?3 OR e.detail LIKE ?3)
                 ORDER BY e.version_id DESC LIMIT ?4",
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let like = text.map(|t| format!("%{t}%"));
        let rows = stmt
            .query_map(params![kind, text, like, limit], |row| {
                Ok(EventHit {
                    path: row.get(0)?,
                    version_id: row.get(1)?,
                    captured_at: row.get(2)?,
                    event: SemEvent {
                        kind: row.get(3)?,
                        subject: row.get(4)?,
                        detail: row.get(5)?,
                        confidence: row.get(6)?,
                        detected: row.get::<_, i64>(7)? != 0,
                    },
                })
            })
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    // Versions whose content contains the text, case-insensitively.
    // Blobs are scanned once per unique content, not once per version:
    // a popular content is checked once and every version holding it
    // matches. Binary blobs and oversized ones are skipped, so a search
    // never claims a match it did not actually see.
    pub fn search_content(&self, text: &str, limit: i64) -> io::Result<Vec<ContentHit>> {
        if text.is_empty() {
            return Ok(Vec::new());
        }
        let needle = text.to_lowercase();
        let mut versions: Vec<Version> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare(&format!(
                    "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
                     WHERE v.hash IS NOT NULL ORDER BY v.id DESC",
                    Self::VERSION_COLS
                ))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], Self::row_to_version)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                versions.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        let mut by_hash: std::collections::HashMap<String, Option<String>> =
            std::collections::HashMap::new();
        let mut out = Vec::new();
        for v in versions {
            if out.len() as i64 >= limit {
                break;
            }
            let hash = v.hash.as_deref().unwrap_or_default();
            let snippet = by_hash.entry(hash.to_string()).or_insert_with(|| {
                let bytes = self.read_blob(hash).ok()?;
                if bytes.len() > 8 * 1024 * 1024 {
                    return None;
                }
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
            if let Some(s) = snippet {
                out.push(ContentHit {
                    path: v.path.clone(),
                    version_id: v.id,
                    captured_at: v.captured_at,
                    snippet: s.clone(),
                });
            }
        }
        Ok(out)
    }

    // The path of a file that was deleted while holding this exact content,
    // if any. A new file with the same hash reads as a rename of it, which
    // is a guess (content equality is the only evidence), so the caller
    // labels it detected.
    pub fn deleted_path_for_hash(
        &self,
        hash: &str,
        exclude_path: &str,
    ) -> io::Result<Option<String>> {
        let found: Option<String> = self
            .conn
            .query_row(
                "SELECT f.path FROM versions v JOIN files f ON f.id = v.file_id
                 WHERE v.hash = ?1 AND f.path != ?2
                 AND (SELECT v2.kind FROM versions v2 WHERE v2.file_id = f.id
                      ORDER BY v2.id DESC LIMIT 1) = 'deleted'
                 ORDER BY v.id DESC LIMIT 1",
                params![hash, exclude_path],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(found)
    }

    // The version a file was in at a moment in time: the newest version
    // captured at or before it. None means the file has no recorded state
    // that far back (it was created later, as far as the index knows).
    pub fn version_at(&self, path: &str, at_millis: i64) -> io::Result<Option<Version>> {
        let sql = format!(
            "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
             WHERE f.path = ?1 AND v.captured_at <= ?2 ORDER BY v.id DESC LIMIT 1",
            Self::VERSION_COLS
        );
        self.conn
            .query_row(&sql, params![path, at_millis], Self::row_to_version)
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    pub fn all_paths(&self) -> io::Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path FROM files ORDER BY path")
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    pub fn file_summaries(&self) -> io::Result<Vec<FileSummary>> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT f.path, COUNT(v.id),
                        (SELECT v2.kind FROM versions v2 WHERE v2.file_id = f.id ORDER BY v2.id DESC LIMIT 1),
                        (SELECT v2.size FROM versions v2 WHERE v2.file_id = f.id ORDER BY v2.id DESC LIMIT 1),
                        (SELECT v2.captured_at FROM versions v2 WHERE v2.file_id = f.id ORDER BY v2.id DESC LIMIT 1)
                 FROM files f LEFT JOIN versions v ON v.file_id = f.id
                 GROUP BY f.id ORDER BY f.path",
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map([], |row| {
                Ok(FileSummary {
                    path: row.get(0)?,
                    versions: row.get(1)?,
                    latest_kind: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    latest_size: row.get::<_, Option<i64>>(3)?.unwrap_or(0),
                    latest_at: row.get::<_, Option<i64>>(4)?.unwrap_or(0),
                })
            })
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    // Capture pause is a flag in the store itself, because the watcher and
    // the web UI are separate processes sharing one index. The watcher
    // checks it between ticks; the UI flips it.
    pub fn set_paused(&mut self, paused: bool) -> io::Result<()> {
        self.conn
            .execute(
                "INSERT INTO meta(key, value) VALUES ('paused', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![if paused { "1" } else { "0" }],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(())
    }

    pub fn is_paused(&self) -> bool {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = 'paused'", [], |r| {
                r.get::<_, String>(0)
            })
            .map(|v| v == "1")
            .unwrap_or(false)
    }

    // Retention. Removes old versions and the blobs only they referenced.
    // Two rules, either can be off: an age cutoff (versions captured
    // before it go) and a size cap (oldest versions go until the store
    // fits). One protection covers both: the latest version of a file is
    // never removed, whatever the rules say, because that version is the
    // file's present as far as history knows.
    pub fn prune(
        &mut self,
        older_than: Option<i64>,
        max_stored_bytes: Option<i64>,
    ) -> io::Result<PruneReport> {
        // Load the shape of the store once: every version with its blob,
        // and whether it is the latest of its file. The rule decisions are
        // then simple counting instead of repeated queries.
        let mut versions: Vec<(i64, Option<String>, i64, bool)> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT v.id, v.hash, v.captured_at,
                            v.id = (SELECT v2.id FROM versions v2
                                    WHERE v2.file_id = v.file_id
                                    ORDER BY v2.id DESC LIMIT 1)
                     FROM versions v ORDER BY v.id ASC",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)? != 0,
                    ))
                })
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                versions.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        let mut blob_sizes: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT hash, size FROM blobs")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                let (h, s) = row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                blob_sizes.insert(h, s);
            }
        }
        // How many versions point at each blob. A blob leaves the disk
        // when this reaches zero.
        let mut refs: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        for (_, hash, _, _) in &versions {
            if let Some(h) = hash {
                *refs.entry(h.clone()).or_insert(0) += 1;
            }
        }
        let mut stored: i64 = blob_sizes.values().sum();
        let mut doomed: std::collections::HashSet<i64> = std::collections::HashSet::new();
        let doom = |id: i64, hash: &Option<String>,
                        doomed: &mut std::collections::HashSet<i64>,
                        refs: &mut std::collections::HashMap<String, i64>,
                        stored: &mut i64| {
            doomed.insert(id);
            if let Some(h) = hash {
                let left = refs.get_mut(h).map(|c| {
                    *c -= 1;
                    *c
                });
                if left == Some(0) {
                    *stored -= blob_sizes.get(h).cloned().unwrap_or(0);
                }
            }
        };
        if let Some(cutoff) = older_than {
            for (id, hash, at, latest) in &versions {
                if !latest && *at < cutoff {
                    doom(*id, hash, &mut doomed, &mut refs, &mut stored);
                }
            }
        }
        if let Some(cap) = max_stored_bytes {
            for (id, hash, _, latest) in &versions {
                if stored <= cap {
                    break;
                }
                if *latest || doomed.contains(id) {
                    continue;
                }
                doom(*id, hash, &mut doomed, &mut refs, &mut stored);
            }
        }
        if doomed.is_empty() {
            return Ok(PruneReport::default());
        }
        let tx = self
            .conn
            .transaction()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        for id in &doomed {
            tx.execute("DELETE FROM events WHERE version_id = ?1", params![id])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            tx.execute("DELETE FROM versions WHERE id = ?1", params![id])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        // Blobs no version points at any more: rows out of the index,
        // files off the disk.
        let mut orphans: Vec<(String, i64)> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT b.hash, b.size FROM blobs b
                     WHERE NOT EXISTS (SELECT 1 FROM versions v WHERE v.hash = b.hash)",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                orphans.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        for (hash, _) in &orphans {
            tx.execute("DELETE FROM blobs WHERE hash = ?1", params![hash])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        tx.commit().map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut bytes_freed = 0i64;
        for (hash, size) in &orphans {
            if fs::remove_file(self.blob_path(hash)).is_ok() {
                bytes_freed += size;
            }
        }
        Ok(PruneReport {
            versions_removed: doomed.len() as i64,
            blobs_removed: orphans.len() as i64,
            bytes_freed,
        })
    }

    pub fn stats(&self) -> io::Result<Stats> {
        let one = |sql: &str| -> io::Result<i64> {
            self.conn
                .query_row(sql, [], |r| r.get(0))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
        };
        Ok(Stats {
            files: one("SELECT COUNT(*) FROM files")?,
            versions: one("SELECT COUNT(*) FROM versions")?,
            blobs: one("SELECT COUNT(*) FROM blobs")?,
            raw_bytes: one("SELECT COALESCE(SUM(size), 0) FROM versions")?,
            stored_bytes: one("SELECT COALESCE(SUM(size), 0) FROM blobs")?,
        })
    }
}

pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
