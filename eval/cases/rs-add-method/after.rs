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
