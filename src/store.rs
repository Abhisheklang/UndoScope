use crate::semantic::SemEvent;
use rusqlite::{params, Connection, OptionalExtension};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

// A store is a directory holding two things: chunks/ with one file per
// unique chunk of content (named by its BLAKE3 hash), and index.db, a
// SQLite file that remembers which file had which content when, and
// which chunks each content is made of. A version names a whole
// content by its BLAKE3 hash; the content is stored as chunks, so two
// versions of a large file that differ in one paragraph share every
// chunk but that paragraph's.
//
// A store can be encrypted: created with a passphrase, its chunk files
// hold ciphertext and their names are keyed hashes. The index is not
// encrypted. Paths, times, sizes, content hashes and event metadata
// stay readable in index.db; only the contents are protected. The
// README spells out that threat model rather than overselling it.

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

// What a prune removed. Bytes freed counts chunk files actually deleted.
#[derive(Debug, Default)]
pub struct PruneReport {
    pub versions_removed: i64,
    pub chunks_removed: i64,
    pub bytes_freed: i64,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub files: i64,
    pub versions: i64,
    pub chunks: i64,
    pub raw_bytes: i64,    // sum of every version's size, duplicates counted
    pub stored_bytes: i64, // sum of unique chunks actually on disk
}

pub struct Store {
    dir: PathBuf,
    conn: Connection,
    // Some(key) when the store is encrypted and has been unlocked.
    // The key lives in memory only, for the life of the process.
    key: Option<[u8; 32]>,
}

// What the key check encrypts. Unlocking a store means deriving the
// key from the passphrase and finding this exact text under it.
const KEY_CHECK_PLAIN: &[u8] = b"undoscope key check";

fn derive_key(passphrase: &str, salt: &[u8]) -> io::Result<[u8; 32]> {
    let mut key = [0u8; 32];
    argon2::Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("key derivation failed: {e}")))?;
    Ok(key)
}

fn seal(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    let nonce = chacha20poly1305::XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let mut out = nonce.to_vec();
    out.extend_from_slice(
        &cipher
            .encrypt(&nonce, plain)
            .expect("encrypting an in-memory chunk cannot fail"),
    );
    out
}

fn unseal(key: &[u8; 32], stored: &[u8]) -> io::Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit};
    if stored.len() < 24 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a stored chunk is shorter than its nonce",
        ));
    }
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    let nonce = chacha20poly1305::XNonce::from_slice(&stored[..24]);
    cipher.decrypt(nonce, &stored[24..]).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "a stored chunk did not decrypt (wrong key, or the store is damaged)",
        )
    })
}

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// A content or chunk hash as this tool writes them: the lowercase
// hex of a BLAKE3 digest, 64 characters. An index row holding
// anything else was not written by this tool.
fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn hex_decode(s: &str) -> Option<Vec<u8>> {
    // Works on the bytes, not the string. What this decodes (the key
    // salt, the key check) comes out of the index, and slicing a
    // string at an even byte offset panics when the text is not
    // ASCII. Damaged text is a None here, never a crash.
    let bytes = s.as_bytes();
    if bytes.len() % 2 != 0 {
        return None;
    }
    bytes
        .chunks(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).ok()?;
            u8::from_str_radix(text, 16).ok()
        })
        .collect()
}

impl Store {
    pub fn open(dir: &Path, create: bool) -> io::Result<Store> {
        Self::open_inner(dir, create, None, None)
    }

    // Opens a store that is protected by a passphrase, or creates one
    // when `create` is set and no store is there yet. A wrong
    // passphrase fails here, cleanly, before anything is read.
    pub fn open_encrypted(dir: &Path, create: bool, passphrase: &str) -> io::Result<Store> {
        if dir.join("index.db").exists() {
            // The salt sits in the index, which is readable by design;
            // it is not a secret, it just makes each store's key its own.
            let conn = Connection::open(dir.join("index.db"))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let salt_hex: Option<String> = conn
                .query_row("SELECT value FROM meta WHERE key = 'kdf_salt'", [], |r| {
                    r.get(0)
                })
                .optional()
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            drop(conn);
            match salt_hex {
                Some(hex) => {
                    let salt = hex_decode(&hex).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "the store's key salt is damaged")
                    })?;
                    let key = derive_key(passphrase, &salt)?;
                    Self::open_inner(dir, false, Some(key), None)
                }
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "this store is not encrypted; open it without a passphrase",
                )),
            }
        } else if create {
            use chacha20poly1305::aead::rand_core::RngCore;
            let mut salt = [0u8; 16];
            chacha20poly1305::aead::OsRng.fill_bytes(&mut salt);
            let key = derive_key(passphrase, &salt)?;
            Self::open_inner(dir, true, Some(key), Some(&salt))
        } else {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no undoscope store at {}", dir.display()),
            ))
        }
    }

    // Opens an encrypted store with a key that was derived earlier.
    // The web server does this: it unlocks once at startup, then
    // reopens the store per request with the key it kept. The key
    // check in open_inner still runs, so a wrong key fails here too.
    pub fn open_keyed(dir: &Path, create: bool, key: [u8; 32]) -> io::Result<Store> {
        Self::open_inner(dir, create, Some(key), None)
    }

    // Whether the store at `dir` is an encrypted one. A plain metadata
    // peek: it never creates the file and never needs the passphrase.
    pub fn is_encrypted(dir: &Path) -> bool {
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        let Ok(conn) = Connection::open_with_flags(dir.join("index.db"), flags) else {
            return false;
        };
        conn.query_row("SELECT value FROM meta WHERE key = 'encrypted'", [], |r| {
            r.get::<_, String>(0)
        })
        .map(|v| v == "1")
        .unwrap_or(false)
    }

    fn open_inner(
        dir: &Path,
        create: bool,
        key: Option<[u8; 32]>,
        fresh_salt: Option<&[u8]>,
    ) -> io::Result<Store> {
        if create {
            fs::create_dir_all(dir.join("chunks"))?;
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
             CREATE INDEX IF NOT EXISTS events_version ON events(version_id);
             -- v2.0: a content is stored as chunks. contents lists the
             -- whole contents some version names; content_chunks says
             -- which chunks each is made of, in order; chunks is the
             -- set of chunk files on disk, sized as they lie there.
             CREATE TABLE IF NOT EXISTS contents (
                 hash TEXT PRIMARY KEY
             );
             CREATE TABLE IF NOT EXISTS chunks (
                 hash TEXT PRIMARY KEY,
                 size INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS content_chunks (
                 content_hash TEXT NOT NULL,
                 seq INTEGER NOT NULL,
                 chunk_hash TEXT NOT NULL,
                 PRIMARY KEY (content_hash, seq)
             );
             CREATE INDEX IF NOT EXISTS content_chunks_chunk ON content_chunks(chunk_hash);",
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut store = Store {
            dir: dir.to_path_buf(),
            conn,
            key,
        };
        store.migrate_blobs()?;
        if let Some(salt) = fresh_salt {
            // A store being born encrypted: write the salt and the key
            // check the next unlock will verify against.
            let key = key.expect("a fresh encrypted store always has a key");
            store.set_meta("encrypted", "1")?;
            store.set_meta("kdf_salt", &hex_encode(salt))?;
            store.set_meta("key_check", &hex_encode(&seal(&key, KEY_CHECK_PLAIN)))?;
        } else if store.meta("encrypted")?.as_deref() == Some("1") {
            match &store.key {
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "this store is encrypted; a passphrase is needed to open it",
                    ))
                }
                Some(key) => {
                    // A failed unseal here means the derived key is
                    // wrong (or the check is damaged); either way the
                    // passphrase did not unlock the store, and that is
                    // the error to report.
                    let ok = store
                        .meta("key_check")?
                        .and_then(|h| hex_decode(&h))
                        .map(|bytes| {
                            unseal(key, &bytes).map(|p| p == KEY_CHECK_PLAIN).unwrap_or(false)
                        })
                        .unwrap_or(false);
                    if !ok {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "the passphrase did not unlock this store",
                        ));
                    }
                }
            }
        } else if store.key.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "this store is not encrypted; open it without a passphrase",
            ));
        }
        if store.meta("format")?.is_none() {
            store.set_meta("format", "2")?;
        }
        Ok(store)
    }

    fn meta(&self, key: &str) -> io::Result<Option<String>> {
        self.conn
            .query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    fn set_meta(&mut self, key: &str, value: &str) -> io::Result<()> {
        self.conn
            .execute(
                "INSERT INTO meta(key, value) VALUES (?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![key, value],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(())
    }

    pub fn key(&self) -> Option<[u8; 32]> {
        self.key
    }

    // v1 stores kept one file per whole content under blobs/. If that
    // table is still here, this store predates chunking: every blob is
    // re-stored as chunks and the old layout is dropped. A content hash
    // was always the BLAKE3 of the whole content and stays one, so no
    // version row changes; the migration only moves the bytes.
    fn migrate_blobs(&mut self) -> io::Result<()> {
        let has_blobs: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'blobs'",
                [],
                |r| r.get(0),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        if has_blobs == 0 {
            return Ok(());
        }
        let mut rows: Vec<String> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT hash FROM blobs")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let found = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in found {
                rows.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        for hash in &rows {
            // A row whose hash is not a hash was not written by v1:
            // there is no blob file for it, and building a path from
            // its first two characters panics on a short one and can
            // climb out of blobs/ on a crafted one. Skip it.
            if !is_hash(hash) {
                continue;
            }
            let path = self.dir.join("blobs").join(&hash[..2]).join(hash);
            if let Ok(bytes) = fs::read(&path) {
                self.put_content(&bytes)?;
                let _ = fs::remove_file(&path);
            }
        }
        self.conn
            .execute_batch("DROP TABLE blobs;")
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let _ = fs::remove_dir_all(self.dir.join("blobs"));
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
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

    fn chunk_path(&self, chunk_hash: &str) -> PathBuf {
        // The file name is the chunk's hash. A name that is not a
        // hash can only have come from a damaged or crafted index;
        // it is hashed itself, so it still lands inside chunks/ and
        // names nothing real, instead of steering the path outside
        // the store on reads and on prune's file deletions alike.
        let fallback;
        let effective = if is_hash(chunk_hash) {
            chunk_hash
        } else {
            fallback = blake3::hash(chunk_hash.as_bytes()).to_hex().to_string();
            &fallback
        };
        // In an encrypted store the file name is a keyed hash of the
        // chunk hash, so a listing of the directory does not reveal
        // which chunks the store holds.
        let name = match &self.key {
            Some(key) => blake3::keyed_hash(key, effective.as_bytes())
                .to_hex()
                .to_string(),
            None => effective.to_string(),
        };
        self.dir.join("chunks").join(&name[..2]).join(name)
    }

    // Stores a content and returns its hash, the BLAKE3 of the whole
    // content. The content is cut into chunks (see chunk.rs); each
    // chunk is written once, under its own hash, and shared by every
    // content that contains it. A write goes to a temp name first so a
    // crash mid-write never leaves a truncated chunk under its final
    // name. In an encrypted store the chunk file holds ciphertext and
    // its recorded size is the size on disk, nonce and tag included.
    pub fn put_content(&mut self, bytes: &[u8]) -> io::Result<String> {
        let hash = blake3::hash(bytes).to_hex().to_string();
        let known: bool = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM contents WHERE hash = ?1",
                params![hash],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        if known {
            return Ok(hash);
        }
        for (seq, part) in crate::chunk::split(bytes).iter().enumerate() {
            let chunk_hash = blake3::hash(part).to_hex().to_string();
            let path = self.chunk_path(&chunk_hash);
            let size = if path.exists() {
                fs::metadata(&path)?.len() as i64
            } else {
                let stored = match &self.key {
                    Some(key) => seal(key, part),
                    None => part.to_vec(),
                };
                fs::create_dir_all(path.parent().unwrap())?;
                let tmp = path.with_extension("part");
                fs::write(&tmp, &stored)?;
                fs::rename(&tmp, &path)?;
                stored.len() as i64
            };
            self.conn
                .execute(
                    "INSERT OR IGNORE INTO chunks(hash, size) VALUES (?1, ?2)",
                    params![chunk_hash, size],
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            self.conn
                .execute(
                    "INSERT INTO content_chunks(content_hash, seq, chunk_hash)
                     VALUES (?1, ?2, ?3)",
                    params![hash, seq as i64, chunk_hash],
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        self.conn
            .execute(
                "INSERT OR IGNORE INTO contents(hash) VALUES (?1)",
                params![hash],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(hash)
    }

    // Reassembles a content from its chunks, in order. The empty
    // content has no chunks and reads back as no bytes.
    pub fn read_content(&self, hash: &str) -> io::Result<Vec<u8>> {
        let mut chunk_hashes: Vec<String> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT chunk_hash FROM content_chunks
                     WHERE content_hash = ?1 ORDER BY seq",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map(params![hash], |r| r.get::<_, String>(0))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                chunk_hashes.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        if chunk_hashes.is_empty() {
            let known: bool = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM contents WHERE hash = ?1",
                    params![hash],
                    |r| r.get::<_, i64>(0),
                )
                .map(|n| n > 0)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            if known {
                return Ok(Vec::new());
            }
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no content {hash} in this store"),
            ));
        }
        let mut out = Vec::new();
        for chunk_hash in &chunk_hashes {
            let stored = fs::read(self.chunk_path(chunk_hash))?;
            match &self.key {
                Some(key) => out.extend_from_slice(&unseal(key, &stored)?),
                None => out.extend_from_slice(&stored),
            }
        }
        Ok(out)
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
    // Contents are scanned once per unique content, not once per version:
    // a popular content is checked once and every version holding it
    // matches. Binary contents and oversized ones are skipped, so a search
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
                let bytes = self.read_content(hash).ok()?;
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

    // Retention. Removes old versions and the chunks only they referenced.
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
        // Load the shape of the store once: every version with its content hash,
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
        let mut chunk_sizes: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT hash, size FROM chunks")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                let (h, s) = row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                chunk_sizes.insert(h, s);
            }
        }
        // Which chunks each content is made of.
        let mut content_chunks: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT content_hash, chunk_hash FROM content_chunks ORDER BY content_hash, seq")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                let (content, chunk) = row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                content_chunks.entry(content).or_default().push(chunk);
            }
        }
        // Two levels of reference counting, because storage is freed
        // in two steps: a content leaves when its last version goes,
        // and a chunk leaves when its last content goes. A version
        // being doomed only shrinks the store when both counts fall.
        let mut content_refs: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        for (_, hash, _, _) in &versions {
            if let Some(h) = hash {
                *content_refs.entry(h.clone()).or_insert(0) += 1;
            }
        }
        let mut chunk_refs: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        for (content, chunks) in &content_chunks {
            if content_refs.get(content).cloned().unwrap_or(0) > 0 {
                for chunk in chunks {
                    *chunk_refs.entry(chunk.clone()).or_insert(0) += 1;
                }
            }
        }
        let mut stored: i64 = chunk_sizes.values().sum();
        let mut doomed: std::collections::HashSet<i64> = std::collections::HashSet::new();
        // Dooming is counted by hand (not a closure) because it walks
        // both reference maps at once.
        let mut doom = |id: i64,
                        hash: &Option<String>,
                        doomed: &mut std::collections::HashSet<i64>,
                        stored: &mut i64| {
            doomed.insert(id);
            if let Some(h) = hash {
                let left = content_refs.get_mut(h).map(|c| {
                    *c -= 1;
                    *c
                });
                if left == Some(0) {
                    if let Some(chunks) = content_chunks.get(h) {
                        for chunk in chunks {
                            let cleft = chunk_refs.get_mut(chunk).map(|c| {
                                *c -= 1;
                                *c
                            });
                            if cleft == Some(0) {
                                *stored -= chunk_sizes.get(chunk).cloned().unwrap_or(0);
                            }
                        }
                    }
                }
            }
        };
        if let Some(cutoff) = older_than {
            for (id, hash, at, latest) in &versions {
                if !latest && *at < cutoff {
                    doom(*id, hash, &mut doomed, &mut stored);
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
                doom(*id, hash, &mut doomed, &mut stored);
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
        // Contents no version points at any more lose their chunk
        // lists; chunks no content lists any more lose their rows and
        // their files. A chunk shared with a surviving content stays.
        let mut dead_contents: Vec<String> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT c.hash FROM contents c
                     WHERE NOT EXISTS (SELECT 1 FROM versions v WHERE v.hash = c.hash)",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                dead_contents.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        for hash in &dead_contents {
            tx.execute(
                "DELETE FROM content_chunks WHERE content_hash = ?1",
                params![hash],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            tx.execute("DELETE FROM contents WHERE hash = ?1", params![hash])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        let mut orphans: Vec<(String, i64)> = Vec::new();
        {
            let mut stmt = tx
                .prepare(
                    "SELECT c.hash, c.size FROM chunks c
                     WHERE NOT EXISTS (SELECT 1 FROM content_chunks cc WHERE cc.chunk_hash = c.hash)",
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
            tx.execute("DELETE FROM chunks WHERE hash = ?1", params![hash])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        tx.commit().map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut bytes_freed = 0i64;
        for (hash, size) in &orphans {
            if fs::remove_file(self.chunk_path(hash)).is_ok() {
                bytes_freed += size;
            }
        }
        Ok(PruneReport {
            versions_removed: doomed.len() as i64,
            chunks_removed: orphans.len() as i64,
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
            chunks: one("SELECT COUNT(*) FROM chunks")?,
            raw_bytes: one("SELECT COALESCE(SUM(size), 0) FROM versions")?,
            stored_bytes: one("SELECT COALESCE(SUM(size), 0) FROM chunks")?,
        })
    }
}

pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}
