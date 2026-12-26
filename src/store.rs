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
    pub kind: String, // created, modified, deleted, snapshot, symlink, too-large, restored
    pub lines_added: Option<i64>,
    pub lines_removed: Option<i64>,
    // Unix permission bits when captured, so a restore can put the
    // executable bit back. None for older stores and other platforms.
    pub mode: Option<i64>,
    // File mtime in unix millis when captured, when known.
    pub mtime_ms: Option<i64>,
}

// One row of the file list: a path and the shape of its latest version.
#[derive(Debug)]
pub struct FileSummary {
    pub path: String,
    pub versions: i64,
    pub latest_kind: String,
    pub latest_size: i64,
    pub latest_at: i64,
    pub pinned: bool,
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

// What a prune removed, or would remove on a dry run. Bytes freed
// counts the recorded sizes of the orphan chunks collected.
#[derive(Debug, Default)]
pub struct PruneReport {
    pub versions_removed: i64,
    pub chunks_removed: i64,
    pub bytes_freed: i64,
    // Versions a rule would have removed but a pin protected.
    pub kept_pinned: i64,
    // True when this was a dry run and nothing was removed. The
    // counts then say what a real prune would remove.
    pub dry_run: bool,
}

// What a content search found, and what it had to skip. Skips are
// counted, never silent: a search that skipped binary or oversized
// contents must not read as proof the text is nowhere.
#[derive(Debug, Default)]
pub struct ContentSearch {
    pub hits: Vec<ContentHit>,
    pub skipped_binary: i64,
    pub skipped_oversized: i64,
    pub skipped_unreadable: i64,
}

// What a verify found. A problem line names the files it touches
// wherever the index can say which files those are.
#[derive(Debug, Default)]
pub struct VerifyReport {
    pub chunks_checked: i64,
    pub contents_checked: i64,
    pub problems: Vec<String>,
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
    // A read-only open never migrates, creates schema, or writes.
    read_only: bool,
    // When set, add_version stamps exactly this time. Rewind uses
    // it so its snapshot batch sorts strictly after everything
    // recorded before it and its post-rewind captures strictly
    // after the snapshots, however long the phases take.
    clock_stamp: Option<i64>,
    // Whether the versions table has the mode/mtime columns yet. A
    // read-only open of an older store selects NULL for them
    // instead of failing or migrating.
    has_version_meta: bool,
}

// What the key check encrypts. Unlocking a store means deriving the
// key from the passphrase and finding this exact text under it.
const KEY_CHECK_PLAIN: &[u8] = b"undoscope key check";

// Argon2 parameters are pinned here and recorded in the index of a
// new store, so a dependency bump that changes the library defaults
// cannot silently change the cost for new stores or lock old ones
// out. These are the argon2 crate defaults as of the first release.
#[derive(Debug, Clone, Copy)]
struct KdfParams {
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
}

const KDF_DEFAULT: KdfParams = KdfParams {
    m_cost: 19_456,
    t_cost: 2,
    p_cost: 1,
};

impl KdfParams {
    fn encode(&self) -> String {
        format!("{},{},{}", self.m_cost, self.t_cost, self.p_cost)
    }

    // Parameters come out of the index, which a crafted store can
    // fill with anything. Out-of-range values are damage, and are
    // refused before they can turn an unlock into a memory or CPU
    // denial of service.
    fn decode(text: &str) -> Option<KdfParams> {
        let mut parts = text.split(',');
        let m_cost: u32 = parts.next()?.parse().ok()?;
        let t_cost: u32 = parts.next()?.parse().ok()?;
        let p_cost: u32 = parts.next()?.parse().ok()?;
        if parts.next().is_some()
            || !(8..=262_144).contains(&m_cost)
            || !(1..=10).contains(&t_cost)
            || !(1..=8).contains(&p_cost)
        {
            return None;
        }
        Some(KdfParams {
            m_cost,
            t_cost,
            p_cost,
        })
    }
}

fn derive_key(passphrase: &str, salt: &[u8]) -> io::Result<[u8; 32]> {
    derive_key_with(passphrase, salt, KDF_DEFAULT)
}

fn derive_key_with(passphrase: &str, salt: &[u8], kdf: KdfParams) -> io::Result<[u8; 32]> {
    if passphrase.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an empty passphrase does not protect a store; choose a passphrase",
        ));
    }
    let params = argon2::Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("the store's key parameters are damaged: {e}")))?;
    let mut key = [0u8; 32];
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("key derivation failed: {e}")))?;
    Ok(key)
}

// Sealing binds the ciphertext to what it is for: a chunk is sealed
// with its own hash as associated data, the key check with its own
// label. A ciphertext copied under another chunk's name then fails
// to decrypt instead of restoring the wrong bytes. Chunks sealed
// before this binding existed carry no associated data; unseal
// still reads those, and the hash check on every read is what
// catches a swapped legacy chunk.
fn seal_aad(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, AeadCore, KeyInit, OsRng, Payload};
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    let nonce = chacha20poly1305::XChaCha20Poly1305::generate_nonce(&mut OsRng);
    let mut out = nonce.to_vec();
    out.extend_from_slice(
        &cipher
            .encrypt(&nonce, Payload { msg: plain, aad })
            .expect("encrypting an in-memory chunk cannot fail"),
    );
    out
}

fn unseal_aad(key: &[u8; 32], stored: &[u8], aad: &[u8]) -> io::Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    if stored.len() < 24 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a stored chunk is shorter than its nonce",
        ));
    }
    let cipher = chacha20poly1305::XChaCha20Poly1305::new(key.into());
    let nonce = chacha20poly1305::XNonce::from_slice(&stored[..24]);
    let attempt = |aad: &[u8]| {
        cipher.decrypt(
            nonce,
            Payload {
                msg: &stored[24..],
                aad,
            },
        )
    };
    match attempt(aad) {
        Ok(plain) => Ok(plain),
        // A chunk sealed before associated data was bound has none.
        // Reading it is safe only because every caller hash-checks
        // the result against the chunk's name.
        Err(_) if !aad.is_empty() => attempt(b"").map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "a stored chunk did not decrypt (wrong key, or the store is damaged)",
            )
        }),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a stored chunk did not decrypt (wrong key, or the store is damaged)",
        )),
    }
}

// Chunk payloads carry a codec marker in the index, one per chunk:
// 0 is the plain bytes, which is all any store up to v2.0 ever wrote,
// and 1 is a DEFLATE payload. Old and new chunks coexist in one store
// because the reader believes the marker, not the file. Compression
// is flate2 over the pure-Rust miniz_oxide backend, so the codec
// builds the same on every platform with no C toolchain involved.
const CODEC_RAW: i64 = 0;
const CODEC_DEFLATE: i64 = 1;

// Chunks under a kilobyte are stored raw whatever they hold: the
// framing of a compressed block costs a fixed slice of every chunk,
// and at that size the saving is a handful of bytes at best.
const COMPRESS_FLOOR: usize = 1024;

fn compress(part: &[u8]) -> Vec<u8> {
    use flate2::write::DeflateEncoder;
    use std::io::Write;
    let mut enc = DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    if enc.write_all(part).is_err() {
        return part.to_vec();
    }
    // A failed finish must never become an empty payload that then
    // looks smaller than the chunk and gets stored as one.
    enc.finish().unwrap_or_else(|_| part.to_vec())
}

fn decompress(stored: &[u8]) -> io::Result<Vec<u8>> {
    use flate2::read::DeflateDecoder;
    use std::io::Read;
    // A chunk this tool writes never holds more than the chunker's
    // maximum of plain bytes, so the decode is capped there. A
    // crafted payload that expands past the cap is damage, not
    // data, and it is rejected without being allowed to fill
    // memory on the way.
    let mut out = Vec::new();
    DeflateDecoder::new(stored)
        .take(crate::chunk::MAX as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("a stored chunk did not decompress: {e}"),
            )
        })?;
    if out.len() > crate::chunk::MAX {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "a stored chunk decompresses past the largest chunk this tool writes",
        ));
    }
    Ok(out)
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


// A new store directory and index are owner-only on Unix: a plain
// store holds file contents and an encrypted store's index holds
// paths and event subjects, neither of which other local users need
// to read. Existing stores keep whatever mode they already have;
// changing modes under a running setup would be a surprise.
#[cfg(unix)]
fn restrict_dir(dir: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
}

#[cfg(not(unix))]
fn restrict_dir(_dir: &Path) {}

#[cfg(unix)]
fn restrict_file(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_file(_path: &Path) {}

// Syncs a directory so a rename inside it survives a power loss.
// Unix only; on Windows the file sync before the rename is what
// this build can promise, and the README scope note says so.
#[cfg(unix)]
fn sync_dir(dir: &Path) {
    if let Ok(f) = fs::File::open(dir) {
        let _ = f.sync_all();
    }
}

#[cfg(not(unix))]
fn sync_dir(_dir: &Path) {}


// The largest stored chunk file this tool writes: the chunker's
// maximum of plain bytes, plus DEFLATE framing, plus the encryption
// nonce and tag. Anything larger on disk is damage or a plant, and
// is refused before it is read into memory.
const MAX_STORED_CHUNK: usize = crate::chunk::MAX + 4096;

fn read_capped(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let meta = fs::metadata(path)?;
    if meta.len() > cap as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{} is {} bytes, larger than any chunk this tool writes",
                path.display(),
                meta.len()
            ),
        ));
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    fs::File::open(path)?
        .take(cap as u64 + 1)
        .read_to_end(&mut buf)?;
    if buf.len() > cap {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{} grew past the largest chunk size while being read", path.display()),
        ));
    }
    Ok(buf)
}

// Writes one chunk file durably: a unique temp name (two writers of
// the same chunk must not truncate each other's temp file), the
// bytes synced before the rename, and the directory synced after,
// so a power loss cannot leave the index naming a chunk that never
// reached the disk.
fn write_chunk_file(path: &Path, stored: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "chunk path has no parent folder")
    })?;
    let parent_existed = parent.exists();
    fs::create_dir_all(parent)?;
    if !parent_existed {
        restrict_dir(parent);
    }
    let unique = format!(
        "{}.{}.part",
        path.file_name().unwrap_or_default().to_string_lossy(),
        std::process::id()
    );
    // A random suffix as well as the pid: one process can hold two
    // stores, and threads in it can write the same chunk at once.
    let mut rand = [0u8; 8];
    {
        use chacha20poly1305::aead::rand_core::RngCore;
        chacha20poly1305::aead::OsRng.fill_bytes(&mut rand);
    }
    let tmp = parent.join(format!("{unique}-{}", hex_encode(&rand)));
    {
        let mut file = fs::File::create(&tmp)?;
        file.write_all(stored)?;
        file.sync_all()?;
    }
    restrict_file(&tmp);
    match fs::rename(&tmp, path) {
        Ok(()) => {
            sync_dir(parent);
            Ok(())
        }
        Err(e) => {
            // On Windows a rename over an existing file fails, and
            // rewriting a damaged chunk is exactly that case. The
            // caller holds the store write lock, so no other writer
            // of this chunk is mid-rename: remove the old file and
            // rename again. A crash in between leaves a missing
            // chunk that verify reports and the next capture of the
            // same content rewrites.
            if path.exists() && fs::remove_file(path).is_ok() {
                match fs::rename(&tmp, path) {
                    Ok(()) => {
                        sync_dir(parent);
                        return Ok(());
                    }
                    Err(e2) => {
                        let _ = fs::remove_file(&tmp);
                        return Err(e2);
                    }
                }
            }
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

impl Store {
    pub fn open(dir: &Path, create: bool) -> io::Result<Store> {
        Self::open_inner(dir, create, None, None, false)
    }

    // A true read-only open for timeline, search, show, diff, stats
    // and verify: it creates nothing, migrates nothing, and writes
    // nothing, so it works on a read-only filesystem and a read
    // command cannot damage a store by opening it. A store old
    // enough to need migration refuses here and says so; opening it
    // with watch or prune performs the migration first.
    pub fn open_readonly(dir: &Path) -> io::Result<Store> {
        Self::open_inner(dir, false, None, None, true)
    }

    pub fn open_encrypted_readonly(dir: &Path, passphrase: &str) -> io::Result<Store> {
        Self::open_encrypted_inner(dir, false, passphrase, true)
    }

    // Opens a store that is protected by a passphrase, or creates one
    // when `create` is set and no store is there yet. A wrong
    // passphrase fails here, cleanly, before anything is read. An
    // empty passphrase is refused everywhere: a store keyed by the
    // empty string is not protected, whatever the prompt said.
    pub fn open_encrypted(dir: &Path, create: bool, passphrase: &str) -> io::Result<Store> {
        Self::open_encrypted_inner(dir, create, passphrase, false)
    }

    fn open_encrypted_inner(
        dir: &Path,
        create: bool,
        passphrase: &str,
        read_only: bool,
    ) -> io::Result<Store> {
        if passphrase.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "an empty passphrase does not protect a store; choose a passphrase",
            ));
        }
        if dir.join("index.db").exists() {
            // The salt sits in the index, which is readable by design;
            // it is not a secret, it just makes each store's key its own.
            let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
            let conn = Connection::open_with_flags(dir.join("index.db"), flags)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let meta = |key: &str| -> Option<String> {
                conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                    r.get(0)
                })
                .optional()
                .ok()
                .flatten()
            };
            let salt_hex = meta("kdf_salt");
            let kdf = match meta("kdf_params") {
                Some(text) => KdfParams::decode(&text).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "the store's key parameters are damaged",
                    )
                })?,
                None => KDF_DEFAULT,
            };
            drop(conn);
            match salt_hex {
                Some(hex) => {
                    let salt = hex_decode(&hex).ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidData, "the store's key salt is damaged")
                    })?;
                    if salt.len() < 8 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "the store's key salt is damaged",
                        ));
                    }
                    let key = derive_key_with(passphrase, &salt, kdf)?;
                    Self::open_inner(dir, false, Some(key), None, read_only)
                }
                None => Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "this store is not encrypted; open it without a passphrase",
                )),
            }
        } else if create && !read_only {
            use chacha20poly1305::aead::rand_core::RngCore;
            let mut salt = [0u8; 16];
            chacha20poly1305::aead::OsRng.fill_bytes(&mut salt);
            let key = derive_key(passphrase, &salt)?;
            Self::open_inner(dir, true, Some(key), Some(&salt), false)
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
        Self::open_inner(dir, create, Some(key), None, false)
    }

    // Whether the store at `dir` is an encrypted one. A plain metadata
    // peek: it never creates the file and never needs the passphrase.
    // The salt and key check count as evidence on their own: if the
    // encrypted flag was flipped or removed in the index, the store
    // is still an encrypted store and must not open plain, or new
    // captures would write plaintext chunks into it.
    pub fn is_encrypted(dir: &Path) -> bool {
        let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        let Ok(conn) = Connection::open_with_flags(dir.join("index.db"), flags) else {
            return false;
        };
        let meta = |key: &str| -> Option<String> {
            conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()
            .ok()
            .flatten()
        };
        meta("encrypted").as_deref() == Some("1")
            || meta("kdf_salt").is_some()
            || meta("key_check").is_some()
    }

    // Whether a store exists at `dir` yet, without creating anything.
    // The CLI uses it to ask for a new passphrase twice only when a
    // store is actually being created.
    pub fn exists(dir: &Path) -> bool {
        dir.join("index.db").exists()
    }

    fn open_inner(
        dir: &Path,
        create: bool,
        key: Option<[u8; 32]>,
        fresh_salt: Option<&[u8]>,
        read_only: bool,
    ) -> io::Result<Store> {
        let fresh = !dir.join("index.db").exists();
        if create && !read_only {
            fs::create_dir_all(dir.join("chunks"))?;
            if fresh {
                restrict_dir(dir);
                restrict_dir(&dir.join("chunks"));
            }
        } else if fresh {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no undoscope store at {}", dir.display()),
            ));
        }
        // The store directory is canonical from here on. A relative
        // or symlinked --store inside the watched folder used to
        // defeat the walker's store exclusion, and the store then
        // captured itself. Canonical-to-canonical comparisons are
        // the only kind the rest of the code makes.
        let dir = dir
            .canonicalize()
            .unwrap_or_else(|_| dir.to_path_buf());
        let conn = if read_only {
            let flags = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
            Connection::open_with_flags(dir.join("index.db"), flags)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
        } else {
            Connection::open(dir.join("index.db"))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
        };
        conn.execute_batch("PRAGMA busy_timeout = 5000;")
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        if !read_only {
            // WAL with FULL synchronous: a history tool's index must
            // not acknowledge a version that a power loss then takes
            // back. Chunk files are synced before they are renamed
            // into place, for the same reason.
            conn.execute_batch(
                "PRAGMA journal_mode = WAL;
                 PRAGMA synchronous = FULL;",
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        // Read what the index already says before writing anything:
        // the format version, and whether this store has ever been
        // encrypted. Both decide whether opening may proceed at all,
        // and a wrong passphrase must fail before any migration
        // touches the store.
        let table_exists = |name: &str| -> io::Result<bool> {
            let n: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
                    params![name],
                    |r| r.get(0),
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            Ok(n > 0)
        };
        let meta_of = |conn: &Connection, key: &str| -> io::Result<Option<String>> {
            if !table_exists("meta")? {
                return Ok(None);
            }
            conn.query_row("SELECT value FROM meta WHERE key = ?1", params![key], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
        };
        if let Some(format) = meta_of(&conn, "format")? {
            let version: i64 = format.trim().parse().map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("the store format marker '{format}' is damaged"),
                )
            })?;
            if version > 2 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "this store uses format {version}, newer than this build understands (2); upgrade undoscope to open it"
                    ),
                ));
            }
        }
        let encrypted_flag = meta_of(&conn, "encrypted")?.as_deref() == Some("1");
        let has_salt = meta_of(&conn, "kdf_salt")?.is_some();
        let key_check = meta_of(&conn, "key_check")?;
        let ever_encrypted = encrypted_flag || has_salt || key_check.is_some();
        if fresh_salt.is_none() && ever_encrypted {
            match &key {
                None => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "this store is encrypted; a passphrase is needed to open it",
                    ))
                }
                Some(key) => {
                    let ok = key_check
                        .as_deref()
                        .and_then(hex_decode)
                        .map(|bytes| {
                            unseal_aad(key, &bytes, b"undoscope key check")
                                .map(|p| p == KEY_CHECK_PLAIN)
                                .unwrap_or(false)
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
        } else if fresh_salt.is_none() && key.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "this store is not encrypted; open it without a passphrase",
            ));
        }
        if read_only {
            // A read-only open of a store that still needs schema or
            // migration work refuses plainly instead of failing later
            // with a missing-table error, and instead of writing.
            for table in ["meta", "files", "versions", "events", "contents", "chunks", "content_chunks", "moments", "pins"] {
                if !table_exists(table)? {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "this store predates the current layout; open it once with watch or prune to migrate it, then read commands will work",
                    ));
                }
            }
            for (table, column) in [("chunks", "codec"), ("contents", "size")] {
                let n: i64 = conn
                    .query_row(
                        &format!(
                            "SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = '{column}'"
                        ),
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                if n == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "this store predates the current layout; open it once with watch or prune to migrate it, then read commands will work",
                    ));
                }
            }
            if table_exists("blobs")? {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "this store predates the current layout; open it once with watch or prune to migrate it, then read commands will work",
                ));
            }
            let has_version_meta = {
                let n: i64 = conn
                    .query_row(
                        "SELECT COUNT(*) FROM pragma_table_info('versions') WHERE name IN ('mode','mtime_ms')",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                n == 2
            };
            return Ok(Store {
                dir,
                conn,
                key,
                read_only: true,
                clock_stamp: None,
                has_version_meta,
            });
        }
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS meta (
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
                 lines_removed INTEGER,
                 mode INTEGER,
                 mtime_ms INTEGER
             );
             CREATE INDEX IF NOT EXISTS versions_file ON versions(file_id, id);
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
             CREATE TABLE IF NOT EXISTS contents (
                 hash TEXT PRIMARY KEY,
                 size INTEGER
             );
             CREATE TABLE IF NOT EXISTS chunks (
                 hash TEXT PRIMARY KEY,
                 size INTEGER NOT NULL,
                 codec INTEGER NOT NULL DEFAULT 0
             );
             CREATE TABLE IF NOT EXISTS content_chunks (
                 content_hash TEXT NOT NULL,
                 seq INTEGER NOT NULL,
                 chunk_hash TEXT NOT NULL,
                 PRIMARY KEY (content_hash, seq)
             );
             CREATE INDEX IF NOT EXISTS content_chunks_chunk ON content_chunks(chunk_hash);
             CREATE TABLE IF NOT EXISTS moments (
                 name TEXT PRIMARY KEY,
                 at INTEGER NOT NULL
             );
             CREATE TABLE IF NOT EXISTS pins (
                 path TEXT PRIMARY KEY
             );",
        )
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        // Columns an older store may lack, added by hand. Existing
        // rows keep NULL: a value that was never recorded is not
        // invented now.
        for (table, column, decl) in [
            ("chunks", "codec", "INTEGER NOT NULL DEFAULT 0"),
            ("contents", "size", "INTEGER"),
            ("versions", "mode", "INTEGER"),
            ("versions", "mtime_ms", "INTEGER"),
        ] {
            let has: i64 = conn
                .query_row(
                    &format!(
                        "SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = '{column}'"
                    ),
                    [],
                    |r| r.get(0),
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            if has == 0 {
                conn.execute_batch(&format!(
                    "ALTER TABLE {table} ADD COLUMN {column} {decl};"
                ))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            }
        }
        let mut store = Store {
            dir,
            conn,
            key,
            read_only: false,
            clock_stamp: None,
            has_version_meta: true,
        };
        if fresh {
            restrict_file(&store.dir.join("index.db"));
        }
        if let Some(salt) = fresh_salt {
            // A store being born encrypted: write the salt, the key
            // parameters, and the key check the next unlock will
            // verify against.
            let key = key.expect("a fresh encrypted store always has a key");
            store.set_meta("encrypted", "1")?;
            store.set_meta("kdf_salt", &hex_encode(salt))?;
            store.set_meta("kdf_params", &KDF_DEFAULT.encode())?;
            store.set_meta(
                "key_check",
                &hex_encode(&seal_aad(&key, KEY_CHECK_PLAIN, b"undoscope key check")),
            )?;
        } else if ever_encrypted && !encrypted_flag {
            // The flag was flipped or removed but the salt and key
            // check prove this store is encrypted, and the key just
            // verified. Repair the flag so nothing downstream can
            // mistake it for a plain store.
            store.set_meta("encrypted", "1")?;
        }
        // Migration runs only now: after the format check and after
        // the passphrase has been verified, never before either.
        store.migrate_blobs()?;
        if store.meta("format")?.as_deref() != Some("2") {
            store.set_meta("format", "2")?;
        }
        Ok(store)
    }

    // Refuses a write on a read-only store with a plain message
    // instead of SQLite's.
    fn ensure_writable(&self) -> io::Result<()> {
        if self.read_only {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "this store was opened read-only",
            ))
        } else {
            Ok(())
        }
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    // Runs `f` inside one BEGIN IMMEDIATE transaction, unless one is
    // already open on this connection. The immediate lock is what
    // serialises capture against prune across processes: prune
    // decides what is orphaned and capture records a version naming
    // a content under the same lock, so neither can act on a state
    // the other is halfway through changing.
    pub fn with_write_lock<T>(
        &mut self,
        f: impl FnOnce(&mut Store) -> io::Result<T>,
    ) -> io::Result<T> {
        self.ensure_writable()?;
        if !self.conn.is_autocommit() {
            return f(self);
        }
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        match f(self) {
            Ok(value) => {
                self.conn
                    .execute_batch("COMMIT")
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                Ok(value)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    // The same lock for callers holding only a shared reference
    // (cross-file move detection). SQLite serialises on the
    // connection either way; this is about the transaction scope.
    pub fn with_write_lock_ref<T>(
        &self,
        f: impl FnOnce(&Store) -> io::Result<T>,
    ) -> io::Result<T> {
        self.ensure_writable()?;
        if !self.conn.is_autocommit() {
            return f(self);
        }
        self.conn
            .execute_batch("BEGIN IMMEDIATE")
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        match f(self) {
            Ok(value) => {
                self.conn
                    .execute_batch("COMMIT")
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                Ok(value)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    // Stamps future versions at exactly this time until cleared.
    // See the clock_stamp field.
    pub fn set_clock_stamp(&mut self, stamp: Option<i64>) {
        self.clock_stamp = stamp;
    }

    pub fn max_captured_at(&self) -> io::Result<i64> {
        let max: Option<i64> = self
            .conn
            .query_row("SELECT MAX(captured_at) FROM versions", [], |r| r.get(0))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(max.unwrap_or(0))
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
        self.ensure_writable()?;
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
        let mut rows: Vec<(String, i64)> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT hash, size FROM blobs")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let found = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in found {
                rows.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        // Every blob is read and hash-checked before anything is
        // dropped. A blob that is missing, unreadable, the wrong
        // size, or not the content its row names aborts the whole
        // migration with the old layout left exactly as it was:
        // dropping the table first and discovering the damage after
        // is how a migration becomes the data loss.
        let mut blobs: Vec<(String, Vec<u8>)> = Vec::new();
        for (hash, size) in &rows {
            if !is_hash(hash) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the old store layout holds a blob row named '{hash}', which is not a content hash; migration stopped and the old layout was kept"
                    ),
                ));
            }
            let path = self.dir.join("blobs").join(&hash[..2]).join(hash);
            let bytes = fs::read(&path).map_err(|e| {
                io::Error::new(
                    e.kind(),
                    format!(
                        "the old store layout is missing blob {hash} ({e}); migration stopped and the old layout was kept"
                    ),
                )
            })?;
            if bytes.len() as i64 != *size
                || blake3::hash(&bytes).to_hex().to_string() != *hash
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "blob {hash} in the old store layout does not match its row; migration stopped and the old layout was kept"
                    ),
                ));
            }
            blobs.push((hash.clone(), bytes));
        }
        for (hash, bytes) in &blobs {
            let stored = self.put_content(bytes)?;
            if stored != *hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "blob {hash} did not store under its own hash; migration stopped and the old layout was kept"
                    ),
                ));
            }
            // Prove the migrated content reads back before the old
            // copy is allowed to go.
            if self.read_content(hash)? != *bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "blob {hash} did not read back after migration; migration stopped and the old layout was kept"
                    ),
                ));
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
        self.ensure_writable()?;
        // A root that is not valid UTF-8 cannot be recorded exactly,
        // and a lossy recording would point restores at a different
        // folder. Refuse plainly instead of merging histories.
        let root_text = root.to_str().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "the watched folder path is not valid UTF-8, so its history cannot be recorded exactly",
            )
        })?;
        self.conn
            .execute(
                "INSERT INTO meta(key, value) VALUES ('root', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                params![root_text],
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

    // The bytes a chunk file will hold, and the codec marker that
    // goes with them in the index. Compression comes first and
    // encryption wraps it, so an encrypted store compresses exactly
    // like a plain one. A chunk that compression would not shrink
    // (incompressible bytes, or one under the floor) is stored raw:
    // the marker says which happened, per chunk.
    fn encode_chunk(&self, chunk_hash: &str, part: &[u8]) -> (Vec<u8>, i64) {
        let (payload, codec) = if part.len() >= COMPRESS_FLOOR {
            let squeezed = compress(part);
            if squeezed.len() < part.len() {
                (squeezed, CODEC_DEFLATE)
            } else {
                (part.to_vec(), CODEC_RAW)
            }
        } else {
            (part.to_vec(), CODEC_RAW)
        };
        match &self.key {
            Some(key) => (seal_aad(key, &payload, chunk_hash.as_bytes()), codec),
            None => (payload, codec),
        }
    }

    fn decode_chunk(&self, chunk_hash: &str, stored: &[u8], codec: i64) -> io::Result<Vec<u8>> {
        let payload = match &self.key {
            Some(key) => unseal_aad(key, stored, chunk_hash.as_bytes())?,
            None => stored.to_vec(),
        };
        match codec {
            CODEC_RAW => {
                if payload.len() > crate::chunk::MAX {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "a stored chunk is larger than the largest chunk this tool writes",
                    ));
                }
                Ok(payload)
            }
            CODEC_DEFLATE => decompress(&payload),
            // A marker this build does not know is damage, and it is
            // reported as one. Guessing raw would hand the caller
            // bytes that are not the content, with no sign of it.
            _ => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("a stored chunk carries a codec this build does not know: {codec}"),
            )),
        }
    }

    // Works out how a chunk file with no index row was encoded. That
    // shape arises when a write landed but the process died before
    // the row did. The file is decoded both ways and the reading
    // whose bytes hash back to the chunk's name wins. Neither
    // matching means the file is damaged; the caller rewrites it
    // from the bytes in hand rather than recording the damage.
    fn sniff_codec(&self, chunk_hash: &str, stored: &[u8]) -> Option<i64> {
        for codec in [CODEC_RAW, CODEC_DEFLATE] {
            if let Ok(plain) = self.decode_chunk(chunk_hash, stored, codec) {
                if blake3::hash(&plain).to_hex().to_string() == chunk_hash {
                    return Some(codec);
                }
            }
        }
        None
    }

    // Stores a content and returns its hash, the BLAKE3 of the whole
    // content. The content is cut into chunks (see chunk.rs); each
    // chunk is written once, under its own hash, and shared by every
    // content that contains it. A write goes to a temp name first so a
    // crash mid-write never leaves a truncated chunk under its final
    // name. In an encrypted store the chunk file holds ciphertext and
    // its recorded size is the size on disk, nonce and tag included.
    pub fn put_content(&mut self, bytes: &[u8]) -> io::Result<String> {
        self.ensure_writable()?;
        // The whole put is one immediate transaction. A crash or a
        // second process capturing the same new content can no
        // longer leave half a content_chunks list behind that every
        // retry then dies on: either the content lands whole or it
        // does not land, and a partial list left by an older build
        // is repaired below instead of being fatal forever.
        if self.conn.is_autocommit() {
            let owned = bytes.to_vec();
            return self.with_write_lock(|store| store.put_content_inner(&owned));
        }
        self.put_content_inner(bytes)
    }

    fn put_content_inner(&mut self, bytes: &[u8]) -> io::Result<String> {
        let hash = blake3::hash(bytes).to_hex().to_string();
        let parts = crate::chunk::split(bytes);
        let mut want: Vec<String> = Vec::with_capacity(parts.len());
        for part in &parts {
            let chunk_hash = blake3::hash(part).to_hex().to_string();
            self.ensure_chunk(&chunk_hash, part)?;
            want.push(chunk_hash);
        }
        // The recorded chunk list must equal the split, exactly. A
        // partial or wrong list (an interrupted put from an older
        // build, a crafted index) is replaced, not trusted and not
        // fatal.
        let mut have: Vec<String> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT chunk_hash FROM content_chunks WHERE content_hash = ?1 ORDER BY seq",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map(params![hash], |r| r.get::<_, String>(0))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                have.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        if have != want {
            self.conn
                .execute(
                    "DELETE FROM content_chunks WHERE content_hash = ?1",
                    params![hash],
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for (seq, chunk_hash) in want.iter().enumerate() {
                self.conn
                    .execute(
                        "INSERT INTO content_chunks(content_hash, seq, chunk_hash)
                         VALUES (?1, ?2, ?3)
                         ON CONFLICT(content_hash, seq) DO UPDATE SET chunk_hash = excluded.chunk_hash",
                        params![hash, seq as i64, chunk_hash],
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            }
        }
        self.conn
            .execute(
                "INSERT INTO contents(hash, size) VALUES (?1, ?2)
                 ON CONFLICT(hash) DO UPDATE SET size = excluded.size",
                params![hash, bytes.len() as i64],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(hash)
    }

    // Makes sure one chunk is really on disk, exactly as its hash
    // says. A recorded chunk whose file is missing, truncated, or
    // bit-rotted is rewritten from the bytes in hand: the caller
    // has the correct content, and discarding it while trusting a
    // damaged file is how damage became permanent. An orphan file
    // with no row is kept only if it decodes back to its name.
    fn ensure_chunk(&mut self, chunk_hash: &str, part: &[u8]) -> io::Result<()> {
        let path = self.chunk_path(chunk_hash);
        let recorded: Option<(i64, i64)> = self
            .conn
            .query_row(
                "SELECT size, codec FROM chunks WHERE hash = ?1",
                params![chunk_hash],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let healthy = |store: &Store, size: i64, codec: i64| -> bool {
            let Ok(meta) = fs::metadata(&path) else {
                return false;
            };
            if meta.len() as i64 != size || size < 0 || size as usize > MAX_STORED_CHUNK {
                return false;
            }
            let Ok(stored) = read_capped(&path, MAX_STORED_CHUNK) else {
                return false;
            };
            match store.decode_chunk(chunk_hash, &stored, codec) {
                Ok(plain) => blake3::hash(&plain).to_hex().to_string() == chunk_hash,
                Err(_) => false,
            }
        };
        let (size, codec) = match recorded {
            Some((size, codec)) if healthy(self, size, codec) => (size, codec),
            _ => {
                // No row, or a row whose file does not check out. An
                // orphan file that decodes to its name is adopted;
                // anything else is rewritten from `part`.
                let adopted = if recorded.is_none() && path.exists() {
                    read_capped(&path, MAX_STORED_CHUNK).ok().and_then(|stored| {
                        self.sniff_codec(chunk_hash, &stored)
                            .map(|codec| (stored.len() as i64, codec))
                    })
                } else {
                    None
                };
                match adopted {
                    Some(sc) => sc,
                    None => {
                        let (stored, codec) = self.encode_chunk(chunk_hash, part);
                        write_chunk_file(&path, &stored)?;
                        (stored.len() as i64, codec)
                    }
                }
            }
        };
        self.conn
            .execute(
                "INSERT INTO chunks(hash, size, codec) VALUES (?1, ?2, ?3)
                 ON CONFLICT(hash) DO UPDATE SET size = excluded.size, codec = excluded.codec",
                params![chunk_hash, size, codec],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(())
    }

    // Reassembles a content from its chunks, in order, verifying as
    // it goes: every decoded chunk must hash to its name and the
    // whole must hash to the content hash. A swapped, tampered, or
    // bit-rotted chunk is an error here, never silently restored
    // bytes. The empty content has no chunks and reads back as no
    // bytes.
    pub fn read_content(&self, hash: &str) -> io::Result<Vec<u8>> {
        let mut chunks: Vec<(i64, String, i64, Option<i64>)> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT cc.seq, cc.chunk_hash, COALESCE(c.codec, 0), c.size
                     FROM content_chunks cc
                     LEFT JOIN chunks c ON c.hash = cc.chunk_hash
                     WHERE cc.content_hash = ?1 ORDER BY cc.seq",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map(params![hash], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                    ))
                })
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                chunks.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        let recorded: Option<Option<i64>> = self
            .conn
            .query_row("SELECT size FROM contents WHERE hash = ?1", params![hash], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        if chunks.is_empty() {
            return match recorded {
                Some(Some(n)) if n > 0 => Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "the index recorded {n} bytes for content {hash} but lists no chunks for it"
                    ),
                )),
                Some(_) => {
                    if blake3::hash(&[]).to_hex().to_string() == hash {
                        Ok(Vec::new())
                    } else {
                        Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "content {hash} lists no chunks and is not the empty content"
                            ),
                        ))
                    }
                }
                None => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no content {hash} in this store"),
                )),
            };
        }
        if recorded.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("content {hash} lists chunks but has no content row"),
            ));
        }
        let cap = recorded.flatten();
        if let Some(cap) = cap {
            if cap < 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("content {hash} has a negative recorded size"),
                ));
            }
        }
        let mut out = Vec::new();
        for (seq, (want_seq, chunk_hash, codec, size)) in chunks.iter().enumerate() {
            if *want_seq != seq as i64 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("content {hash} has a gap in its chunk list at position {seq}"),
                ));
            }
            if size.is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("content {hash} lists a chunk the index has no row for"),
                ));
            }
            // The stored size is capped before anything is read: a
            // crafted index or a planted huge file must not turn a
            // read into an out-of-memory kill.
            let stored = read_capped(&self.chunk_path(chunk_hash), MAX_STORED_CHUNK)?;
            if let Some(size) = size {
                if stored.len() as i64 != *size {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "a chunk of content {hash} is {} bytes on disk, the index says {size}",
                            stored.len()
                        ),
                    ));
                }
            }
            let plain = self.decode_chunk(chunk_hash, &stored, *codec)?;
            if blake3::hash(&plain).to_hex().to_string() != *chunk_hash {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "a chunk of content {hash} does not hash to its name; the store is damaged and the content was not returned"
                    ),
                ));
            }
            if let Some(cap) = cap {
                if out.len() as i64 + plain.len() as i64 > cap {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!(
                            "content {hash} reads back past the {cap} bytes recorded for it"
                        ),
                    ));
                }
            }
            out.extend_from_slice(&plain);
        }
        if let Some(cap) = cap {
            if out.len() as i64 != cap {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!(
                        "content {hash} reads back as {} bytes, the index recorded {cap}",
                        out.len()
                    ),
                ));
            }
        }
        if blake3::hash(&out).to_hex().to_string() != hash {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "content {hash} does not hash to its name; the store is damaged and the content was not returned"
                ),
            ));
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
        self.add_version_meta(
            path,
            hash,
            size,
            kind,
            lines_added,
            lines_removed,
            captured_at,
            None,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_version_meta(
        &mut self,
        path: &str,
        hash: Option<&str>,
        size: i64,
        kind: &str,
        lines_added: Option<i64>,
        lines_removed: Option<i64>,
        captured_at: i64,
        mode: Option<i64>,
        mtime_ms: Option<i64>,
    ) -> io::Result<i64> {
        self.ensure_writable()?;
        let captured_at = self.clock_stamp.unwrap_or(captured_at);
        self.conn
            .execute(
                "INSERT OR IGNORE INTO files(path) VALUES (?1)",
                params![path],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        self.conn
            .execute(
                "INSERT INTO versions(file_id, hash, size, captured_at, kind, lines_added, lines_removed, mode, mtime_ms)
                 VALUES ((SELECT id FROM files WHERE path = ?1), ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![path, hash, size, captured_at, kind, lines_added, lines_removed, mode, mtime_ms],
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
            mode: row.get(8)?,
            mtime_ms: row.get(9)?,
        })
    }

    fn version_cols(&self) -> &'static str {
        if self.has_version_meta {
            "v.id, f.path, v.hash, v.size, v.captured_at, v.kind, v.lines_added, v.lines_removed, v.mode, v.mtime_ms"
        } else {
            "v.id, f.path, v.hash, v.size, v.captured_at, v.kind, v.lines_added, v.lines_removed, NULL, NULL"
        }
    }

    pub fn latest_version(&self, path: &str) -> io::Result<Option<Version>> {
        let sql = format!(
            "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
             WHERE f.path = ?1 ORDER BY v.id DESC LIMIT 1",
            self.version_cols()
        );
        self.conn
            .query_row(&sql, params![path], Self::row_to_version)
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    pub fn version_by_id(&self, id: i64) -> io::Result<Option<Version>> {
        let sql = format!(
            "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id WHERE v.id = ?1",
            self.version_cols()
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
            self.version_cols()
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

    pub fn versions_for_limit(&self, path: &str, limit: i64) -> io::Result<Vec<Version>> {
        let sql = format!(
            "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
             WHERE f.path = ?1 ORDER BY v.id DESC LIMIT ?2",
            self.version_cols()
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map(params![path, limit], Self::row_to_version)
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
                     WHERE f.path = ?1 OR f.path LIKE ?2 ESCAPE '\\' ORDER BY v.id DESC LIMIT ?3",
                    self.version_cols()
                ),
                (
                    p.to_string(),
                    format!("{}/%", like_escape(p.trim_end_matches('/'))),
                    limit,
                ),
            ),
            None => (
                format!(
                    "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
                     ORDER BY v.id DESC LIMIT ?3",
                    self.version_cols()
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
        self.ensure_writable()?;
        if events.is_empty() {
            return Ok(());
        }
        // One transaction, and the version must still exist inside
        // it. Cross-file move detection runs after capture, in
        // another moment than prune: without the check, an event
        // could land on a version prune just removed and dangle.
        let own_tx = self.conn.is_autocommit();
        if own_tx {
            self.conn
                .execute_batch("BEGIN IMMEDIATE")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        let result = (|| -> io::Result<()> {
            let exists: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM versions WHERE id = ?1",
                    params![version_id],
                    |r| r.get(0),
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            if exists == 0 {
                return Ok(());
            }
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
        })();
        if own_tx {
            match &result {
                Ok(()) => {
                    self.conn
                        .execute_batch("COMMIT")
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                }
                Err(_) => {
                    let _ = self.conn.execute_batch("ROLLBACK");
                }
            }
        }
        result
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
        self.ensure_writable()?;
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
        // Text matching is done here, in Unicode lowercase, the same
        // way content search matches. SQLite LIKE is only ASCII
        // case-insensitive, so a non-ASCII query used to behave
        // differently in the two halves of one search.
        let needle = text.map(|t| t.to_lowercase());
        let mut stmt = self
            .conn
            .prepare(
                "SELECT f.path, e.version_id, v.captured_at,
                        e.kind, e.subject, e.detail, e.confidence, e.detected
                 FROM events e
                 JOIN versions v ON v.id = e.version_id
                 JOIN files f ON f.id = v.file_id
                 WHERE (?1 IS NULL OR e.kind = ?1)
                 ORDER BY e.version_id DESC, e.id DESC",
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut rows = stmt
            .query(params![kind])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        while (out.len() as i64) < limit {
            let Some(row) = rows
                .next()
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
            else {
                break;
            };
            let hit = EventHit {
                path: row.get(0).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?,
                version_id: row.get(1).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?,
                captured_at: row.get(2).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?,
                event: SemEvent {
                    kind: row.get(3).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?,
                    subject: row.get(4).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?,
                    detail: row.get(5).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?,
                    confidence: row.get(6).map_err(|e| io::Error::new(io::ErrorKind::Other, e))?,
                    detected: row
                        .get::<_, i64>(7)
                        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
                        != 0,
                },
            };
            if let Some(needle) = &needle {
                if !hit.event.subject.to_lowercase().contains(needle)
                    && !hit.event.detail.to_lowercase().contains(needle)
                {
                    continue;
                }
            }
            out.push(hit);
        }
        Ok(out)
    }

    // Versions whose content contains the text, case-insensitively.
    // Contents are scanned once per unique content, not once per version:
    // a popular content is checked once and every version holding it
    // matches. Binary contents and oversized ones are skipped and
    // counted in the report, so a search never claims a match it did
    // not actually see, and never silently claims there was none.
    // The recorded size is checked before any content is read.
    pub fn search_content(&self, text: &str, limit: i64) -> io::Result<Vec<ContentHit>> {
        Ok(self.search_content_report(text, limit)?.hits)
    }

    pub fn search_content_report(&self, text: &str, limit: i64) -> io::Result<ContentSearch> {
        let mut report = ContentSearch::default();
        if text.is_empty() || limit < 1 {
            return Ok(report);
        }
        const SEARCH_MAX: i64 = 8 * 1024 * 1024;
        let needle = text.to_lowercase();
        // Per unique content: the snippet if it matched, or why it
        // was skipped. Skips count once per content, not per version.
        enum Seen {
            Snippet(Option<String>),
            Binary,
            Oversized,
            Unreadable,
        }
        let mut by_hash: std::collections::HashMap<String, Seen> =
            std::collections::HashMap::new();
        let mut stmt = self
            .conn
            .prepare(&format!(
                "SELECT {} FROM versions v JOIN files f ON f.id = v.file_id
                 WHERE v.hash IS NOT NULL AND v.kind != 'symlink' ORDER BY v.id DESC",
                self.version_cols()
            ))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut rows = stmt
            .query([])
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        while (report.hits.len() as i64) < limit {
            let Some(row) = rows
                .next()
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?
            else {
                break;
            };
            let v = Self::row_to_version(row)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let hash = v.hash.clone().unwrap_or_default();
            if !by_hash.contains_key(&hash) {
                let seen = if v.size > SEARCH_MAX {
                    Seen::Oversized
                } else {
                    match self.read_content(&hash) {
                        Ok(bytes) => {
                            if bytes.len() as i64 > SEARCH_MAX {
                                Seen::Oversized
                            } else if bytes.contains(&0) {
                                Seen::Binary
                            } else {
                                match String::from_utf8(bytes) {
                                    Ok(content) => Seen::Snippet(
                                        content
                                            .lines()
                                            .find(|line| {
                                                line.to_lowercase().contains(&needle)
                                            })
                                            .map(|line| {
                                                let line = line.trim();
                                                if line.chars().count() > 120 {
                                                    let cut: String =
                                                        line.chars().take(117).collect();
                                                    format!("{cut}...")
                                                } else {
                                                    line.to_string()
                                                }
                                            }),
                                    ),
                                    Err(_) => Seen::Binary,
                                }
                            }
                        }
                        Err(_) => Seen::Unreadable,
                    }
                };
                match &seen {
                    Seen::Binary => report.skipped_binary += 1,
                    Seen::Oversized => report.skipped_oversized += 1,
                    Seen::Unreadable => report.skipped_unreadable += 1,
                    Seen::Snippet(_) => {}
                }
                by_hash.insert(hash.clone(), seen);
            }
            if let Some(Seen::Snippet(Some(snippet))) = by_hash.get(&hash) {
                report.hits.push(ContentHit {
                    path: v.path.clone(),
                    version_id: v.id,
                    captured_at: v.captured_at,
                    snippet: snippet.clone(),
                });
            }
        }
        Ok(report)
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
            self.version_cols()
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
                        (SELECT v2.captured_at FROM versions v2 WHERE v2.file_id = f.id ORDER BY v2.id DESC LIMIT 1),
                        EXISTS(SELECT 1 FROM pins p WHERE p.path = f.path)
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
                    pinned: row.get::<_, i64>(5)? != 0,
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
        self.ensure_writable()?;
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
    // fits). Two protections cover both: the latest version of a file is
    // never removed, whatever the rules say, because that version is the
    // file's present as far as history knows; and a pinned file keeps
    // its whole history, every version, because the user said this one
    // matters. Versions a rule would have taken but a pin saved are
    // counted in the report, so the protection is never silent.
    pub fn prune(
        &mut self,
        older_than: Option<i64>,
        max_stored_bytes: Option<i64>,
    ) -> io::Result<PruneReport> {
        self.prune_inner(older_than, max_stored_bytes, false)
    }

    // What a prune would remove, removing nothing. The counts are
    // the same counts a real prune would report, worked out by the
    // same code, so the preview cannot drift from the act.
    pub fn prune_dry_run(
        &mut self,
        older_than: Option<i64>,
        max_stored_bytes: Option<i64>,
    ) -> io::Result<PruneReport> {
        self.prune_inner(older_than, max_stored_bytes, true)
    }

    fn prune_inner(
        &mut self,
        older_than: Option<i64>,
        max_stored_bytes: Option<i64>,
        dry_run: bool,
    ) -> io::Result<PruneReport> {
        if !dry_run {
            self.ensure_writable()?;
        }
        // The decision and the row deletions happen under one
        // immediate transaction, the same lock capture records a
        // version under. A watcher capturing during prune therefore
        // either lands before the decision (and is counted) or
        // after it (and re-creates any content it names through
        // put_content, which self-heals chunk files). It can no
        // longer insert a version naming a chunk prune is deleting.
        let own_tx = self.conn.is_autocommit();
        if own_tx {
            self.conn
                .execute_batch(if dry_run { "BEGIN" } else { "BEGIN IMMEDIATE" })
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        let result = self.prune_decide(older_than, max_stored_bytes, dry_run);
        let (report, orphan_files) = match result {
            Ok(pair) => pair,
            Err(e) => {
                if own_tx {
                    let _ = self.conn.execute_batch("ROLLBACK");
                }
                return Err(e);
            }
        };
        if own_tx {
            if dry_run {
                let _ = self.conn.execute_batch("ROLLBACK");
                return Ok(report);
            }
            self.conn
                .execute_batch("COMMIT")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        if dry_run {
            return Ok(report);
        }
        // Chunk files go last, under the write lock again, each one
        // rechecked: a capture that landed after the commit and
        // re-created the chunk row keeps its file. Deleting files
        // while holding the lock is what closes the race with a
        // concurrent put_content adopting an orphan file.
        if !orphan_files.is_empty() && self.conn.is_autocommit() {
            self.conn
                .execute_batch("BEGIN IMMEDIATE")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for hash in &orphan_files {
                let referenced: i64 = self
                    .conn
                    .query_row(
                        "SELECT (SELECT COUNT(*) FROM chunks WHERE hash = ?1)
                              + (SELECT COUNT(*) FROM content_chunks WHERE chunk_hash = ?1)",
                        params![hash],
                        |r| r.get(0),
                    )
                    .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                if referenced == 0 {
                    let _ = fs::remove_file(self.chunk_path(hash));
                }
            }
            self.conn
                .execute_batch("COMMIT")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        } else {
            for hash in &orphan_files {
                let _ = fs::remove_file(self.chunk_path(hash));
            }
        }
        Ok(report)
    }

    // The prune decision and, unless this is a dry run, the row
    // deletions. Returns the report and the chunk hashes whose
    // files are now orphaned. Runs inside the caller's transaction.
    fn prune_decide(
        &mut self,
        older_than: Option<i64>,
        max_stored_bytes: Option<i64>,
        dry_run: bool,
    ) -> io::Result<(PruneReport, Vec<String>)> {
        let pinned = self.pinned_paths()?;
        let mut versions: Vec<(i64, Option<String>, i64, bool, String)> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT v.id, v.hash, v.captured_at,
                            v.id = (SELECT v2.id FROM versions v2
                                    WHERE v2.file_id = v.file_id
                                    ORDER BY v2.id DESC LIMIT 1),
                            f.path
                     FROM versions v JOIN files f ON f.id = v.file_id
                     ORDER BY v.id ASC",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, i64>(3)? != 0,
                        r.get::<_, String>(4)?,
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
                chunk_sizes.insert(h, s.max(0));
            }
        }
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
        let mut all_contents: Vec<String> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT hash FROM contents")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                all_contents.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        let mut content_refs: std::collections::HashMap<String, i64> = std::collections::HashMap::new();
        for (_, hash, _, _, _) in &versions {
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
        // The cap counts only chunks live history references.
        // Pre-existing orphans are collected as their own step
        // below; counting them against the cap used to doom live
        // versions to compensate for garbage, and returning early
        // when nothing was doomed left the garbage in place while
        // reporting success.
        let mut stored: i64 = chunk_sizes
            .iter()
            .filter(|(hash, _)| chunk_refs.get(*hash).cloned().unwrap_or(0) > 0)
            .map(|(_, size)| *size)
            .sum();
        let mut doomed: std::collections::HashSet<i64> = std::collections::HashSet::new();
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
        let mut kept_pinned: std::collections::HashSet<i64> = std::collections::HashSet::new();
        if let Some(cutoff) = older_than {
            for (id, hash, at, latest, path) in &versions {
                if !latest && *at < cutoff {
                    if pinned.contains(path) {
                        kept_pinned.insert(*id);
                        continue;
                    }
                    doom(*id, hash, &mut doomed, &mut stored);
                }
            }
        }
        if let Some(cap) = max_stored_bytes {
            for (id, hash, _, latest, path) in &versions {
                if stored <= cap {
                    break;
                }
                if *latest || doomed.contains(id) {
                    continue;
                }
                if pinned.contains(path) {
                    kept_pinned.insert(*id);
                    continue;
                }
                doom(*id, hash, &mut doomed, &mut stored);
            }
        }
        // Contents no surviving version names, and chunks no
        // surviving content lists. This includes orphans that were
        // already there before this prune, whatever the rules did.
        let dead_contents: Vec<String> = all_contents
            .iter()
            .filter(|h| content_refs.get(*h).cloned().unwrap_or(0) == 0)
            .cloned()
            .collect();
        let orphans: Vec<(String, i64)> = chunk_sizes
            .iter()
            .filter(|(hash, _)| chunk_refs.get(*hash).cloned().unwrap_or(0) == 0)
            .map(|(hash, size)| (hash.clone(), *size))
            .collect();
        let report = PruneReport {
            versions_removed: doomed.len() as i64,
            chunks_removed: orphans.len() as i64,
            bytes_freed: orphans.iter().map(|(_, size)| *size).sum(),
            kept_pinned: kept_pinned.len() as i64,
            dry_run,
        };
        let orphan_files: Vec<String> = orphans.iter().map(|(hash, _)| hash.clone()).collect();
        if dry_run {
            return Ok((report, orphan_files));
        }
        for id in &doomed {
            self.conn
                .execute("DELETE FROM events WHERE version_id = ?1", params![id])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            self.conn
                .execute("DELETE FROM versions WHERE id = ?1", params![id])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        for hash in &dead_contents {
            self.conn
                .execute(
                    "DELETE FROM content_chunks WHERE content_hash = ?1",
                    params![hash],
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            self.conn
                .execute("DELETE FROM contents WHERE hash = ?1", params![hash])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        // Chunk lists naming contents that do not exist at all are
        // orphans too; clear them so their chunks can be collected
        // on this pass rather than the next.
        self.conn
            .execute(
                "DELETE FROM content_chunks
                 WHERE content_hash NOT IN (SELECT hash FROM contents)",
                [],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        for (hash, _) in &orphans {
            self.conn
                .execute("DELETE FROM chunks WHERE hash = ?1", params![hash])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        Ok((report, orphan_files))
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

    // Named moments: a label pinned to a point in time, so a rewind
    // can be aimed by name. The name is data, never a path: it is
    // validated as a label (see valid_moment_name) and only ever a
    // bound parameter.
    // Returns true when an existing moment of the same name was
    // replaced, so the caller can say so instead of silently
    // moving a label someone may rewind to.
    pub fn add_moment(&mut self, name: &str, at: i64) -> io::Result<bool> {
        self.ensure_writable()?;
        let existed = self.moment_at(name)?.is_some();
        self.conn
            .execute(
                "INSERT INTO moments(name, at) VALUES (?1, ?2)
                 ON CONFLICT(name) DO UPDATE SET at = excluded.at",
                params![name, at],
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(existed)
    }

    pub fn moments(&self) -> io::Result<Vec<(String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, at FROM moments ORDER BY at DESC, name")
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    pub fn moment_at(&self, name: &str) -> io::Result<Option<i64>> {
        self.conn
            .query_row("SELECT at FROM moments WHERE name = ?1", params![name], |r| {
                r.get(0)
            })
            .optional()
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    // Pins: the files whose whole history prune must keep. A pin is
    // keyed by the recorded path, the same key every other lookup uses.
    pub fn set_pinned(&mut self, path: &str, pinned: bool) -> io::Result<()> {
        self.ensure_writable()?;
        if pinned {
            self.conn
                .execute("INSERT OR IGNORE INTO pins(path) VALUES (?1)", params![path])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        } else {
            self.conn
                .execute("DELETE FROM pins WHERE path = ?1", params![path])
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        }
        Ok(())
    }

    pub fn is_pinned(&self, path: &str) -> io::Result<bool> {
        let n: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM pins WHERE path = ?1",
                params![path],
                |r| r.get(0),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        Ok(n > 0)
    }

    pub fn pinned_paths(&self) -> io::Result<std::collections::HashSet<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT path FROM pins")
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map([], |r| r.get::<_, String>(0))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = std::collections::HashSet::new();
        for row in rows {
            out.insert(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    pub fn pinned_count(&self) -> io::Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM pins", [], |r| r.get(0))
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
    }

    // The event kinds this store actually holds, for filters that
    // should offer what is there rather than a fixed list.
    pub fn event_kinds(&self) -> io::Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT kind FROM events ORDER BY kind")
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

    // Versions carrying at least one event of a kind, newest first:
    // the timeline's kind filter, and the same data search --kind
    // lists from the other side.
    pub fn versions_with_event_kind(&self, kind: &str, limit: i64) -> io::Result<Vec<Version>> {
        let sql = format!(
            "SELECT DISTINCT {} FROM versions v JOIN files f ON f.id = v.file_id
             JOIN events e ON e.version_id = v.id
             WHERE e.kind = ?1 ORDER BY v.id DESC LIMIT ?2",
            self.version_cols()
        );
        let mut stmt = self
            .conn
            .prepare(&sql)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let rows = stmt
            .query_map(params![kind, limit], Self::row_to_version)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
        }
        Ok(out)
    }

    // Re-reads the whole store and checks it against itself: every
    // chunk file is there, is the size the index claims, and decodes
    // to bytes that hash back to its name; every content reassembles
    // to its own hash; every version names a content that exists.
    // Problems are reported in the user's words where the index can
    // supply them: the files a broken chunk or content belongs to.
    pub fn verify(&self) -> io::Result<VerifyReport> {
        let mut report = VerifyReport::default();
        // Which files a content belongs to, through the versions that
        // name it, so a problem can name them.
        let mut paths_for: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT DISTINCT v.hash, f.path FROM versions v
                     JOIN files f ON f.id = v.file_id WHERE v.hash IS NOT NULL",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                let (hash, path) = row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                paths_for.entry(hash).or_default().push(path);
            }
        }
        // A crafted index can hold a "hash" of any length or script;
        // shortening one for display goes through get(), never a
        // slice that could land inside a character.
        let short = |h: &str| -> String { h.get(..12).unwrap_or(h).to_string() };
        let name_paths = |paths: Option<&Vec<String>>| -> String {
            match paths {
                Some(ps) if !ps.is_empty() => {
                    let shown: Vec<&str> = ps.iter().take(3).map(|s| s.as_str()).collect();
                    let more = if ps.len() > 3 {
                        format!(", and {} more", ps.len() - 3)
                    } else {
                        String::new()
                    };
                    format!(" (used by {}{})", shown.join(", "), more)
                }
                _ => String::new(),
            }
        };
        // Which contents each chunk belongs to, for the same naming.
        let mut contents_for_chunk: std::collections::HashMap<String, Vec<String>> =
            std::collections::HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT DISTINCT chunk_hash, content_hash FROM content_chunks")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                let (chunk, content) = row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                contents_for_chunk.entry(chunk).or_default().push(content);
            }
        }
        let chunk_paths = |chunk: &str| -> String {
            let mut ps: Vec<String> = Vec::new();
            if let Some(contents) = contents_for_chunk.get(chunk) {
                for c in contents {
                    if let Some(paths) = paths_for.get(c) {
                        for p in paths {
                            if !ps.contains(p) {
                                ps.push(p.clone());
                            }
                        }
                    }
                }
            }
            name_paths(Some(&ps))
        };

        // Every chunk: present, the size the index claims, and its
        // decoded bytes hash back to its name.
        let mut chunk_rows: Vec<(String, i64, i64)> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT hash, size, codec FROM chunks")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                chunk_rows.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        for (hash, size, codec) in &chunk_rows {
            report.chunks_checked += 1;
            if *size < 0 || *size as usize > MAX_STORED_CHUNK {
                report.problems.push(format!(
                    "chunk {} has a recorded size of {size}, which no chunk this tool writes has{}",
                    short(hash),
                    chunk_paths(hash)
                ));
                continue;
            }
            let stored = match read_capped(&self.chunk_path(hash), MAX_STORED_CHUNK) {
                Ok(b) => b,
                Err(_) => {
                    report.problems.push(format!(
                        "chunk {} is missing its file{}",
                        short(hash),
                        chunk_paths(hash)
                    ));
                    continue;
                }
            };
            if stored.len() as i64 != *size {
                report.problems.push(format!(
                    "chunk {} is {} bytes on disk, the index says {}{}",
                    short(hash),
                    stored.len(),
                    size,
                    chunk_paths(hash)
                ));
                continue;
            }
            match self.decode_chunk(hash, &stored, *codec) {
                Ok(plain) => {
                    let actual = blake3::hash(&plain).to_hex().to_string();
                    if actual != *hash {
                        report.problems.push(format!(
                            "chunk {} decodes to bytes that hash to {}, not to its name{}",
                            short(hash),
                            short(&actual),
                            chunk_paths(hash)
                        ));
                    }
                }
                Err(e) => {
                    report.problems.push(format!(
                        "chunk {} does not decode: {}{}",
                        short(hash),
                        e,
                        chunk_paths(hash)
                    ));
                }
            }
        }

        // Every content: its chunk list names chunks that exist, and
        // the reassembled bytes hash back to the content's name.
        let mut content_rows: Vec<String> = Vec::new();
        {
            let mut stmt = self
                .conn
                .prepare("SELECT hash FROM contents")
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| r.get::<_, String>(0))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                content_rows.push(row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?);
            }
        }
        for hash in &content_rows {
            report.contents_checked += 1;
            let missing: i64 = self
                .conn
                .query_row(
                    "SELECT COUNT(*) FROM content_chunks cc
                     WHERE cc.content_hash = ?1
                       AND NOT EXISTS (SELECT 1 FROM chunks c WHERE c.hash = cc.chunk_hash)",
                    params![hash],
                    |r| r.get(0),
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            if missing > 0 {
                report.problems.push(format!(
                    "content {} lists {} chunk(s) the index has no row for{}",
                    short(hash),
                    missing,
                    name_paths(paths_for.get(hash))
                ));
                continue;
            }
            match self.read_content(hash) {
                Ok(bytes) => {
                    let actual = blake3::hash(&bytes).to_hex().to_string();
                    if actual != *hash {
                        report.problems.push(format!(
                            "content {} reassembles to bytes that hash to {}, not to its name{}",
                            short(hash),
                            short(&actual),
                            name_paths(paths_for.get(hash))
                        ));
                    }
                }
                Err(e) => {
                    report.problems.push(format!(
                        "content {} cannot be read back: {}{}",
                        short(hash),
                        e,
                        name_paths(paths_for.get(hash))
                    ));
                }
            }
        }

        // Every version names a content that exists, and every
        // version belongs to a file row.
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT v.id, f.path, v.hash FROM versions v
                     JOIN files f ON f.id = v.file_id
                     WHERE v.hash IS NOT NULL
                       AND NOT EXISTS (SELECT 1 FROM contents c WHERE c.hash = v.hash)",
                )
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            let rows = stmt
                .query_map([], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                })
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
            for row in rows {
                let (id, path, hash) = row.map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
                report.problems.push(format!(
                    "version #{id} of {path} names content {}, which is not in the store",
                    short(&hash)
                ));
            }
        }
        let orphans: i64 = self
            .conn
            .query_row(
                "SELECT COUNT(*) FROM versions
                 WHERE file_id NOT IN (SELECT id FROM files)",
                [],
                |r| r.get(0),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
        if orphans > 0 {
            report
                .problems
                .push(format!("{orphans} version(s) point at file rows that do not exist"));
        }
        // The rest of what verify's description implies: rows that
        // point at nothing, values no writer here produces, and
        // files on disk the index does not know about.
        let count = |sql: &str| -> io::Result<i64> {
            self.conn
                .query_row(sql, [], |r| r.get(0))
                .map_err(|e| io::Error::new(io::ErrorKind::Other, e))
        };
        let dangling_lists = count(
            "SELECT COUNT(*) FROM content_chunks cc
             WHERE NOT EXISTS (SELECT 1 FROM contents c WHERE c.hash = cc.content_hash)",
        )?;
        if dangling_lists > 0 {
            report.problems.push(format!(
                "{dangling_lists} chunk-list row(s) belong to contents that do not exist"
            ));
        }
        let dangling_events = count(
            "SELECT COUNT(*) FROM events e
             WHERE NOT EXISTS (SELECT 1 FROM versions v WHERE v.id = e.version_id)",
        )?;
        if dangling_events > 0 {
            report.problems.push(format!(
                "{dangling_events} event(s) point at versions that do not exist"
            ));
        }
        let size_mismatch = count(
            "SELECT COUNT(*) FROM versions v JOIN contents c ON c.hash = v.hash
             WHERE c.size IS NOT NULL AND v.size != c.size AND v.kind != 'too-large'",
        )?;
        if size_mismatch > 0 {
            report.problems.push(format!(
                "{size_mismatch} version(s) record a size their content does not have"
            ));
        }
        let unknown_kinds = count(
            "SELECT COUNT(*) FROM versions
             WHERE kind NOT IN ('created','modified','deleted','snapshot','symlink','too-large','restored')",
        )?;
        if unknown_kinds > 0 {
            report.problems.push(format!(
                "{unknown_kinds} version(s) carry a kind this build does not know"
            ));
        }
        let negative = count(
            "SELECT (SELECT COUNT(*) FROM versions WHERE size < 0)
                  + (SELECT COUNT(*) FROM contents WHERE size < 0)
                  + (SELECT COUNT(*) FROM chunks WHERE size < 0)",
        )?;
        if negative > 0 {
            report
                .problems
                .push(format!("{negative} row(s) record a negative size"));
        }
        if let Some(format) = self.meta("format")? {
            if format.trim() != "2" {
                report.problems.push(format!(
                    "the store format marker is '{format}', not the current format 2"
                ));
            }
        }
        // Chunk files the index does not know: post-prune leaks,
        // interrupted writes, and temp files. They hold bytes no
        // version can reach, and verify should say so rather than
        // calling the store clean.
        {
            let expected: std::collections::HashSet<PathBuf> = chunk_rows
                .iter()
                .map(|(hash, _, _)| self.chunk_path(hash))
                .collect();
            let mut unknown: Vec<String> = Vec::new();
            let chunks_dir = self.dir.join("chunks");
            if let Ok(shards) = fs::read_dir(&chunks_dir) {
                for shard in shards.flatten() {
                    let shard_path = shard.path();
                    if shard_path.is_dir() {
                        if let Ok(files) = fs::read_dir(&shard_path) {
                            for file in files.flatten() {
                                let path = file.path();
                                if path.is_file() && !expected.contains(&path) {
                                    unknown.push(
                                        path.file_name()
                                            .unwrap_or_default()
                                            .to_string_lossy()
                                            .to_string(),
                                    );
                                }
                            }
                        }
                    } else if shard_path.is_file() {
                        unknown.push(
                            shard_path
                                .file_name()
                                .unwrap_or_default()
                                .to_string_lossy()
                                .to_string(),
                        );
                    }
                }
            }
            if !unknown.is_empty() {
                unknown.sort();
                let shown: Vec<&str> = unknown.iter().take(3).map(|s| s.as_str()).collect();
                let more = if unknown.len() > 3 {
                    format!(", and {} more", unknown.len() - 3)
                } else {
                    String::new()
                };
                report.problems.push(format!(
                    "{} chunk file(s) on disk are not in the index ({}{}); prune collects indexed orphans, these need a look by hand",
                    unknown.len(),
                    shown.join(", "),
                    more
                ));
            }
        }
        Ok(report)
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // Best-effort key hygiene: overwrite the key bytes when the
        // store closes instead of leaving them in freed memory.
        if let Some(key) = &mut self.key {
            for byte in key.iter_mut() {
                unsafe { std::ptr::write_volatile(byte, 0) };
            }
        }
    }
}

// Escapes the three characters SQLite's LIKE treats specially, for
// use with ESCAPE '\'. Search text and path prefixes are literal
// text to the person typing them: without this, searching for "%"
// matched every event in the store and "_" matched any one character.
fn like_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

// A moment name is a label, not a path and not a timestamp: words,
// digits, spaces and a little punctuation, up to 64 characters, and
// never all digits, so it can never be mistaken for the unix time a
// rewind also accepts.
pub fn valid_moment_name(name: &str) -> bool {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 64 {
        return false;
    }
    if name.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    // A name that reads as a date or datetime would be unreachable
    // or ambiguous as a rewind target, so it is not a valid label.
    let bytes = name.as_bytes();
    let digit = |i: usize| bytes.get(i).map(|b| b.is_ascii_digit()).unwrap_or(false);
    if bytes.len() >= 10
        && digit(0) && digit(1) && digit(2) && digit(3)
        && bytes[4] == b'-' && digit(5) && digit(6)
        && bytes[7] == b'-' && digit(8) && digit(9)
        && (bytes.len() == 10
            || ((bytes[10] == b'T' || bytes[10] == b' ')
                && digit(11) && digit(12)
                && bytes.get(13) == Some(&b':')
                && digit(14) && digit(15)))
    {
        return false;
    }
    name.chars()
        .all(|c| c.is_alphanumeric() || matches!(c, ' ' | '-' | '_' | '.'))
}

// The cutoff a prune age in days names, and the byte cap a prune
// size in MB names. Both saturate instead of overflowing: an age so
// large its span has no i64 value names a cutoff before everything
// (nothing is that old, so nothing is pruned by age), and a cap that
// large is a cap nothing exceeds. In plain arithmetic the products
// overflowed: debug builds panicked, and a release build wrapped the
// cutoff into the future, where a prune would remove nearly every
// removable version.
pub fn age_cutoff(days: i64, now: i64) -> i64 {
    match days.checked_mul(86_400_000) {
        Some(span) => now.checked_sub(span).unwrap_or(i64::MIN),
        None => i64::MIN,
    }
}

pub fn mb_cap(mb: i64) -> i64 {
    mb.checked_mul(1024 * 1024).unwrap_or(i64::MAX)
}

pub fn now_millis() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::{age_cutoff, mb_cap};

    #[test]
    fn prune_rules_saturate_instead_of_overflowing() {
        let now = 1_796_000_000_000;
        assert_eq!(age_cutoff(0, now), now);
        assert_eq!(age_cutoff(1, now), now - 86_400_000);
        // An age whose span overflows i64 is an age nothing reaches:
        // the cutoff sits before every real version.
        assert_eq!(age_cutoff(i64::MAX, now), i64::MIN);
        assert_eq!(age_cutoff(999_999_999_999_999, now), i64::MIN);
        assert_eq!(mb_cap(0), 0);
        assert_eq!(mb_cap(2), 2 * 1024 * 1024);
        assert_eq!(mb_cap(i64::MAX), i64::MAX);
        assert_eq!(mb_cap(999_999_999_999_999), i64::MAX);
    }
}
