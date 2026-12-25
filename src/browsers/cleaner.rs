//! The notification cleaner, one profile at a time: the ticked sites go from "allow" to "block"
//! (so they cannot ask again), and with "stop all sites from asking" the profile's default goes
//! to "block". The browser must be closed (the caller checks, `running`). The files are backed up
//! first (`backup`, SHA-256 of each recorded), changed whole-or-not-at-all, and read back.
//!
//! Chromium: `Preferences` parsed with serde_json (order kept, numbers as written), each ticked
//! site's `setting` 2 with `last_modified` now, written through a temp file in the same folder
//! (flushed, then `MoveFileExW` replacing). Firefox: one SQLite transaction on `permissions.sqlite`
//! (`permission` 2, `modificationTime` now, only rows still at 1), and "stop asking" as a line of
//! ours in `user.js` (created if missing).
//!
//! Undo is the inverse edit, so it works after the browser has run and rewritten its files: each
//! site still at block with our time goes back to allow with its old time; the default goes back
//! if it is still ours; our `user.js` line goes if unchanged. Anything changed since is left and
//! listed. The backup lives only while its job runs: it goes once the change
//! is done or failed with the files as they were, and stays (30 days by its PC's clock at most,
//! only folders the app made) only where a failure may have changed them or its delete failed.

use super::Kind;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// What the user asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub browser: Kind,
    pub dir: PathBuf,
    /// The profile's folder name (the backup's folder).
    pub folder: String,
    /// The ticked sites' keys, as the scan read them.
    pub sites: Vec<String>,
    pub stop_asking: bool,
}

/// One site changed: its key, how it was, and the time we wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SiteChange {
    pub key: String,
    pub shown: String,
    pub old_setting: i64,
    /// Chromium: the old `last_modified` as JSON text (None: there was none). Firefox: the old
    /// `modificationTime` in ms.
    pub old_modified: Option<String>,
    /// The time written (Chromium's microsecond string; Firefox's ms).
    pub new_modified: String,
}

/// The default changed: what it was (JSON text; None: absent, "ask") and what we wrote.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DefaultChange {
    pub old: Option<String>,
    pub new: i64,
}

/// Firefox's user.js line of ours.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserJs {
    /// The file did not exist: we made it.
    pub created: bool,
    pub line: String,
    /// prefs.js's value of the pref before (Firefox copies user.js values into it).
    pub prefs_js_before: Option<i64>,
}

/// What a clean-up changed, exactly (the journal keeps it; undo inverts it).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Done {
    pub browser: Kind,
    pub dir: PathBuf,
    pub folder: String,
    pub sites: Vec<SiteChange>,
    pub default: Option<DefaultChange>,
    pub user_js: Option<UserJs>,
    /// Sites that were no longer at "allow" when the change was made (left alone).
    pub skipped: Vec<String>,
    pub backup: Option<PathBuf>,
    /// (file name, SHA-256 hex) of each file backed up.
    pub hashes: Vec<(String, String)>,
    /// The other PCs the app started on since this backup was kept, at most
    /// `actions::BACKUP_OTHER_PCS` (Ted's rule, `Journal::old_backups`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub since: Vec<String>,
    /// The name of the PC the clean-up ran on, so a kept backup can be listed by it;
    /// None in records made before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc_name: Option<String>,
}

/// What an undo did.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Undone {
    pub restored: usize,
    /// Sites changed since (re-allowed, removed, set again): left as they are.
    pub left: Vec<String>,
    /// The default: Some(true) put back, Some(false) changed since and left, None not ours.
    pub default: Option<bool>,
}

/// The line "stop asking" adds to user.js.
pub const USER_JS_LINE: &str = "user_pref(\"permissions.default.desktop-notification\", 2); // VibeScamCheck";

fn io(e: std::io::Error) -> String {
    crate::text::clean(&e.to_string())
}

/// Write `bytes` over `path` whole or not at all: a temp file of ours in the same folder
/// (`<name>.<6 hex>.vstmp`, made create-new), flushed to disk, then moved over the old file with
/// `MoveFileExW` (replace, write through). On any failure the temp file goes and the old stays.
pub fn replace_file(path: &Path, bytes: &[u8], owner: &str) -> Result<(), String> {
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    let dir = path.parent().ok_or("no folder")?;
    let name = path.file_name().ok_or("no name")?.to_string_lossy().into_owned();
    let mut n = 0;
    let (tmp, mut f) = loop {
        let t = dir.join(format!("{name}.{owner}{}.vstmp", if n == 0 { String::new() } else { format!("-{n}") }));
        // Made new and opened as itself (FILE_FLAG_OPEN_REPARSE_POINT): a link planted at the name
        // is a name already there, never a way to make a file somewhere else.
        match std::fs::OpenOptions::new().write(true).create_new(true).custom_flags(0x0020_0000).open(&t) {
            Ok(f) => break (t, f),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && n < 20 => n += 1,
            Err(e) => return Err(io(e)),
        }
    };
    let r = f.write_all(bytes).and_then(|_| f.sync_all());
    drop(f);
    let r = r.map_err(io).and_then(|_| {
        use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW};
        let a = crate::host::wide_path(&tmp);
        let b = crate::host::wide_path(path);
        // SAFETY: two NUL-terminated paths.
        if unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) } == 0 { Err(io(std::io::Error::last_os_error())) } else { Ok(()) }
    });
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// SHA-256 of bytes (Windows' own, `BCryptHash`), lower-case hex.
pub fn sha256_hex(bytes: &[u8]) -> Option<String> {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
    let mut out = [0u8; 32];
    // SAFETY: the SHA-256 pseudo-handle, the input and a 32-byte output.
    let st = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, bytes.as_ptr(), bytes.len() as u32, out.as_mut_ptr(), 32) };
    (st == 0).then(|| out.iter().map(|b| format!("{b:02x}")).collect())
}

/// The files a clean-up changes in a profile (and, for Firefox, the ones it may write).
pub fn files_of(browser: Kind) -> &'static [&'static str] {
    match browser {
        Kind::Firefox => &["permissions.sqlite", "permissions.sqlite-wal", "user.js", "prefs.js"],
        _ => &["Preferences"],
    }
}

/// The backup folder's name: `<yyyymmdd-hhmmss>-<6 hex>` (local time, the journal id's tail).
pub fn backup_name(local: i64, id6: &str) -> String {
    let (y, m, d) = crate::autostart::dates::civil_from_days(local.div_euclid(86_400));
    let s = local.rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}-{id6}", s / 3600, (s / 60) % 60, s % 60)
}

/// A folder name the app makes for backups (`20261022-140211-a1b2c3`).
pub fn is_backup_name(n: &str) -> bool {
    let b = n.as_bytes();
    b.len() == 22 && b[8] == b'-' && b[15] == b'-' && b[..8].iter().chain(&b[9..15]).all(u8::is_ascii_digit) && b[16..].iter().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// A folder part from a profile's name: one safe path part.
fn safe_part(s: &str) -> String {
    let t: String = s.chars().map(|c| if c.is_control() || r#"\/:*?"<>|"#.contains(c) { '_' } else { c }).collect();
    let t = t.trim().trim_end_matches('.').to_string();
    if t.is_empty() || t == "." || t == ".." { "_".into() } else { t }
}

/// Where a backup goes: `<local>\backups\<MachineGuid>\<browser>\<profile folder>\<name>`.
pub fn backup_dir(local: &Path, guid: &str, browser: Kind, folder: &str, name: &str) -> PathBuf {
    local.join("backups").join(safe_part(guid)).join(browser.tag()).join(safe_part(folder)).join(name)
}

/// Copy the profile's files into `dest` (made create-new: never a folder that is there), each
/// with its SHA-256. A file that is not there is skipped. On an error the folder this call made
/// is removed again, and only that one: one that was there already is never
/// touched.
pub fn backup(p: &Plan, dest: &Path) -> Result<Vec<(String, String)>, String> {
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent).map_err(io)?;
    }
    std::fs::create_dir(dest).map_err(io)?;
    let r = backup_into(p, dest);
    if r.is_err() {
        let _ = std::fs::remove_dir_all(dest);
    }
    r
}

/// `backup` for the command line, which may run as administrator while the data folder is the
/// account's own: nothing is made or written by a path another program of the account could
/// turn elsewhere. The folders above `dest` (`backups\<PC>\<browser>\<profile>` below `local`)
/// are walked and made through the shared guard (`own_folder`: no link taken from the data folder
/// down), `dest` is made new by the handle of the folder above it and then held (shared for
/// reading and writing, never for deleting, so nobody can put a junction in its place), and each
/// copy is written and read back through that held folder's handle. On an error what this call
/// made is deleted again by handle, and only that.
pub fn backup_held(p: &Plan, local: &Path, dest: &Path) -> Result<Vec<(String, String)>, String> {
    use crate::cli_guard as guard;
    use std::ffi::OsStr;
    use std::path::Component;
    let not_made = |w: &str| format!("the backup folder could not be made ({w})");
    let parts: Option<Vec<&str>> = dest.strip_prefix(local).ok().and_then(|rel| rel.components().map(|c| if let Component::Normal(n) = c { n.to_str() } else { None }).collect());
    let parts = parts.filter(|p| p.len() == 5).ok_or_else(|| not_made("not_a_path"))?;
    let (name, above) = (parts[4], &parts[..4]);
    let parent = guard::own_folder(local, above, true).map_err(|r| not_made(r.word()))?;
    // FILE_CREATE of a folder (FILE_DIRECTORY_FILE): the name is ours, new; one already there, a
    // planted junction included, is refused, never followed.
    let claim = guard::OpenIn { access: 0x1 | 0x20 | 0x80, share: 7, disposition: 2, options: 0x1, attributes: 0 };
    let made = guard::open_in(parent.held(), OsStr::new(name), claim).map_err(|e| not_made(e.word()))?;
    let mut written: Vec<&str> = Vec::new();
    let mut folder = None;
    let r = (|| {
        let id = guard::stat_handle(&made).map_err(|e| not_made(e.word()))?.id;
        // Held from here on without delete sharing; the very folder just made, or nothing.
        let held = folder.insert(guard::own_folder(local, &parts, false).map_err(|r| not_made(r.word()))?);
        if held.held().stat().map_err(|e| not_made(e.word()))?.id != id {
            return Err(not_made("changed"));
        }
        let mut out = Vec::new();
        for f in files_of(p.browser) {
            let bytes = match super::read_capped(&p.dir.join(f)) {
                Ok(Some(b)) => b,
                Ok(None) => continue,
                Err(e) => return Err(format!("{f} could not be backed up ({e})")),
            };
            held.write(f, &bytes, false).map_err(|e| format!("{f} could not be backed up ({})", e.word()))?;
            written.push(f);
            let back = held.read_capped(f, super::MAX_FILE).map_err(|e| format!("the backup of {f} could not be read back ({})", e.word()))?;
            if back != bytes {
                return Err(format!("the backup of {f} does not read back the same"));
            }
            out.push((f.to_string(), sha256_hex(&bytes).ok_or("SHA-256 failed")?));
        }
        Ok(out)
    })();
    if r.is_err() {
        // Our copies go by the held folder's handle, then the hold is let go and the folder, now
        // empty, is opened as itself by the handle of the one above it and deleted on that handle.
        if let Some(held) = folder.take() {
            for f in &written {
                let _ = guard::delete_at(held.held(), OsStr::new(f));
            }
        }
        drop(made);
        let how = guard::OpenIn { access: 0x1_0000 | 0x80 | 0x1, share: 7, disposition: 1, options: 0x1, attributes: 0 };
        if let Ok(d) = guard::open_in(parent.held(), OsStr::new(name), how) {
            let _ = guard::delete_by_handle(&d, false);
        }
    }
    r
}

fn backup_into(p: &Plan, dest: &Path) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for f in files_of(p.browser) {
        let src = p.dir.join(f);
        let bytes = match super::read_capped(&src) {
            Ok(Some(b)) => b,
            Ok(None) => continue,
            Err(e) => return Err(format!("{f} could not be backed up ({e})")),
        };
        std::fs::write(dest.join(f), &bytes).map_err(|e| format!("{f} could not be backed up ({})", io(e)))?;
        let back = std::fs::read(dest.join(f)).map_err(|e| format!("the backup of {f} could not be read back ({})", io(e)))?;
        if back != bytes {
            return Err(format!("the backup of {f} does not read back the same"));
        }
        out.push((f.to_string(), sha256_hex(&bytes).ok_or("SHA-256 failed")?));
    }
    Ok(out)
}

// ---------- Chromium ----------

fn chromium_read(dir: &Path) -> Result<Value, String> {
    match super::chromium::read_json(&dir.join("Preferences")) {
        Ok(Some(v)) => Ok(v),
        Ok(None) => Err("Preferences is missing".into()),
        Err(e) => Err(format!("Preferences could not be read ({e}): nothing was changed")),
    }
}

fn exceptions(v: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    v.get_mut("profile")?.get_mut("content_settings")?.get_mut("exceptions")?.get_mut("notifications")?.as_object_mut()
}

/// A site's setting, read as the scan reads it (`chromium::int`: a number, a string of one or a
/// bool), so a site listed as allowed is cleaned as allowed.
fn setting_of(v: &Value) -> i64 {
    v.get("setting").and_then(super::chromium::int).unwrap_or(0)
}

/// The new `last_modified` value, in the form the old one had (Chromium writes a string).
fn time_value(old: Option<&Value>, s: &str) -> Value {
    match old {
        Some(Value::Number(_)) => Value::Number(s.parse::<serde_json::Number>().unwrap_or_else(|_| serde_json::Number::from(0))),
        _ => Value::String(s.to_string()),
    }
}

fn default_mut(v: &mut Value) -> Option<&mut serde_json::Map<String, Value>> {
    let p = v.get_mut("profile")?.as_object_mut()?;
    let d = p.entry("default_content_setting_values").or_insert_with(|| Value::Object(Default::default()));
    d.as_object_mut()
}

fn write_prefs(dir: &Path, v: &Value, owner: &str) -> Result<(), String> {
    let bytes = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    replace_file(&dir.join("Preferences"), &bytes, owner)
}

/// Clean a Chromium profile at `now` (Unix seconds). The ticked sites still at "allow" change;
/// any other is skipped and said.
pub fn chromium_apply(p: &Plan, now: i64, owner: &str) -> Result<Done, String> {
    let mut v = chromium_read(&p.dir)?;
    let stamp = super::chrome_time_string(now);
    let mut done = Done { browser: p.browser, dir: p.dir.clone(), folder: p.folder.clone(), sites: Vec::new(), default: None, user_js: None, skipped: Vec::new(), backup: None, hashes: Vec::new(), since: Vec::new(), pc_name: None };
    if let Some(ex) = exceptions(&mut v) {
        for key in &p.sites {
            match ex.get_mut(key) {
                Some(Value::Object(e)) if setting_of(&Value::Object(e.clone())) == 1 => {
                    let old_mod = e.get("last_modified").map(|x| x.to_string());
                    let new_time = time_value(e.get("last_modified"), &stamp);
                    e.insert("setting".into(), Value::Number(2.into()));
                    e.insert("last_modified".into(), new_time);
                    done.sites.push(SiteChange { key: key.clone(), shown: super::chromium::shown_origin(key), old_setting: 1, old_modified: old_mod, new_modified: stamp.clone() });
                }
                _ => done.skipped.push(super::chromium::shown_origin(key)),
            }
        }
    } else {
        done.skipped.extend(p.sites.iter().map(|k| super::chromium::shown_origin(k)));
    }
    if p.stop_asking {
        let d = default_mut(&mut v).ok_or("Preferences has no profile section: nothing was changed")?;
        let old = d.get("notifications").map(|x| x.to_string());
        if old.as_deref() != Some("2") {
            d.insert("notifications".into(), Value::Number(2.into()));
            done.default = Some(DefaultChange { old, new: 2 });
        }
    }
    if done.sites.is_empty() && done.default.is_none() {
        return Ok(done);
    }
    write_prefs(&p.dir, &v, owner)?;
    // Read back: every change is there.
    let back = chromium_read(&p.dir).map_err(|e| format!("written, but it could not be read back ({e})"))?;
    let ex = back.get("profile").and_then(|x| x.get("content_settings")).and_then(|x| x.get("exceptions")).and_then(|x| x.get("notifications"));
    for s in &done.sites {
        if ex.and_then(|e| e.get(&s.key)).map(setting_of) != Some(2) {
            return Err(format!("written, but {} does not read back as blocked", s.shown));
        }
    }
    if done.default.is_some() && back.get("profile").and_then(|x| x.get("default_content_setting_values")).and_then(|x| x.get("notifications")).map(|x| x.to_string()).as_deref() != Some("2") {
        return Err("written, but the default does not read back as blocked".into());
    }
    Ok(done)
}

/// Undo a Chromium clean-up: the inverse edit on the profile as it is now.
pub fn chromium_undo(d: &Done, owner: &str) -> Result<Undone, String> {
    let mut v = chromium_read(&d.dir)?;
    let mut u = Undone::default();
    if let Some(ex) = exceptions(&mut v) {
        for s in &d.sites {
            match ex.get_mut(&s.key) {
                Some(Value::Object(e)) if setting_of(&Value::Object(e.clone())) == 2 && e.get("last_modified").and_then(|x| match x {
                    Value::String(t) => Some(t.clone()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                }).as_deref() == Some(s.new_modified.as_str()) => {
                    e.insert("setting".into(), Value::Number(s.old_setting.into()));
                    match &s.old_modified {
                        Some(t) => {
                            e.insert("last_modified".into(), serde_json::from_str(t).unwrap_or(Value::String(t.clone())));
                        }
                        None => {
                            e.remove("last_modified");
                        }
                    }
                    u.restored += 1;
                }
                _ => u.left.push(s.shown.clone()),
            }
        }
    } else {
        u.left.extend(d.sites.iter().map(|s| s.shown.clone()));
    }
    if let Some(dc) = &d.default {
        let ours = v.get("profile").and_then(|x| x.get("default_content_setting_values")).and_then(|x| x.get("notifications")).map(|x| x.to_string()).as_deref() == Some("2");
        if ours {
            if let Some(dm) = default_mut(&mut v) {
                match &dc.old {
                    Some(t) => {
                        dm.insert("notifications".into(), serde_json::from_str(t).unwrap_or(Value::Null));
                    }
                    None => {
                        dm.remove("notifications");
                    }
                }
            }
            u.default = Some(true);
        } else {
            u.default = Some(false);
        }
    }
    if u.restored > 0 || u.default == Some(true) {
        write_prefs(&d.dir, &v, owner)?;
    }
    Ok(u)
}

// ---------- Firefox ----------

fn ff_open(dir: &Path) -> Result<rusqlite::Connection, String> {
    let db = dir.join("permissions.sqlite");
    if !db.is_file() {
        return Err("permissions.sqlite is missing".into());
    }
    let c = rusqlite::Connection::open_with_flags(&db, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|e| format!("permissions.sqlite could not be opened ({})", crate::text::clean(&e.to_string())))?;
    c.busy_timeout(std::time::Duration::from_secs(2)).map_err(|e| e.to_string())?;
    Ok(c)
}

fn read_text(p: &Path) -> Result<Option<String>, String> {
    super::read_capped(p).map(|o| o.map(|b| crate::machine::decode_text(&b)))
}

/// Missing means Firefox's default. An unreadable value cannot safely be treated as missing.
fn firefox_prefs(path: &Path) -> Result<String, String> {
    let text = read_text(path).map_err(|e| format!("Firefox's notification setting is unknown because prefs.js could not be read ({e})"))?.unwrap_or_default();
    let key = format!("\"{}\"", super::firefox::PREF);
    if text.lines().any(|line| {
        let l = line.trim_start();
        let setting = l.strip_prefix("user_pref(").or_else(|| l.strip_prefix("pref("));
        setting.is_some_and(|s| s.trim_start().starts_with(&key)) && super::firefox::pref_value(l).is_none()
    }) {
        return Err("Firefox's notification setting in prefs.js is unknown".into());
    }
    Ok(text)
}

/// Clean a Firefox profile at `now` (Unix seconds): one transaction for the sites, our line in
/// user.js for "stop asking".
pub fn firefox_apply(p: &Plan, now: i64) -> Result<Done, String> {
    firefox_work(p, now).map(|(d, _)| d)
}

/// `firefox_apply`, with what was left undone once the sites were saved and read back: from then
/// on the clean-up is done (its record holds the sites, so its Undo works), and a user.js step
/// that fails is said in the note instead.
fn firefox_work(p: &Plan, now: i64) -> Result<(Done, Option<String>), String> {
    let ms = now * 1000;
    let mut done = Done { browser: p.browser, dir: p.dir.clone(), folder: p.folder.clone(), sites: Vec::new(), default: None, user_js: None, skipped: Vec::new(), backup: None, hashes: Vec::new(), since: Vec::new(), pc_name: None };
    if !p.sites.is_empty() {
        let mut c = ff_open(&p.dir)?;
        let tx = c.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).map_err(|e| format!("permissions.sqlite is in use ({}): nothing was changed", crate::text::clean(&e.to_string())))?;
        for origin in &p.sites {
            let row: Option<(i64, Option<i64>)> = match tx.query_row("SELECT permission, modificationTime FROM moz_perms WHERE type = ?1 AND origin = ?2", rusqlite::params![super::firefox::PERM_TYPE, origin], |r| Ok((r.get(0)?, r.get(1)?))) {
                Ok(r) => Some(r),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(format!("permissions.sqlite could not be read ({}): nothing was changed", crate::text::clean(&e.to_string()))),
            };
            match row {
                Some((1, old)) => {
                    tx.execute("UPDATE moz_perms SET permission = 2, modificationTime = ?1 WHERE type = ?2 AND permission = 1 AND origin = ?3", rusqlite::params![ms, super::firefox::PERM_TYPE, origin]).map_err(|e| crate::text::clean(&e.to_string()))?;
                    done.sites.push(SiteChange { key: origin.clone(), shown: crate::text::clean_max(origin, 300), old_setting: 1, old_modified: old.map(|t| t.to_string()), new_modified: ms.to_string() });
                }
                _ => done.skipped.push(crate::text::clean_max(origin, 300)),
            }
        }
        tx.commit().map_err(|e| format!("the change could not be saved ({})", crate::text::clean(&e.to_string())))?;
        // Read back.
        for s in &done.sites {
            let back: Option<i64> = c.query_row("SELECT permission FROM moz_perms WHERE type = ?1 AND origin = ?2", rusqlite::params![super::firefox::PERM_TYPE, s.key], |r| r.get(0)).ok();
            if back != Some(2) {
                // Not as the record would say: a failure, and its backup (the files as they were)
                // is the way back.
                return Err(format!("saved, but {} does not read back as blocked", s.shown));
            }
        }
    }
    if p.stop_asking {
        let saved = !done.sites.is_empty();
        let left = |done: Done, e: String| if saved { Ok((done, Some(format!("Firefox: the sites were blocked, but other sites were not stopped from asking: {e}.")))) } else { Err(e) };
        let uj = p.dir.join("user.js");
        let existing = match read_text(&uj) {
            Ok(x) => x,
            Err(e) => return left(done, format!("user.js could not be read ({e}): the default was not changed")),
        };
        if super::firefox::pref_value(existing.as_deref().unwrap_or("")) != Some(2) {
            let prefs_js_before = match firefox_prefs(&p.dir.join("prefs.js")) {
                Ok(text) => super::firefox::pref_value(&text),
                Err(e) => return left(done, e),
            };
            let mut body = existing.clone().unwrap_or_default();
            if !body.is_empty() && !body.ends_with('\n') {
                body.push_str("\r\n");
            }
            body.push_str(USER_JS_LINE);
            body.push_str("\r\n");
            if let Err(e) = replace_file(&uj, body.as_bytes(), "vsc") {
                return left(done, e);
            }
            let ours = (UserJs { created: existing.is_none(), line: USER_JS_LINE.into(), prefs_js_before }, DefaultChange { old: existing.as_deref().and_then(super::firefox::pref_value).map(|n| n.to_string()), new: 2 });
            if read_text(&uj).ok().flatten().is_none_or(|t| !t.contains(USER_JS_LINE)) {
                // It may be there after all: recorded as written, so Undo takes it out if it is.
                done.user_js = Some(ours.0);
                done.default = Some(ours.1);
                return left(done, "user.js was written, but does not read back".into());
            }
            done.user_js = Some(ours.0);
            done.default = Some(ours.1);
        }
    }
    Ok((done, None))
}

/// Undo a Firefox clean-up: rows still at block with our time go back; our user.js line goes;
/// Firefox's copy in prefs.js goes back to the previous default while it is still our block.
pub fn firefox_undo(d: &Done) -> Result<Undone, String> {
    let mut u = Undone::default();
    let mut db = (!d.sites.is_empty()).then(|| ff_open(&d.dir)).transpose()?;
    let sites = if let Some(c) = &mut db {
        // Take the write lock before changing any files. A reader must not block the commit
        // after the default has already been restored.
        use rusqlite::TransactionBehavior;
        let mode = if d.user_js.is_some() { TransactionBehavior::Exclusive } else { TransactionBehavior::Immediate };
        let tx = c.transaction_with_behavior(mode).map_err(|e| format!("permissions.sqlite is in use ({}): nothing was undone", crate::text::clean(&e.to_string())))?;
        for s in &d.sites {
            let ours: i64 = s.new_modified.parse().unwrap_or(-1);
            let old_time: Option<i64> = s.old_modified.as_deref().and_then(|t| t.parse().ok());
            let n = tx
                .execute("UPDATE moz_perms SET permission = ?1, modificationTime = ?2 WHERE type = ?3 AND origin = ?4 AND permission = 2 AND modificationTime = ?5", rusqlite::params![s.old_setting, old_time, super::firefox::PERM_TYPE, s.key, ours])
                .map_err(|e| crate::text::clean(&e.to_string()))?;
            if n > 0 {
                u.restored += 1;
            } else {
                u.left.push(s.shown.clone());
            }
        }
        // Any error restoring the default drops the transaction, so a retry can still
        // recognize our site blocks and count them correctly.
        Some(tx)
    } else {
        None
    };
    if let Some(uj) = &d.user_js {
        let path = d.dir.join("user.js");
        match read_text(&path).map_err(|e| format!("Firefox's notification setting is unknown because user.js could not be read ({e})"))? {
            Some(t) if t.lines().any(|l| l.trim_end() == uj.line) => {
                let rest: Vec<&str> = t.lines().filter(|l| l.trim_end() != uj.line).collect();
                // Restore Firefox's copy first. If that fails, our marked line stays for a retry.
                let pj = d.dir.join("prefs.js");
                let prefs = firefox_prefs(&pj)?;
                let current = super::firefox::pref_value(&prefs);
                if current == Some(2) && current != uj.prefs_js_before {
                    let mut body: String = prefs.split_inclusive('\n').filter(|l| super::firefox::pref_value(l).is_none()).collect();
                    if let Some(old) = uj.prefs_js_before {
                        if !body.is_empty() && !body.ends_with('\n') {
                            body.push('\n');
                        }
                        body.push_str(&format!("user_pref(\"{}\", {old});\n", super::firefox::PREF));
                    }
                    replace_file(&pj, body.as_bytes(), "vsc")?;
                }
                let before = d.default.as_ref().and_then(|dc| dc.old.as_ref()).and_then(|v| v.parse::<i64>().ok());
                let override_now = rest.iter().rev().find_map(|line| super::firefox::pref_value(line));
                if uj.created && rest.iter().all(|l| l.trim().is_empty()) {
                    std::fs::remove_file(&path).map_err(io)?;
                } else {
                    let mut body = rest.join("\r\n");
                    if !body.is_empty() {
                        body.push_str("\r\n");
                    }
                    replace_file(&path, body.as_bytes(), "vsc")?;
                }
                u.default = Some(override_now == before && (current == Some(2) || current == uj.prefs_js_before));
            }
            _ => u.default = Some(false),
        }
    }
    if let Some(tx) = sites {
        tx.commit().map_err(|e| {
            let note = if u.default == Some(true) { "the default was restored, but " } else { "" };
            format!("{note}the site permissions could not be saved ({})", crate::text::clean(&e.to_string()))
        })?;
    }
    Ok(u)
}

/// Apply a plan to its browser: what was done, and a note of what was left undone once the
/// sites were saved (Firefox's "stop asking", made after them).
pub fn apply(p: &Plan, now: i64, owner: &str) -> Result<(Done, Option<String>), String> {
    match p.browser {
        Kind::Firefox => firefox_work(p, now),
        _ => chromium_apply(p, now, owner).map(|d| (d, None)),
    }
}

pub fn undo(d: &Done, owner: &str) -> Result<Undone, String> {
    match d.browser {
        Kind::Firefox => firefox_undo(d),
        _ => chromium_undo(d, owner),
    }
}

/// Whether `d` is a backup folder this app made, as `backup_dir` makes it, judged where it
/// really is (`..` and links resolved): under the real `<local>\backups`,
/// exactly `<PC>\<browser>\<profile>\<name>` below it, each a plain name, the last the app's
/// pattern. A folder that is not there is none.
pub fn is_own_backup(root: &Path, d: &Path) -> bool {
    use std::path::Component;
    let (Ok(r), Ok(c)) = (std::fs::canonicalize(root), std::fs::canonicalize(d)) else { return false };
    let Ok(rel) = c.strip_prefix(&r) else { return false };
    let parts: Vec<Component> = rel.components().collect();
    parts.len() == 4 && parts.iter().all(|p| matches!(p, Component::Normal(_))) && c.file_name().and_then(|x| x.to_str()).is_some_and(is_backup_name)
}

/// Whether the profile's files are byte for byte as `backup` copied them (`hashes`), and none
/// it did not copy has appeared since: a clean-up that failed changed nothing, so its backup is
/// not needed. Anything that cannot be read counts as changed.
pub fn unchanged(p: &Plan, hashes: &[(String, String)]) -> bool {
    files_of(p.browser).iter().all(|f| {
        let had = hashes.iter().find(|(n, _)| n == f).map(|(_, h)| h.as_str());
        match (super::read_capped(&p.dir.join(f)), had) {
            (Ok(Some(b)), Some(h)) => sha256_hex(&b).as_deref() == Some(h),
            (Ok(None), None) => true,
            _ => false,
        }
    })
}

/// Where a backup folder a record names is now: its `backups\<PC>\<browser>\<profile>\<name>`
/// tail on this run's `local`, whatever drive or folder the record names (a stick gets another
/// letter on the next PC). The recorded path itself is never touched. None: no such tail (a part
/// that is not a plain name, a drive in it, not the app's pattern), so nothing is touched.
pub fn backup_here(local: &Path, recorded: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let parts: Vec<Component> = recorded.components().collect();
    let tail = parts.get(parts.len().checked_sub(5)?..)?;
    let names: Vec<&str> = tail.iter().map(|c| if let Component::Normal(n) = c { n.to_str() } else { None }).collect::<Option<_>>()?;
    if !names[0].eq_ignore_ascii_case("backups") || !is_backup_name(names[4]) || names.iter().any(|n| n.contains(':') || *n == "." || *n == "..") {
        return None;
    }
    let here = names[1..].iter().fold(local.join("backups"), |p, n| p.join(n));
    (here.starts_with(local) && here.components().count() == local.components().count() + 5).then_some(here)
}

/// Whether the backup folder a record names is really gone from this run's `local` (nothing at
/// all at `backup_here`): only then may its record stop naming it. Anything there, an
/// answer other than "not found", or no such tail: not gone.
pub fn backup_gone(local: &Path, recorded: &Path) -> bool {
    backup_here(local, recorded).is_some_and(|h| matches!(std::fs::symlink_metadata(h), Err(e) if e.kind() == std::io::ErrorKind::NotFound))
}

/// Remove one backup folder a journal record names: found on this run's `local` (`backup_here`),
/// only one `is_own_backup` says this app made. Ok when it is gone ("not found" before counts:
/// nothing of it is left); else why it is still there, in plain words.
pub fn remove_backup(local: &Path, recorded: &Path) -> Result<(), String> {
    let root = local.join("backups");
    let Some(d) = backup_here(local, recorded) else { return Err("its path is not one VibeScamCheck makes".into()) };
    match std::fs::symlink_metadata(&d) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(io(e)),
        Ok(_) => {}
    }
    if !is_own_backup(&root, &d) || !d.is_dir() {
        return Err("it is not a backup folder VibeScamCheck made".into());
    }
    std::fs::remove_dir_all(&d).map_err(io)?;
    // Empty parents up to the PC's folder go too.
    let mut cur = d.parent();
    while let Some(p) = cur {
        if p == root || !p.starts_with(&root) || std::fs::remove_dir(p).is_err() {
            break;
        }
        cur = p.parent();
    }
    Ok(())
}

/// Remove backup folders (`remove_backup` each). Returns how many are gone.
pub fn remove_backups(local: &Path, dirs: &[PathBuf]) -> usize {
    dirs.iter().filter(|d| remove_backup(local, d).is_ok()).count()
}
