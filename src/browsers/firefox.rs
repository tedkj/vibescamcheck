//! Firefox: the profiles `profiles.ini` names (every install's), per profile its add-ons
//! (`extensions.json`: user-installed and policy ones), the sites allowed to show notifications
//! (`permissions.sqlite` `moz_perms`, read from a copy with its `-wal` in the app's own local
//! data, so a running Firefox is not disturbed), and the default for the rest (`prefs.js`, then
//! `user.js`: `permissions.default.desktop-notification`).

use super::{Extension, Kind, Profile, ProfileRead, Site, read_capped};
use serde_json::Value;
use std::path::{Path, PathBuf};

pub const PERM_TYPE: &str = "desktop-notification";
pub const PREF: &str = "permissions.default.desktop-notification";

/// `profiles.ini`: every `[ProfileN]`'s (name, path, relative).
pub fn parse_ini(text: &str) -> Vec<(String, String, bool)> {
    let mut out = Vec::new();
    let mut cur: Option<(String, String, bool)> = None;
    let mut in_profile = false;
    let flush = |cur: &mut Option<(String, String, bool)>, out: &mut Vec<(String, String, bool)>| {
        if let Some(c) = cur.take()
            && !c.1.is_empty() {
                out.push(c);
            }
    };
    for raw in text.lines() {
        let line = raw.trim().trim_start_matches('\u{feff}');
        if line.starts_with('[') {
            flush(&mut cur, &mut out);
            in_profile = line.strip_prefix('[').is_some_and(|r| r.len() > 8 && r.to_ascii_lowercase().starts_with("profile")) && line.ends_with(']');
            if in_profile {
                cur = Some((String::new(), String::new(), true));
            }
            continue;
        }
        let (Some(c), true) = (cur.as_mut(), in_profile) else { continue };
        let Some((k, v)) = line.split_once('=') else { continue };
        match k.trim() {
            "Name" => c.0 = v.trim().to_string(),
            "Path" => c.1 = v.trim().to_string(),
            "IsRelative" => c.2 = v.trim() != "0",
            _ => {}
        }
    }
    flush(&mut cur, &mut out);
    out
}

/// Every profile of the Firefox data folder `root`, at most `MAX_PROFILES` (and what the cap
/// left out); `scratch` is where database copies go.
pub fn profiles(root: &Path, scratch: &Path) -> Result<(Vec<Profile>, Option<String>), String> {
    let ini = match read_capped(&root.join("profiles.ini")) {
        Ok(Some(b)) => crate::machine::decode_text(&b),
        Ok(None) => return Err("profiles.ini is missing: the profiles could not be listed".into()),
        Err(e) => return Err(format!("profiles.ini could not be read ({e})")),
    };
    let mut out: Vec<Profile> = Vec::new();
    let mut seen: std::collections::HashSet<PathBuf> = std::collections::HashSet::new();
    for (name, path, rel) in parse_ini(&ini) {
        let rel_path = path.replace('/', "\\");
        // A relative path of plain names is under the data folder. Anything else must be on a
        // drive of this PC (RSC9-6), else it is never read or cleaned: a relative one with `.` or
        // `..` resolved against the data folder as Windows does (RSC10-5: never skipped), any
        // other taken as written (a share or drive "relative" path would replace the folder in
        // `join`).
        let inside = rel && super::plain_relative(Path::new(&rel_path));
        let written = Path::new(&rel_path);
        let dir = if inside {
            root.join(written)
        } else if rel && !written.has_root() && !matches!(written.components().next(), Some(std::path::Component::Prefix(_))) {
            let joined = root.join(written);
            super::lexical(&joined).unwrap_or(joined)
        } else {
            super::lexical(written).unwrap_or_else(|| written.to_path_buf())
        };
        let far = if inside { None } else { super::far(&dir) };
        // The folders listed already: one set, linear (IN-VibeScamCheck-4).
        if seen.contains(&dir) {
            continue;
        }
        if out.len() == super::MAX_PROFILES {
            return Ok((out, Some(super::cut_words(super::MAX_PROFILES, "profiles"))));
        }
        seen.insert(dir.clone());
        let folder = dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| path.clone());
        let q = dir.clone();
        let read = if let Some(f) = far {
            Err(format!("{} ({}): not read, check it by hand", f.words(), crate::text::clean_max(&path, 300)))
        } else {
            // The command line's folder gate before the profile is entered (the window has none).
            // The path its walk built is the one looked at.
            match super::gate_dir(&q).map(|g| super::guard(&dir, None, move || Some(g.is_dir()))) {
                Err(e) => Err(e),
                Ok(r) => match r {
                Some(true) => Ok(read_profile(&dir, scratch)),
                Some(false) => Err("its folder is missing".into()),
                None => Err(format!("its folder is {}", super::SHARE_SLOW)),
                },
            }
        };
        out.push(Profile { browser: Kind::Firefox, folder: crate::text::clean(&folder), dir, display: crate::text::clean(if name.is_empty() { &folder } else { &name }), email: None, read, far });
    }
    Ok((out, None))
}

/// One profile's add-ons, notification sites and default.
pub fn read_profile(dir: &Path, scratch: &Path) -> ProfileRead {
    let mut r = ProfileRead::default();
    match read_capped(&dir.join("extensions.json")) {
        Ok(Some(b)) => match serde_json::from_slice::<Value>(&b) {
            Ok(v) => {
                r.extensions = addons(&v);
                if r.extensions.len() > super::MAX_EXTENSIONS {
                    r.extensions.truncate(super::MAX_EXTENSIONS);
                    r.cut.push(super::cut_words(super::MAX_EXTENSIONS, "add-ons"));
                }
            }
            Err(_) => r.notes.push("extensions.json could not be read (garbled): add-ons not listed".into()),
        },
        Ok(None) => {}
        Err(e) => r.notes.push(format!("extensions.json could not be read ({e}): add-ons not listed")),
    }
    match read_sites(dir, scratch) {
        Ok(mut s) => {
            if s.len() > super::MAX_SITES {
                s.truncate(super::MAX_SITES);
                r.cut.push(super::cut_words(super::MAX_SITES, "notification sites"));
            }
            r.sites = s;
        }
        Err(e) => r.sites_error = Some(e),
    }
    r.default_notifications = default_pref(dir);
    r
}

/// The add-ons a user or a policy installed (themes, dictionaries and Firefox's own skipped), at
/// most `MAX_EXTENSIONS` + 1 (one more tells the caller the list was cut).
pub fn addons(v: &Value) -> Vec<Extension> {
    let Some(Value::Array(list)) = v.get("addons") else { return Vec::new() };
    let mut out = Vec::new();
    for a in list {
        if out.len() > super::MAX_EXTENSIONS {
            break;
        }
        if a.get("type").and_then(Value::as_str).is_some_and(|t| t != "extension") {
            continue;
        }
        let loc = a.get("location").and_then(Value::as_str).unwrap_or("");
        let policy = a.get("installTelemetryInfo").and_then(|t| t.get("source")).and_then(Value::as_str) == Some("enterprise-policy");
        if !(loc == "app-profile" || loc == "app-temporary" || policy) {
            continue;
        }
        let id = a.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        let name = a.get("defaultLocale").and_then(|l| l.get("name")).and_then(Value::as_str).map(|n| crate::text::clean_max(n, 200)).filter(|n| !n.is_empty());
        let source = a.get("sourceURI").and_then(Value::as_str).map(|s| crate::text::clean_max(s, 300));
        let from_store = source.as_deref().and_then(crate::machine::url_host).is_some_and(|h| h == "addons.mozilla.org");
        let blocked = a.get("blocklistState").and_then(Value::as_i64).unwrap_or(0);
        let signed = a.get("signedState").and_then(Value::as_i64);
        let how = if policy {
            "installed by a policy".to_string()
        } else if loc == "app-temporary" {
            "loaded temporarily (developer mode)".to_string()
        } else if from_store {
            "from addons.mozilla.org".to_string()
        } else {
            match signed {
                Some(s) if s >= 2 => "from outside addons.mozilla.org (signed by Mozilla)".to_string(),
                Some(s) if s < 0 => "from outside addons.mozilla.org (its signature is broken)".to_string(),
                _ => "from outside addons.mozilla.org (not signed)".to_string(),
            }
        };
        out.push(Extension {
            name: name.clone().unwrap_or_else(|| crate::text::clean(&id)),
            name_note: name.is_none().then(|| "its name could not be read".to_string()),
            id: crate::text::clean(&id),
            installed: a.get("installDate").and_then(Value::as_i64).map(|ms| ms / 1000).filter(|s| *s > 0),
            enabled: a.get("active").and_then(Value::as_bool).unwrap_or(false),
            from_store,
            how,
            forced: policy,
            flagged: (blocked >= 2).then(|| "blocked by Firefox as harmful".to_string()).or((blocked == 1).then(|| "flagged by Firefox as unwanted".to_string())),
            source,
        });
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.id.cmp(&b.id)));
    out
}

/// A copy of `permissions.sqlite` (and its `-wal`) in `scratch`, read and removed again.
pub fn read_sites(dir: &Path, scratch: &Path) -> Result<Vec<Site>, String> {
    read_sites_with(dir, scratch, crate::machine::readonly::companion())
}

/// `read_sites`, the command line's held route when `held` (`own_copy_dir_with`, `query_held`).
fn read_sites_with(dir: &Path, scratch: &Path, held: bool) -> Result<Vec<Site>, String> {
    let db = dir.join("permissions.sqlite");
    // The command line's gate before anything is asked of the file, its size included (B-ScamCheck-1:
    // a stat follows a link too); the window has none. The path it hands back is the one looked at
    // and copied.
    let q = super::gate(&db).map_err(|e| format!("permissions.sqlite could not be read ({e})"))?;
    let from = q.clone();
    match super::guard(&db, Err(std::io::Error::other(super::SHARE_SLOW)), move || std::fs::metadata(&q)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("permissions.sqlite could not be read ({})", crate::text::clean(&e.to_string()))),
        Ok(m) if m.len() > super::MAX_FILE => return Err("permissions.sqlite is too large: not read".into()),
        Ok(_) => {}
    }
    let copy_dir = own_copy_dir_with(scratch, held).map_err(|e| format!("permissions.sqlite could not be copied ({e})"))?;
    let target = copy_dir.path.join("permissions.sqlite");
    // Each file copied from the path its gate handed back (judged before it was named here), into
    // a file made new in the copy folder (by its handle for the command line: `Dest`).
    let copy = |named: &Path, from: PathBuf, to: Dest| super::guard(named, Err(std::io::Error::other(super::SHARE_SLOW)), move || to.fill(&from));
    copy(&db, from, copy_dir.dest("permissions.sqlite")?).map_err(|e| format!("permissions.sqlite could not be read: {} (Firefox may hold it)", crate::text::clean(&e.to_string())))?;
    let wal = dir.join("permissions.sqlite-wal");
    // The gate before the `-wal` is even looked for (B-ScamCheck-1); one it refuses leaves the
    // read not done, never done without it.
    let w = super::gate(&wal).map_err(|e| format!("permissions.sqlite-wal could not be read: {e}"))?;
    let (named, look) = (wal.clone(), w.clone());
    if super::guard(&named, false, move || look.is_file()) {
        copy(&wal, w, copy_dir.dest("permissions.sqlite-wal")?).map_err(|e| format!("permissions.sqlite-wal could not be read: {}", crate::text::clean(&e.to_string())))?;
    }
    let rows = match &copy_dir.held {
        Some(p) => {
            // The names SQLite may make beside a WAL-mode copy (`-wal` when none was copied,
            // `-shm`) taken first by our own empty files, made new by the folder's handle and
            // held: SQLite then opens those, never a name someone else put there first.
            if wal_mode(&target) {
                for n in ["permissions.sqlite-wal", "permissions.sqlite-shm"] {
                    if !p.files.borrow().iter().any(|(m, _)| m == n) {
                        drop(copy_dir.dest(n)?);
                    }
                }
            }
            query_held(&target, &|| p.files.borrow_mut().clear())
        }
        None => query_sites(&target),
    };
    let rows = rows.map_err(|e| format!("permissions.sqlite could not be read ({e})"))?;
    Ok(rows)
}

/// Whether a database file says it is in WAL mode (its header's read and write versions are 2).
fn wal_mode(db: &Path) -> bool {
    use std::io::Read;
    let mut h = [0u8; 20];
    std::fs::File::open(db).and_then(|mut f| f.read_exact(&mut h)).is_ok() && h[18] == 2 && h[19] == 2
}

/// Where one copied file goes: a path (the window), or a file the command line made new by the
/// copy folder's handle (`guard::open_in`: never replacing, never through a link).
enum Dest {
    Path(PathBuf),
    File(std::fs::File),
}

impl Dest {
    /// `from`'s bytes into the destination.
    fn fill(self, from: &Path) -> std::io::Result<u64> {
        match self {
            Dest::Path(to) => std::fs::copy(from, &to),
            Dest::File(mut to) => std::io::copy(&mut std::fs::File::open(from)?, &mut to),
        }
    }
}

/// One copy's folder (`own_copy_dir`): its path, and for the command line what holds it
/// (`Pinned`). The window's is removed by path when dropped; the command line's by handle.
struct CopyDir {
    path: PathBuf,
    held: Option<Pinned>,
}

/// The command line's copy folder, held from its creation until everything in it is deleted: its
/// base (`firefox-read`, an own folder held), the folder itself (made new by the base's handle,
/// then held as an own folder: shared for reading and writing, NEVER for deleting, so nobody can
/// rename it or put a junction in its place), its name, and each file we made in it (made new by
/// the folder's handle and kept open, also without delete sharing, until SQLite holds them).
struct Pinned {
    base: crate::cli_guard::OwnFolder,
    folder: Option<crate::cli_guard::OwnFolder>,
    name: String,
    files: std::cell::RefCell<Vec<(String, std::fs::File)>>,
}

impl CopyDir {
    /// The destination of the copied file `name` in this folder.
    fn dest(&self, name: &str) -> Result<Dest, String> {
        use crate::cli_guard as guard;
        match &self.held {
            None => Ok(Dest::Path(self.path.join(name))),
            Some(p) => {
                let folder = p.folder.as_ref().ok_or("the copy folder is gone")?;
                // Made new (FILE_CREATE, a plain file), written by this handle; another handle on
                // it is kept so the file stays held after the copy (shared for reading and writing,
                // as SQLite opens it; nobody may rename or delete it meanwhile).
                let how = guard::OpenIn { access: 0x4000_0000, share: 1 | 2, disposition: 2, options: 0x40, attributes: 0 };
                let f = guard::open_in(folder.held(), std::ffi::OsStr::new(name), how).map_err(|e| format!("{name} could not be copied ({})", e.word()))?;
                let keep = f.try_clone().map_err(|e| format!("{name} could not be copied ({})", crate::text::clean(&e.to_string())))?;
                p.files.borrow_mut().push((name.to_string(), keep));
                Ok(Dest::File(f))
            }
        }
    }
}

impl Drop for CopyDir {
    fn drop(&mut self) {
        let Some(mut p) = self.held.take() else {
            let _ = std::fs::remove_dir_all(&self.path);
            return;
        };
        // The command line's: EVERYTHING in the held folder (our copies and whatever SQLite made
        // beside them), listed through the folder's handle, each entry opened again as itself by
        // that handle (a link is opened, and deleted, as the link: never followed) and deleted on
        // its own handle; then the hold let go and the folder, now empty, opened as itself by the
        // base's handle and deleted on that handle.
        use crate::cli_guard as guard;
        p.files.borrow_mut().clear();
        if let Some(folder) = p.folder.take() {
            if let Ok(list) = guard::list_at(folder.held(), 10_000) {
                for e in list.entries {
                    let how = guard::OpenIn { access: 0x1_0000 | 0x80, share: 7, disposition: 1, options: 0, attributes: 0 };
                    if let Ok(f) = guard::open_in(folder.held(), &e.name, how) {
                        let _ = guard::delete_by_handle(&f, true);
                    }
                }
            }
            drop(folder);
        }
        let how = guard::OpenIn { access: 0x1_0000 | 0x80 | 0x1, share: 7, disposition: 1, options: 0x1, attributes: 0 };
        if let Ok(f) = guard::open_in(p.base.held(), std::ffi::OsStr::new(&p.name), how) {
            let _ = guard::delete_by_handle(&f, false);
        }
    }
}

/// Remove the read copies (`own_copy_dir`) that a VibeScamCheck no longer running left behind:
/// a kill, a pulled stick or an abort (`panic = "abort"`) skips the `Drop` that removes them
/// (SEC-ScamCheck-2). Only folders named `<pid>-<n>` whose process is not `alive`, and only
/// under `<scratch>\firefox-read`; a running one's copy (another window's scan) is left. Returns
/// how many went.
pub fn sweep_copies(scratch: &Path, alive: &dyn Fn(u32) -> bool) -> usize {
    let base = scratch.join("firefox-read");
    let Ok(rd) = std::fs::read_dir(&base) else { return 0 };
    let mut n = 0;
    for e in rd.flatten() {
        let name = e.file_name();
        let Some(pid) = name.to_str().and_then(copy_owner) else { continue };
        if alive(pid) || !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        if std::fs::remove_dir_all(e.path()).is_ok() {
            n += 1;
        }
    }
    let _ = std::fs::remove_dir(&base);
    n
}

/// The process a read copy's folder name says made it (`<pid>-<n>`, both decimal).
fn copy_owner(name: &str) -> Option<u32> {
    let (pid, n) = name.split_once('-')?;
    let digits = |s: &str| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit());
    (digits(pid) && digits(n)).then(|| pid.parse().ok()).flatten()
}

/// A folder of our own for one copy: `<scratch>\firefox-read\<pid>-<n>` made create-new. The
/// command line (`readonly::companion`) makes both through the guard's own-folder route: the base
/// walked from the drive down with no link taken from `scratch` down, made by handle and held, and
/// `<pid>-<n>` made new by its handle (`open_in` with FILE_CREATE: a name already there, a planted
/// junction included, is skipped, never followed), then held as an own folder without delete
/// sharing (`own_folder`, its identity proved to be the one just made) (`Pinned`); the copies then
/// go into files made new by that folder's handle (`CopyDir::dest`). The window keeps its path
/// route (`held` false; `read_sites` decides by `readonly::companion`).
fn own_copy_dir_with(scratch: &Path, held: bool) -> std::io::Result<CopyDir> {
    let base = scratch.join("firefox-read");
    if held {
        use crate::cli_guard as guard;
        let fail = |w: &str| std::io::Error::other(w.to_string());
        let held = guard::own_folder(scratch, &["firefox-read"], true).map_err(|r| fail(r.word()))?;
        for n in 0..100 {
            let name = format!("{}-{n}", std::process::id());
            // FILE_CREATE of a folder (FILE_DIRECTORY_FILE): the name is ours, new.
            let claim = guard::OpenIn { access: 0x1 | 0x20 | 0x80, share: 7, disposition: 2, options: 0x1, attributes: 0 };
            let made = match guard::open_in(held.held(), std::ffi::OsStr::new(&name), claim) {
                Ok(f) => f,
                Err(guard::AtError::Exists) => continue,
                Err(e) => return Err(fail(e.word())),
            };
            let id = guard::stat_handle(&made).map_err(|e| fail(e.word()))?.id;
            // Held from here on without delete sharing; the very folder just made, or nothing.
            let folder = guard::own_folder(scratch, &["firefox-read", &name], false).map_err(|r| fail(r.word()))?;
            if folder.held().stat().map_err(|e| fail(e.word()))?.id != id {
                return Err(fail("changed"));
            }
            drop(made);
            return Ok(CopyDir { path: base.join(&name), held: Some(Pinned { base: held, folder: Some(folder), name, files: Default::default() }) });
        }
        return Err(fail("no free folder name"));
    }
    std::fs::create_dir_all(&base)?;
    for n in 0..100 {
        let d = base.join(format!("{}-{n}", std::process::id()));
        match std::fs::create_dir(&d) {
            Ok(()) => return Ok(CopyDir { path: d, held: None }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("no free folder name"))
}

/// The command line's read of its held copy: SQLite opened as the window opens its copy, so a
/// copied `-wal` is merged and permissions Firefox keeps only there are seen, but NEVER creating a
/// missing database (read-write, without SQLITE_OPEN_CREATE). This is safe because the copy folder
/// was made new by handle and is held without delete sharing until it is emptied by handle
/// (`Pinned`): nothing can be swapped under SQLite, so whatever it writes (its `-shm`, a
/// checkpoint into the copy) lands beside the copy in that folder, on names we took first
/// (`read_sites_with`). `release` lets go of our holds on the copies once SQLite has them open
/// (after the query), so it can finish its WAL at close.
fn query_held(db: &Path, release: &dyn Fn()) -> Result<Vec<Site>, String> {
    use rusqlite::OpenFlags;
    let c = rusqlite::Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX).map_err(|e| crate::text::clean(&e.to_string()))?;
    let rows = sites_of(&c);
    release();
    drop(c);
    rows
}

fn query_sites(db: &Path) -> Result<Vec<Site>, String> {
    let c = rusqlite::Connection::open(db).map_err(|e| crate::text::clean(&e.to_string()))?;
    sites_of(&c)
}

/// The notification permissions of an open database.
fn sites_of(c: &rusqlite::Connection) -> Result<Vec<Site>, String> {
    let mut st = c.prepare("SELECT origin, permission, modificationTime FROM moz_perms WHERE type = ?1").map_err(|e| crate::text::clean(&e.to_string()))?;
    let rows = st
        .query_map([PERM_TYPE], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?, r.get::<_, Option<i64>>(2)?)))
        .map_err(|e| crate::text::clean(&e.to_string()))?;
    let mut out = Vec::new();
    // One more than is kept tells the caller the list was cut (IN-VibeScamCheck-4).
    for row in rows.take(super::MAX_SITES + 1) {
        let (origin, perm, time) = row.map_err(|e| crate::text::clean(&e.to_string()))?;
        out.push(Site { shown: crate::text::clean_max(&origin, 300), key: origin, setting: perm, modified: time.map(|ms| ms / 1000).filter(|s| *s > 0) });
    }
    out.sort_by(|a, b| a.shown.cmp(&b.shown).then(a.key.cmp(&b.key)));
    Ok(out)
}

/// `user_pref("permissions.default.desktop-notification", N);` in a prefs file's text: the
/// last one wins (as Firefox reads it).
pub fn pref_value(text: &str) -> Option<i64> {
    let mut v = None;
    for line in text.lines() {
        let l = line.trim();
        let Some(rest) = l.strip_prefix("user_pref(").or_else(|| l.strip_prefix("pref(")) else { continue };
        let Some(rest) = rest.trim_start().strip_prefix(&format!("\"{PREF}\"")) else { continue };
        let Some(rest) = rest.trim_start().strip_prefix(',') else { continue };
        let num: String = rest.trim_start().chars().take_while(|c| c.is_ascii_digit() || *c == '-').collect();
        if let Ok(n) = num.parse() {
            v = Some(n);
        }
    }
    v
}

/// The profile's default: user.js wins over prefs.js; 2 block, 1 allow, absent ask.
pub fn default_pref(dir: &Path) -> Option<i64> {
    let read = |n: &str| read_capped(&dir.join(n)).ok().flatten().map(|b| crate::machine::decode_text(&b));
    read("user.js").and_then(|t| pref_value(&t)).or_else(|| read("prefs.js").and_then(|t| pref_value(&t)))
}
