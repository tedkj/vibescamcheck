//! Chrome, Edge and Brave: the profiles from `Local State` (`profile.info_cache`: folder,
//! display name, signed-in email), and per profile its extensions (`extensions.settings` from
//! `Secure Preferences` and `Preferences`, Secure wins) and its notification permissions
//! (`profile.content_settings.exceptions.notifications`, the default in
//! `profile.default_content_setting_values.notifications`).

use super::{ExtFiles, ExtName, Extension, Kind, Profile, ProfileRead, Site, chrome_time, read_capped};
use serde_json::Value;
use std::path::Path;

/// Chromium's `ManifestLocation` (extensions/common/mojom/manifest.mojom, copied 2026-10-22):
/// where an extension was installed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Location {
    Invalid = 0,
    /// A .crx from the store (the internal Extensions folder).
    Internal = 1,
    /// A .crx named in an external preferences file.
    ExternalPref = 2,
    /// A .crx named in the registry.
    ExternalRegistry = 3,
    /// Loaded unpacked in developer mode.
    Unpacked = 4,
    /// Part of the browser itself.
    Component = 5,
    /// Named in an external preferences file, downloaded from an update URL.
    ExternalPrefDownload = 6,
    /// Installed by a policy, downloaded from an update URL.
    ExternalPolicyDownload = 7,
    /// `--load-extension` on the command line.
    CommandLine = 8,
    /// Installed by a policy from a local cache.
    ExternalPolicy = 9,
    /// A component from an external folder.
    ExternalComponent = 10,
}

impl Location {
    pub fn from_i64(n: i64) -> Location {
        match n {
            1 => Location::Internal,
            2 => Location::ExternalPref,
            3 => Location::ExternalRegistry,
            4 => Location::Unpacked,
            5 => Location::Component,
            6 => Location::ExternalPrefDownload,
            7 => Location::ExternalPolicyDownload,
            8 => Location::CommandLine,
            9 => Location::ExternalPolicy,
            10 => Location::ExternalComponent,
            _ => Location::Invalid,
        }
    }

    pub fn words(self) -> &'static str {
        match self {
            Location::Internal => "from the store",
            Location::ExternalPref | Location::ExternalPrefDownload => "added by a program on this PC (an external preferences file)",
            Location::ExternalRegistry => "added by a program on this PC (the registry)",
            Location::Unpacked => "loaded unpacked (developer mode)",
            Location::CommandLine => "loaded from the command line",
            Location::ExternalPolicy | Location::ExternalPolicyDownload => "installed by a policy",
            Location::Component | Location::ExternalComponent => "part of the browser",
            Location::Invalid => "from an unknown place",
        }
    }

    pub fn policy(self) -> bool {
        matches!(self, Location::ExternalPolicy | Location::ExternalPolicyDownload)
    }
}

/// Chromium's disable reason for an extension it judged unwanted (DISABLE_GREYLIST).
const DISABLE_GREYLIST: i64 = 1 << 9;

fn get<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(v, |cur, k| cur.get(k))
}

pub(crate) fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        Value::Bool(b) => Some(i64::from(*b)),
        _ => None,
    }
}

/// Parse a JSON file of the browser's: None when it is not there; Err in words.
pub fn read_json(p: &Path) -> Result<Option<Value>, String> {
    let Some(b) = read_capped(p)? else { return Ok(None) };
    if b.is_empty() {
        return Err("empty (0 bytes)".into());
    }
    serde_json::from_slice(&b).map(Some).map_err(|_| "garbled: not valid JSON".to_string())
}

/// The profiles `Local State` names: (folder, display name, email), in the browser's order.
pub fn info_cache(local_state: &Value) -> Vec<(String, String, Option<String>)> {
    let Some(Value::Object(m)) = get(local_state, &["profile", "info_cache"]) else { return Vec::new() };
    m.iter()
        .map(|(folder, v)| {
            let name = v.get("name").and_then(Value::as_str).map(crate::text::clean).filter(|s| !s.is_empty()).unwrap_or_else(|| crate::text::clean(folder));
            let email = v.get("user_name").and_then(Value::as_str).map(crate::text::clean).filter(|s| !s.is_empty());
            (folder.clone(), name, email)
        })
        .collect()
}

/// A profile folder name the browser could have made: one path part, no `..`.
pub fn safe_folder(f: &str) -> bool {
    !f.is_empty() && f != "." && f != ".." && !f.contains(['\\', '/', ':', '\0'])
}

/// Every profile of one Chromium browser, at most `MAX_PROFILES` (and what the cap left out),
/// its extensions' files read within the scan's `files`.
pub fn profiles(kind: Kind, dir: &Path, files: &ExtFiles) -> Result<(Vec<Profile>, Option<String>), String> {
    let ls = match read_json(&dir.join("Local State")) {
        Ok(Some(v)) => v,
        Ok(None) => return Err("Local State is missing: the profiles could not be listed".into()),
        Err(e) => return Err(format!("Local State could not be read ({e})")),
    };
    let mut out = Vec::new();
    for (folder, display, email) in info_cache(&ls) {
        if !safe_folder(&folder) {
            continue;
        }
        if out.len() == super::MAX_PROFILES {
            return Ok((out, Some(super::cut_words(super::MAX_PROFILES, "profiles"))));
        }
        let pdir = dir.join(&folder);
        // The command line's folder gate before the profile is entered (the window has none).
        let read = super::gate_dir(&pdir).and_then(|_| read_profile_in(&pdir, files));
        out.push(Profile { browser: kind, folder: crate::text::clean(&folder), dir: pdir, display, email, read, far: None });
    }
    Ok((out, None))
}

/// One profile: its extensions and notification permissions.
pub fn read_profile(pdir: &Path) -> Result<ProfileRead, String> {
    read_profile_in(pdir, &ExtFiles::scan())
}

/// `read_profile`, its extensions' files read within `files` (RSC9-2): a read the budget
/// refused makes the profile read in part.
pub fn read_profile_in(pdir: &Path, files: &ExtFiles) -> Result<ProfileRead, String> {
    let prefs = match read_json(&pdir.join("Preferences")) {
        Ok(Some(v)) => v,
        Ok(None) => return Err("Preferences is missing".into()),
        Err(e) => return Err(format!("Preferences could not be read ({e})")),
    };
    let mut r = ProfileRead::default();
    let secure = match read_json(&pdir.join("Secure Preferences")) {
        Ok(Some(v)) => Some(v),
        Ok(None) => {
            r.notes.push("Secure Preferences is missing: extensions as Preferences has them".into());
            None
        }
        Err(e) => {
            r.notes.push(format!("Secure Preferences could not be read ({e}): extensions as Preferences has them"));
            None
        }
    };
    let refused = files.refused();
    let (ext, more) = extensions(pdir, &prefs, secure.as_ref(), files);
    r.extensions = ext;
    if more {
        r.cut.push(super::cut_words(super::MAX_EXTENSIONS, "extensions"));
    }
    if files.refused() > refused {
        r.cut.push(super::budget_words());
    }
    r.sites = sites(&prefs);
    if r.sites.len() > super::MAX_SITES {
        r.sites.truncate(super::MAX_SITES);
        r.cut.push(super::cut_words(super::MAX_SITES, "notification sites"));
    }
    r.default_notifications = get(&prefs, &["profile", "default_content_setting_values", "notifications"]).and_then(int);
    Ok(r)
}

/// The notification exceptions: every site with its setting and date, at most `MAX_SITES` + 1
/// (one more tells the caller the list was cut).
pub fn sites(prefs: &Value) -> Vec<Site> {
    let Some(Value::Object(m)) = get(prefs, &["profile", "content_settings", "exceptions", "notifications"]) else { return Vec::new() };
    let mut out: Vec<Site> = m
        .iter()
        .take(super::MAX_SITES + 1)
        .map(|(k, v)| Site { key: k.clone(), shown: shown_origin(k), setting: v.get("setting").and_then(int).unwrap_or(0), modified: v.get("last_modified").and_then(chrome_time) })
        .collect();
    out.sort_by(|a, b| a.shown.cmp(&b.shown).then(a.key.cmp(&b.key)));
    out
}

// offpc-ok: a URL as test data
/// "https://news.example:443,*" → "https://news.example" (the default port and the wildcard
/// secondary pattern dropped), cleaned.
pub fn shown_origin(key: &str) -> String {
    let primary = key.split(',').next().unwrap_or(key).trim();
    let p = primary.strip_suffix(":443").filter(|_| primary.starts_with("https://")).or_else(|| primary.strip_suffix(":80").filter(|_| primary.starts_with("http://"))).unwrap_or(primary);
    crate::text::clean_max(p, 300)
}

/// The extension settings: Secure Preferences' entry wins over Preferences' for the same id
/// (one set of the ids seen: linear, IN-VibeScamCheck-4).
fn settings<'a>(prefs: &'a Value, secure: Option<&'a Value>) -> Vec<(&'a String, &'a Value)> {
    let mut out: Vec<(&String, &Value)> = Vec::new();
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for src in [secure, Some(prefs)].into_iter().flatten() {
        if let Some(Value::Object(m)) = get(src, &["extensions", "settings"]) {
            for (id, v) in m {
                if seen.insert(id.as_str()) {
                    out.push((id, v));
                }
            }
        }
    }
    out
}

/// A Chromium extension id: 32 letters a to p.
pub fn valid_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| (b'a'..=b'p').contains(&b))
}

/// The extensions listed, at most `MAX_EXTENSIONS` (true: more were left out). Only a listed one
/// has its folder looked up and its files read.
fn extensions(pdir: &Path, prefs: &Value, secure: Option<&Value>, files: &ExtFiles) -> (Vec<Extension>, bool) {
    let mut out = Vec::new();
    let mut more = false;
    for (id, s) in settings(prefs, secure) {
        let loc = s.get("location").and_then(int).map(Location::from_i64).unwrap_or(Location::Invalid);
        if matches!(loc, Location::Component | Location::ExternalComponent) || s.get("was_installed_by_default").and_then(Value::as_bool) == Some(true) {
            continue;
        }
        // An entry with nothing but a stray flag (left by an uninstall) is not an extension.
        if s.get("location").is_none() && s.get("path").is_none() && s.get("manifest").is_none() {
            continue;
        }
        let reasons = match s.get("disable_reasons") {
            Some(Value::Array(a)) => a.iter().filter_map(int).fold(0, |acc, x| acc | x),
            Some(v) => int(v).unwrap_or(0),
            None => 0,
        };
        let enabled = reasons == 0 && s.get("state").and_then(int) != Some(0);
        let block = ["blacklist_state", "blocklist_state"].iter().find_map(|k| s.get(*k).and_then(int)).unwrap_or(0);
        let flagged = if block == 1 || s.get("blacklist").and_then(Value::as_bool) == Some(true) {
            Some("switched off by the browser as malware".to_string())
        } else if block > 1 || reasons & DISABLE_GREYLIST != 0 {
            Some("switched off by the browser as unwanted or against its store's rules".to_string())
        } else {
            None
        };
        if out.len() == super::MAX_EXTENSIONS {
            more = true;
            break;
        }
        let from_store = s.get("from_webstore").and_then(Value::as_bool) == Some(true) || (loc == Location::Internal && s.get("from_webstore").is_none());
        let (name, note) = ext_name(pdir, id, s, files);
        out.push(Extension {
            id: crate::text::clean(id),
            name,
            name_note: note,
            installed: s.get("first_install_time").or(s.get("install_time")).and_then(chrome_time),
            enabled,
            from_store,
            how: loc.words().to_string(),
            forced: loc.policy(),
            flagged,
            source: s.get("manifest").and_then(|m| m.get("update_url")).and_then(Value::as_str).map(|u| crate::text::clean_max(u, 300)),
        });
    }
    out.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()).then(a.id.cmp(&b.id)));
    (out, more)
}

/// The extension's name: the settings' manifest, else its folder's `manifest.json` (only its name
/// kept, `ExtName`, RSC10-2); `__MSG_x__` resolved through `_locales\<default_locale>\messages.json`.
/// The id when nothing names it.
fn ext_name(pdir: &Path, id: &str, s: &Value, files: &ExtFiles) -> (String, Option<String>) {
    let folder = ext_folder(pdir, id, s);
    let name = match s.get("manifest").filter(|m| m.get("name").is_some()) {
        Some(m) => ExtName::of(m),
        None => folder.as_ref().and_then(|f| files.name(&f.join("manifest.json"))).and_then(|n| (*n).clone()),
    };
    match name {
        None => (id.to_string(), Some("its name could not be read".into())),
        Some(ExtName::Plain(n)) if n.is_empty() => (id.to_string(), Some("it has no name".into())),
        Some(ExtName::Plain(n)) => (n, None),
        Some(ExtName::Msg { raw, key, locale }) => {
            let locale = locale.as_deref().unwrap_or("en");
            match folder.as_ref().zip(key.as_deref()).and_then(|(f, k)| message(f, locale, k, files)) {
                Some(n) if !n.is_empty() => (n, None),
                _ => (id.to_string(), Some(format!("its name is a translation ({raw}) that could not be read"))),
            }
        }
    }
}

/// Where the settings' `path` may point (IN-VibeScamCheck-10): relative, plain names only (no
/// `..`, no root), under the profile's Extensions folder; or, for an unpacked one, a full path on
/// a drive of this PC (`super::local_path`: `C:\...`, plain names only, not a network drive).
/// Never a share, a device or `\\?\` path, so a planted path cannot make the scan reach another
/// host.
pub fn ext_path(pdir: &Path, p: &str) -> Option<std::path::PathBuf> {
    use std::path::Component;
    let pb = std::path::PathBuf::from(p);
    if matches!(pb.components().next(), Some(Component::Prefix(_) | Component::RootDir)) {
        return super::local_path(&pb).then_some(pb);
    }
    super::plain_relative(&pb).then(|| pdir.join("Extensions").join(pb))
}

/// The extension's folder: the settings' `path` where `ext_path` allows it, else the only
/// version folder under Extensions\<id>.
fn ext_folder(pdir: &Path, id: &str, s: &Value) -> Option<std::path::PathBuf> {
    if let Some(full) = s.get("path").and_then(Value::as_str).and_then(|p| ext_path(pdir, p))
        && super::is_dir(&full) {
            return Some(full);
        }
    if !valid_id(id) {
        return None;
    }
    let base = pdir.join("Extensions").join(id);
    // The command line's folder gate first (the window has none): the path its walk built is the
    // one listed, so each version folder comes back under it verbatim, and a name Windows would
    // rewrite (`1.0.` beside a junction `1.0`) is refused when its files are read, never opened
    // as its neighbour.
    let b = super::gate_dir(&base).ok()?;
    super::guard(&base, None, move || {
        let mut vers: Vec<_> = std::fs::read_dir(&b).ok()?.flatten().filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
        vers.sort();
        vers.pop()
    })
}

/// A message of `_locales\<locale>\messages.json`, by its key in lower case (keys compare
/// case-blind, as Chromium does).
fn message(folder: &Path, locale: &str, key: &str, files: &ExtFiles) -> Option<String> {
    if !safe_folder(locale) {
        return None;
    }
    files.messages(&folder.join("_locales").join(locale).join("messages.json"))?.get(key).cloned().flatten()
}
