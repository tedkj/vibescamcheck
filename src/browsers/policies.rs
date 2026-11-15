//! Extensions forced by a policy: `ExtensionInstallForcelist` under `HKLM\SOFTWARE\Policies\` and
//! `HKCU\Software\Policies\` for Chrome, Edge and Brave; Firefox's `Extensions\Install` and
//! `ExtensionSettings` policies in the registry and in `<install>\distribution\policies.json`
//! (read only: removing it is out of scope). "Managed by your organisation" on a home PC is a
//! classic adware trick.

use super::Kind;
use crate::autostart::Hive;
use crate::autostart::pc::reg_text;
use crate::machine::Machine;
use serde_json::Value;
use std::path::PathBuf;

/// One forced extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Forced {
    pub browser: Kind,
    /// The registry hive (None: Firefox's policies.json).
    pub hive: Option<Hive>,
    /// The value's name ("1"), for a Chromium forcelist value.
    pub value: Option<String>,
    // offpc-ok: a URL as test data
    /// The value as written ("id;https://update.url"), raw.
    pub data: String,
    pub id: Option<String>,
    pub url: Option<String>,
    /// Where, in full (registry path or file), cleaned.
    pub place: String,
}

impl Forced {
    pub fn finding_key(&self) -> String {
        format!("policy|{}|{}|{}", self.browser.tag(), self.hive.map(|h| h.name()).unwrap_or("file"), self.value.clone().unwrap_or_else(|| self.data.to_lowercase()))
    }

    /// Removable by the app: a Chromium forcelist value (HKCU at once, HKLM through the helper).
    pub fn removable(&self) -> bool {
        self.browser != Kind::Firefox && self.hive.is_some() && self.value.as_deref().is_some_and(valid_value_name)
    }
}

pub fn forcelist_key(kind: Kind, hive: Hive) -> String {
    match hive {
        Hive::Machine => format!(r"SOFTWARE\Policies\{}\ExtensionInstallForcelist", kind.policy_key()),
        // A policy is never read or written under HKEY_USERS (the scanner's hive for another
        // account's classes): the user's own path, which is not there.
        Hive::User | Hive::Users => format!(r"Software\Policies\{}\ExtensionInstallForcelist", kind.policy_key()),
    }
}

/// A forcelist value name: decimal 1 to 9999.
pub fn valid_value_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 4 && s.bytes().all(|b| b.is_ascii_digit()) && !s.starts_with('0')
}

/// Data a restore may write: `^[a-p]{32}(;https?://\S{1,2000})?$`.
pub fn valid_restore_data(s: &str) -> bool {
    let (id, rest) = match s.split_once(';') {
        Some((a, b)) => (a, Some(b)),
        None => (s, None),
    };
    if !super::chromium::valid_id(id) {
        return false;
    }
    match rest {
        None => true,
        Some(u) => {
            let tail = u.strip_prefix("https://").or_else(|| u.strip_prefix("http://"));
            tail.is_some_and(|t| (1..=2000).contains(&t.chars().count()) && !t.chars().any(char::is_whitespace))
        }
    }
}

/// Data a removal may name as expected: 1 to 2048 UTF-16 units, no NUL.
pub fn valid_expected_data(s: &str) -> bool {
    let n = s.encode_utf16().count();
    (1..=2048).contains(&n) && !s.contains('\0')
}

fn split(data: &str) -> (Option<String>, Option<String>) {
    let (a, b) = match data.split_once(';') {
        Some((a, b)) => (a.trim(), Some(b.trim())),
        None => (data.trim(), None),
    };
    (Some(a.to_string()).filter(|x| !x.is_empty()), b.map(str::to_string).filter(|x| !x.is_empty()))
}

/// Every forced extension, and the places that could not be read (place, why).
pub fn read(m: &dyn Machine) -> (Vec<Forced>, Vec<(String, String)>) {
    let mut out = Vec::new();
    let mut failed = Vec::new();
    for kind in Kind::CHROMIUM {
        for hive in [Hive::Machine, Hive::User] {
            let key = forcelist_key(kind, hive);
            match m.reg_key(hive, &key) {
                Ok(None) => {}
                Err(e) => failed.push((format!(r"{}\{key}", hive.name()), e)),
                Ok(Some(k)) => {
                    for v in k.values {
                        let name = String::from_utf16_lossy(&v.name);
                        // A value that cannot be read (too large, denied) or is not text is said,
                        // never skipped: the read is in part (RSC5-2).
                        let Some(data) = readable(&v, &format!(r"{}\{key}", hive.name()), &name, &mut failed) else { continue };
                        let (id, url) = split(&data);
                        out.push(Forced { browser: kind, hive: Some(hive), value: Some(name), id, url, place: crate::text::clean(&format!(r"{}\{key}", hive.name())), data });
                    }
                }
            }
        }
    }
    // Firefox in the registry.
    for hive in [Hive::Machine, Hive::User] {
        let base = if hive == Hive::Machine { r"SOFTWARE\Policies\Mozilla\Firefox" } else { r"Software\Policies\Mozilla\Firefox" };
        let key = format!(r"{base}\Extensions\Install");
        match m.reg_key(hive, &key) {
            Ok(None) => {}
            Err(e) => failed.push((format!(r"{}\{key}", hive.name()), e)),
            Ok(Some(k)) => {
                for v in k.values {
                    let name = String::from_utf16_lossy(&v.name);
                    if let Some(data) = readable(&v, &format!(r"{}\{key}", hive.name()), &name, &mut failed) {
                        out.push(Forced { browser: Kind::Firefox, hive: Some(hive), value: None, id: None, url: Some(data.clone()), place: crate::text::clean(&format!(r"{}\{key}", hive.name())), data });
                    }
                }
            }
        }
        // RSC5-2: a value that cannot be read (a denied key, one padded past 1 MB), is not text,
        // or is not JSON makes the read in part, never "read".
        let n: Vec<u16> = "ExtensionSettings".encode_utf16().collect();
        let place = format!(r"{}\{base}\ExtensionSettings", hive.name());
        match m.reg_value(hive, base, &n) {
            Ok(None) => {}
            Err(e) => failed.push((place, e)),
            Ok(Some((kind, data))) => {
                let text = if kind == 7 { Some(String::from_utf16_lossy(&data.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).map(|u| if u == 0 { u16::from(b'\n') } else { u }).collect::<Vec<u16>>())) } else { reg_text(kind, &data) };
                match text.map(|t| serde_json::from_str::<Value>(&t)) {
                    None => failed.push((place, format!("not text (registry type {kind})"))),
                    Some(Err(_)) => failed.push((place, "garbled: not valid JSON".into())),
                    Some(Ok(v)) => out.extend(ff_settings(&v, Some(hive), &place)),
                }
            }
        }
    }
    // Firefox's policies.json beside each install.
    let f = m.folders();
    for pf in [f.program_files, f.program_files_x86].into_iter().flatten() {
        let p: PathBuf = pf.join(r"Mozilla Firefox\distribution\policies.json");
        match crate::recent::read_text(m, &p, 4 << 20) {
            Ok(None) => {}
            Err(e) => failed.push((crate::text::path(&p), e)),
            Ok(Some(t)) => match serde_json::from_str::<Value>(&t) {
                Err(_) => failed.push((crate::text::path(&p), "garbled: not valid JSON".into())),
                Ok(v) => {
                    let place = crate::text::path(&p);
                    if let Some(Value::Array(list)) = v.get("policies").and_then(|p| p.get("Extensions")).and_then(|e| e.get("Install")) {
                        for u in list.iter().filter_map(Value::as_str) {
                            out.push(Forced { browser: Kind::Firefox, hive: None, value: None, id: None, url: Some(u.to_string()), data: u.to_string(), place: place.clone() });
                        }
                    }
                    if let Some(es) = v.get("policies").and_then(|p| p.get("ExtensionSettings")) {
                        out.extend(ff_settings(es, None, &place));
                    }
                }
            },
        }
    }
    (out, failed)
}

/// A policy value's text; one that could not be read (its problem) or is not text goes into
/// `failed` as "<key>\<value>" and why (RSC5-2).
fn readable(v: &crate::autostart::pc::RegVal, key: &str, name: &str, failed: &mut Vec<(String, String)>) -> Option<String> {
    let place = || crate::text::clean(&format!(r"{key}\{name}"));
    if let Some(p) = &v.problem {
        failed.push((place(), p.clone()));
        return None;
    }
    let t = reg_text(v.kind, &v.data);
    if t.is_none() {
        failed.push((place(), format!("not text (registry type {})", v.kind)));
    }
    t
}

/// Firefox's `ExtensionSettings`: ids whose `installation_mode` forces them.
fn ff_settings(v: &Value, hive: Option<Hive>, place: &str) -> Vec<Forced> {
    let Value::Object(m) = v else { return Vec::new() };
    m.iter()
        .filter(|(id, s)| *id != "*" && matches!(s.get("installation_mode").and_then(Value::as_str), Some("force_installed" | "normal_installed")))
        .map(|(id, s)| {
            let url = s.get("install_url").and_then(Value::as_str).map(str::to_string);
            Forced { browser: Kind::Firefox, hive, value: None, id: Some(id.clone()), data: format!("{id}{}", url.as_deref().map(|u| format!(";{u}")).unwrap_or_default()), url, place: place.to_string() }
        })
        .collect()
}
