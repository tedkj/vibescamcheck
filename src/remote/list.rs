//! The bundled, dated list of remote-access tools (`assets/remote-tools.txt`), parsed strictly:
//! the first line names the day it was checked (`# Checked 2026-10-22`), then one `[Tool]`
//! section per tool with `key value` lines (`signer`, `exe`, `service`, `uninstall`, `package`,
//! `unattended`, `why`). An unknown key, a key outside a section, an empty value, a tool with
//! nothing to match it by or a malformed hint is an error (a test fails the build on it).

use crate::autostart::Hive;

pub const BUNDLED: &str = include_str!("../../assets/remote-tools.txt");

/// A sign that unattended access is set up (someone can connect without anyone at the PC).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Hint {
    /// The file (with `%vars%`) contains the text.
    FileContains { path: String, text: String },
    /// The registry value exists.
    RegValue { hive: Hive, key: String, value: String },
    /// A service matching the glob: it is itself unattended access; its image path's query
    /// value `key` names the relay (shown).
    ServiceArg { service: String, key: String },
}

impl Hint {
    /// The hint in words for the details ("system.conf holds a password").
    pub fn words(&self) -> String {
        match self {
            Hint::FileContains { path, text } => format!("{path} contains \"{}\"", text.trim_end_matches('=')),
            Hint::RegValue { hive, key, value } => format!("{}\\{key} has the value {value}", if *hive == Hive::Machine { "HKLM" } else { "HKCU" }),
            Hint::ServiceArg { service, .. } => format!("a service named like \"{service}\" (its agent for unattended access)"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tool {
    pub name: String,
    pub signers: Vec<String>,
    /// Lower-case file-name globs.
    pub exes: Vec<String>,
    /// Lower-case service-name globs.
    pub services: Vec<String>,
    /// DisplayName prefixes.
    pub uninstalls: Vec<String>,
    pub packages: Vec<String>,
    pub unattended: Vec<Hint>,
    /// The key of its "why it matters" text.
    pub why: String,
}

impl Tool {
    /// The finding key ("remote|anydesk").
    pub fn key(&self) -> String {
        format!("remote|{}", self.name.to_lowercase())
    }

    pub fn exe_matches(&self, file_name: &str) -> bool {
        self.exes.iter().any(|g| crate::text::glob(g, file_name))
    }

    pub fn service_matches(&self, name: &str) -> bool {
        self.services.iter().any(|g| crate::text::glob(g, name))
    }

    pub fn signer_matches(&self, signer: &str) -> bool {
        self.signers.iter().any(|s| s.eq_ignore_ascii_case(signer.trim()))
    }

    pub fn uninstall_matches(&self, display: &str) -> bool {
        let d = display.trim().to_lowercase();
        self.uninstalls.iter().any(|u| d.starts_with(&u.to_lowercase()))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct List {
    /// The day it was checked (year, month, day).
    pub checked: (i32, u32, u32),
    pub tools: Vec<Tool>,
}

impl List {
    /// The bundled list (a test proves it parses).
    pub fn bundled() -> List {
        parse(BUNDLED).unwrap_or_default()
    }

    /// The day it was checked as Unix seconds (midnight UTC).
    pub fn checked_unix(&self) -> i64 {
        crate::autostart::dates::days_from_civil(self.checked.0, self.checked.1, self.checked.2) * 86_400
    }

    /// Older than six months at `now` (About shows its date in the warn colour then).
    pub fn stale(&self, now: i64) -> bool {
        now - self.checked_unix() > 183 * 86_400
    }
}

fn hint(v: &str) -> Result<Hint, String> {
    let (kind, rest) = v.split_once(' ').ok_or("a hint without its parts")?;
    let (a, b) = rest.split_once(" | ").ok_or("a hint without \" | \" between its parts")?;
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() || b.is_empty() {
        return Err("a hint with an empty part".into());
    }
    match kind {
        "file-contains" => Ok(Hint::FileContains { path: a.into(), text: b.into() }),
        "reg-value" => {
            let (h, key) = if let Some(k) = a.strip_prefix(r"HKLM\") {
                (Hive::Machine, k)
            } else if let Some(k) = a.strip_prefix(r"HKCU\") {
                (Hive::User, k)
            } else {
                return Err("a reg-value hint not under HKLM\\ or HKCU\\".into());
            };
            Ok(Hint::RegValue { hive: h, key: key.into(), value: b.into() })
        }
        "service-arg" => Ok(Hint::ServiceArg { service: a.to_lowercase(), key: b.into() }),
        k => Err(format!("an unknown hint \"{k}\"")),
    }
}

/// Parse the list. Err names the line.
pub fn parse(text: &str) -> Result<List, String> {
    let mut list = List::default();
    let mut lines = text.lines().enumerate();
    let header = loop {
        match lines.next() {
            Some((_, l)) if l.trim().is_empty() => continue,
            Some((_, l)) => break l.trim(),
            None => return Err("an empty list".into()),
        }
    };
    let date = header.strip_prefix("# Checked ").ok_or("the first line is not \"# Checked YYYY-MM-DD\"")?;
    let parts: Vec<&str> = date.trim().split('-').collect();
    let (y, m, d) = match parts.as_slice() {
        [y, m, d] if y.len() == 4 && m.len() == 2 && d.len() == 2 => (y.parse::<i32>(), m.parse::<u32>(), d.parse::<u32>()),
        _ => return Err("the checked date is not YYYY-MM-DD".into()),
    };
    let (Ok(y), Ok(m), Ok(d)) = (y, m, d) else { return Err("the checked date is not YYYY-MM-DD".into()) };
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return Err("the checked date is not a date".into());
    }
    list.checked = (y, m, d);
    let mut cur: Option<Tool> = None;
    let finish = |t: Option<Tool>, list: &mut List, n: usize| -> Result<(), String> {
        if let Some(t) = t {
            if t.signers.is_empty() && t.exes.is_empty() && t.services.is_empty() && t.uninstalls.is_empty() && t.packages.is_empty() {
                return Err(format!("line {n}: [{}] has nothing to match it by", t.name));
            }
            if t.why.is_empty() {
                return Err(format!("line {n}: [{}] has no why", t.name));
            }
            if list.tools.iter().any(|x| x.name.eq_ignore_ascii_case(&t.name)) {
                return Err(format!("line {n}: [{}] twice", t.name));
            }
            list.tools.push(t);
        }
        Ok(())
    };
    let mut last = 0;
    for (i, raw) in lines {
        let n = i + 1;
        last = n;
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[') {
            let name = name.strip_suffix(']').ok_or(format!("line {n}: a section without its ]"))?.trim();
            if name.is_empty() {
                return Err(format!("line {n}: a section without a name"));
            }
            finish(cur.take(), &mut list, n)?;
            cur = Some(Tool { name: name.into(), ..Tool::default() });
            continue;
        }
        let (key, value) = line.split_once(' ').ok_or(format!("line {n}: \"{line}\" has no value"))?;
        let value = value.trim();
        if value.is_empty() {
            return Err(format!("line {n}: {key} without a value"));
        }
        let t = cur.as_mut().ok_or(format!("line {n}: {key} outside a section"))?;
        match key {
            "signer" => t.signers.push(value.into()),
            "exe" => t.exes.push(value.to_lowercase()),
            "service" => t.services.push(value.to_lowercase()),
            "uninstall" => t.uninstalls.push(value.into()),
            "package" => t.packages.push(value.into()),
            "unattended" => t.unattended.push(hint(value).map_err(|e| format!("line {n}: {e}"))?),
            "why" if t.why.is_empty() => t.why = value.into(),
            "why" => return Err(format!("line {n}: a second why")),
            k => return Err(format!("line {n}: an unknown key \"{k}\"")),
        }
    }
    finish(cur.take(), &mut list, last)?;
    if list.tools.is_empty() {
        return Err("no tools".into());
    }
    Ok(list)
}
