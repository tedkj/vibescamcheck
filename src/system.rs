//! System signs, read only, each with the right Settings page: Remote Desktop on, a proxy, a
//! hosts file that sends names elsewhere (or changed lately), an administrator account that is
//! new or never signed in, and the antivirus needing attention.

use crate::autostart::pc::reg_text;
use crate::autostart::{Hive, cmdline, dates};
use crate::machine::Machine;
use std::path::PathBuf;

pub const TS_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Terminal Server";
pub const INET_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
pub const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Proxy {
    pub enabled: bool,
    pub server: Option<String>,
    pub pac: Option<String>,
}

impl Proxy {
    pub fn on(&self) -> bool {
        self.enabled || self.pac.is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hosts {
    pub path: PathBuf,
    /// Lines other than comments and localhost, cleaned.
    pub lines: Vec<String>,
    /// Its last write (Unix seconds).
    pub written: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdminInfo {
    pub name: String,
    pub sid: String,
    /// The profile folder's creation (Unix seconds); None with `never`.
    pub profile_created: Option<i64>,
    /// No profile: the account never signed in on this PC.
    pub never: bool,
    /// When its password was last set (Unix seconds, from its age): no later than the account was
    /// made. None when not read. The window does not use it; the command line's rule for "a new
    /// administrator account" does.
    pub password_set: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct System {
    pub rdp: Result<bool, String>,
    pub proxy: Result<Proxy, String>,
    pub hosts: Result<Hosts, String>,
    /// The local, switched-on administrator accounts.
    pub admins: Result<Vec<AdminInfo>, String>,
    /// Security Center's antivirus health: 0 good, 1 not monitored, 2 poor, 3 snoozed.
    pub av: Result<u32, String>,
}

fn dword(m: &dyn Machine, hive: Hive, key: &str, name: &str) -> Result<Option<u32>, String> {
    let n: Vec<u16> = name.encode_utf16().collect();
    Ok(m.reg_value(hive, key, &n)?.and_then(|(k, d)| (k == 4 && d.len() >= 4).then(|| u32::from_le_bytes([d[0], d[1], d[2], d[3]]))))
}

fn text(m: &dyn Machine, hive: Hive, key: &str, name: &str) -> Result<Option<String>, String> {
    let n: Vec<u16> = name.encode_utf16().collect();
    Ok(m.reg_value(hive, key, &n)?.and_then(|(k, d)| reg_text(k, &d)).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

/// A hosts line that does something: not a comment, not blank, not localhost.
pub fn hosts_line_matters(line: &str) -> bool {
    let l = line.split('#').next().unwrap_or("").trim();
    if l.is_empty() {
        return false;
    }
    let mut parts = l.split_whitespace();
    let ip = parts.next().unwrap_or("");
    let names: Vec<&str> = parts.collect();
    let local_ip = matches!(ip, "127.0.0.1" | "::1" | "0.0.0.0");
    let local_names = !names.is_empty() && names.iter().all(|n| n.eq_ignore_ascii_case("localhost") || n.eq_ignore_ascii_case("localhost.localdomain"));
    !(local_ip && local_names)
}

pub fn read(m: &dyn Machine) -> System {
    let rdp = dword(m, Hive::Machine, TS_KEY, "fDenyTSConnections").map(|v| v == Some(0));
    let proxy = (|| -> Result<Proxy, String> {
        Ok(Proxy { enabled: dword(m, Hive::User, INET_KEY, "ProxyEnable")? == Some(1), server: text(m, Hive::User, INET_KEY, "ProxyServer")?.map(|s| crate::text::clean_max(&s, 300)), pac: text(m, Hive::User, INET_KEY, "AutoConfigURL")?.map(|s| crate::text::clean_max(&s, 300)) })
    })();
    let hosts = (|| -> Result<Hosts, String> {
        let win = m.folders().windows.ok_or("the Windows folder is not known")?;
        let path = win.join(r"System32\drivers\etc\hosts");
        let written = m.stat(&path)?.and_then(|s| s.written).and_then(dates::unix_from_filetime);
        let body = crate::recent::read_text(m, &path, 4 << 20)?.unwrap_or_default();
        let lines = body.lines().filter(|l| hosts_line_matters(l)).take(200).map(|l| crate::text::clean_max(l.trim(), 200)).collect();
        Ok(Hosts { path, lines, written })
    })();
    let admins = m.admins().map(|list| {
        list.into_iter()
            .filter(|a| a.local_user && !a.disabled)
            .map(|a| {
                let key = format!(r"{PROFILE_LIST}\{}", a.sid);
                let folder = text(m, Hive::Machine, &key, "ProfileImagePath").ok().flatten().map(|p| PathBuf::from(cmdline::expand(&p, &|v| m.env(v))));
                let created = folder.as_ref().and_then(|f| m.stat(f).ok().flatten()).and_then(|s| s.created).and_then(dates::unix_from_filetime);
                let now = dates::unix_from_filetime(m.now());
                let password_set = a.password_age.and_then(|age| Some(now? - i64::try_from(age).ok()?));
                AdminInfo { name: crate::text::clean(&a.name), sid: a.sid, never: folder.is_none(), profile_created: created, password_set }
            })
            .collect()
    });
    System { rdp, proxy, hosts, admins, av: m.antivirus_health() }
}
