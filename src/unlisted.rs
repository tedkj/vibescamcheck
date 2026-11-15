//! Services the service manager leaves out of its list (RSC5-1). `EnumServicesStatusExW` silently
//! omits every service whose DACL denies this account `SERVICE_QUERY_STATUS`, which is also how
//! an `sc sdset` hide makes a service vanish. Without administrator rights the gap still shows:
//! every account may list the subkeys of `HKLM\SYSTEM\CurrentControlSet\Services` (read only), so
//! a service key the list does not have is a service this account cannot see.
//!
//! - A key counts as a service when its `Type` is one the list asks for (`SERVICE_WIN32 |
//!   SERVICE_DRIVER`): kernel, file-system and recognizer drivers, own and shared processes. A
//!   per-user service's template (`SERVICE_USER_SERVICE` without `_INSTANCE`) is never listed, by
//!   design: its instances are. A key with no `Type` is no service (`Parameters`-only leftovers).
//!   A key whose `Type` cannot be read, or is not a proper REG_DWORD, is asked about all the
//!   same (RSC6-3).
//! - Each one the list does not have is opened by name (`Pc::service`): "no such service"
//!   (1060) is a key left behind (`Fs_Rec` on 26200), skipped; anything else is a service.
//! - Windows' own services that Windows hides by design (`BY_WINDOWS`) are said quietly, by
//!   name, as "hidden by Windows itself", only when their keys are byte for byte as Windows ships
//!   them and the files that would load are Windows' own (`by_windows`, RSC7-1). A leftover was
//!   put there with administrator rights, so nothing an administrator can change counts as
//!   proof unless it is exactly what Windows ships. Their display texts are not part of it: they
//!   change nothing that loads, and a localised Windows ships its own. Every other one is "not
//!   visible to this account" and the verdict warns. Never "malicious": the account just cannot
//!   see it.
//! - One whose every readable value is as shipped, and whose only gap is the `Parameters` key
//!   Windows itself denies to an account without administrator rights (`ZTHELPER`), is neither:
//!   it is named in a neutral line, and a Full scan, which reads that key, settles it (`partly`,
//!   `settle`; Ted's RSC4-3 non-admin clause, as for the scheduled tasks). Unreadable is never
//!   quiet.
//! - What the registry has of each one not visible (its image path, display name, start type,
//!   account; `Parameters\ServiceDll` through the scanner's rules) goes to the remote detection
//!   (`Unlisted::services`, RSC6-6, Ted's call 2026-10-28). The detection can only add a tool's
//!   finding: the warning is `unknown`'s, whatever the detection makes of it.
//! - The walk compares names first and reads a key's values only for the few the list does not
//!   have, and stops at `WALK_WAIT` (a part's step, `autostart::sys::STEP_WAIT`): cut short, it
//!   says so and the place is read in part. A registry list past its cap is said too (RSC6-2).

use crate::autostart::pc::{RegVal, Service, reg_text};
use crate::autostart::services::SERVICES_KEY;
use crate::autostart::{Hive, Signer};
use crate::machine::Machine;
use crate::remote::detect::Svc;
use std::cell::OnceCell;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// How long the comparison may take in all (one step's wait, as each scanner location has).
pub const WALK_WAIT: Duration = crate::autostart::sys::STEP_WAIT;

/// A registry value as Windows ships it, read raw (nothing expanded): its type and its data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Raw {
    Sz(&'static str),
    ExpandSz(&'static str),
    Multi(&'static [&'static str]),
    Dword(u32),
    Binary(&'static [u8]),
}

impl Raw {
    pub fn kind(self) -> u32 {
        match self {
            Raw::Sz(_) => 1,
            Raw::ExpandSz(_) => 2,
            Raw::Multi(_) => 7,
            Raw::Dword(_) => 4,
            Raw::Binary(_) => 3,
        }
    }

    /// Its bytes as the registry keeps them: UTF-16 with its NUL; a list's strings each with its
    /// NUL, then one more; a DWORD little-endian.
    pub fn bytes(self) -> Vec<u8> {
        let units = |s: &str| s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        match self {
            Raw::Sz(s) | Raw::ExpandSz(s) => units(s),
            Raw::Multi(l) => l.iter().flat_map(|s| units(s)).chain([0, 0]).collect(),
            Raw::Dword(d) => d.to_le_bytes().to_vec(),
            Raw::Binary(b) => b.to_vec(),
        }
    }
}

/// A service's `Parameters` key as Windows ships it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Params {
    /// No such key (its service key's subkeys say so).
    Absent,
    /// There, readable, with no value and no subkey.
    Empty,
    /// There, readable, with exactly this `ServiceDll` (REG_EXPAND_SZ) and nothing else.
    Dll(&'static str),
}

/// One of Windows' own services that Windows itself hides from an account without administrator
/// rights (its DACL grants it no query), as Windows ships it. Measured, read raw, on Windows 11
/// build 26200 (25H2) at medium integrity, 2026-10-28 (RSC7-1).
#[derive(Clone, Copy, Debug)]
pub struct ByWindows {
    pub name: &'static str,
    /// Every value of its key but its display texts (`DISPLAY`): no other, none missing, each of
    /// exactly this type and data.
    pub values: &'static [(&'static str, Raw)],
    /// Its key's subkeys, no other and none missing (`Security` holds its DACL).
    pub subkeys: &'static [&'static str],
    /// Its `Security` key's one value `Security` (REG_BINARY): the security descriptor the
    /// service manager enforces, byte for byte as shipped (RSC8-1). It decides who may query,
    /// reconfigure or start the service, and an administrator can set it, so a quiet row must
    /// grant exactly what Windows ships: SYSTEM, Administrators and one service SID.
    pub security: &'static [u8],
    pub params: Params,
    /// Windows itself denies its `Parameters` to an account without administrator rights: denied
    /// there, it is named neutrally (`Fit::Denied`), never quiet; anywhere else denied warns.
    pub params_denied: bool,
    /// What it loads is written with `%SystemRoot%`, which the service manager expands from its
    /// own environment: `Session Manager\Environment` must not set `SystemRoot`.
    pub expands: bool,
    /// The files that would load, under the Windows folder the OS booted from, and the
    /// `OriginalFilename` each one's version resource must have.
    pub files: &'static [(&'static str, &'static str)],
}

/// Windows' own hidden services, as shipped (`ByWindows`). `ZTHELPER`'s `Parameters` is denied
/// to an account without administrator rights, so its `ServiceDll` cannot be measured or read:
/// it is quiet only where that key can be read and holds exactly the DLL its own key's display
/// texts name (`@%SystemRoot%\System32\zthelper.dll`); denied, it is named neutrally until a Full
/// scan reads it; anything else warns like any other (RSC7-2).
pub const BY_WINDOWS: &[ByWindows] = &[
    ByWindows {
        name: "RoutePolicy",
        values: &[
            ("ImagePath", Raw::ExpandSz(r"\SystemRoot\System32\drivers\RoutePolicy.sys")),
            ("Type", Raw::Dword(1)),
            ("Start", Raw::Dword(3)),
            ("ErrorControl", Raw::Dword(1)),
            ("Owners", Raw::Multi(&["routepolicy.inf"])),
        ],
        subkeys: &["Security"],
        security: &ROUTEPOLICY_SD,
        params: Params::Absent,
        params_denied: false,
        expands: false,
        files: &[(r"System32\drivers\RoutePolicy.sys", "routepolicy.sys")],
    },
    ByWindows {
        name: "ZTDNS",
        values: &[
            ("DependOnService", Raw::Multi(&["bfe"])),
            ("ErrorControl", Raw::Dword(1)),
            ("ImagePath", Raw::ExpandSz(r"system32\drivers\ztdns.sys")),
            ("Start", Raw::Dword(3)),
            ("Type", Raw::Dword(1)),
        ],
        subkeys: &["Parameters", "Security"],
        security: &ZT_SD,
        params: Params::Empty,
        params_denied: false,
        expands: false,
        files: &[(r"system32\drivers\ztdns.sys", "ztdns.sys")],
    },
    ByWindows {
        name: "ZTHELPER",
        values: &[
            ("DependOnService", Raw::Multi(&["RpcSs"])),
            ("ErrorControl", Raw::Dword(1)),
            ("ImagePath", Raw::ExpandSz(r"%SystemRoot%\system32\svchost.exe -k zthelper -p")),
            ("ObjectName", Raw::Sz("LocalSystem")),
            ("RequiredPrivileges", Raw::Multi(&["SeChangeNotifyPrivilege", "SeCreateGlobalPrivilege"])),
            ("ServiceSidType", Raw::Dword(1)),
            ("Start", Raw::Dword(3)),
            ("Type", Raw::Dword(0x10)),
        ],
        subkeys: &["Parameters", "Security"],
        security: &ZT_SD,
        params: Params::Dll(r"%SystemRoot%\System32\zthelper.dll"),
        params_denied: true,
        expands: true,
        files: &[(r"system32\svchost.exe", "svchost.exe"), (r"System32\zthelper.dll", "zthelper.dll")],
    },
];

/// `RoutePolicy`'s `Security\Security` as shipped (measured, read raw, build 26200,
/// 2026-10-28): `O:SYG:SYD:P` with full control for BA, SY and its own service SID
/// (S-1-5-80-4155767994-…), nothing else (RSC8-1).
const ROUTEPOLICY_SD: [u8; 136] = [
    0x01, 0x00, 0x07, 0x90, 0x70, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x5c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x00, 0xff, 0x01,
    0x0f, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00,
    0x00, 0x00, 0x00, 0x14, 0x00, 0xff, 0x01, 0x0f, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
    0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0xff, 0x01, 0x0f, 0x00, 0x01, 0x06, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x05, 0x50, 0x00, 0x00, 0x00, 0xba, 0xfc, 0xb3, 0xf7, 0x4e, 0x95, 0xed, 0xe6, 0xbd, 0xe7,
    0x8c, 0xe2, 0xe4, 0x37, 0x02, 0x7f, 0xe0, 0x17, 0x53, 0x2b, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x12, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
];

/// `ZTDNS`'s and `ZTHELPER`'s `Security\Security` as shipped (measured, read raw, build 26200,
/// 2026-10-28): byte for byte the same, `O:SYG:SYD:P` with full control for SY, BA and one
/// service SID (S-1-5-80-859482183-…), nothing else (RSC8-1).
const ZT_SD: [u8; 136] = [
    0x01, 0x00, 0x04, 0x90, 0x70, 0x00, 0x00, 0x00, 0x7c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14,
    0x00, 0x00, 0x00, 0x02, 0x00, 0x5c, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00, 0xff, 0x01,
    0x0f, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x18,
    0x00, 0xff, 0x01, 0x0f, 0x00, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
    0x20, 0x02, 0x00, 0x00, 0x00, 0x00, 0x28, 0x00, 0xff, 0x01, 0x0f, 0x00, 0x01, 0x06, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x05, 0x50, 0x00, 0x00, 0x00, 0x47, 0xa8, 0x3a, 0x33, 0x59, 0x6f, 0x72, 0x34, 0xcd, 0x1e,
    0x76, 0x33, 0xf6, 0x5f, 0x46, 0x44, 0xba, 0x6d, 0x5f, 0x8e, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x05, 0x12, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
];

/// The service manager's own environment, made at boot (`%SystemRoot%` must not be set here).
pub const ENV_KEY: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment";

/// A service key's display texts: not part of the fingerprint (they change nothing that loads,
/// and a localised Windows ships its own). The remote detection still reads them, add-only.
pub const DISPLAY: [&str; 2] = ["DisplayName", "Description"];

/// How a service hidden by Windows itself is said, after its count.
pub const BY_WINDOWS_WORDS: &str = "hidden by Windows itself";
/// How one of Windows' own said with a key denied by design is said, after its count (`partly`).
pub const PARTLY_WORDS: &str = "not fully checked without administrator rights";
/// How a service this account cannot see is said, after its count.
pub const NOT_VISIBLE: &str = "not visible to this account";
/// The registry's service keys could not be listed (before Windows' words in parentheses).
pub const LIST_UNREAD: &str = "the registry's list of services could not be read";
/// After a count: the walk ran out of time (`WALK_WAIT`, 5 s).
pub const NOT_COMPARED: &str = "of the registry's service keys were not compared within 5 s";
/// The most characters of a registry text the detection gets (an image path, a display name).
pub const TEXT_MAX: usize = 4096;

/// What the comparison found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Unlisted {
    /// Services in the registry the list does not have, not Windows' own hidden ones.
    pub unknown: Vec<String>,
    /// Windows' own, hidden by Windows itself (`BY_WINDOWS`), as shipped.
    pub windows: Vec<String>,
    /// Windows' own as far as this account can read (`Fit::Denied`): every readable value as
    /// shipped, the key Windows denies by design unread. Neither quiet nor a warning: named in a
    /// neutral line until a Full scan reads it (`settle`).
    pub partly: Vec<String>,
    /// The comparison could not be made whole, and why.
    pub cut: Option<String>,
    /// Each of `unknown` as the registry has it (`Svc::hidden`), for the remote detection only.
    pub services: Vec<Svc>,
}

/// The service types the list asks for (`SERVICE_WIN32 | SERVICE_DRIVER`), and not a per-user
/// service's template (never listed: its instances are).
fn listed_kind(kind: u32) -> bool {
    let template = kind & 0x40 != 0 && kind & 0x80 == 0;
    kind & 0x3B != 0 && !template
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// A REG_DWORD: None when there is no such value; Err when it cannot be read, or is there but is
/// not a four-byte REG_DWORD (RSC6-3: unknown, never "none").
fn dword(v: Result<Option<(u32, Vec<u8>)>, String>) -> Result<Option<u32>, String> {
    match v? {
        None => Ok(None),
        Some((4, d)) if d.len() == 4 => Ok(Some(u32::from_le_bytes([d[0], d[1], d[2], d[3]]))),
        Some((k, d)) => Err(format!("not a DWORD (registry type {k}, {} bytes)", d.len())),
    }
}

/// A full path, lexically, for the detection: a leading `\??\` dropped, `/` as `\`, empty and
/// `.` parts dropped and `..` taking the part before (never above the drive). None unless it is a
/// drive path (`C:\…`). Nothing is expanded: the scanner's target already is.
pub fn full(raw: &str) -> Option<String> {
    let s = raw.replace('/', "\\");
    let s = s.strip_prefix(r"\??\").unwrap_or(&s);
    let b = s.as_bytes();
    if !(b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for p in s[3..].split('\\') {
        match p {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            p => parts.push(p),
        }
    }
    Some(format!(r"{}\{}", &s[..2], parts.join("\\")))
}

/// A registry name, case-blind (ASCII, as the registry folds it for these names), whole: a name
/// with a NUL or anything after it is another name.
fn same_name(a: &[u16], b: &[u16]) -> bool {
    let fold = |u: u16| if (b'A' as u16..=b'Z' as u16).contains(&u) { u + 32 } else { u };
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| fold(*x) == fold(*y))
}

/// A key's values exactly as `want`, those named in `skip` aside: the same names, none more and
/// none missing, each read whole and of exactly this type and these bytes.
fn values_as_shipped(have: &[RegVal], want: &[(&str, Raw)], skip: &[&str]) -> bool {
    let skip: Vec<Vec<u16>> = skip.iter().map(|s| wide(s)).collect();
    let have: Vec<&RegVal> = have.iter().filter(|v| !skip.iter().any(|s| same_name(&v.name, s))).collect();
    have.len() == want.len()
        && want.iter().all(|(n, raw)| {
            let n = wide(n);
            let mut same = have.iter().filter(|v| same_name(&v.name, &n));
            matches!((same.next(), same.next()), (Some(v), None) if v.problem.is_none() && v.kind == raw.kind() && v.data == raw.bytes())
        })
}

/// A key as Windows ships it: there and readable, its values exactly `values` (`skip` aside), its
/// subkeys exactly `subkeys` (none: a listing with none). Anything that cannot be read: not as
/// shipped.
fn key_as_shipped(m: &dyn Machine, path: &str, values: &[(&str, Raw)], skip: &[&str], subkeys: &[&str]) -> bool {
    let values_ok = matches!(m.reg_key(Hive::Machine, path), Ok(Some(k)) if values_as_shipped(&k.values, values, skip));
    values_ok
        && match m.reg_subkeys(Hive::Machine, path) {
            Ok(Some(have)) => have.len() == subkeys.len() && subkeys.iter().all(|s| have.iter().filter(|h| h.eq_ignore_ascii_case(s)).count() == 1),
            Ok(None) => subkeys.is_empty(),
            Err(_) => false,
        }
}

/// How a hidden service measures against `BY_WINDOWS`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fit {
    /// Byte for byte as Windows ships it, and what would load is Windows' own: quiet.
    Shipped,
    /// All of that as far as this account can read, and its `Parameters`, which Windows itself
    /// denies to it (`ByWindows::params_denied`), denied: named neutrally, never quiet.
    Denied,
    /// Anything else: not visible to this account, and the verdict warns.
    No,
}

/// Windows' words for "access is denied" (`ERROR_ACCESS_DENIED`) as the registry reads give them
/// (`autostart::text::os_words`): any other error is no denial by design (rev-scam7 Q7).
fn denied(e: &str) -> bool {
    e.ends_with("(0x00000005)") || e == "error 0x00000005"
}

/// How `name` measures against Windows' own hidden ones (RSC7-1): its key (values and subkeys,
/// the display texts aside) and its `Parameters` byte for byte as Windows ships them
/// (`ByWindows`), `%SystemRoot%` not set in the service manager's environment where it loads
/// through it, and each file that would load, under the Windows folder the OS booted from
/// (`win`), Microsoft's (the scanner's signer check) with the version resource's
/// `OriginalFilename` it should have (a renamed Microsoft file is not it). Every check reads; one
/// that cannot be read is not as shipped, but for the `Parameters` Windows denies by design:
/// with every other check passed, that one is `Fit::Denied`.
fn fit(m: &dyn Machine, win: Option<&str>, name: &str) -> Fit {
    let Some(e) = BY_WINDOWS.iter().find(|e| e.name.eq_ignore_ascii_case(name)) else { return Fit::No };
    let key = format!(r"{SERVICES_KEY}\{name}");
    if !key_as_shipped(m, &key, e.values, &DISPLAY, e.subkeys) {
        return Fit::No;
    }
    // Its own security descriptor, exactly as shipped, alone in its key (RSC8-1).
    if !key_as_shipped(m, &format!(r"{key}\Security"), &[("Security", Raw::Binary(e.security))], &[], &[]) {
        return Fit::No;
    }
    let params = format!(r"{key}\Parameters");
    let params_fit = match e.params {
        // Not among its subkeys, checked above.
        Params::Absent => Fit::Shipped,
        // Windows denies it only to an account without administrator rights: denied to this
        // process elevated, it is an administrator's doing, never Windows' design (RSC8-2).
        _ if e.params_denied && !m.elevated() && matches!(m.reg_key(Hive::Machine, &params), Err(x) if denied(&x)) => Fit::Denied,
        Params::Empty => if key_as_shipped(m, &params, &[], &[], &[]) { Fit::Shipped } else { Fit::No },
        Params::Dll(d) => if key_as_shipped(m, &params, &[("ServiceDll", Raw::ExpandSz(d))], &[], &[]) { Fit::Shipped } else { Fit::No },
    };
    if params_fit == Fit::No || (e.expands && !matches!(m.reg_value(Hive::Machine, ENV_KEY, &wide("SystemRoot")), Ok(None))) {
        return Fit::No;
    }
    let Some(win) = win else { return Fit::No };
    let files = e.files.iter().all(|(f, original)| {
        let p = PathBuf::from(format!(r"{win}\{f}"));
        // One read of one file (RSC9-7): its signer and its name are never two files'.
        let (signer, name) = m.sign_named(&p);
        signer == Signer::Microsoft && name.is_some_and(|o| o.eq_ignore_ascii_case(original))
    });
    if files { params_fit } else { Fit::No }
}

/// The Windows folder the OS booted from, as `fit` takes it (never this process's environment,
/// never the registry).
fn windows_dir(m: &dyn Machine) -> Option<String> {
    m.windows_dir().map(|p| p.to_string_lossy().trim_end_matches('\\').to_string()).filter(|w| w.len() >= 3)
}

/// A Full scan's measure of each of `BY_WINDOWS`, by its index, read in the elevated helper:
/// whether it is exactly as shipped there (`Fit::Shipped`). With administrator rights nothing is
/// denied by design, so a key still unreadable is not Windows' own (RSC4-3's Full scan). One step.
pub fn verdicts(m: &dyn Machine) -> Vec<(u8, bool)> {
    crate::autostart::sys::step(|| {
        let win = windows_dir(m);
        BY_WINDOWS.iter().enumerate().map(|(i, e)| (i as u8, fit(m, win.as_deref(), e.name) == Fit::Shipped)).collect()
    })
}

/// A Full scan's verdicts (`verdicts`) put into this account's comparison: each one named
/// neutrally (`partly`) is Windows' own when the Full scan read it as shipped, else not visible
/// and the verdict warns. A verdict for one not named neutrally changes nothing.
pub fn settle(u: &mut Unlisted, own: &[(u8, bool)]) {
    for name in std::mem::take(&mut u.partly) {
        let i = BY_WINDOWS.iter().position(|e| e.name.eq_ignore_ascii_case(&name));
        if i.is_some_and(|i| own.contains(&(i as u8, true))) {
            u.windows.push(name);
        } else {
            u.unknown.push(name);
        }
    }
}

/// A registry text, at most `TEXT_MAX` characters (untrusted: cleaned where it is shown).
fn text(m: &dyn Machine, key: &str, value: &str) -> Option<String> {
    let (k, d) = m.reg_value(Hive::Machine, key, &wide(value)).ok()??;
    Some(reg_text(k, &d)?.chars().take(TEXT_MAX).collect())
}

/// A service not visible to this account as the registry has it, for the remote detection only
/// (RSC6-6): no state (it cannot be asked), an unknown start type when it cannot be read, what it
/// runs by the scanner's rules (svchost's `ServiceDll`, drivers' paths) resolved as `full`.
fn hidden_service(m: &dyn Machine, name: &str, kind: Option<u32>, image: Option<String>) -> Svc {
    let key = format!(r"{SERVICES_KEY}\{name}");
    let dw = |v: &str| dword(m.reg_value(Hive::Machine, &key, &wide(v))).ok().flatten();
    let shown = |v: &str| text(m, &key, v).map(|t| crate::text::clean_max(&t, 256)).unwrap_or_default();
    let s = Service {
        name: name.to_string(),
        display: shown("DisplayName"),
        kind: kind.unwrap_or(0x10),
        start: dw("Start").filter(|s| *s <= 4).unwrap_or(u32::MAX),
        delayed: dw("DelayedAutostart") == Some(1),
        binary: image.unwrap_or_default(),
        account: shown("ObjectName"),
        state: 0,
    };
    let target = crate::autostart::services::target(m, &s).and_then(|t| t.target).map(|p| full(&p.to_string_lossy()).map(PathBuf::from).unwrap_or(p));
    Svc { s, target, read: None, hidden: true }
}

/// Compare the registry's service keys with `listed` (every name the service manager's list
/// gave, those it could not open included), within `WALK_WAIT`.
pub fn read(m: &dyn Machine, listed: &[&str]) -> Unlisted {
    let until = Instant::now() + WALK_WAIT;
    read_with(m, listed, &|| Instant::now() >= until)
}

/// `read`, stopping once `late` says so (it is asked before each key). One step: the signer
/// checks of Windows' own share its wait.
pub fn read_with(m: &dyn Machine, listed: &[&str], late: &dyn Fn() -> bool) -> Unlisted {
    crate::autostart::sys::step(|| walk(m, listed, late))
}

fn walk(m: &dyn Machine, listed: &[&str], late: &dyn Fn() -> bool) -> Unlisted {
    let mut out = Unlisted::default();
    let names = match m.reg_subkeys(Hive::Machine, SERVICES_KEY) {
        Ok(Some(n)) => n,
        Ok(None) => return out,
        Err(e) => {
            out.cut = Some(format!("{LIST_UNREAD} ({})", crate::text::clean(&e)));
            return out;
        }
    };
    // The Windows folder the OS booted from, asked once when a key needs it (never this
    // process's environment, never the registry).
    let cell: OnceCell<Option<String>> = OnceCell::new();
    let win = || cell.get_or_init(|| windows_dir(m)).clone();
    let listed: std::collections::HashSet<String> = listed.iter().map(|n| n.to_lowercase()).collect();
    let left: Vec<&String> = names.iter().filter(|n| !listed.contains(&n.to_lowercase())).collect();
    let ty = wide("Type");
    for (i, name) in left.iter().enumerate() {
        if late() {
            out.cut = Some(format!("{} {NOT_COMPARED}", left.len() - i));
            break;
        }
        let key = format!(r"{SERVICES_KEY}\{name}");
        // A Type that cannot be read, or is not a proper DWORD: asked about all the same (its key
        // may be denied too).
        let kind = match dword(m.reg_value(Hive::Machine, &key, &ty)) {
            Ok(None) => continue,
            Ok(Some(k)) if !listed_kind(k) => continue,
            Ok(Some(k)) => Some(k),
            Err(_) => None,
        };
        // A key left behind: there is no such service. Anything else is one the list left out:
        // denied by name, or open to this account yet not in the list (added since): said.
        if let Ok(None) = m.service(name) {
            continue;
        }
        match fit(m, win().as_deref(), name) {
            Fit::Shipped => out.windows.push(crate::text::clean(name)),
            Fit::Denied => out.partly.push(crate::text::clean(name)),
            Fit::No => {
                out.unknown.push(crate::text::clean(name));
                out.services.push(hidden_service(m, name, kind, text(m, &key, "ImagePath")));
            }
        }
    }
    out
}

/// At most five names, as the scanner names services it could not read: "A, B, C, D, E and 3
/// more" (`more` says the rest, in the caller's words: `sheet_text`'s `v_more`).
pub fn names(list: &[String], more: &dyn Fn(usize) -> String) -> String {
    let shown = list.iter().take(5).cloned().collect::<Vec<_>>().join(", ");
    if list.len() > 5 { format!("{shown} {}", more(list.len() - 5)) } else { shown }
}

/// The English rest of `names`: "and 3 more".
pub fn more_en(n: usize) -> String {
    format!("and {n} more")
}

/// How the fake PC denies a key, in Windows' words as `autostart::text::os_words` gives them
/// (tests, `denied`).
pub const DENIED: &str = "Access is denied (0x00000005)";

/// The fake PC's files as this one measured (tests): Microsoft's signature and their own
/// `OriginalFilename` on Windows' own files under `C:\Windows\System32`. In the library, as the
/// fake is, so the window's tests have it too.
#[doc(hidden)]
pub fn measured_files(m: &crate::fake::FakeMachine) {
    for (f, orig) in [("svchost.exe", "svchost.exe"), ("zthelper.dll", "ZTHELPER.dll"), (r"drivers\RoutePolicy.sys", "routepolicy.sys"), (r"drivers\ztdns.sys", "ztdns.sys")] {
        let p = format!(r"C:\Windows\System32\{f}");
        m.pc.set_signer(&p, Signer::Microsoft);
        m.set_original(&p, orig);
    }
}

/// One of the three hidden services written into the fake registry exactly as this PC's
/// registry has it (read raw, build 26200, 2026-10-28), typed out here apart from `BY_WINDOWS`
/// so that a change to either is caught; denied by name, as Windows denies it. `ZTHELPER`'s
/// `Parameters` readable, with the `ServiceDll` its own key names (REG_EXPAND_SZ): this account
/// is denied it on a real PC (`as_shipped`).
#[doc(hidden)]
pub fn shipped(m: &crate::fake::FakeMachine, name: &str) {
    let k = format!(r"{SERVICES_KEY}\{name}");
    let put = |n: &str, kind: u32, d: Vec<u8>| m.pc.reg_put(Hive::Machine, &k, n, kind, d);
    let sz = crate::autostart::fake::sz;
    let multi = |l: &[&str]| l.iter().flat_map(|s| sz(s)).chain([0, 0]).collect::<Vec<u8>>();
    let dw = |d: u32| d.to_le_bytes().to_vec();
    m.add_subkey(Hive::Machine, SERVICES_KEY, name);
    m.add_subkey(Hive::Machine, &k, "Security");
    // Its security descriptor as this PC's registry has it (RSC8-1), typed as hex apart from
    // `BY_WINDOWS`.
    let sd = if name == "RoutePolicy" { "01000790700000007c000000000000001400000002005c000300000000001800ff010f000102000000000005200000002002000000001400ff010f0001010000000000051200000000002800ff010f00010600000000000550000000bafcb3f74e95ede6bde78ce2e437027fe017532b010100000000000512000000010100000000000512000000" } else { "01000490700000007c000000000000001400000002005c000300000000001400ff010f0001010000000000051200000000001800ff010f000102000000000005200000002002000000002800ff010f0001060000000000055000000047a83a33596f7234cd1e7633f65f4644ba6d5f8e010100000000000512000000010100000000000512000000" };
    m.pc.reg_put(Hive::Machine, &format!(r"{k}\Security"), "Security", 3, (0..sd.len()).step_by(2).map(|i| u8::from_str_radix(&sd[i..i + 2], 16).unwrap()).collect());
    match name {
        "RoutePolicy" => {
            put("ImagePath", 2, sz(r"\SystemRoot\System32\drivers\RoutePolicy.sys"));
            put("Type", 4, dw(1));
            put("Start", 4, dw(3));
            put("ErrorControl", 4, dw(1));
            put("DisplayName", 1, sz("@routepolicy.inf,%RoutePolicy.SvcDesc%;Microsoft Route Policy Service"));
            put("Owners", 7, multi(&["routepolicy.inf"]));
        }
        "ZTDNS" => {
            put("DependOnService", 7, multi(&["bfe"]));
            put("Description", 1, sz(r"@%SystemRoot%\system32\drivers\ztdns.sys,-101"));
            put("DisplayName", 1, sz(r"@%SystemRoot%\system32\drivers\ztdns.sys,-100"));
            put("ErrorControl", 4, dw(1));
            put("ImagePath", 2, sz(r"system32\drivers\ztdns.sys"));
            put("Start", 4, dw(3));
            put("Type", 4, dw(1));
            // Its Parameters: there, empty.
            m.add_subkey(Hive::Machine, &k, "Parameters");
            m.pc.reg_key_time(Hive::Machine, &format!(r"{k}\Parameters"), 1);
        }
        "ZTHELPER" => {
            put("DependOnService", 7, multi(&["RpcSs"]));
            put("Description", 1, sz(r"@%SystemRoot%\System32\zthelper.dll,-101"));
            put("DisplayName", 1, sz(r"@%SystemRoot%\System32\zthelper.dll,-100"));
            put("ErrorControl", 4, dw(1));
            put("ImagePath", 2, sz(r"%SystemRoot%\system32\svchost.exe -k zthelper -p"));
            put("ObjectName", 1, sz("LocalSystem"));
            put("RequiredPrivileges", 7, multi(&["SeChangeNotifyPrivilege", "SeCreateGlobalPrivilege"]));
            put("ServiceSidType", 4, dw(1));
            put("Start", 4, dw(3));
            put("Type", 4, dw(0x10));
            m.add_subkey(Hive::Machine, &k, "Parameters");
            m.pc.reg_put(Hive::Machine, &format!(r"{k}\Parameters"), "ServiceDll", 2, sz(r"%SystemRoot%\System32\zthelper.dll"));
        }
        other => panic!("not one of Windows' hidden services: {other}"),
    }
    m.deny_service(name, "Access is denied");
}

/// The fake PC as this one is: Windows' files as measured, the three hidden services as
/// shipped, `ZTHELPER\Parameters` denied to this account as Windows denies it (so `ZTHELPER` is
/// named neutrally, RSC4-3).
#[doc(hidden)]
pub fn as_shipped(m: &crate::fake::FakeMachine) {
    measured_files(m);
    for n in ["RoutePolicy", "ZTDNS", "ZTHELPER"] {
        shipped(m, n);
    }
    m.pc.fail_key(Hive::Machine, &format!(r"{SERVICES_KEY}\ZTHELPER\Parameters"), DENIED);
}
