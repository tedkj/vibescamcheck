//! The PC beyond what the autostart scanner reads (`autostart::pc::Pc`): registry subkeys and the
//! few writes the app's own actions make, the process list, folder listings with a cap, file
//! facts, the Mark of the Web, the known folders, the Recycle Bin, an uninstaller started and
//! waited for, services stopped and started, the antivirus' health, the local administrators,
//! the PC's name. `SystemMachine` is the real one, `fake::FakeMachine` a
//! scripted one. Every call may block: call them from a worker, never the window's thread.
//!
//! The browsers' own files (profiles, `Preferences`, `extensions.json`) are read from the folders
//! `folders()` names with plain file I/O (`browsers`), so their tests run on real copies of
//! profiles built in a temp folder.

use crate::autostart::pc::Pc;
use crate::autostart::Hive;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// A running process as this account can see it.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Proc {
    pub pid: u32,
    /// Its creation time (FILETIME): with the PID, its identity (VIBEWARE "identity, not names").
    pub start: u64,
    /// The image's file name as the process list has it ("AnyDesk.exe").
    pub name: String,
    /// The full image path, when the process could be asked.
    pub image: Option<PathBuf>,
    /// It runs as the signed-in user (this app's own account).
    pub own: bool,
}

/// A file or folder in a listing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileItem {
    pub name: Vec<u16>,
    pub dir: bool,
    /// A name-surrogate reparse point (junction, symlink): never walked into.
    pub link: bool,
    pub size: u64,
    pub created: Option<u64>,
    pub written: Option<u64>,
}

/// A file's facts (FILETIMEs).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Stat {
    pub dir: bool,
    pub size: u64,
    pub created: Option<u64>,
    pub written: Option<u64>,
}

/// Why a file was not read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReadErr {
    /// Over the cap: its size.
    TooLarge(u64),
    Other(String),
}

/// The folders the scan looks in, for the signed-in user and the machine.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Folders {
    pub downloads: Option<PathBuf>,
    pub desktop: Option<PathBuf>,
    pub temp: Option<PathBuf>,
    pub local_appdata: Option<PathBuf>,
    pub appdata: Option<PathBuf>,
    pub program_data: Option<PathBuf>,
    pub program_files: Option<PathBuf>,
    pub program_files_x86: Option<PathBuf>,
    pub windows: Option<PathBuf>,
}

/// A member of the local Administrators group.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Admin {
    /// DOMAIN\name.
    pub name: String,
    pub sid: String,
    /// A user account (not a group) of this PC.
    pub local_user: bool,
    /// The account is switched off (the built-in Administrator usually is).
    pub disabled: bool,
    /// Seconds since its password was last set (USER_INFO_1), for a local account; None when not
    /// read. An account's password is set when it is made: its age bounds the account's.
    pub password_age: Option<u64>,
}

/// The Mark of the Web on a download (VibeVerify's `motw.rs`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Mark {
    pub zone: Option<u32>,
    pub host_url: Option<String>,
    pub referrer_url: Option<String>,
}

/// What `Machine::start_and_wait` answers for a program that needs administrator rights (Windows'
/// ERROR_ELEVATION_REQUIRED): it was not started, and no prompt was shown.
pub const ELEVATION_REQUIRED: &str = "it needs administrator rights, which this command line does not have, so it was not started";
/// What a machine that starts no program answers for `start_and_wait`.
pub const NOT_STARTED: &str = "this machine starts no program";
/// What `Machine::start_and_wait` answers for an uninstaller that is not a program file (an
/// `.exe` or `.com` with a program's header): the window's shell would open it with its file
/// type's program; the command line starts nothing then.
pub const NOT_A_PROGRAM: &str = "it is not a program file (the window opens such a file with its file type's program), so the command line did not start it";
/// What `Machine::start_and_wait` answers for an uninstaller reached through a junction or a link
/// (at any step, or at its own name), or whose held file's final path cannot be told.
pub const LINK_LED: &str = "it is reached through a junction or a link, so the command line did not start it";
/// What `Machine::may_write_profile` answers for a browser profile folder the command line may not
/// change.
pub const NOT_THIS_PROFILE: &str = "the command line may not change this browser profile folder";

/// The most subkeys one listing hands over (`reg_subkeys`).
pub const MAX_SUBKEYS: usize = 20_000;
/// Why a listing past `MAX_SUBKEYS` is an error: cut short, never handed over as whole.
pub const SUBKEYS_CUT: &str = "more than 20 000 subkeys: the list was cut short";

/// One answer of a subkey listing, by index (`subkeys_from`).
pub enum SubKey {
    Name(String),
    /// No more subkeys.
    Done,
    /// A name too long for the buffer: skipped would be a hole, so an error.
    TooLong,
    Fail(String),
}

/// A whole subkey listing from its answers by index (`RegEnumKeyExW`, or the fake's list): past
/// `MAX_SUBKEYS`, or with a name that could not be read, an error, never a list cut short
/// handed over as whole.
pub fn subkeys_from(mut next: impl FnMut(u32) -> SubKey) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for i in 0..=MAX_SUBKEYS as u32 {
        match next(i) {
            SubKey::Name(_) if out.len() == MAX_SUBKEYS => break,
            SubKey::Name(n) => out.push(n),
            SubKey::Done => return Ok(out),
            SubKey::TooLong => return Err("a subkey's name was too long to read: the list was cut short".into()),
            SubKey::Fail(e) => return Err(e),
        }
    }
    Err(SUBKEYS_CUT.into())
}

pub trait Machine: Pc {
    /// A key's subkey names; None when the key does not exist. More than `MAX_SUBKEYS`, or a
    /// name that could not be read: an error (`subkeys_from`).
    fn reg_subkeys(&self, hive: Hive, path: &str) -> Result<Option<Vec<String>>, String>;
    /// Write a REG_SZ value (the key is created if needed).
    fn reg_set_sz(&self, hive: Hive, path: &str, name: &[u16], text: &str) -> Result<(), String>;
    /// Delete one value (gone already is fine).
    fn reg_delete_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<(), String>;
    /// Every process this account can see.
    fn processes(&self) -> Result<Vec<Proc>, String>;
    /// End one of this user's processes, if it is still the one (PID and start time).
    fn end_process(&self, pid: u32, start: u64) -> Result<(), String>;
    /// A folder's entries, at most `max` of them, and whether there were more (also when the
    /// step's wait for listings ran out while it still answered: `sys::listing`). None: the
    /// folder is not there.
    fn list_max(&self, dir: &Path, max: usize) -> Result<Option<(Vec<FileItem>, bool)>, String>;
    /// A file's facts; None: NotFound.
    fn stat(&self, path: &Path) -> Result<Option<Stat>, String>;
    /// A whole file, at most `max` bytes; None: NotFound.
    fn read_file(&self, path: &Path, max: u64) -> Result<Option<Vec<u8>>, ReadErr>;
    /// The Mark of the Web; Ok(None): none; Err: there may be one that could not be read.
    fn motw(&self, path: &Path) -> Result<Option<Mark>, String>;
    fn folders(&self) -> Folders;
    /// The Windows folder the OS booted from (`GetSystemWindowsDirectoryW`): never this
    /// process's environment, never the registry.
    fn windows_dir(&self) -> Option<PathBuf>;
    /// A file's signer (the scanner's check) and the `OriginalFilename` of its own version
    /// resource (the file itself, never its `.mui`, so its signature covers it; None without
    /// one), both of one file: the file is held open while it is checked, the check must
    /// be of that same file unchanged, and the name is read through the held handle.
    fn sign_named(&self, path: &Path) -> (crate::autostart::Signer, Option<String>);
    /// This process runs elevated (its token's TokenElevation): a key Windows denies only to an
    /// account without administrator rights is then no denial by design.
    fn elevated(&self) -> bool;
    /// This process runs as the raised half of a split token (UAC's run as administrator); false
    /// with UAC off, where every process of an administrator is elevated.
    fn raised(&self) -> bool;
    /// Move one file to the Recycle Bin (`IFileOperation`), the window as owner.
    fn recycle(&self, path: &Path, hwnd: isize) -> Result<(), String>;
    /// Start `program` with `args` through the shell (the uninstaller asks for administrator
    /// rights itself) and wait until it ends, at most `limit`.
    fn run_and_wait(&self, program: &Path, args: &str, hwnd: isize, limit: Duration) -> Result<(), String>;
    /// Start `program` with `args` as a process of this process's own token (`CreateProcessW`: no
    /// shell verb, never an elevation prompt) and wait until it ends, at most `limit`. The command
    /// line's uninstall route only (`cli::write`, VibeScamCheck-cli.exe); the window starts
    /// uninstallers through `run_and_wait`. A program that needs administrator rights is not
    /// started: `ELEVATION_REQUIRED`. Every machine but the real one refuses it.
    fn start_and_wait(&self, _program: &Path, _args: &str, _limit: Duration) -> Result<(), String> {
        Err(NOT_STARTED.into())
    }
    /// Whether the command line's clean-up may change the browser's files in this profile folder
    /// (`cleaner` writes them with plain file I/O, not through the machine): asked before the
    /// backup, before the change and before an undo. The real machine and the fake: yes; the
    /// writer's `direct::Direct`: only a folder its batch lists, judged by the strict gate; the
    /// dev seam: only inside its scratch tree by the folder's final path; every other: no.
    fn may_write_profile(&self, _dir: &Path) -> Result<(), String> {
        Err(NOT_THIS_PROFILE.into())
    }
    /// Stop a service, waiting up to `wait`: whether it was running.
    fn service_stop(&self, name: &str, wait: Duration) -> Result<bool, String>;
    fn service_start(&self, name: &str) -> Result<(), String>;
    /// The antivirus' health as Windows Security Center has it: 0 good, 1 not monitored, 2 poor,
    /// 3 snoozed.
    fn antivirus_health(&self) -> Result<u32, String>;
    fn admins(&self) -> Result<Vec<Admin>, String>;
    fn computer_name(&self) -> String;
    /// Open a URI or a folder with the shell (`ms-settings:`, `windowsdefender:`, a folder).
    fn shell_open(&self, target: &str) -> Result<(), String>;
    /// Start a program with arguments (a browser on its extensions page).
    fn start(&self, program: &Path, args: &[String]) -> Result<(), String>;
    /// The helper's own undo records (`records`; `HKLM\SOFTWARE\VibeScamCheck` on the real PC,
    /// made admin-only and checked so before every use). Write one, create-new: an id that is
    /// there already is an error. The elevated helper only.
    fn undo_record_put(&self, id: &str, bytes: &[u8]) -> Result<(), String>;
    /// One record's bytes; None when there is none. Err: the records could not be read or are
    /// not trusted (unknown, never "none").
    fn undo_record_get(&self, id: &str) -> Result<Option<Vec<u8>>, String>;
    /// Rewrite a record that is there (marked used); one that is not there is an error.
    fn undo_record_replace(&self, id: &str, bytes: &[u8]) -> Result<(), String>;
    /// Remove a record (expired); one that is not there is fine.
    fn undo_record_delete(&self, id: &str) -> Result<(), String>;
}

/// The Mark of the Web's text, UTF-8 / ANSI or UTF-16 with a BOM. Only the [ZoneTransfer]
/// section counts; keys are case-blind, the first of each wins. None when it holds nothing.
pub fn parse_motw(bytes: &[u8]) -> Option<Mark> {
    let text = decode_text(bytes);
    let mut m = Mark::default();
    let mut in_section = false;
    let mut seen_section = false;
    for raw in text.lines() {
        let line = raw.trim().trim_start_matches('\u{feff}');
        if line.starts_with('[') {
            in_section = line.eq_ignore_ascii_case("[ZoneTransfer]");
            seen_section |= in_section;
            continue;
        }
        if !in_section {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else { continue };
        let k = k.trim();
        let url = |v: &str| {
            let t = crate::text::clean_max(v.trim(), 2048);
            (!t.is_empty()).then_some(t)
        };
        if k.eq_ignore_ascii_case("ZoneId") {
            if m.zone.is_none() {
                m.zone = v.trim().parse().ok();
            }
        } else if k.eq_ignore_ascii_case("HostUrl") {
            if m.host_url.is_none() {
                m.host_url = url(v);
            }
        } else if k.eq_ignore_ascii_case("ReferrerUrl") && m.referrer_url.is_none() {
            m.referrer_url = url(v);
        }
    }
    (seen_section && m != Mark::default()).then_some(m)
}

/// Text in a file: UTF-16 with a BOM, else UTF-8 (lossy; a BOM dropped).
pub fn decode_text(bytes: &[u8]) -> String {
    if bytes.len() >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        let u: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&u);
    }
    if bytes.len() >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        let u: Vec<u16> = bytes[2..].as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        return String::from_utf16_lossy(&u);
    }
    let b = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(b).into_owned()
}

/// "downloaded from anydesk.com": the host of the Mark's HostUrl (else ReferrerUrl), cleaned;
/// None when neither names a web host.
pub fn motw_host(m: &Mark) -> Option<String> {
    for u in [m.host_url.as_deref(), m.referrer_url.as_deref()].into_iter().flatten() {
        if let Some(h) = url_host(u) {
            return Some(h);
        }
    }
    None
}

/// The host of an http(s) or ftp URL, lower case, without "www." and a port.
pub fn url_host(u: &str) -> Option<String> {
    let lower = u.trim().to_ascii_lowercase();
    let rest = ["https://", "http://", "ftp://"].iter().find_map(|p| lower.strip_prefix(p))?;
    let auth = rest.split(['/', '?', '#']).next()?;
    let auth = auth.rsplit('@').next()?;
    let host = if auth.starts_with('[') { auth.split(']').next().map(|h| format!("{h}]"))? } else { auth.split(':').next()?.to_string() };
    let host = host.strip_prefix("www.").unwrap_or(&host).to_string();
    let host = crate::text::clean_max(&host, 120);
    (!host.is_empty()).then_some(host)
}

/// The PC as the command line's writer sees it: the read-only PC with one batch's writes let
/// through.
pub mod direct;
/// The PC read-only, for the command line (VibeScamCheck-cli.exe): reads pass, writes are refused.
pub mod readonly;
/// Live checks only: the command line's writes moved onto a dev registry root and scratch folders.
#[cfg(feature = "dev-hooks")]
pub mod seam;
#[cfg(windows)]
pub mod sys;
pub mod version;

pub use sys::SystemMachine;
