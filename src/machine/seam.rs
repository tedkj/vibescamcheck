//! Live checks only (`dev-hooks`, never in a shipped build: machine.rs declares this module under
//! the feature alone, and tests/pe.rs pins that the plain exe holds neither variable's name). A
//! seam that moves what VibeScamCheck-cli.exe's writer reads and changes off the real PC, so a
//! reviewer can run the real exe end to end (`plan`, `apply`, `undo`, `recover`) without touching
//! this PC's startup entries, installed programs, browsers or files:
//!
//! - `VIBESCAMCHECK_DEV_HKCU=<name>` (letters, digits, `_` and `-`, at most 64): every read and
//!   write of this user's Run, RunOnce and policy Run keys, the StartupApproved keys, the
//!   Uninstall key and the browser policies (`Software\Policies`) goes to
//!   `HKCU\Software\VibeWareDev\<name>\<the same path>` instead. Windows never reads that key, so
//!   an entry planted there never starts and a program listed there is not installed. The
//!   machine-wide Uninstall keys read as empty: no real installed program can be planned.
//! - `VIBESCAMCHECK_DEV_FILES=<folder>` (absolute): the user's Startup folder, Downloads, Desktop
//!   and Temp are `Startup`, `Downloads`, `Desktop` and `Temp` in it, and the browsers' profiles
//!   are looked for under its `Local` and `Roaming` (the user's local and roaming app data). Only
//!   processes whose program is inside it are listed or ended; only a file inside it is moved to
//!   the Recycle Bin; only a program inside it is started as an uninstaller; only a browser profile
//!   folder inside it is changed by a clean-up. "Inside" is judged by the final path from an open
//!   handle (a junction or link in the tree that leads out is outside), never a `.` or `..` part.
//!
//! With either variable set the seam is on, and then: a redirected key without a plain root
//! answers an error (never the real key); a folder without its variable is not there; scheduled
//! tasks are not read at all (none listed: tasks have no live seam, only the fakes); a service is
//! read but never changed; the helper's undo records are neither read nor written; the shell is
//! never asked to open or start anything; every registry write that is not to a redirected key is
//! refused. Everything else (HKLM's Run keys, the services, signatures, the administrators) is read
//! as the command line reads it anyway: read-only.

use super::{Admin, FileItem, Folders, Machine, Mark, Proc, ReadErr, Stat};
use crate::autostart::pc::{Account, DirItem, FileBytes, FileFacts, Lnk, Pc, RegKey, Service, ServiceList, TaskRaw};
use crate::autostart::{FileKey, Hive, SignInfo, Signer};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The variable naming the dev registry root under `HKCU\Software\VibeWareDev`.
pub const HKCU_VAR: &str = "VIBESCAMCHECK_DEV_HKCU";
/// The variable naming the folder that stands in for the user's folders.
pub const FILES_VAR: &str = "VIBESCAMCHECK_DEV_FILES";
/// Where the redirected keys go: `Software\VibeWareDev\<name>\` and then the real path.
pub const DEV_ROOT: &str = r"Software\VibeWareDev";

/// This user's keys the seam redirects (by prefix, any case).
const REDIRECTED: [&str; 5] = [
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved",
    r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
    r"Software\Microsoft\Windows\CurrentVersion\Uninstall",
    r"Software\Policies",
];

/// The machine-wide keys that read as empty under the seam (no real installed program).
const HIDDEN: [&str; 2] = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"];

/// What every refused write, and every redirected read without its root, answers.
pub const REFUSED: &str = "the dev seam refuses this (it covers this user's startup, uninstall and policy keys and the scratch folder only)";

/// `M` with the writer's places moved to the dev root and the scratch folder.
pub struct Seam<M> {
    m: M,
    root: Option<String>,
    files: Option<PathBuf>,
    /// A path's final form, from an open handle (`final_path`; the tests' own).
    resolve: fn(&Path) -> Option<PathBuf>,
}

/// Where a file or folder really is: opened (attributes only, every sharing, links followed as
/// Windows follows them on an open) and asked for its final path (`GetFinalPathNameByHandleW`, the
/// drive-letter form). None: it could not be opened.
pub fn final_path(p: &Path) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OPEN_EXISTING};
    let w = crate::host::wide_path(p);
    // SAFETY: a NUL-ended path; the handle is closed below.
    let h = unsafe { CreateFileW(w.as_ptr(), 0x80, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return None;
    }
    let mut buf = vec![0u16; 32_768];
    // SAFETY: the open handle and a buffer of the length given.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    // SAFETY: the handle opened above, closed once.
    unsafe { CloseHandle(h) };
    (n > 0 && n < buf.len()).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])))
}

/// This PC behind the seam (when a variable is set); None: no seam.
pub fn system() -> Option<Seam<crate::machine::SystemMachine>> {
    let hkcu = std::env::var_os(HKCU_VAR).map(|v| v.to_string_lossy().into_owned());
    let files = std::env::var_os(FILES_VAR).map(PathBuf::from);
    Seam::with(crate::machine::SystemMachine::new(), hkcu, files)
}

/// Whether a seam variable is set without `VIBESCAMCHECK_DEV_HOME`: then the plans and the journal
/// would be the real ones while the changes go to the dev root, so every command refuses.
pub fn without_home() -> bool {
    (std::env::var_os(HKCU_VAR).is_some() || std::env::var_os(FILES_VAR).is_some()) && std::env::var_os("VIBESCAMCHECK_DEV_HOME").is_none()
}

/// A plain dev root name: 1 to 64 of `A-Z a-z 0-9 _ -`.
pub fn plain_root(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn starts_ci(s: &str, pre: &str) -> bool {
    s.len() >= pre.len() && s.is_char_boundary(pre.len()) && s[..pre.len()].eq_ignore_ascii_case(pre)
}

impl<M: Machine> Seam<M> {
    /// The seam over `m` from these values; None when neither is set.
    pub fn with(m: M, hkcu: Option<String>, files: Option<PathBuf>) -> Option<Seam<M>> {
        if hkcu.is_none() && files.is_none() {
            return None;
        }
        Some(Seam { m, root: hkcu.filter(|r| plain_root(r)), files: files.filter(|p| p.is_absolute()), resolve: final_path })
    }

    /// Where a read or write of `path` under `hive` goes: the same path (not redirected), the
    /// path under the dev root, or the refusal (a redirected key with no plain root).
    fn place(&self, hive: Hive, path: &str) -> Result<Option<String>, String> {
        if hive != Hive::User || !REDIRECTED.iter().any(|r| starts_ci(path, r)) {
            return Ok(None);
        }
        match &self.root {
            Some(r) => Ok(Some(format!(r"{DEV_ROOT}\{r}\{path}"))),
            None => Err(REFUSED.into()),
        }
    }

    fn hidden(hive: Hive, path: &str) -> bool {
        hive == Hive::Machine && HIDDEN.iter().any(|h| starts_ci(path, h))
    }

    /// A folder of the scratch tree, or None without one.
    fn sub(&self, name: &str) -> Option<PathBuf> {
        self.files.as_ref().map(|f| f.join(name))
    }

    /// Whether `p` is inside the scratch tree: no `.` or `..` part, inside by its text (case-blind,
    /// whole parts), AND inside by its final path from an open handle compared with the tree's own
    /// final path (a junction or link inside the tree that leads out, or a path that cannot be
    /// opened, is outside).
    fn inside(&self, p: &Path) -> bool {
        use std::path::Component;
        let Some(root) = &self.files else { return false };
        if p.components().any(|c| matches!(c, Component::CurDir | Component::ParentDir)) {
            return false;
        }
        let strip = |s: &Path| {
            let s = s.to_string_lossy().into_owned();
            s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s).to_lowercase().trim_end_matches('\\').to_string()
        };
        let under = |p: &Path, r: &Path| strip(p).strip_prefix(&strip(r)).is_some_and(|rest| rest.starts_with('\\'));
        if !under(p, root) {
            return false;
        }
        match ((self.resolve)(p), (self.resolve)(root)) {
            (Some(fp), Some(fr)) => under(&fp, &fr),
            _ => false,
        }
    }

    /// The processes whose program is inside the scratch tree.
    fn own_procs(&self) -> Result<Vec<Proc>, String> {
        Ok(self.m.processes()?.into_iter().filter(|p| p.image.as_deref().is_some_and(|i| self.inside(i))).collect())
    }
}

impl<M: Machine> Pc for Seam<M> {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        if Self::hidden(hive, path) {
            return Ok(None);
        }
        match self.place(hive, path)? {
            Some(p) => self.m.reg_key(hive, &p),
            None => self.m.reg_key(hive, path),
        }
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        if Self::hidden(hive, path) {
            return Ok(None);
        }
        match self.place(hive, path)? {
            Some(p) => self.m.reg_value(hive, &p, name),
            None => self.m.reg_value(hive, path, name),
        }
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        if Self::hidden(hive, path) {
            return Ok(None);
        }
        match self.place(hive, path)? {
            Some(p) => self.m.reg_last_write(hive, &p),
            None => self.m.reg_last_write(hive, path),
        }
    }
    fn reg_set_binary(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> Result<(), String> {
        match self.place(hive, path)? {
            Some(p) => self.m.reg_set_binary(hive, &p, name, data),
            None => Err(REFUSED.into()),
        }
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        if common { self.m.startup_folder(true) } else { self.sub("Startup") }
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.m.list_dir(dir)
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        self.m.lnk(path)
    }
    fn file(&self, path: &Path) -> FileFacts {
        self.m.file(path)
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<FileBytes>, String> {
        self.m.file_bytes(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.m.exists(path)
    }
    fn services(&self) -> Result<ServiceList, String> {
        self.m.services()
    }
    fn service(&self, name: &str) -> Result<Option<Service>, String> {
        self.m.service(name)
    }
    fn set_service_start(&self, _: &str, _: u32, _: bool) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn tasks(&self) -> Result<(Vec<TaskRaw>, Vec<String>), String> {
        Ok((Vec::new(), Vec::new()))
    }
    fn task(&self, _: &str) -> Result<Option<TaskRaw>, String> {
        Ok(None)
    }
    fn set_task_enabled(&self, _: &str, _: bool) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<FileKey>) {
        self.m.sign(path)
    }
    fn env(&self, name: &str) -> Option<String> {
        self.m.env(name)
    }
    fn sys_dirs(&self) -> Vec<PathBuf> {
        self.m.sys_dirs()
    }
    fn machine_guid(&self) -> Option<String> {
        self.m.machine_guid()
    }
    fn account(&self) -> Account {
        self.m.account()
    }
    fn now(&self) -> u64 {
        self.m.now()
    }
    fn local_to_unix(&self, y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
        self.m.local_to_unix(y, mo, d, h, mi, s)
    }
}

impl<M: Machine> Machine for Seam<M> {
    fn reg_subkeys(&self, hive: Hive, path: &str) -> Result<Option<Vec<String>>, String> {
        if Self::hidden(hive, path) {
            return Ok(None);
        }
        match self.place(hive, path)? {
            Some(p) => self.m.reg_subkeys(hive, &p),
            None => self.m.reg_subkeys(hive, path),
        }
    }
    fn reg_set_sz(&self, hive: Hive, path: &str, name: &[u16], text: &str) -> Result<(), String> {
        match self.place(hive, path)? {
            Some(p) => self.m.reg_set_sz(hive, &p, name, text),
            None => Err(REFUSED.into()),
        }
    }
    fn reg_delete_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<(), String> {
        match self.place(hive, path)? {
            Some(p) => self.m.reg_delete_value(hive, &p, name),
            None => Err(REFUSED.into()),
        }
    }
    fn processes(&self) -> Result<Vec<Proc>, String> {
        self.own_procs()
    }
    fn end_process(&self, pid: u32, start: u64) -> Result<(), String> {
        if !self.own_procs()?.iter().any(|p| p.pid == pid && p.start == start) {
            return Err(REFUSED.into());
        }
        self.m.end_process(pid, start)
    }
    fn list_max(&self, dir: &Path, max: usize) -> Result<Option<(Vec<FileItem>, bool)>, String> {
        self.m.list_max(dir, max)
    }
    fn stat(&self, path: &Path) -> Result<Option<Stat>, String> {
        self.m.stat(path)
    }
    fn read_file(&self, path: &Path, max: u64) -> Result<Option<Vec<u8>>, ReadErr> {
        self.m.read_file(path, max)
    }
    fn motw(&self, path: &Path) -> Result<Option<Mark>, String> {
        self.m.motw(path)
    }
    fn folders(&self) -> Folders {
        Folders { downloads: self.sub("Downloads"), desktop: self.sub("Desktop"), temp: self.sub("Temp"), local_appdata: self.sub("Local"), appdata: self.sub("Roaming"), ..self.m.folders() }
    }
    fn windows_dir(&self) -> Option<PathBuf> {
        self.m.windows_dir()
    }
    fn sign_named(&self, path: &Path) -> (Signer, Option<String>) {
        self.m.sign_named(path)
    }
    fn elevated(&self) -> bool {
        self.m.elevated()
    }
    fn raised(&self) -> bool {
        self.m.raised()
    }
    fn recycle(&self, path: &Path, hwnd: isize) -> Result<(), String> {
        if !self.inside(path) {
            return Err(REFUSED.into());
        }
        self.m.recycle(path, hwnd)
    }
    fn run_and_wait(&self, _: &Path, _: &str, _: isize, _: Duration) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn start_and_wait(&self, program: &Path, args: &str, limit: Duration) -> Result<(), String> {
        if !self.inside(program) {
            return Err(REFUSED.into());
        }
        self.m.start_and_wait(program, args, limit)
    }
    fn may_write_profile(&self, dir: &Path) -> Result<(), String> {
        if !self.inside(dir) {
            return Err(REFUSED.into());
        }
        self.m.may_write_profile(dir)
    }
    fn service_stop(&self, _: &str, _: Duration) -> Result<bool, String> {
        Err(REFUSED.into())
    }
    fn service_start(&self, _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn antivirus_health(&self) -> Result<u32, String> {
        self.m.antivirus_health()
    }
    fn admins(&self) -> Result<Vec<Admin>, String> {
        self.m.admins()
    }
    fn computer_name(&self) -> String {
        self.m.computer_name()
    }
    fn shell_open(&self, _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn start(&self, _: &Path, _: &[String]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn undo_record_put(&self, _: &str, _: &[u8]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn undo_record_get(&self, _: &str) -> Result<Option<Vec<u8>>, String> {
        Err(REFUSED.into())
    }
    fn undo_record_replace(&self, _: &str, _: &[u8]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn undo_record_delete(&self, _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
}
