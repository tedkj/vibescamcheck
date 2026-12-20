//! The PC as VibeScamCheck-cli.exe's writer sees it (`apply`, `undo`, `recover`): every read is the
//! read-only machine's (`readonly::ReadOnly`: each read of a file or folder by its name judged by
//! the gate first), and of the machine inside's writes exactly ONE batch's pass, nothing else
//! (VibeBoot's `direct.rs` is the model):
//!
//! - a StartupApproved value (Task Manager's switch, 12 bytes) for a value name the batch lists,
//!   under its hive's `Run`, `Run32` or `StartupFolder` key;
//! - a task's Enabled flag, a service's start type, stop and start, for a task path or a service
//!   name the batch lists;
//! - a policy value deleted or put back, for a forcelist key and value name the batch lists;
//! - a process ended, for a (pid, start) the batch lists;
//! - a file moved to the Recycle Bin, for a path the batch lists, only while the STRICT gate
//!   (`readonly::strict_gate`, not the scan's wider one) says it is on this PC's own disks (no
//!   share, no cloud file kept online only, no drive of another kind, no link);
//! - an uninstaller started (`Machine::start_and_wait`, never the shell), for a program and its
//!   arguments the batch lists, only while the strict gate says the program is on this PC's own
//!   disks;
//! - a browser profile folder a clean-up (or its undo) may change (`may_write_profile`): only a
//!   folder the batch lists, while the strict gate takes it as a local folder;
//! - the helper's own undo records (`records`), only for a batch the caller marks as an
//!   administrator's (the shell already elevated).
//!
//! The changes themselves are the window's engine (`actions::apply` / `actions::undo`,
//! `cleaner::apply` / `cleaner::undo`, `helper::item`), each with its fresh read, its checks right
//! before the write and its read back; this wrapper is the second fence: a bug upstream can never
//! turn into a write the batch did not plan. The browser's own files (a clean-up) are written by
//! `cleaner`, never through the machine.

use super::readonly::{Gate, Gated, ReadOnly};
use super::{Admin, FileItem, Folders, Machine, Mark, Proc, ReadErr, Stat};
use crate::autostart::pc::{Account, DirItem, FileBytes, FileFacts, Lnk, Pc, RegKey, Service, ServiceList, TaskRaw};
use crate::autostart::{FileKey, Hive, SignInfo, Signer, approved};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// What every write outside the batch answers.
pub const REFUSED: &str = "the command line may not make this change";
/// What a file or program the gate does not take answers (a share, a link, a device).
pub const NOT_LOCAL: &str = "it is not on this PC's own disks (or the way to it is a link), so the command line leaves it alone";

/// What one batch may write.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Allow {
    /// StartupApproved values: the hive and the exact value name.
    pub approved: Vec<(Hive, Vec<u16>)>,
    /// Task paths, exactly.
    pub tasks: Vec<String>,
    /// Service names (start type, stop, start), exactly but for case.
    pub services: Vec<String>,
    /// Policy values: the hive, the key's path (any case) and the value's name.
    pub policies: Vec<(Hive, String, Vec<u16>)>,
    /// Processes to end: pid and start (FILETIME).
    pub ends: Vec<(u32, u64)>,
    /// Files to move to the Recycle Bin, exactly as the scan named them.
    pub recycle: Vec<PathBuf>,
    /// Uninstallers: the program as the scan named it and its arguments, exactly.
    pub start: Vec<(PathBuf, String)>,
    /// The helper's own undo records (an elevated shell's administrator items).
    pub records: bool,
    /// Browser profile folders a clean-up or its undo may change, exactly as the scan named them.
    pub clean: Vec<PathBuf>,
}

impl Allow {
    /// Nothing at all.
    pub fn none() -> Allow {
        Allow::default()
    }
}

/// The read-only machine with one batch's writes let through.
pub struct Direct<M> {
    ro: Arc<ReadOnly<M>>,
    /// The gate a file the batch acts on must pass (`readonly::strict_gate` on the real PC; the
    /// tests' scripted PC hands its own).
    strict: Gate,
    allow: Allow,
}

impl<M: Machine> Direct<M> {
    pub fn new(ro: Arc<ReadOnly<M>>, strict: Gate, allow: Allow) -> Direct<M> {
        Direct { ro, strict, allow }
    }

    /// A StartupApproved write the batch lists: its hive, one of the three switch keys exactly
    /// (any case, as the registry names keys), a listed value name, 12 bytes.
    fn approved_ok(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> bool {
        data.len() == 12 && [approved::Sub::Run, approved::Sub::Run32, approved::Sub::StartupFolder].iter().any(|s| path.eq_ignore_ascii_case(&s.path())) && self.allow.approved.iter().any(|(h, n)| *h == hive && n.as_slice() == name)
    }

    fn service_ok(&self, name: &str) -> bool {
        self.allow.services.iter().any(|s| s.eq_ignore_ascii_case(name))
    }

    fn policy_ok(&self, hive: Hive, path: &str, name: &[u16]) -> bool {
        self.allow.policies.iter().any(|(h, p, n)| *h == hive && p.eq_ignore_ascii_case(path) && n.as_slice() == name)
    }

    /// Whether the strict gate takes `path` as on this PC's own disks, reached without a link (the
    /// scan's reads go through the wider gate; what the writer acts on never).
    fn local(&self, path: &Path) -> bool {
        matches!((self.strict)(path), Gated::Open(_) | Gated::Blind(_))
    }
}

impl<M: Machine> Pc for Direct<M> {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        self.ro.reg_key(hive, path)
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        self.ro.reg_value(hive, path, name)
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        self.ro.reg_last_write(hive, path)
    }
    fn reg_set_binary(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> Result<(), String> {
        if !self.approved_ok(hive, path, name, data) {
            return Err(REFUSED.into());
        }
        self.ro.inner().reg_set_binary(hive, path, name, data)
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        self.ro.startup_folder(common)
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.ro.list_dir(dir)
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        self.ro.lnk(path)
    }
    fn file(&self, path: &Path) -> FileFacts {
        self.ro.file(path)
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<FileBytes>, String> {
        self.ro.file_bytes(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.ro.exists(path)
    }
    fn services(&self) -> Result<ServiceList, String> {
        self.ro.services()
    }
    fn service(&self, name: &str) -> Result<Option<Service>, String> {
        self.ro.service(name)
    }
    fn set_service_start(&self, name: &str, start: u32, delayed: bool) -> Result<(), String> {
        if !self.service_ok(name) {
            return Err(REFUSED.into());
        }
        self.ro.inner().set_service_start(name, start, delayed)
    }
    fn tasks(&self) -> Result<(Vec<TaskRaw>, Vec<String>), String> {
        self.ro.tasks()
    }
    fn task(&self, path: &str) -> Result<Option<TaskRaw>, String> {
        self.ro.task(path)
    }
    fn set_task_enabled(&self, path: &str, on: bool) -> Result<(), String> {
        if !self.allow.tasks.iter().any(|t| t == path) {
            return Err(REFUSED.into());
        }
        self.ro.inner().set_task_enabled(path, on)
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<FileKey>) {
        self.ro.sign(path)
    }
    fn env(&self, name: &str) -> Option<String> {
        self.ro.env(name)
    }
    fn sys_dirs(&self) -> Vec<PathBuf> {
        self.ro.sys_dirs()
    }
    fn machine_guid(&self) -> Option<String> {
        self.ro.machine_guid()
    }
    fn account(&self) -> Account {
        self.ro.account()
    }
    fn now(&self) -> u64 {
        self.ro.now()
    }
    fn local_to_unix(&self, y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
        self.ro.local_to_unix(y, mo, d, h, mi, s)
    }
}

impl<M: Machine> Machine for Direct<M> {
    fn reg_subkeys(&self, hive: Hive, path: &str) -> Result<Option<Vec<String>>, String> {
        self.ro.reg_subkeys(hive, path)
    }
    fn reg_set_sz(&self, hive: Hive, path: &str, name: &[u16], text: &str) -> Result<(), String> {
        if !self.policy_ok(hive, path, name) {
            return Err(REFUSED.into());
        }
        self.ro.inner().reg_set_sz(hive, path, name, text)
    }
    fn reg_delete_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<(), String> {
        if !self.policy_ok(hive, path, name) {
            return Err(REFUSED.into());
        }
        self.ro.inner().reg_delete_value(hive, path, name)
    }
    fn processes(&self) -> Result<Vec<Proc>, String> {
        self.ro.processes()
    }
    fn end_process(&self, pid: u32, start: u64) -> Result<(), String> {
        if !self.allow.ends.contains(&(pid, start)) {
            return Err(REFUSED.into());
        }
        self.ro.inner().end_process(pid, start)
    }
    fn list_max(&self, dir: &Path, max: usize) -> Result<Option<(Vec<FileItem>, bool)>, String> {
        self.ro.list_max(dir, max)
    }
    fn stat(&self, path: &Path) -> Result<Option<Stat>, String> {
        self.ro.stat(path)
    }
    fn read_file(&self, path: &Path, max: u64) -> Result<Option<Vec<u8>>, ReadErr> {
        self.ro.read_file(path, max)
    }
    fn motw(&self, path: &Path) -> Result<Option<Mark>, String> {
        self.ro.motw(path)
    }
    fn folders(&self) -> Folders {
        self.ro.folders()
    }
    fn windows_dir(&self) -> Option<PathBuf> {
        self.ro.windows_dir()
    }
    fn sign_named(&self, path: &Path) -> (Signer, Option<String>) {
        self.ro.sign_named(path)
    }
    fn elevated(&self) -> bool {
        self.ro.elevated()
    }
    fn raised(&self) -> bool {
        self.ro.raised()
    }
    fn recycle(&self, path: &Path, hwnd: isize) -> Result<(), String> {
        if !self.allow.recycle.iter().any(|p| p == path) {
            return Err(REFUSED.into());
        }
        if !self.local(path) {
            return Err(NOT_LOCAL.into());
        }
        self.ro.inner().recycle(path, hwnd)
    }
    fn run_and_wait(&self, _: &Path, _: &str, _: isize, _: Duration) -> Result<(), String> {
        // The shell's route (an elevation prompt for a program that needs it) is the window's.
        Err(REFUSED.into())
    }
    fn start_and_wait(&self, program: &Path, args: &str, limit: Duration) -> Result<(), String> {
        if !self.allow.start.iter().any(|(p, a)| p == program && a == args) {
            return Err(REFUSED.into());
        }
        if !self.local(program) {
            return Err(NOT_LOCAL.into());
        }
        self.ro.inner().start_and_wait(program, args, limit)
    }
    fn may_write_profile(&self, dir: &Path) -> Result<(), String> {
        if !self.allow.clean.iter().any(|p| p == dir) {
            return Err(REFUSED.into());
        }
        if !matches!((self.strict)(dir), Gated::Open(_)) {
            return Err(NOT_LOCAL.into());
        }
        self.ro.inner().may_write_profile(dir)
    }
    fn service_stop(&self, name: &str, wait: Duration) -> Result<bool, String> {
        if !self.service_ok(name) {
            return Err(REFUSED.into());
        }
        self.ro.inner().service_stop(name, wait)
    }
    fn service_start(&self, name: &str) -> Result<(), String> {
        if !self.service_ok(name) {
            return Err(REFUSED.into());
        }
        self.ro.inner().service_start(name)
    }
    fn antivirus_health(&self) -> Result<u32, String> {
        self.ro.antivirus_health()
    }
    fn admins(&self) -> Result<Vec<Admin>, String> {
        self.ro.admins()
    }
    fn computer_name(&self) -> String {
        self.ro.computer_name()
    }
    fn shell_open(&self, _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn start(&self, _: &Path, _: &[String]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn undo_record_put(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        if !self.allow.records {
            return Err(REFUSED.into());
        }
        self.ro.inner().undo_record_put(id, bytes)
    }
    fn undo_record_get(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        self.ro.undo_record_get(id)
    }
    fn undo_record_replace(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        if !self.allow.records {
            return Err(REFUSED.into());
        }
        self.ro.inner().undo_record_replace(id, bytes)
    }
    fn undo_record_delete(&self, id: &str) -> Result<(), String> {
        if !self.allow.records {
            return Err(REFUSED.into());
        }
        self.ro.inner().undo_record_delete(id)
    }
}
