//! The PC, read-only: every read of `Machine` (and of the scanner's `Pc`) handed to the machine
//! inside, every write refused before it can reach it. The command line's machine
//! (VibeScamCheck-cli.exe, `cli`): it only reads, so nothing it can call changes the PC, and the
//! inner machine's writes (a registry value, a service's start type, a task switched, a process
//! ended, a file recycled, an uninstaller or a program started, a page opened by the shell, the
//! helper's records) are never named from it: its exe carries no route to them (tests/pe.rs reads
//! the import table). The window never uses it.

use super::{Admin, FileItem, Folders, Machine, Mark, Proc, ReadErr, Stat};
use crate::autostart::pc::{Account, DirItem, FileBytes, FileFacts, Lnk, Pc, RegKey, Service, ServiceList, TaskRaw};
use crate::autostart::{FileKey, Hive, SignInfo, Signer};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// What every write answers.
pub const REFUSED: &str = "the command line changes nothing";

/// `M`, its writes refused.
pub struct ReadOnly<M>(pub M);

impl<M: Pc> Pc for ReadOnly<M> {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        self.0.reg_key(hive, path)
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        self.0.reg_value(hive, path, name)
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        self.0.reg_last_write(hive, path)
    }
    fn reg_set_binary(&self, _: Hive, _: &str, _: &[u16], _: &[u8]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        self.0.startup_folder(common)
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.0.list_dir(dir)
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        self.0.lnk(path)
    }
    fn file(&self, path: &Path) -> FileFacts {
        self.0.file(path)
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<FileBytes>, String> {
        self.0.file_bytes(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.0.exists(path)
    }
    fn services(&self) -> Result<ServiceList, String> {
        self.0.services()
    }
    fn service(&self, name: &str) -> Result<Option<Service>, String> {
        self.0.service(name)
    }
    fn set_service_start(&self, _: &str, _: u32, _: bool) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn tasks(&self) -> Result<(Vec<TaskRaw>, Vec<String>), String> {
        self.0.tasks()
    }
    fn task(&self, path: &str) -> Result<Option<TaskRaw>, String> {
        self.0.task(path)
    }
    fn set_task_enabled(&self, _: &str, _: bool) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<FileKey>) {
        self.0.sign(path)
    }
    fn env(&self, name: &str) -> Option<String> {
        self.0.env(name)
    }
    fn sys_dirs(&self) -> Vec<PathBuf> {
        self.0.sys_dirs()
    }
    fn machine_guid(&self) -> Option<String> {
        self.0.machine_guid()
    }
    fn account(&self) -> Account {
        self.0.account()
    }
    fn now(&self) -> u64 {
        self.0.now()
    }
    fn local_to_unix(&self, y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
        self.0.local_to_unix(y, mo, d, h, mi, s)
    }
}

impl<M: Machine> Machine for ReadOnly<M> {
    fn reg_subkeys(&self, hive: Hive, path: &str) -> Result<Option<Vec<String>>, String> {
        self.0.reg_subkeys(hive, path)
    }
    fn reg_set_sz(&self, _: Hive, _: &str, _: &[u16], _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn reg_delete_value(&self, _: Hive, _: &str, _: &[u16]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn processes(&self) -> Result<Vec<Proc>, String> {
        self.0.processes()
    }
    fn end_process(&self, _: u32, _: u64) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn list_max(&self, dir: &Path, max: usize) -> Result<Option<(Vec<FileItem>, bool)>, String> {
        self.0.list_max(dir, max)
    }
    fn stat(&self, path: &Path) -> Result<Option<Stat>, String> {
        self.0.stat(path)
    }
    fn read_file(&self, path: &Path, max: u64) -> Result<Option<Vec<u8>>, ReadErr> {
        self.0.read_file(path, max)
    }
    fn motw(&self, path: &Path) -> Result<Option<Mark>, String> {
        self.0.motw(path)
    }
    fn folders(&self) -> Folders {
        self.0.folders()
    }
    fn windows_dir(&self) -> Option<PathBuf> {
        self.0.windows_dir()
    }
    fn sign_named(&self, path: &Path) -> (Signer, Option<String>) {
        self.0.sign_named(path)
    }
    fn elevated(&self) -> bool {
        self.0.elevated()
    }
    fn recycle(&self, _: &Path, _: isize) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn run_and_wait(&self, _: &Path, _: &str, _: isize, _: Duration) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn service_stop(&self, _: &str, _: Duration) -> Result<bool, String> {
        Err(REFUSED.into())
    }
    fn service_start(&self, _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn antivirus_health(&self) -> Result<u32, String> {
        self.0.antivirus_health()
    }
    fn admins(&self) -> Result<Vec<Admin>, String> {
        self.0.admins()
    }
    fn computer_name(&self) -> String {
        self.0.computer_name()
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
    fn undo_record_get(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        self.0.undo_record_get(id)
    }
    fn undo_record_replace(&self, _: &str, _: &[u8]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn undo_record_delete(&self, _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
}
