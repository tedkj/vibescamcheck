//! A scripted PC for the tests and the window tests: the scanner's `FakePc` (registry, files,
//! services, tasks, signers) and the rest of `Machine` in memory (subkeys, processes, folder
//! listings, marks of the web, the Recycle Bin, uninstallers, the antivirus, administrators).
//! The browsers' folders are real temp folders the tests fill with copies of profiles. Nothing
//! on the PC the tests run on is read or changed. In the library (not `cfg(test)`) so the window
//! tests can use it; LTO drops it from the exe.

use crate::autostart::fake::FakePc;
use crate::autostart::pc::{Account, DirItem, FileFacts, Lnk, Pc, RegKey, Service, TaskRaw};
use crate::autostart::{Hive, SignInfo};
use crate::machine::{Admin, FileItem, Folders, Machine, Mark, Proc, ReadErr, Stat};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct FakeFile {
    pub path: PathBuf,
    pub size: u64,
    pub created: u64,
    pub written: u64,
    pub bytes: Option<Vec<u8>>,
    pub motw: Result<Option<Mark>, String>,
}

pub struct FakeMachine {
    pub pc: FakePc,
    subkeys: Mutex<HashMap<(Hive, String), Vec<String>>>,
    subkey_errors: Mutex<HashMap<(Hive, String), String>>,
    /// Services this account may not open by name (a DACL that denies it, `sc sdset`): the
    /// service manager's list leaves them out, and asking for one is this error.
    denied_services: Mutex<HashMap<String, String>>,
    pub procs: Mutex<Vec<Proc>>,
    pub procs_error: Mutex<Option<String>>,
    files: Mutex<HashMap<String, FakeFile>>,
    dirs: Mutex<HashMap<String, PathBuf>>,
    dir_errors: Mutex<HashMap<String, String>>,
    /// Folders whose listing runs out of time after this many entries (`slow_dir`).
    slow_dirs: Mutex<HashMap<String, usize>>,
    /// Folder listings made outside a step (`autostart::sys::step`).
    pub lists_outside_step: std::sync::atomic::AtomicUsize,
    pub folders: Mutex<Folders>,
    /// The Windows folder the OS booted from (`GetSystemWindowsDirectoryW`).
    pub windows_dir: Mutex<Option<PathBuf>>,
    /// Files' `OriginalFilename` (`set_original`), by path.
    originals: Mutex<HashMap<String, String>>,
    /// Files another one takes the place of after their first open
    /// (`replace_after_first_open`), and how often each path was opened (`sign`, `sign_named`).
    replaced: Mutex<HashMap<String, (crate::autostart::Signer, Option<String>)>>,
    opens: Mutex<HashMap<String, usize>>,
    /// This process runs elevated (`Machine::elevated`); false unless a test says so.
    pub elevated: std::sync::atomic::AtomicBool,
    pub av: Mutex<Result<u32, String>>,
    pub admins: Mutex<Result<Vec<Admin>, String>>,
    pub name: Mutex<String>,
    /// What an uninstaller does when it runs: program (lower case) → the Uninstall key it removes.
    uninstallers: Mutex<HashMap<String, (Hive, String, String)>>,
    pub recycle_error: Mutex<Option<String>>,
    pub run_error: Mutex<Option<String>>,
    pub fail_writes: Mutex<Option<String>>,
    /// A stop request that is not obeyed in time: the service keeps running.
    pub stop_error: Mutex<Option<String>>,
    /// The helper's own undo records (HKLM on a real PC), by id.
    pub undo_records: Mutex<HashMap<String, Vec<u8>>>,
    /// The undo records cannot be read or written (or are not trusted).
    pub undo_records_broken: Mutex<Option<String>>,
    /// These calls of the undo records fail (`"put"`, `"replace"`, `"delete"`), the others work.
    pub undo_record_fails: Mutex<Vec<&'static str>>,
    /// Every change and start, in order ("recycle C:\...", "run C:\... /x").
    pub log: Mutex<Vec<String>>,
}

fn low(p: &Path) -> String {
    p.to_string_lossy().to_lowercase().trim_end_matches('\\').to_string()
}

impl Default for FakeMachine {
    fn default() -> Self {
        FakeMachine::new()
    }
}

impl FakeMachine {
    pub fn new() -> FakeMachine {
        FakeMachine::with(FakePc::new())
    }

    pub fn with(pc: FakePc) -> FakeMachine {
        let m = FakeMachine {
            pc,
            subkeys: Default::default(),
            subkey_errors: Default::default(),
            denied_services: Default::default(),
            procs: Default::default(),
            procs_error: Default::default(),
            files: Default::default(),
            dirs: Default::default(),
            dir_errors: Default::default(),
            slow_dirs: Default::default(),
            lists_outside_step: Default::default(),
            folders: Mutex::new(Folders {
                downloads: Some(PathBuf::from(r"C:\Users\ted\Downloads")),
                desktop: Some(PathBuf::from(r"C:\Users\ted\Desktop")),
                temp: Some(PathBuf::from(r"C:\Users\ted\AppData\Local\Temp")),
                local_appdata: None,
                appdata: None,
                program_data: Some(PathBuf::from(r"C:\ProgramData")),
                program_files: Some(PathBuf::from(r"C:\Program Files")),
                program_files_x86: Some(PathBuf::from(r"C:\Program Files (x86)")),
                windows: Some(PathBuf::from(r"C:\Windows")),
            }),
            windows_dir: Mutex::new(Some(PathBuf::from(r"C:\Windows"))),
            originals: Default::default(),
            replaced: Default::default(),
            opens: Default::default(),
            elevated: Default::default(),
            av: Mutex::new(Ok(0)),
            admins: Mutex::new(Ok(vec![Admin { name: r"DESK\ted".into(), sid: "S-1-5-21-1-2-3-1001".into(), local_user: true, disabled: false, password_age: None }])),
            name: Mutex::new("DESK".into()),
            uninstallers: Default::default(),
            recycle_error: Default::default(),
            run_error: Default::default(),
            fail_writes: Default::default(),
            stop_error: Default::default(),
            undo_records: Default::default(),
            undo_records_broken: Default::default(),
            undo_record_fails: Default::default(),
            log: Default::default(),
        };
        for d in [r"C:\Users\ted\Downloads", r"C:\Users\ted\Desktop", r"C:\Users\ted\AppData\Local\Temp"] {
            m.add_dir(d);
        }
        m
    }

    // ---------- registry ----------

    /// A subkey under `parent` (the values go through `pc.reg_put`).
    pub fn add_subkey(&self, hive: Hive, parent: &str, name: &str) {
        let mut s = self.subkeys.lock().unwrap();
        let v = s.entry((hive, parent.to_lowercase())).or_default();
        if !v.iter().any(|x| x.eq_ignore_ascii_case(name)) {
            v.push(name.to_string());
        }
    }

    /// `parent`'s subkeys, all at once (thousands: `add_subkey` checks each against the rest).
    pub fn set_subkeys(&self, hive: Hive, parent: &str, names: Vec<String>) {
        self.subkeys.lock().unwrap().insert((hive, parent.to_lowercase()), names);
    }

    pub fn remove_subkey(&self, hive: Hive, parent: &str, name: &str) {
        if let Some(v) = self.subkeys.lock().unwrap().get_mut(&(hive, parent.to_lowercase())) {
            v.retain(|x| !x.eq_ignore_ascii_case(name));
        }
    }

    pub fn fail_subkeys(&self, hive: Hive, parent: &str, why: &str) {
        self.subkey_errors.lock().unwrap().insert((hive, parent.to_lowercase()), why.into());
    }

    /// A service this account may not open by name: not in the list, and `service(name)` is
    /// `why` (put it in the registry with `add_subkey` and `pc.reg_put`).
    pub fn deny_service(&self, name: &str, why: &str) {
        self.denied_services.lock().unwrap().insert(name.to_lowercase(), why.into());
    }

    /// An Uninstall entry: `values` as REG_SZ (or REG_DWORD for `WindowsInstaller`,
    /// `SystemComponent`), the key's last write.
    pub fn add_uninstall(&self, hive: Hive, base: &str, key: &str, values: &[(&str, &str)], last_write: u64) {
        self.add_subkey(hive, base, key);
        let path = format!(r"{base}\{key}");
        for (n, v) in values {
            if matches!(*n, "WindowsInstaller" | "SystemComponent") {
                let d: u32 = v.parse().unwrap_or(0);
                self.pc.reg_put(hive, &path, n, 4, d.to_le_bytes().to_vec());
            } else {
                self.pc.set_reg_sz(hive, &path, n, v);
            }
        }
        self.pc.reg_key_time(hive, &path, last_write);
    }

    /// When `program` runs (an uninstaller), the Uninstall key `base\key` goes.
    pub fn uninstaller_removes(&self, program: &str, hive: Hive, base: &str, key: &str) {
        self.uninstallers.lock().unwrap().insert(program.to_lowercase(), (hive, base.to_string(), key.to_string()));
    }

    // ---------- files ----------

    pub fn add_dir(&self, p: &str) {
        let mut cur = PathBuf::from(p);
        let mut dirs = self.dirs.lock().unwrap();
        loop {
            dirs.insert(low(&cur), cur.clone());
            if !cur.pop() || cur.as_os_str().is_empty() {
                break;
            }
        }
        drop(dirs);
        self.pc.add_dir(p);
    }

    pub fn fail_dir(&self, p: &str, why: &str) {
        self.dir_errors.lock().unwrap().insert(low(Path::new(p)), why.into());
    }

    /// The listing of `p` answers too slowly to be read whole: its step's time runs out after
    /// `after` entries, which come back as partial (`machine::sys::listing`).
    pub fn slow_dir(&self, p: &str, after: usize) {
        self.slow_dirs.lock().unwrap().insert(low(Path::new(p)), after);
    }

    /// A file in a listed folder (Downloads, Desktop, Temp, the hosts file), created and written
    /// `created` (FILETIME); the scanner's PC knows it too (for its signer).
    pub fn add_saved(&self, p: &str, created: u64, motw: Result<Option<Mark>, String>) {
        self.put_file(FakeFile { path: PathBuf::from(p), size: 1000, created, written: created, bytes: None, motw });
    }

    pub fn put_file(&self, f: FakeFile) {
        self.pc.add_file_at(&f.path.to_string_lossy(), f.created);
        self.put_listed(f);
    }

    /// A file only the listings know (not the scanner's PC: `FakePc` numbers its files in a
    /// byte, so a folder of thousands goes this way).
    pub fn put_listed(&self, f: FakeFile) {
        if let Some(parent) = f.path.parent() {
            let key = low(parent);
            if !self.dirs.lock().unwrap().contains_key(&key) {
                self.add_dir(&parent.to_string_lossy());
            }
        }
        self.files.lock().unwrap().insert(low(&f.path), f);
    }

    /// A file with contents (the hosts file, a config file).
    pub fn put_text(&self, p: &str, text: &str, written: u64) {
        self.put_file(FakeFile { path: PathBuf::from(p), size: text.len() as u64, created: written, written, bytes: Some(text.as_bytes().to_vec()), motw: Ok(None) });
    }

    /// A file's `OriginalFilename` (its version resource), for `sign_named`.
    pub fn set_original(&self, p: &str, name: &str) {
        self.originals.lock().unwrap().insert(low(Path::new(p)), name.into());
    }

    /// From its second open on (`sign` or `sign_named`), the file at `p` is another one,
    /// signed `s` and named `name`: an administrator's swap between two opens.
    pub fn replace_after_first_open(&self, p: &str, s: crate::autostart::Signer, name: Option<&str>) {
        self.replaced.lock().unwrap().insert(low(Path::new(p)), (s, name.map(String::from)));
    }

    /// One open of `path`: the file that took its place, if it was opened before and replaced.
    fn opened(&self, path: &Path) -> Option<(crate::autostart::Signer, Option<String>)> {
        let k = low(path);
        let n = {
            let mut o = self.opens.lock().unwrap();
            let n = o.entry(k.clone()).or_default();
            *n += 1;
            *n
        };
        if n > 1 { self.replaced.lock().unwrap().get(&k).cloned() } else { None }
    }

    pub fn has_file(&self, p: &str) -> bool {
        self.files.lock().unwrap().contains_key(&low(Path::new(p)))
    }

    pub fn remove(&self, p: &str) {
        self.files.lock().unwrap().remove(&low(Path::new(p)));
        self.pc.remove_file(p);
    }

    // ---------- processes ----------

    pub fn add_proc(&self, pid: u32, image: &str, own: bool) {
        let name = Path::new(image).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        self.procs.lock().unwrap().push(Proc { pid, start: 1_000 + u64::from(pid), name, image: Some(PathBuf::from(image)), own });
    }

    fn write(&self, what: String) -> Result<(), String> {
        if let Some(e) = self.fail_writes.lock().unwrap().clone() {
            return Err(e);
        }
        self.log.lock().unwrap().push(what);
        Ok(())
    }

    pub fn logged(&self) -> Vec<String> {
        self.log.lock().unwrap().clone()
    }
}

impl Pc for FakeMachine {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        self.pc.reg_key(hive, path)
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        self.pc.reg_value(hive, path, name)
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        self.pc.reg_last_write(hive, path)
    }
    fn reg_set_binary(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> Result<(), String> {
        self.pc.reg_set_binary(hive, path, name, data)
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        self.pc.startup_folder(common)
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.pc.list_dir(dir)
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        self.pc.lnk(path)
    }
    fn file(&self, path: &Path) -> FileFacts {
        self.pc.file(path)
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<crate::autostart::pc::FileBytes>, String> {
        self.pc.file_bytes(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.pc.exists(path)
    }
    fn services(&self) -> Result<crate::autostart::pc::ServiceList, String> {
        self.pc.services()
    }
    fn service(&self, name: &str) -> Result<Option<Service>, String> {
        if let Some(e) = self.denied_services.lock().unwrap().get(&name.to_lowercase()) {
            return Err(e.clone());
        }
        self.pc.service(name)
    }
    fn set_service_start(&self, name: &str, start: u32, delayed: bool) -> Result<(), String> {
        self.pc.set_service_start(name, start, delayed)
    }
    fn tasks(&self) -> Result<(Vec<TaskRaw>, Vec<String>), String> {
        self.pc.tasks()
    }
    fn task(&self, path: &str) -> Result<Option<TaskRaw>, String> {
        self.pc.task(path)
    }
    fn set_task_enabled(&self, path: &str, on: bool) -> Result<(), String> {
        self.pc.set_task_enabled(path, on)
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<crate::autostart::FileKey>) {
        if let Some((signer, _)) = self.opened(path) {
            return (SignInfo { signer, company: None }, None);
        }
        self.pc.sign(path)
    }
    fn env(&self, name: &str) -> Option<String> {
        self.pc.env(name)
    }
    fn sys_dirs(&self) -> Vec<PathBuf> {
        self.pc.sys_dirs()
    }
    fn machine_guid(&self) -> Option<String> {
        self.pc.machine_guid()
    }
    fn account(&self) -> Account {
        self.pc.account()
    }
    fn now(&self) -> u64 {
        self.pc.now()
    }
    fn local_to_unix(&self, y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
        self.pc.local_to_unix(y, mo, d, h, mi, s)
    }
}

impl Machine for FakeMachine {
    fn reg_subkeys(&self, hive: Hive, path: &str) -> Result<Option<Vec<String>>, String> {
        if let Some(e) = self.subkey_errors.lock().unwrap().get(&(hive, path.to_lowercase())) {
            return Err(e.clone());
        }
        let Some(v) = self.subkeys.lock().unwrap().get(&(hive, path.to_lowercase())).cloned() else { return Ok(None) };
        // As the real listing: past its cap an error, never a list cut short.
        crate::machine::subkeys_from(|i| v.get(i as usize).cloned().map_or(crate::machine::SubKey::Done, crate::machine::SubKey::Name)).map(Some)
    }

    fn reg_set_sz(&self, hive: Hive, path: &str, name: &[u16], text: &str) -> Result<(), String> {
        self.write(format!("set {} {path}\\{}", hive.name(), String::from_utf16_lossy(name)))?;
        self.pc.reg_put_units(hive, path, name.to_vec(), 1, crate::autostart::fake::sz(text));
        Ok(())
    }

    fn reg_delete_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<(), String> {
        let n = String::from_utf16_lossy(name);
        self.write(format!("delete {} {path}\\{n}", hive.name()))?;
        self.pc.reg_delete(hive, path, &n);
        Ok(())
    }

    fn processes(&self) -> Result<Vec<Proc>, String> {
        if let Some(e) = self.procs_error.lock().unwrap().clone() {
            return Err(e);
        }
        Ok(self.procs.lock().unwrap().clone())
    }

    fn end_process(&self, pid: u32, start: u64) -> Result<(), String> {
        let mut v = self.procs.lock().unwrap();
        match v.iter().position(|p| p.pid == pid && p.start == start) {
            None => Ok(()),
            Some(i) if !v[i].own => Err("it runs as another account: VibeScamCheck ends only your own programs".into()),
            Some(i) => {
                v.remove(i);
                drop(v);
                self.log.lock().unwrap().push(format!("end {pid}"));
                Ok(())
            }
        }
    }

    fn list_max(&self, dir: &Path, max: usize) -> Result<Option<(Vec<FileItem>, bool)>, String> {
        if !crate::autostart::sys::in_step() {
            self.lists_outside_step.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        let d = low(dir);
        if let Some(e) = self.dir_errors.lock().unwrap().get(&d) {
            return Err(e.clone());
        }
        if !self.dirs.lock().unwrap().contains_key(&d) {
            return Ok(None);
        }
        use std::os::windows::ffi::OsStrExt;
        let mut out: Vec<FileItem> = Vec::new();
        for f in self.files.lock().unwrap().values() {
            if f.path.parent().map(low) == Some(d.clone()) {
                out.push(FileItem { name: f.path.file_name().unwrap_or_default().encode_wide().collect(), dir: false, link: false, size: f.size, created: Some(f.created), written: Some(f.written) });
            }
        }
        for (l, p) in self.dirs.lock().unwrap().iter() {
            if Path::new(l).parent().map(low) == Some(d.clone()) && *l != d {
                out.push(FileItem { name: p.file_name().unwrap_or_default().encode_wide().collect(), dir: true, link: false, size: 0, created: None, written: None });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        let more = out.len() > max;
        out.truncate(max);
        if let Some(&n) = self.slow_dirs.lock().unwrap().get(&d)
            && n < out.len()
        {
            out.truncate(n);
            return Ok(Some((out, true)));
        }
        Ok(Some((out, more)))
    }

    fn stat(&self, path: &Path) -> Result<Option<Stat>, String> {
        if let Some(f) = self.files.lock().unwrap().get(&low(path)) {
            return Ok(Some(Stat { dir: false, size: f.size, created: Some(f.created), written: Some(f.written) }));
        }
        if self.dirs.lock().unwrap().contains_key(&low(path)) {
            return Ok(Some(Stat { dir: true, ..Stat::default() }));
        }
        Ok(None)
    }

    fn read_file(&self, path: &Path, max: u64) -> Result<Option<Vec<u8>>, ReadErr> {
        if let Some(e) = path.parent().and_then(|p| self.dir_errors.lock().unwrap().get(&low(p)).cloned()) {
            return Err(ReadErr::Other(e));
        }
        match self.files.lock().unwrap().get(&low(path)) {
            None => Ok(None),
            Some(f) if f.size > max => Err(ReadErr::TooLarge(f.size)),
            Some(f) => Ok(Some(f.bytes.clone().unwrap_or_default())),
        }
    }

    fn motw(&self, path: &Path) -> Result<Option<Mark>, String> {
        self.files.lock().unwrap().get(&low(path)).map(|f| f.motw.clone()).unwrap_or(Ok(None))
    }

    fn folders(&self) -> Folders {
        self.folders.lock().unwrap().clone()
    }

    fn windows_dir(&self) -> Option<PathBuf> {
        self.windows_dir.lock().unwrap().clone()
    }

    /// One open: the signer and the name of the file it found (`replace_after_first_open`).
    fn sign_named(&self, path: &Path) -> (crate::autostart::Signer, Option<String>) {
        if let Some(r) = self.opened(path) {
            return r;
        }
        (self.pc.sign(path).0.signer, self.originals.lock().unwrap().get(&low(path)).cloned())
    }

    fn elevated(&self) -> bool {
        self.elevated.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The fake PC has UAC on: an elevated run is the raised half of a split token.
    fn raised(&self) -> bool {
        self.elevated()
    }

    fn recycle(&self, path: &Path, _hwnd: isize) -> Result<(), String> {
        if let Some(e) = self.recycle_error.lock().unwrap().clone() {
            return Err(e);
        }
        if self.files.lock().unwrap().remove(&low(path)).is_none() {
            return Err("The system cannot find the file specified.".into());
        }
        self.pc.remove_file(&path.to_string_lossy());
        self.log.lock().unwrap().push(format!("recycle {}", path.display()));
        Ok(())
    }

    fn run_and_wait(&self, program: &Path, args: &str, _hwnd: isize, _limit: Duration) -> Result<(), String> {
        self.log.lock().unwrap().push(format!("run {} {args}", program.display()));
        if let Some(e) = self.run_error.lock().unwrap().clone() {
            return Err(e);
        }
        let key = format!("{} {args}", program.to_string_lossy()).trim().to_lowercase();
        let effect = {
            let u = self.uninstallers.lock().unwrap();
            u.get(&key).or_else(|| u.get(&program.to_string_lossy().to_lowercase())).cloned()
        };
        if let Some((hive, base, k)) = effect {
            self.remove_subkey(hive, &base, &k);
        }
        Ok(())
    }

    /// The command line's route: as `run_and_wait` (the same log line, the same effect).
    fn start_and_wait(&self, program: &Path, args: &str, limit: Duration) -> Result<(), String> {
        self.run_and_wait(program, args, 0, limit)
    }

    fn may_write_profile(&self, _dir: &Path) -> Result<(), String> {
        Ok(())
    }

    fn service_stop(&self, name: &str, _wait: Duration) -> Result<bool, String> {
        self.write(format!("stop {name}"))?;
        if let Some(e) = self.stop_error.lock().unwrap().clone() {
            return Err(e);
        }
        let Some(mut s) = self.pc.service(name)? else { return Err("The specified service does not exist as an installed service.".into()) };
        let ran = s.state != 1;
        s.state = 1;
        self.pc.add_service(s);
        Ok(ran)
    }

    fn service_start(&self, name: &str) -> Result<(), String> {
        self.write(format!("start {name}"))?;
        let Some(mut s) = self.pc.service(name)? else { return Err("The specified service does not exist as an installed service.".into()) };
        s.state = 4;
        self.pc.add_service(s);
        Ok(())
    }

    fn antivirus_health(&self) -> Result<u32, String> {
        self.av.lock().unwrap().clone()
    }

    fn admins(&self) -> Result<Vec<Admin>, String> {
        self.admins.lock().unwrap().clone()
    }

    fn computer_name(&self) -> String {
        self.name.lock().unwrap().clone()
    }


    fn shell_open(&self, target: &str) -> Result<(), String> {
        self.log.lock().unwrap().push(format!("open {target}"));
        Ok(())
    }

    fn start(&self, program: &Path, args: &[String]) -> Result<(), String> {
        self.log.lock().unwrap().push(format!("start {} {}", program.display(), args.join(" ")));
        Ok(())
    }

    fn undo_record_put(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        if let Some(e) = self.undo_records_broken.lock().unwrap().clone() {
            return Err(e);
        }
        if self.undo_record_fails.lock().unwrap().contains(&"put") {
            return Err(format!("the record {id} could not be written (put)"));
        }
        let mut r = self.undo_records.lock().unwrap();
        if r.contains_key(id) {
            return Err(format!("the record {id} is there already"));
        }
        r.insert(id.to_string(), bytes.to_vec());
        Ok(())
    }

    fn undo_record_get(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        if let Some(e) = self.undo_records_broken.lock().unwrap().clone() {
            return Err(e);
        }
        if self.undo_record_fails.lock().unwrap().contains(&"get") {
            return Err(format!("the record {id} could not be written (get)"));
        }
        Ok(self.undo_records.lock().unwrap().get(id).cloned())
    }

    fn undo_record_replace(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        if let Some(e) = self.undo_records_broken.lock().unwrap().clone() {
            return Err(e);
        }
        if self.undo_record_fails.lock().unwrap().contains(&"replace") {
            return Err(format!("the record {id} could not be written (replace)"));
        }
        match self.undo_records.lock().unwrap().get_mut(id) {
            Some(b) => {
                *b = bytes.to_vec();
                Ok(())
            }
            None => Err(format!("the record {id} is not there")),
        }
    }

    fn undo_record_delete(&self, id: &str) -> Result<(), String> {
        if let Some(e) = self.undo_records_broken.lock().unwrap().clone() {
            return Err(e);
        }
        if self.undo_record_fails.lock().unwrap().contains(&"delete") {
            return Err(format!("the record {id} could not be written (delete)"));
        }
        self.undo_records.lock().unwrap().remove(id);
        Ok(())
    }
}
