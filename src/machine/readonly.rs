//! The PC, read-only: every read of `Machine` (and of the scanner's `Pc`) handed to the machine
//! inside, every write refused before it can reach it, and every read of a file or folder BY ITS
//! NAME judged first (`Gate`). The command line's machine (VibeScamCheck-cli.exe, `cli`): it only
//! reads, so nothing it can call changes the PC, and the inner machine's writes (a registry value,
//! a service's start type, a task switched, a process ended, a file recycled, an uninstaller or a
//! program started, a page opened by the shell, the helper's records) are never named from it:
//! its exe carries no route to them (tests/pe.rs reads the import table). The window never uses
//! it. VibeBoot's `readonly.rs` is the model (the two apps share `autostart` word for word).
//!
//! The gate (`engine_gate`, the real one), before every read by name the scan makes (a folder
//! listed, a file's facts, bytes or Mark of the Web, a shortcut loaded, a signature checked, a
//! version resource read): the path is made a `Checked` by the family's path rule with NO server
//! known (every share is another machine here: `unknown_server`), then walked from its drive down
//! by the guard's one walk (`cli_guard::walk`: this PC's own disks only, each step opened as
//! itself relative to the one above it, nothing followed, a symbolic link, a cloud
//! placeholder, a name Windows would rewrite (a trailing dot or space), a mapped network drive
//! or any error but "not found" refused). The browsers' own file reads go through the same gate
//! (`cli::browser_gates`). The machine inside is then handed exactly the path the
//! walk built from the names it found (`Walked::as_path()`), never the text as written, so Windows
//! normalises nothing in between. A path that is not there is handed on in its checked verbatim
//! form, so the machine inside says "not there" in its own words. A Mark of the Web is judged on
//! the FILE; the stream's name is then put after the walked path by the machine inside.
//!
//! A refused read reads to the scanner as not opened (`not_opened`: its words name the gate's code
//! word, `code_of` turns them back) and is counted in `NotChecked`, one item per path, with what
//! kind of read it was: the command line says first that it could not look at those things. A
//! startup folder or a Downloads folder this user's settings put on a server is not read either:
//! the command line reads nothing off this PC.

use super::{Admin, FileItem, Folders, Machine, Mark, Proc, ReadErr, Stat};
use crate::autostart::pc::{Account, DirItem, FileBytes, FileFacts, Lnk, Pc, RegKey, Service, ServiceList, TaskRaw};
use crate::autostart::{FileKey, FileState, Hive, SignInfo, Signer};
use crate::cli_guard as guard;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// What every write answers.
pub const REFUSED: &str = "the command line changes nothing";

/// How a read the gate refused reads to the scanner, followed by the gate's code word (`code_of`
/// turns it back into the word).
pub const NOT_OPENED: &str = "not opened by VibeScamCheck's command line: ";

/// The gate's code words: why a path was not opened. The family path rule's words (`relative`,
/// `not_a_path`, `device`, `verbatim_share`, `server_form`, `unknown_server`, `stream`) and the
/// guard walk's (`network`, `device`, `odd_name`, `link`, `placeholder`, `not_a_folder`,
/// `too_deep`, `unknown_folder`, `changed`).
pub const CODES: &[&str] = &["relative", "not_a_path", "device", "verbatim_share", "server_form", "unknown_server", "stream", "network", "odd_name", "link", "placeholder", "not_a_folder", "too_deep", "unknown_folder", "changed"];

/// The kinds of read a refused item was for: a folder listed, a file's facts or bytes, a shortcut
/// loaded, a signature (with the version resource), a Mark of the Web, a browser's file or folder.
pub const READS: &[&str] = &["folder", "file", "shortcut", "signature", "stream", "browser_file", "browser_folder"];

/// What a refusal says of the PC (SCAM3-N2-1), decided where the gate knows who refused (the
/// path rule or the walk): only `Sign` and `Share` are findings of their own; the rest are
/// neutral counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// A scam sign in itself where a program, a shortcut, a download or a profile folder should
    /// sit: a symbolic link (or any name surrogate but a judged junction), a junction that IS the
    /// item where a file should be, a junction whose target the walk refuses, a loop of junctions
    /// (or more than 8 junctions and subst drives on one way: `too_deep`, N3-1), a stream, a name
    /// Windows would change, a device path the path rule refuses (`\\.\`, GLOBALROOT spellings).
    Sign,
    /// Another machine: a share (`unknown_server`, `verbatim_share`, `server_form`) or a network
    /// drive (`network`). A finding, chip "on a network share".
    Share,
    /// An online-only cloud file or folder (`placeholder`): not downloaded; neutral.
    Cloud,
    /// A drive of a kind the walk does not open (`device` from the walk on a drive letter of its
    /// own: VeraCrypt, WinFsp, a cloud drive letter); neutral.
    Drive,
    /// Windows would not let it look, or no full path, or a race (`unknown_folder`, `relative`,
    /// `not_a_path`, `not_a_folder`, `changed`); neutral.
    Access,
}

/// The words of `Class::word`, for help.
pub const CLASSES: &[&str] = &["sign", "share", "online_only", "other_drive", "access"];

impl Class {
    pub fn word(self) -> &'static str {
        match self {
            Class::Sign => "sign",
            Class::Share => "share",
            Class::Cloud => "online_only",
            Class::Drive => "other_drive",
            Class::Access => "access",
        }
    }

    /// The class of a code word as the path rule (or a walk refusal other than a drive's own
    /// `device`) says it.
    pub fn of(code: &str) -> Class {
        match code {
            "placeholder" => Class::Cloud,
            "network" | "unknown_server" | "verbatim_share" | "server_form" => Class::Share,
            "link" | "stream" | "odd_name" | "device" | "too_deep" => Class::Sign,
            _ => Class::Access,
        }
    }

    /// A finding of its own (`Sign`, `Share`).
    pub fn finding(self) -> bool {
        matches!(self, Class::Sign | Class::Share)
    }
}

/// `Gated::Refused` with the class the code word has by the path rule (`Class::of`).
pub fn refused(code: &'static str) -> Gated {
    Gated::Refused(code, Class::of(code))
}

/// What the gate says of a path before the machine inside opens it by its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gated {
    /// Open this very path in its place (the real gate's: the path its walk built).
    Open(PathBuf),
    /// The item itself is a junction onto a local folder the walk judged (SCAM3-N2-2): a folder
    /// read (a moved Downloads, Desktop or Temp, a profile folder) reads at this path, its target;
    /// a read where a FILE should be is a scam sign (`link`).
    Junction(PathBuf),
    /// As `Open`, but the walk passed steps it could not look at (`Walked::steps_unseen`: a folder
    /// Windows lets this account pass but not look at, opened in one call that follows no reparse
    /// point). A file there is read as any other; a folder there may refuse its listing, and that
    /// refusal is counted as not looked at (Windows would not let it), the neutral count.
    Blind(PathBuf),
    /// Not there: the walk could not root it or found its first step missing (SCAM3-N-2), or found
    /// a step missing inside a junction's target on the way (N3-3). Nothing is opened; the machine
    /// inside is never asked.
    Absent,
    /// Not opened, for this code word (one of `CODES`), of this class.
    Refused(&'static str, Class),
}

/// What a read expects to find at a path: a file (its facts, bytes, signature, Mark of the Web, a
/// shortcut), a folder (a listing), or either (a file's or folder's facts).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Want {
    File,
    Folder,
    Any,
}

/// Judges a path before the machine inside opens it by its name (`Gated`).
pub type Gate = Arc<dyn Fn(&Path) -> Gated + Send + Sync>;

/// The command line said it is the command line (`set_companion`, where it builds its services):
/// the browsers refuse a read on a thread with no gate set, and the signer check reads a file's
/// company through its open handle. The window never sets it.
static COMPANION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Marks this process as the command line (`COMPANION`), for good.
pub fn set_companion() {
    COMPANION.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// Whether this process is the command line (`set_companion`).
pub fn companion() -> bool {
    COMPANION.load(std::sync::atomic::Ordering::SeqCst)
}

/// What a read the gate judged comes to, in `ReadOnly`.
enum Judged {
    Open(PathBuf),
    Absent,
    Refused(String),
}

/// What a read of something not there reads as.
const NOT_THERE: &str = "not there";

/// The refusal's text for the scanner.
pub fn not_opened(code: &str) -> String {
    format!("{NOT_OPENED}{code}")
}

/// The code word of a text `not_opened` made (anywhere in it: the scanner wraps reasons in its
/// own words), or None for any other text.
pub fn code_of(why: &str) -> Option<&'static str> {
    let at = why.find(NOT_OPENED)? + NOT_OPENED.len();
    let word: String = why[at..].chars().take_while(|c| c.is_ascii_lowercase() || *c == '_').collect();
    CODES.iter().copied().find(|c| *c == word)
}

/// A read the gate refused: the path as the scan had it (never opened), the kind of read, the
/// code word.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub path: PathBuf,
    pub read: &'static str,
    pub reason: &'static str,
    pub class: Class,
}

/// How many refusals of each class (`NotChecked::counts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub total: usize,
    /// `Sign` and `Share`: findings.
    pub signs: usize,
    pub cloud: usize,
    pub drive: usize,
    pub access: usize,
}

/// The most items kept (`NotChecked`); past them only counted.
const ITEMS_KEPT: usize = 10_000;

/// What one call's gates refused: one item per path (case-blind; its first refusal), in the order
/// met, at most `ITEMS_KEPT` kept and every one counted, by class.
#[derive(Default)]
pub struct NotChecked {
    seen: Mutex<Seen>,
}

#[derive(Default)]
struct Seen {
    items: Vec<Item>,
    keys: std::collections::HashSet<String>,
    counts: Counts,
    /// Reads made at another place than the path as the scan had it (N3-2): the path, and where
    /// it was read (a junction, a subst drive or a short name on the way), once per path.
    read_at: Vec<(PathBuf, PathBuf)>,
    read_keys: std::collections::HashSet<String>,
}

impl NotChecked {
    /// A refusal of a read of `read`'s kind of `path`, for `reason`, of `class`.
    pub fn add(&self, path: &Path, read: &'static str, reason: &'static str, class: Class) {
        let mut s = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if !s.keys.insert(path.to_string_lossy().to_lowercase()) {
            return;
        }
        let c = &mut s.counts;
        c.total += 1;
        match class {
            Class::Sign | Class::Share => c.signs += 1,
            Class::Cloud => c.cloud += 1,
            Class::Drive => c.drive += 1,
            Class::Access => c.access += 1,
        }
        if s.items.len() < ITEMS_KEPT {
            s.items.push(Item { path: path.to_path_buf(), read, reason, class });
        }
    }

    /// The items kept and how many there were in all.
    pub fn items(&self) -> (Vec<Item>, usize) {
        let s = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        (s.items.clone(), s.counts.total)
    }

    /// A read of `path` made at `at` (N3-2: the walked path, without its verbatim prefix), kept
    /// once per path, at most `ITEMS_KEPT`.
    pub fn add_read_at(&self, path: &Path, at: &Path) {
        let mut s = self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if s.read_at.len() < ITEMS_KEPT && s.read_keys.insert(path.to_string_lossy().to_lowercase()) {
            s.read_at.push((path.to_path_buf(), at.to_path_buf()));
        }
    }

    /// The reads made at another place, in the order met (`add_read_at`).
    pub fn reads_at(&self) -> Vec<(PathBuf, PathBuf)> {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).read_at.clone()
    }

    /// How many there were of each class.
    pub fn counts(&self) -> Counts {
        self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner).counts
    }

    /// Forgets every item (a new scan begins).
    pub fn clear(&self) {
        *self.seen.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Default::default();
    }
}

/// `M`, its writes refused and its reads by name judged by `gate` first, each refusal counted in
/// `seen`.
pub struct ReadOnly<M> {
    m: M,
    gate: Gate,
    seen: Arc<NotChecked>,
}

impl<M> ReadOnly<M> {
    pub fn new(m: M, gate: Gate, seen: Arc<NotChecked>) -> ReadOnly<M> {
        ReadOnly { m, gate, seen }
    }

    /// The machine inside (the tests read their scripted PC through it; the writer's
    /// `direct::Direct` hands it exactly one batch's writes).
    pub fn inner(&self) -> &M {
        &self.m
    }

    /// What the gate says of a path (the writer's look before it hands a file to the machine
    /// inside: a file to recycle, an uninstaller to start); nothing is counted.
    pub fn gate(&self, path: &Path) -> Gated {
        (self.gate)(path)
    }

    /// The path the machine inside is handed for a read of `read`'s kind of `path` by its name,
    /// "not there", or the refusal's text, counted unless the path is an option the scanner tried
    /// as a file (`/d`, `-x`: never a thing on this PC).
    fn judged(&self, path: &Path, read: &'static str) -> Judged {
        self.judged_blind(path, read, Want::File).0
    }

    /// `judged` for a read that expects `want` there, and whether the walk passed steps it could
    /// not look at (`Gated::Blind`). An item that is itself a junction is read at its target where
    /// a folder (or either) is wanted, and is a scam sign (`link`) where a file is.
    fn judged_blind(&self, path: &Path, read: &'static str, want: Want) -> (Judged, bool) {
        let refuse = |code: &'static str, class: Class| {
            if !option_like(path) {
                self.seen.add(path, read, code, class);
            }
            (Judged::Refused(not_opened(code)), false)
        };
        let open = |p: PathBuf, blind: bool| {
            self.note_read_at(path, &p);
            (Judged::Open(p), blind)
        };
        match (self.gate)(path) {
            Gated::Open(p) => open(p, false),
            Gated::Blind(p) => open(p, true),
            Gated::Junction(_) if want == Want::File => refuse("link", Class::Sign),
            Gated::Junction(p) => open(p, false),
            Gated::Absent => (Judged::Absent, false),
            Gated::Refused(code, class) => refuse(code, class),
        }
    }

    /// N3-2: a read the gate hands on at another place than the path as the scan had it (beyond
    /// case and the verbatim prefix: a junction, a subst drive or a short name on the way) is kept,
    /// so a finding about that path can say where it was read.
    fn note_read_at(&self, path: &Path, at: &Path) {
        if !path.is_absolute() {
            return;
        }
        let at = plain(at);
        if !same_text(&at, &plain(&guard::verbatim(path, Path::new(r"C:\")))) {
            self.seen.add_read_at(path, &at);
        }
    }

    /// A folder listing by the machine inside: one the walk reached past unseen steps that Windows
    /// then refused is counted as not looked at (`unknown_folder`: Windows would not let it, the
    /// neutral count), never a scam sign and never a crash.
    fn listing<T>(&self, dir: &Path, list: impl FnOnce(&Path) -> Result<Option<T>, String>) -> Result<Option<T>, String> {
        match self.judged_blind(dir, "folder", Want::Folder) {
            (Judged::Open(p), blind) => {
                let r = list(&p);
                if blind && r.is_err() {
                    self.seen.add(dir, "folder", "unknown_folder", Class::Access);
                }
                r
            }
            (Judged::Absent, _) => Ok(None),
            (Judged::Refused(why), _) => Err(why),
        }
    }
}

/// A command-line option the scanner tried as a file name (`/d`, `-x`): never counted.
fn option_like(p: &Path) -> bool {
    let s = p.as_os_str().to_string_lossy();
    !p.is_absolute() && (s.starts_with('/') || s.starts_with('-'))
}

/// This PC, read-only, behind the real gate, its refusals counted in `seen`. The one place the
/// command line names the real machine.
pub fn system(seen: Arc<NotChecked>) -> ReadOnly<crate::machine::SystemMachine> {
    ReadOnly::new(crate::machine::SystemMachine::new(), Arc::new(engine_gate), seen)
}

impl<M: Pc> Pc for ReadOnly<M> {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        self.m.reg_key(hive, path)
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        self.m.reg_value(hive, path, name)
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        self.m.reg_last_write(hive, path)
    }
    fn reg_set_binary(&self, _: Hive, _: &str, _: &[u16], _: &[u8]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        // Where Windows says it is (asked without touching it); listing it is the gated read.
        self.m.startup_folder(common)
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.listing(dir, |p| self.m.list_dir(p))
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        match self.judged(path, "shortcut") {
            Judged::Open(p) => self.m.lnk(&p),
            Judged::Absent => Err(NOT_THERE.into()),
            Judged::Refused(why) => Err(why),
        }
    }
    fn file(&self, path: &Path) -> FileFacts {
        match self.judged(path, "file") {
            Judged::Open(p) => self.m.file(&p),
            Judged::Absent => FileFacts { state: FileState::Missing, ..FileFacts::default() },
            Judged::Refused(why) => FileFacts { state: FileState::Unknown(why), ..FileFacts::default() },
        }
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<FileBytes>, String> {
        match self.judged(path, "file") {
            Judged::Open(p) => self.m.file_bytes(&p),
            Judged::Absent => Ok(None),
            Judged::Refused(why) => Err(why),
        }
    }
    fn exists(&self, path: &Path) -> bool {
        // Unsure is false (the scanner's rule): a path not opened is not there for it. A probe is
        // never counted (SCAM3-N-5): the scanner asks it of every guess at an unquoted command
        // line's program and of arguments, which are no things on this PC.
        matches!((self.gate)(path), Gated::Open(p) | Gated::Blind(p) | Gated::Junction(p) if self.m.exists(&p))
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
        self.m.tasks()
    }
    fn task(&self, path: &str) -> Result<Option<TaskRaw>, String> {
        self.m.task(path)
    }
    fn set_task_enabled(&self, _: &str, _: bool) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<FileKey>) {
        match self.judged(path, "signature") {
            Judged::Open(p) => self.m.sign(&p),
            Judged::Absent => (SignInfo { signer: Signer::Missing, company: None }, None),
            Judged::Refused(why) => (SignInfo { signer: Signer::Unknown(why), company: None }, None),
        }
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

impl<M: Machine> Machine for ReadOnly<M> {
    fn reg_subkeys(&self, hive: Hive, path: &str) -> Result<Option<Vec<String>>, String> {
        self.m.reg_subkeys(hive, path)
    }
    fn reg_set_sz(&self, _: Hive, _: &str, _: &[u16], _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn reg_delete_value(&self, _: Hive, _: &str, _: &[u16]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn processes(&self) -> Result<Vec<Proc>, String> {
        self.m.processes()
    }
    fn end_process(&self, _: u32, _: u64) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn list_max(&self, dir: &Path, max: usize) -> Result<Option<(Vec<FileItem>, bool)>, String> {
        self.listing(dir, |p| self.m.list_max(p, max))
    }
    fn stat(&self, path: &Path) -> Result<Option<Stat>, String> {
        // A file's or a folder's facts (a profile folder moved by a junction is read at its target).
        match self.judged_blind(path, "file", Want::Any).0 {
            Judged::Open(p) => self.m.stat(&p),
            Judged::Absent => Ok(None),
            Judged::Refused(why) => Err(why),
        }
    }
    fn read_file(&self, path: &Path, max: u64) -> Result<Option<Vec<u8>>, ReadErr> {
        match self.judged(path, "file") {
            Judged::Open(p) => self.m.read_file(&p, max),
            Judged::Absent => Ok(None),
            Judged::Refused(why) => Err(ReadErr::Other(why)),
        }
    }
    fn motw(&self, path: &Path) -> Result<Option<Mark>, String> {
        // The FILE is judged; the machine inside puts `:Zone.Identifier` after the walked path.
        match self.judged(path, "stream") {
            Judged::Open(p) => self.m.motw(&p),
            Judged::Absent => Ok(None),
            Judged::Refused(why) => Err(why),
        }
    }
    fn folders(&self) -> Folders {
        self.m.folders()
    }
    fn windows_dir(&self) -> Option<PathBuf> {
        self.m.windows_dir()
    }
    fn sign_named(&self, path: &Path) -> (Signer, Option<String>) {
        match self.judged(path, "signature") {
            Judged::Open(p) => self.m.sign_named(&p),
            Judged::Absent => (Signer::Missing, None),
            Judged::Refused(why) => (Signer::Unknown(why), None),
        }
    }
    fn elevated(&self) -> bool {
        self.m.elevated()
    }
    fn recycle(&self, _: &Path, _: isize) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn run_and_wait(&self, _: &Path, _: &str, _: isize, _: Duration) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn start_and_wait(&self, _: &Path, _: &str, _: Duration) -> Result<(), String> {
        Err(REFUSED.into())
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
    fn undo_record_get(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        self.m.undo_record_get(id)
    }
    fn undo_record_replace(&self, _: &str, _: &[u8]) -> Result<(), String> {
        Err(REFUSED.into())
    }
    fn undo_record_delete(&self, _: &str) -> Result<(), String> {
        Err(REFUSED.into())
    }
}

// ---------- the real gate ----------

/// No server is known: every share path is refused by the path rule (`unknown_server`), and
/// Windows' table of mapped drives is never asked.
struct Offline;

impl guard::Places for Offline {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The real gate (see the module's head): an absolute path only (`relative`), the family's path
/// rule with no server known (its word), then the guard's walk from the drive down, nothing
/// followed (its word). Open: the path the walk built from the names it found, which is what the
/// machine inside opens. A path missing BELOW its first step is handed on in its checked verbatim
/// form (its drive and first folder were walked; nothing below the missing step can be opened, so
/// the machine inside says "not there" in its own words), unless the missing step is inside a
/// junction's target on the way (the walk that takes no junction refuses it as a link): that is
/// `Absent` (N3-3), so the typed text is never handed on through a junction. Missing at step 0, which the walk also
/// says when it cannot resolve the drive letter at all (a per-session drive pointed anywhere), is
/// `Absent`: no engine open on a drive the walk could not root (SCAM3-N-2).
///
/// Junctions (SCAM3-N2-2): every walk judges a junction onto a local folder by its target
/// (`WalkRules::junctions`), so a person's moved Downloads, Desktop or Temp, a moved profile or a
/// junction anywhere on the way is read where it really is. What stays a scam sign: a symbolic link
/// (or any other name surrogate) anywhere (`link`); a junction that IS the item, where a file should
/// be (`Gated::Junction`: `ReadOnly` refuses it for a file read); a junction whose target the walk
/// refuses (its word; `device` then counts as a sign, while `device` for a drive letter of its own
/// kind is a neutral `Class::Drive`). The path rule's words keep their class (`Class::of`).
///
/// This is the strict gate: the writer's files are judged by it (`direct::Direct`); VibeScamCheck's
/// own folders by the shared guard's `on_this_pc`, which answers as this gate's "not refused".
/// The scan's reads go through `engine_gate`, which opens a little more, as the window does.
pub fn strict_gate(path: &Path) -> Gated {
    strict_with(path, &Offline)
}

fn strict_with(path: &Path, places: &dyn guard::Places) -> Gated {
    if !path.is_absolute() {
        return refused("relative");
    }
    let c = match guard::check_path(path, Path::new(r"C:\"), places) {
        Ok(c) => c,
        Err(r) => return refused(r.word()),
    };
    match guard::walk(&c, JUNCTIONS) {
        Ok(w) if w.steps_unseen() > 0 => Gated::Blind(w.as_path().to_path_buf()),
        // The path changed: a junction (or a subst drive, a short name) was passed; the item
        // itself may be the junction.
        Ok(w) if !same_text(w.as_path(), c.as_path()) && item_is_link(&c) => Gated::Junction(w.as_path().to_path_buf()),
        Ok(w) => Gated::Open(w.as_path().to_path_buf()),
        // Missing below the first step: the item itself may be a junction whose target is gone.
        // Missing inside a junction's target on the way (N3-3): "not there", never the typed text
        // handed on (Windows would resolve it through that junction again, unjudged).
        Err(guard::WalkRefusal::Missing { at }) if at > 0 => {
            if item_is_link(&c) {
                Gated::Junction(c.as_path().to_path_buf())
            } else if matches!(guard::walk(&c, guard::WalkRules::default()), Err(guard::WalkRefusal::Link)) {
                Gated::Absent
            } else {
                Gated::Open(c.as_path().to_path_buf())
            }
        }
        Err(guard::WalkRefusal::Missing { .. }) => Gated::Absent,
        // `device` from the walk: a junction on the way led to a device (its drive root walks: a
        // sign), or the drive letter itself is of a kind the walk does not open (neutral).
        Err(guard::WalkRefusal::Device) => Gated::Refused("device", if root_walks(&c) { Class::Sign } else { Class::Drive }),
        Err(r) => refused(r.word()),
    }
}

/// The servers this logon session has a drive letter mapped to (`cli_guard::session_servers`),
/// set once by the command line where it builds its services (`set_connected`); empty in the
/// tests and never set by the window (which does not use this machine).
static CONNECTED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();

/// The command line's servers with a drive letter mapped to them (F13's accepted set), for good.
pub fn set_connected(servers: Vec<String>) {
    let _ = CONNECTED.set(servers);
}

/// The path rule's places with these servers known and nothing remembered.
struct Known<'a>(&'a [String]);

impl guard::Places for Known<'_> {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        self.0.to_vec()
    }
}

/// The scan's gate (LOOSEN rows 15 and 16, the owner's direction of 2026-11-25: what the window
/// opens, the command line opens too, unless a third party could steer it there): `strict_gate`,
/// with three of its refusals opened as the window opens them:
///
/// - a share or a mapped network drive on a server this logon has a drive letter mapped to (the
///   person's own NAS: F13's accepted set), handed on as checked: the guard cannot walk another
///   machine's folders step by step, and Windows does not follow a link on a share to this PC's
///   disks or to another server unless the person allowed it. A share on any other server stays
///   refused (`unknown_server`), so a path someone planted never makes the command line contact
///   a machine; a junction on this PC that leads to a share stays refused too (`network`);
/// - a cloud file kept online only (the person's own sync provider): its folders walked as cloud
///   folders may be, the file handed on as the window opens it (Windows then downloads it);
/// - a drive of a kind the walk does not open (VeraCrypt, WinFsp, a cloud drive letter): handed
///   on as checked.
///
/// Every scam sign stays refused: a symbolic link anywhere, a junction where a file should be or
/// whose target the walk refuses, an odd name, a device path, a stream.
pub fn engine_gate(path: &Path) -> Gated {
    engine_gate_with(path, CONNECTED.get().map(Vec::as_slice).unwrap_or(&[]), &guard::dos_target)
}

/// `engine_gate` with these servers known and this drive table (`QueryDosDeviceW`; the tests'
/// own).
pub fn engine_gate_with(path: &Path, servers: &[String], table: &dyn Fn(u16) -> Option<Vec<u16>>) -> Gated {
    let known = Known(servers);
    let g = strict_with(path, &known);
    let checked = || guard::check_path(path, Path::new(r"C:\"), &known).ok();
    match g {
        Gated::Refused("network", _) => match checked() {
            Some(c) if on_known_server(&c, &known, table) => Gated::Open(c.as_path().to_path_buf()),
            _ => g,
        },
        Gated::Refused("placeholder", _) => checked().and_then(|c| online_only(&c)).unwrap_or(g),
        Gated::Refused("device", Class::Drive) => checked().map(|c| Gated::Open(c.as_path().to_path_buf())).unwrap_or(g),
        g => g,
    }
}

/// Whether a checked path is on a share of a server the person has a drive letter mapped to, by
/// its text (a drive letter through Windows' own drive table, `cli_guard::share_key_with`):
/// nothing opened.
fn on_known_server(c: &guard::Checked, places: &dyn guard::Places, table: &dyn Fn(u16) -> Option<Vec<u16>>) -> bool {
    let key = guard::share_key_with(c.as_path(), table);
    guard::server_of(&key).is_some_and(|s| guard::known_server(&s, places))
}

/// A cloud file kept online only: its folders walked as cloud folders may be, the file itself
/// handed on below the walked folder (the guard never opens a placeholder file); None: the walk
/// still refuses it for another reason.
fn online_only(c: &guard::Checked) -> Option<Gated> {
    let rules = guard::WalkRules { junctions: true, placeholder_folders: true };
    match guard::walk(c, rules) {
        Ok(w) => Some(Gated::Open(w.as_path().to_path_buf())),
        Err(guard::WalkRefusal::Placeholder) => {
            let (parent, name) = (c.parent()?, c.as_path().file_name()?);
            let w = guard::walk(&parent, rules).ok()?;
            Some(Gated::Open(w.as_path().join(name)))
        }
        Err(_) => None,
    }
}

/// Every walk of the gate: junctions onto local folders judged by their targets.
const JUNCTIONS: guard::WalkRules = guard::WalkRules { junctions: true, placeholder_folders: false };

/// A path without its verbatim prefix (`\\?\C:\x` is `C:\x`, `\\?\UNC\srv\x` is `\\srv\x`), as
/// documents show one.
fn plain(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    match (s.get(..8), s.get(..4)) {
        (Some(u), _) if u.eq_ignore_ascii_case(r"\\?\UNC\") => PathBuf::from(format!(r"\\{}", &s[8..])),
        (_, Some(r"\\?\")) => PathBuf::from(&s[4..]),
        _ => p.to_path_buf(),
    }
}

fn same_text(a: &Path, b: &Path) -> bool {
    a.as_os_str().to_string_lossy().to_lowercase() == b.as_os_str().to_string_lossy().to_lowercase()
}

/// Whether the last part of `c` is itself a name surrogate (a junction, a symbolic link), looked at
/// as itself through its folder held by a walk (`stat_at`: never followed). False when that cannot
/// be told (no folder, a walk refused).
fn item_is_link(c: &guard::Checked) -> bool {
    let (Some(parent), Some(name)) = (c.parent(), c.as_path().file_name()) else { return false };
    let Ok(w) = guard::walk(&parent, JUNCTIONS) else { return false };
    w.folder().and_then(|h| guard::stat_at(h, name).ok()).is_some_and(|e| e.is_link())
}

/// Whether the drive root of `c` walks (by the default rule).
fn root_walks(c: &guard::Checked) -> bool {
    c.as_path().ancestors().last().and_then(|r| guard::check_path(r, Path::new(r"C:\"), &Offline).ok()).is_some_and(|r| guard::walk(&r, guard::WalkRules::default()).is_ok())
}

/// Whether `path` reaches a local folder only through a junction (on the way or at its end): the
/// default walk refuses it as a link and the gate's walk, which judges junctions, takes it. For the
/// result's `moved` (a person's shell folder moved to another place by a junction: said once,
/// neutrally, never a finding).
pub fn moved_by_junction(path: &Path) -> bool {
    let Ok(c) = guard::check_path(path, Path::new(r"C:\"), &Offline) else { return false };
    matches!(guard::walk(&c, guard::WalkRules::default()), Err(guard::WalkRefusal::Link)) && guard::walk(&c, JUNCTIONS).is_ok_and(|w| w.steps_unseen() == 0)
}
