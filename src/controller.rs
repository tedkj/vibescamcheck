//! The window's brain. It lives on the UI thread: it keeps the prefs (in memory, saved on the
//! prefs thread), the toasts, the theme, the scan, the findings, the changes and the journal. The
//! .slint files lay out what it hands them; every word and choice is made here.
//!
//! A scan: ten workers read their parts (the scanner's registry, startup folders, services and
//! tasks; installed programs; processes with Quick Assist; services with the remote hints; saved
//! files; browsers with their policies; system signs), each answering for its places. The
//! signers follow on four workers, cached by file identity, the list filling as they answer
//! (one wake-up per batch). Every answer carries the scan's epoch; an answer for an older scan
//! does nothing. Changes run on a worker too: journal "pending", the change (re-read right
//! before), journal "done" or "failed"; the admin ones through the elevated helper, one Windows
//! prompt per kind. After a change the PC is scanned again.

use crate::actions::{self, Change, Journal, Owner, Record, Status};
use crate::check::{Dot, Fetched, Local, Release, Rows};
use crate::autostart::seen::{Baseline, Seen};
use crate::autostart::switch::Outcome;
use crate::autostart::{FileKey, Location, SignInfo, dates};
use crate::text;
use crate::browsers::cleaner::{self, Plan};
use crate::browsers::{Kind, running};
use crate::findings::{Action, Built, Ctx as FCtx, Group, Severity};
use crate::helper::{Answer, ElevError, Elevator, Job, Seal};
use crate::kept::Kept;
use crate::look::Look;
use crate::machine::{Machine, Proc};
use crate::portable::Setup;
use crate::prefs::{Change as PChange, Store};
use crate::recent::Uninstaller;
use crate::remote::list::List;
use crate::scan::{self, Answer as Part};
use crate::{ActionItem, AppWindow, CheckDot, CheckRow, ChipItem, CleanInfo, ConfirmInfo, DetailInfo, DetailPair, FindRow, JournalRow, PERIODS, Prefs, SaveInfo, SiteRow, Theme, ToastItem, ToastKind};
use slint::{ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, TryRecvError, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Save As: the name offered, the path picked (None: cancelled).
pub type SaveDialog = Box<dyn Fn(&str) -> Option<PathBuf>>;

/// What the controller needs from the outside world; the tests hand it fakes.
pub struct Services {
    pub copy: Box<dyn Fn(&str) -> bool>,
    /// A file shown selected in Explorer (a toast's "Show").
    pub reveal: Box<dyn Fn(&Path)>,
    pub save_dialog: SaveDialog,
    /// The saved sheet opened in the default browser.
    pub open_page: Box<dyn Fn(&Path)>,
    pub m: Arc<dyn Machine>,
    pub elevator: Arc<dyn Elevator>,
    pub setup: Setup,
    pub list: List,
    /// Unix seconds now.
    pub now: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// Local time minus UTC at a moment (seconds).
    pub offset: Arc<dyn Fn(i64) -> i64 + Send + Sync>,
    /// The window to put the UAC prompt over.
    pub hwnd: Box<dyn Fn() -> isize>,
    /// Whether the portable data folder can be written (asked on a worker at start).
    pub writable: Arc<dyn Fn(&Path) -> bool + Send + Sync>,
    /// Tests: work runs on the UI thread, at once or held (`hold`) until `release`.
    pub manual: bool,
    pub hold: Cell<bool>,
    /// A web page in the browser (About's link).
    pub open_url: Box<dyn Fn(&str)>,
    /// The install check's offline half, on its worker: this copy's files, their signatures and
    /// hashes (`trust::inspect_from`; true: installed, so the uninstaller too).
    pub inspect: Fetcher<bool, Local>,
    /// The install check's online half, on its worker: the release list at a path on the site,
    /// waited for at most `release.wait`. Only `main` hands in the real one (the exe's
    /// `net::fetch_release_list`, in no test build); the tests hand in fakes.
    pub fetch: Fetcher<str, Fetched>,
    /// What the check holds the list to: the app, its version, the list's key, the code signer.
    pub release: Release,
}

/// A blocking call the check's worker makes.
pub type Fetcher<A, R> = Arc<dyn Fn(&A) -> R + Send + Sync>;

impl Services {
    /// The real services. `fetch` is the release-list fetcher: `main` hands in the exe's
    /// `net::fetch_release_list`, and is the only place that names it.
    pub fn system(setup: Setup, fetch: Fetcher<str, Fetched>) -> Services {
        // The exe's identity as this process started from it, taken now, before an install
        // could replace it, and handed to every check.
        let started = crate::trust::exe_identity();
        Services {
            copy: Box::new(|t| crate::host::copy_text(t).is_ok()),
            reveal: Box::new(|p| {
                let _ = crate::host::reveal(p, true);
            }),
            save_dialog: Box::new(crate::host::save_dialog),
            open_page: Box::new(|p| {
                let _ = crate::host::open_file(p);
            }),
            m: Arc::new(crate::machine::SystemMachine::new()),
            elevator: Arc::new(crate::helper::SystemElevator),
            setup,
            list: List::bundled(),
            now: Arc::new(crate::host::now_unix),
            offset: Arc::new(crate::host::local_offset),
            hwnd: Box::new(crate::host::active_window),
            writable: Arc::new(crate::portable::writable),
            manual: false,
            hold: Cell::new(false),
            // The shell can take a moment: never on the window's thread.
            open_url: Box::new(|u| {
                let u = u.to_string();
                std::thread::spawn(move || {
                    let _ = crate::host::open_url(&u);
                });
            }),
            inspect: Arc::new(move |installed: &bool| crate::trust::inspect_from(started, &crate::trust::own_exe(), *installed)),
            fetch,
            release: Release::this(),
        }
    }
}

/// How often the window looks whether a running check has its answer.
const CHECK_POLL_MS: u64 = 50;

/// `fetch` on a thread of its own, waited for at most `deadline` (FETCH_DEADLINE):
/// past it the answer is `TimedOut`, whatever the site or a proxy is doing, and the thread is
/// left to end by itself (the real fetcher's read loop stops at the same deadline, and WinHTTP's
/// own timeouts bound each step); its late answer goes nowhere.
fn fetch_within(fetch: Fetcher<str, Fetched>, path: String, deadline: Duration) -> Fetched {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(fetch(&path));
    });
    match rx.recv_timeout(deadline) {
        Ok(f) => f,
        Err(RecvTimeoutError::Timeout) => Fetched::TimedOut,
        Err(RecvTimeoutError::Disconnected) => Fetched::Failed("the fetch stopped before it answered".into()),
    }
}

type PrefsChange = PChange<Prefs>;

const PREFS_TELL_MS: u64 = 500;
const SIGNERS: usize = 4;
/// The Added group's note on a first look at a PC.
pub const FIRST_LOOK: &str = "First look on this PC: what is dated only by a key's last change may have been there before; from the next look on, VibeScamCheck tells added from changed.";
/// A burst of requests within this is one findings build.
const BUILD_DEBOUNCE_MS: u64 = 60;
/// The list's chips column (ui/findings.slint `Cols.chips`).
const CHIPS_PX: f32 = 300.0;
/// How long an uninstaller may run before the app stops waiting for it.
const UNINSTALL_WAIT: Duration = Duration::from_secs(30 * 60);

/// How long the window waits at exit for its prefs writer, and then for the last writes.
const PREFS_FINISH: Duration = Duration::from_secs(2);

/// The thread that saves prefs changes, in order: `save_prefs` queues each change on the store
/// (`Store::queue`: no disk) and wakes this thread once per change. It takes every wake already
/// waiting and writes ONCE for the burst (`Store::flush`: every queued change put onto the file
/// as read right before the write, in order, so the last value of each setting wins). Once the
/// prefs store is stopped (`finish_prefs` gave up) it writes nothing more and ends.
fn prefs_writer(store: Store<Prefs>, pending: Arc<AtomicUsize>) -> Sender<()> {
    let (tx, rx) = channel::<()>();
    std::thread::spawn(move || {
        while rx.recv().is_ok() {
            let mut woken = 1;
            while rx.try_recv().is_ok() {
                woken += 1;
            }
            store.flush();
            pending.fetch_sub(woken, Ordering::SeqCst);
            if store.stopped() {
                break;
            }
        }
    });
    tx
}

/// At exit: let the prefs writer take every change waiting, at most `limit`. True when it did;
/// on a give-up the PREFS store is stopped (`Store::stop`: its writer writes nothing more) and
/// false. Only the prefs part of `App::finish_prefs`: the exit flushes of the journal, the seen
/// list and the kept list are not here.
fn wait_for_prefs(store: &Store<Prefs>, pending: &AtomicUsize, limit: Duration) -> bool {
    let start = Instant::now();
    while pending.load(Ordering::SeqCst) > 0 && start.elapsed() < limit {
        std::thread::sleep(Duration::from_millis(2));
    }
    if pending.load(Ordering::SeqCst) > 0 {
        store.stop();
        return false;
    }
    true
}

/// A file the signer checked (its lower-case path), its answer and the identity it is for.
type SignedTarget = (String, SignInfo, Option<FileKey>);

/// A change to make, and what the journal says about it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub key: String,
    pub name: String,
    pub change: Change,
    pub undo_of: Option<String>,
    /// The entry as the list read it, for a switch or a service (`actions::Read`): its journal
    /// record keeps it, and its Undo is bound to it.
    pub read: Option<actions::Read>,
}

/// What a change came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Done {
    pub item: Item,
    /// The journal's last word on it (None: it was never tried).
    pub status: Option<Status>,
}

/// A browser's state before a clean-up.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BrowserState {
    Checking,
    Closed,
    /// Running: the user's own processes of it, and whether another account's run too.
    Running(Vec<Proc>, bool),
    Unknown(String),
}

/// What a worker brings back.
pub enum Msg {
    /// `due`: the kept backups to ask about.
    State { guid: String, user: String, sid: String, elevated: bool, pc_name: String, journal: Journal, kept: Kept, seen: Seen, told: Vec<(String, ToastKind)>, writable: Option<bool>, due: Vec<actions::Due> },
    Part { epoch: u64, part: Part },
    Signed { epoch: u64, results: Vec<SignedTarget> },
    /// The Full scan's tasks, and its verdicts on Windows' own hidden services (`unlisted::settle`).
    FullScan { epoch: u64, result: Result<(Part, Vec<(u8, bool)>), String> },
    /// `warn`: what the user must not miss (a record the helper could not keep or close),
    /// one toast each, said after the batch's own.
    Changed { done: Vec<Done>, errors: Vec<String>, notes: Vec<String>, warn: Vec<String>, declined: bool },
    UninstallReady { key: String, name: String, result: Result<Uninstaller, String> },
    /// `ended`: the answer of the job that ended the browser's processes (it set busy).
    CleanState { seq: u64, state: BrowserState, ended: bool },
    Saved(Result<PathBuf, String>),
    Told(String, ToastKind),
    /// Kept backups deleted (or not): said, and the window's journal read again.
    Deleted(String, ToastKind),
    /// A findings build for request `seq` of scan `epoch`.
    Built { seq: u64, epoch: u64, built: Box<Built> },
}

/// What one findings build reads: a snapshot taken on the window's thread, built on a worker.
struct BuildIn {
    look: Arc<Look>,
    signs: Arc<HashMap<String, (SignInfo, Option<FileKey>)>>,
    kept: std::collections::BTreeMap<String, crate::kept::Print>,
    baseline: Option<Baseline>,
    /// The window runs as administrator: its ordinary look reads every task.
    elevated: bool,
    /// The tasks this account's own view listed before a Full scan (`ScanState::view`).
    view: Option<Arc<std::collections::BTreeSet<String>>>,
    list: List,
    now: i64,
    days: i64,
    offset: Arc<dyn Fn(i64) -> i64 + Send + Sync>,
}

impl BuildIn {
    fn run(&self) -> Built {
        let signs = &self.signs;
        let sign = |p: &Path| signs.get(&p.to_string_lossy().to_lowercase()).map(|x| x.0.clone());
        let ident = |p: &Path| signs.get(&p.to_string_lossy().to_lowercase()).and_then(|x| x.1);
        let offset = self.offset.clone();
        let local = move |t: i64| t + offset(t);
        let ctx = FCtx { list: &self.list, sign: &sign, now: self.now, days: self.days, kept: &self.kept, ident: &ident, baseline: self.baseline.as_ref(), every_task: self.elevated || crate::findings::every_task(&self.look), view: if self.elevated { None } else { self.view.as_deref() }, local: &local };
        crate::findings::build(&self.look, &ctx)
    }
}

/// The findings builds asked for and shown: newest wins, one at a time, the asks
/// made while one runs coalesced into one more.
#[derive(Default, Debug)]
struct Builds {
    /// The latest request.
    want: u64,
    /// The newest build shown.
    shown: u64,
    running: bool,
    /// The debounce timer is set.
    armed: bool,
}

impl Builds {
    /// A build is wanted: true when the timer is to be armed now.
    fn request(&mut self) -> bool {
        self.want += 1;
        if self.running || self.armed {
            return false;
        }
        self.armed = true;
        true
    }

    /// The timer fired: the request this build is for.
    fn start(&mut self) -> u64 {
        self.armed = false;
        self.running = true;
        self.want
    }

    /// The build for `seq` is in: (show it, arm again for what was asked meanwhile).
    fn done(&mut self, seq: u64) -> (bool, bool) {
        self.running = false;
        let show = seq > self.shown;
        if show {
            self.shown = seq;
        }
        let again = self.want > self.shown.max(seq) && !self.armed;
        if again {
            self.armed = true;
        }
        (show, again)
    }
}

/// One row of the list, as the controller knows it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RowRef {
    Head(Group),
    Profile(String),
    Finding(String),
    Note,
}

/// One scan's reads so far.
#[derive(Default)]
struct ScanState {
    epoch: u64,
    /// Shared with the findings builder on its worker (copied on write).
    look: Arc<Look>,
    parts: usize,
    finished: Option<i64>,
    signs: Arc<HashMap<String, (SignInfo, Option<FileKey>)>>,
    /// Signer answers not in `signs` yet: a running build shares it.
    fresh: Vec<(String, (SignInfo, Option<FileKey>))>,
    asked: HashSet<String>,
    sign_total: usize,
    seen_recorded: bool,
    /// The tasks this account's own view listed, kept when a Full scan replaces them: they are
    /// still dated by the view's looks.
    view: Option<Arc<std::collections::BTreeSet<String>>>,
}

impl ScanState {
    /// A signer batch: into the map in place when no build shares it, else kept aside until
    /// the next build starts (never a copy of the whole map per batch).
    fn add_signs(&mut self, results: Vec<SignedTarget>) {
        self.fresh.extend(results.into_iter().map(|(p, i, k)| (p, (i, k))));
        if let Some(map) = Arc::get_mut(&mut self.signs) {
            map.extend(self.fresh.drain(..));
        }
    }

    /// Everything answered so far into the map, for a build's snapshot: a copy only when an
    /// older snapshot is still alive (at most one per build).
    fn settle_signs(&mut self) {
        if !self.fresh.is_empty() {
            Arc::make_mut(&mut self.signs).extend(self.fresh.drain(..));
        }
    }

    /// How many files the signer answered for.
    fn signed_count(&self) -> usize {
        self.signs.len() + self.fresh.len()
    }

    /// Files the signer is still checking.
    fn signs_pending(&self) -> usize {
        self.sign_total.saturating_sub(self.signed_count())
    }
}

/// A queued administrator change.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Queued {
    key: String,
    name: String,
    job: Job,
    change: Change,
    read: Option<actions::Read>,
}

/// The confirm dialog's subject.
#[derive(Clone, Debug)]
enum Confirm {
    Uninstall { key: String, name: String, u: Uninstaller },
    Recycle { key: String, name: String, files: Vec<crate::findings::Bin> },
    DeleteBackups,
    /// The kept backups due at start: Delete, or Keep and be asked again next start.
    Due(Vec<actions::Due>),
}

/// The Clean up dialog.
#[derive(Clone, Debug)]
struct CleanDlg {
    seq: u64,
    profile: String,
    browser: Kind,
    dir: PathBuf,
    folder: String,
    display: String,
    sites: Vec<(String, String, Option<i64>, bool)>,
    stop: bool,
    state: BrowserState,
}

#[derive(Default)]
struct State {
    prefs: Prefs,
    toast_seq: i32,
    toast_paths: HashMap<i32, PathBuf>,
    toast_time: HashMap<i32, (u64, u64)>,
    scan: ScanState,
    built: Built,
    rows: Vec<RowRef>,
    sel: Option<String>,
    queue: Vec<Queued>,
    busy: bool,
    busy_words: String,
    busy_keys: HashSet<String>,
    loaded: bool,
    guid: String,
    user: String,
    /// The signed-in account's SID: its own places in the seen list are kept under it.
    sid: String,
    /// The window runs as administrator (its look reads every task).
    elevated: bool,
    pc_name: String,
    journal: Journal,
    kept: Kept,
    baseline: Baseline,
    journal_sel: Option<String>,
    read_only: bool,
    full: bool,
    hidden_tasks: Option<usize>,
    confirm: Option<Confirm>,
    clean: Option<CleanDlg>,
    clean_seq: u64,
    builds: Builds,
    /// How many signer answers the build shown was made with, and the build running now.
    built_signs: usize,
    building_signs: usize,
    /// Due kept backups not asked about yet (a dialog was open when they came in).
    due: Vec<actions::Due>,
    /// About's install check: its number (an answer for another one does nothing), and while it
    /// runs, where its answer comes from.
    check_seq: u64,
    check_rx: Option<Receiver<(u64, Rows)>>,
}

impl State {
    /// The scan finished, every signature is checked and the findings built from all of it are
    /// in: only then may the sheet be saved or the report copied, never from a build made while
    /// places were reading or while the signer still had files to answer for (until it has, an
    /// added program reads as information only and is left out of what the sheet says was found).
    fn report_ready(&self) -> bool {
        self.scan.finished.is_some() && self.built.complete && self.scan.signs_pending() == 0 && self.built_signs == self.scan.signed_count()
    }
}

thread_local! {
    static APP: RefCell<std::rc::Weak<App>> = const { RefCell::new(std::rc::Weak::new()) };
}

pub struct App {
    ui: Weak<AppWindow>,
    svc: Services,
    store: Store<Prefs>,
    journal_store: Store<Journal>,
    seen_store: Store<Seen>,
    kept_store: Store<Kept>,
    session: String,
    st: RefCell<State>,
    prefs_tx: Sender<()>,
    /// Changes queued on the prefs store whose wake the prefs thread has not handled yet
    /// (written, or found unwritable, by its flush).
    prefs_pending: Arc<AtomicUsize>,
    toasts: Rc<VecModel<ToastItem>>,
    rows: Rc<VecModel<FindRow>>,
    pairs: Rc<VecModel<DetailPair>>,
    acts: Rc<VecModel<ActionItem>>,
    jrows: Rc<VecModel<JournalRow>>,
    sites: Rc<VecModel<SiteRow>>,
    me: RefCell<std::rc::Weak<App>>,
    inbox: Arc<Mutex<Vec<Msg>>>,
    held: RefCell<Vec<Box<dyn FnOnce() -> Msg>>>,
    scroll_seq: Cell<i32>,
    sign_cache: Arc<Mutex<HashMap<FileKey, SignInfo>>>,
    check_rows: Rc<VecModel<CheckRow>>,
    check_timer: Timer,
}

fn s(t: impl AsRef<str>) -> SharedString {
    t.as_ref().into()
}

fn lock<X>(m: &Mutex<X>) -> std::sync::MutexGuard<'_, X> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A change's refusal while the journal's lock stayed taken or stuck for the whole wait: its
/// record could not go to disk first, so it was not made.
pub const JOURNAL_BUSY: &str = "the journal was busy; try again";

/// A change's refusal while a file that is not VibeScamCheck's (a read-only hard link someone put
/// there) sits at the journal's lock name: never touched, and nothing is changed until it goes.
pub const JOURNAL_NOT_OURS: &str = "journal.json.lock is not VibeScamCheck's; remove it";

/// What the window says, once, when a read-only file someone put at kept.json's lock name keeps
/// Keep from being saved (the change waits in memory until it is gone; VibeRename's sentence).
pub const KEPT_NOT_OURS: &str = "kept.json.lock is not VibeScamCheck's; remove it, or what you keep on this PC is not saved";

/// The words of a change not made because its record could not go to disk first.
fn blocked_words(b: crate::store_lock::Blocked) -> &'static str {
    match b {
        crate::store_lock::Blocked::Busy => JOURNAL_BUSY,
        crate::store_lock::Blocked::NotOurs => JOURNAL_NOT_OURS,
    }
}

/// The start of what a window run as administrator says when the way to a browser profile folder
/// goes through a link (`hold_profile`'s `link`).
const PROFILE_LINK: &str = "the browser profile folder is reached through a link, which a window run as administrator does not follow";
/// What it says when the folder is gone or could not be opened (`hold_profile`'s other word).
const PROFILE_GONE: &str = "the browser profile folder is gone or could not be opened";

/// Why a window run as administrator would not take a browser profile folder (`hold_profile`'s
/// word), for a clean-up or (`undo`) its Undo: a link names the window that does follow it. A
/// folder that changed after the backup is `PROFILE_MOVED`'s.
fn profile_refused(why: &str, undo: bool) -> String {
    match (why == "link", undo) {
        (true, false) => format!("{PROFILE_LINK}: clean up from a window that is not run as administrator"),
        (true, true) => format!("{PROFILE_LINK}: undo it from a window that is not run as administrator"),
        (false, false) => format!("{PROFILE_GONE}: nothing was changed"),
        (false, true) => PROFILE_GONE.to_string(),
    }
}

/// The data folder by the final path of the folder above it (`portable::final_path`: every link
/// above resolved), its own name kept: as given when that cannot be read.
fn real_data_folder(local: &Path) -> PathBuf {
    match (local.parent(), local.file_name()) {
        (Some(up), Some(name)) if !up.as_os_str().is_empty() => crate::portable::final_path(up).join(name),
        _ => local.to_path_buf(),
    }
}

/// A browser profile folder as a window run as administrator takes it (`hold_profile`): under the
/// account's AppData folders (Local, Roaming) taken at their final path, as the data folder is
/// (`real_data_folder`), so a profile in an AppData or a user folder moved with a junction or a
/// symbolic link is cleaned where it really is, as 0.2.5 cleaned it; a link below them (at the
/// profile folder or any folder between) is still refused.
fn real_profile_folder(m: &dyn Machine, dir: &Path) -> PathBuf {
    let f = m.folders();
    for top in [f.local_appdata, f.appdata].into_iter().flatten() {
        if let Ok(rest) = dir.strip_prefix(&top)
            && !rest.as_os_str().is_empty()
        {
            return crate::portable::final_path(&top).join(rest);
        }
    }
    dir.to_path_buf()
}

/// A fresh id: the time and 8 random hex digits (journal records, the session).
fn fresh_id(now: i64) -> String {
    let r = crate::helper::sys::random16().map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or_else(|| std::process::id() ^ (now as u32));
    format!("{now:x}-{r:08x}")
}

/// A fresh 128-bit id for the helper's record of an admin change (`records`): random from the
/// system, else time, process and a counter (unique is all it needs: the helper writes it
/// create-new, and a clash only means no undo as administrator).
fn fresh_seal() -> crate::records::Id {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    crate::helper::sys::random16().unwrap_or_else(|| {
        let mut b = [0u8; 16];
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
        b[..8].copy_from_slice(&t.to_le_bytes());
        b[8..12].copy_from_slice(&std::process::id().to_le_bytes());
        b[12..].copy_from_slice(&N.fetch_add(1, std::sync::atomic::Ordering::SeqCst).to_le_bytes());
        b
    })
}

/// Backup folders that are really gone after a prune or a delete (looked for on this run's
/// `local`, `cleaner::backup_gone`) stop being named by their records (so the journal's
/// cap may drop those records again). One that is still there keeps its record.
fn forget_gone(journal: &Store<Journal>, local: &Path, dirs: Vec<PathBuf>) {
    let gone: Vec<PathBuf> = dirs.into_iter().filter(|d| crate::browsers::cleaner::backup_gone(local, d)).collect();
    if !gone.is_empty() {
        journal.change(Arc::new(move |j: &mut Journal| j.forget_backups(&gone)));
    }
}

/// When a kept clean-up backup goes, in the window's words (the words are in
/// `sheet_text`): on a stick, Ted's rule (`Journal::old_backups`, or with its PC); installed, one
/// PC and one clock, so when deleted or 30 days old (Ted, 2026-10-29).
pub fn backup_goes(portable: bool) -> &'static str {
    crate::sheet_text::t(if portable { "backup_goes" } else { "backup_goes_here" })
}

/// What Windows records of any program it runs, and what VibeScamCheck writes to this PC (it was
/// About's portable sentence): said in the portable tip.
pub const PORTABLE_TRACE: &str = "Nothing goes to this PC's profile or registry but the changes you make, and Windows still records that a program ran (Prefetch, recent-programs lists).";

/// What stays on the stick in portable mode, said plainly (PCs past the 100 go at a
/// later start, not at once).
pub fn portable_words(dir: &str) -> String {
    format!("Portable: kept on this stick in {dir}: the settings, and for each PC it was used on its journal of changes and what was seen and kept (program names and paths, site names, account names, the PC's name). It keeps the {} PCs it was used on most recently; older ones go at a later start, once all of these files read whole. A clean-up's copy of the browser's files (the account and sites visited) is deleted once the clean-up is done; only if a clean-up fails part-way, or that delete fails, is it kept, as the way back. {} {PORTABLE_TRACE}", crate::kept::MAX_PCS, backup_goes(true))
}

/// The Clean up dialog's note on the backup.
pub fn clean_note(portable: bool) -> String {
    format!("First a copy of this profile's notification settings files is made (they also hold the signed-in account and sites visited). It is deleted once the clean-up is done; only if the clean-up fails part-way, or that delete fails, is it kept, as the way back. {}", backup_goes(portable))
}

/// A kept backup as the window names it: whose it is, its browser and the day it was made (by
/// that PC's clock), e.g. "Another PC · Chrome · made 01.10.2026". Another PC is
/// never named: the customer in front of this PC must not see earlier customers' PC names
/// (Ted 2026-11-15).
fn backup_label(d: &actions::Due, guid: &str, local: &dyn Fn(i64) -> i64) -> String {
    let pc = if d.pc == guid { "This PC" } else { "Another PC" };
    format!("{pc} · {} · made {}", d.browser.name(), dates::day_text(local(d.time)))
}

/// The start-up dialog's line for a due backup: its label and its age by this PC's clock, and
/// why it is due when its PC was dropped.
fn due_line(d: &actions::Due, guid: &str, now: i64, local: &dyn Fn(i64) -> i64, place: &str) -> String {
    let age = if d.time > now { "its date is ahead of this PC's clock".to_string() } else { format!("{} old", text::count(((now - d.time) / 86_400) as usize, "day", "days")) };
    let why = if d.dropped { format!(" · its PC was removed from {place}") } else { String::new() };
    format!("{} · {age}{why}", backup_label(d, guid, local))
}

/// Delete these kept backups one by one (`cleaner::remove_backup`); the records of those gone
/// stop naming them (`forget_gone`). What a delete did, said once and plainly:
/// Ok only when every one is gone, else an error naming each one left, why, and where it is;
/// `then` says what happens to those.
fn delete_kept(local: &Path, journal: &Store<Journal>, list: &[actions::Due], guid: &str, local_time: &dyn Fn(i64) -> i64, portable: bool, then: &str) -> (String, ToastKind) {
    let left: Vec<String> = list.iter().filter_map(|d| cleaner::remove_backup(local, &d.backup).err().map(|why| format!("{}: {why}", backup_label(d, guid, local_time)))).collect();
    forget_gone(journal, local, list.iter().map(|d| d.backup.clone()).collect());
    let asked = list.len();
    if left.is_empty() {
        return (format!("{} deleted.", text::count(asked, "kept backup", "kept backups")), ToastKind::Ok);
    }
    let head = if left.len() == asked {
        if asked == 1 { "The kept backup could not be deleted".to_string() } else { format!("None of the {asked} kept backups could be deleted") }
    } else {
        format!("{} deleted, but {} could not be", text::count(asked - left.len(), "kept backup", "kept backups"), left.len())
    };
    let at = text::clean(&local.join("backups").to_string_lossy());
    let (it, place) = (if left.len() == 1 { "It is" } else { "They are" }, if portable { "this stick" } else { "this PC" });
    (format!("{head}: {}. {it} still on {place}, in {at}. {then}", left.join("; ")), ToastKind::Error)
}

/// The last six hex digits of a record id (a backup folder's and a temp file's owner).
fn id6(id: &str) -> String {
    let h: String = id.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    h[h.len().saturating_sub(6)..].to_ascii_lowercase()
}

/// What a worker that makes changes needs.
#[derive(Clone)]
struct Ctx {
    m: Arc<dyn Machine>,
    elevator: Arc<dyn Elevator>,
    journal: Store<Journal>,
    guid: String,
    session: String,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
    offset: Arc<dyn Fn(i64) -> i64 + Send + Sync>,
    local_data: PathBuf,
    /// Portable: which words say when a kept backup goes (`backup_goes`).
    portable: bool,
    /// The window runs as administrator: a clean-up's backup is made by handle (`backup_held`).
    elevated: bool,
}

impl Ctx {
    fn record(&self, it: &Item, status: Status) -> Record {
        let now = (self.now)();
        Record { id: fresh_id(now), time: now, pc: self.guid.clone(), session: self.session.clone(), key: it.key.clone(), name: it.name.clone(), change: it.change.clone(), status, undo_of: it.undo_of.clone(), settled: None, seal: None, read: it.read.clone(), owner: Owner::me() }
    }

    /// The record written (its outcome: no owner kept once it is no longer pending); a write that
    /// cannot happen now waits in memory (`Store::change`).
    fn write(&self, r: &Record) {
        let mut r = r.clone();
        if r.status != Status::Pending {
            r.owner = None;
        }
        self.journal.change(Arc::new(move |j: &mut Journal| j.upsert(r.clone())));
    }

    /// Pending records that must be in the journal before their changes are made, in one
    /// write. Err: the journal's lock stayed taken (or stuck) for the whole wait, or a file not
    /// VibeScamCheck's sits at its name: nothing was written, and the changes must not be made. A
    /// journal that cannot be written for another reason (a read-only stick) keeps them in memory,
    /// as always.
    fn write_first(&self, recs: &[Record]) -> Result<(), crate::store_lock::Blocked> {
        let rs = recs.to_vec();
        self.journal
            .change_unless_busy(Arc::new(move |j: &mut Journal| {
                for r in &rs {
                    j.upsert(r.clone());
                }
            }))
            .map(|_| ())
    }

    fn status_of(o: &Outcome) -> Status {
        match o {
            Outcome::Done => Status::Done,
            Outcome::Refused(w) | Outcome::Failed(w) => Status::Failed(crate::text::app_words(w)),
        }
    }

    /// Fill in what a service change found (whether it ran) and say a stop that did not happen.
    fn found(rec: &mut Record, f: Option<actions::ServiceFound>, notes: &mut Vec<String>) {
        if let (Change::ServiceDisable { ran, .. }, Some(f)) = (&mut rec.change, f) {
            *ran = Some(f.ran);
            if f.ran && !f.stopped {
                notes.push(format!("{}: it did not stop within 20 s, but it will not start again (Disabled).", rec.name));
            }
        }
    }

    /// The change itself: a Journal Undo as the app's own Undo (`actions::undo`: `switch::undo`,
    /// an Undo's words), any other through `actions::apply`.
    fn act(m: &dyn Machine, it: &Item) -> (Outcome, Option<actions::ServiceFound>) {
        if it.undo_of.is_some() { actions::undo(m, &it.change) } else { actions::apply(m, &it.change) }
    }

    /// An item whose off is bound when it is made (`switch::UNBOUND`: a startup file the scan
    /// could not tell apart) is bound now, to the entry as the change reads it
    /// (`switch::bind_now`); its record keeps why it switches off only (so no Undo). Any other item
    /// as it is. Err: refused before anything was written or journaled (nothing it is bound to).
    fn bound(m: &dyn Machine, it: Item) -> Result<Item, Box<Done>> {
        let Change::Switch(r) = &it.change else { return Ok(it) };
        if r.def != crate::autostart::switch::UNBOUND {
            return Ok(it);
        }
        match crate::autostart::switch::bind_now(m, r) {
            Ok((req, f)) => {
                let off_only = it.read.as_ref().and_then(|x| x.off_only.clone()).or(f.off_only.clone());
                let read = actions::Read { off_only, ..actions::Read::of(&f) };
                Ok(Item { change: Change::Switch(req), read: Some(read), ..it })
            }
            Err(o) => Err(Box::new(Done { status: Some(Ctx::status_of(&o)), item: it })),
        }
    }

    /// A batch of registry and service changes: the direct ones one by one, then each admin job
    /// in its own helper (one prompt each). A declined prompt stops the rest. The late binds of
    /// the whole batch (`Ctx::bound`) wait one step in all (a `sys::Step` entered for each): N
    /// startup files not read in time cost at most 25 s per kind of read before the first
    /// prompt, never N limits; those not bound in it are refused (`switch::LATE_BIND`), nothing
    /// written or journaled. What the helper did not answer is settled in one step. `busy`: the
    /// journal's answer to earlier work of the same batch (`undo_batch`'s clean-ups): once busy,
    /// nothing here waits for it again.
    fn run(&self, direct: Vec<Item>, admin: Vec<(Job, Vec<Item>)>, epoch: u64, hwnd: isize, busy: Option<crate::store_lock::Blocked>) -> Msg {
        let mut done = Vec::new();
        let mut errors = Vec::new();
        let mut notes = Vec::new();
        // Records the helper could not keep or close: one note each.
        let (mut unkept, mut unclosed) = (Vec::new(), Vec::new());
        let mut declined = false;
        // The journal's record could not go first once (its lock busy or stuck, or a file not
        // VibeScamCheck's at its name): the rest of the batch is not tried either (no second wait,
        // no prompt for a request that would not be sent).
        let busy: std::cell::Cell<Option<crate::store_lock::Blocked>> = std::cell::Cell::new(busy);
        let late = crate::autostart::sys::Step::new(crate::autostart::sys::STEP_WAIT);
        let bound = |it: Item| late.run(|| Ctx::bound(&*self.m, it));
        for it in direct {
            let it = match bound(it) {
                Ok(it) => it,
                Err(d) => {
                    done.push(*d);
                    continue;
                }
            };
            let mut rec = self.record(&it, Status::Pending);
            // Its record on disk first, or the change is not made (nothing written or journaled).
            if let Some(b) = busy.get().or_else(|| self.write_first(std::slice::from_ref(&rec)).err()) {
                busy.set(Some(b));
                done.push(Done { item: it, status: Some(Status::Failed(blocked_words(b).into())) });
                continue;
            }
            let (out, found) = Ctx::act(&*self.m, &it);
            // A task of the user's own that Windows will not let this account switch: said so, and
            // queued for the helper (`App::changed`), as 0.2.5 queued every task. Its Undo is
            // said in the same words: one the helper made goes to it at once (`App::undo`), and
            // the helper keeps no record of one made here to undo it by.
            let out = if !self.elevated && actions::task_denied(&it.change, &out) { Outcome::Failed(actions::TASK_NEEDS_ADMIN.into()) } else { out };
            Ctx::found(&mut rec, found, &mut notes);
            rec.status = Ctx::status_of(&out);
            self.write(&rec);
            done.push(Done { item: it, status: Some(rec.status) });
        }
        for (job, all) in admin {
            if declined || busy.get().is_some() {
                done.extend(all.into_iter().map(|item| Done { item, status: None }));
                continue;
            }
            // Each item's seal (`records`): a change gets a fresh id the helper records it under
            // once done; an undo names the helper's record of the change it undoes. The journal
            // only names it: the helper checks its own record. No record named, one the helper
            // could not keep, one past its 30 days (`records::expired`, on the
            // journal's time) or stamped more than a day ahead of the clock (`records::ahead`): no
            // undo as administrator, said so, and no prompt for it. The journal's time is never
            // later than the record's, so for age the app is never more lenient than the helper;
            // a record stamped just ahead of the clock can still be refused by the helper
            // (`records::AHEAD`) after the prompt.
            let journal = self.journal.current();
            let now = (self.now)();
            let mut items = Vec::new();
            let mut seals = Vec::new();
            for it in all {
                let it = match bound(it) {
                    Ok(it) => it,
                    Err(d) => {
                        done.push(*d);
                        continue;
                    }
                };
                let seal = match &it.undo_of {
                    None => Ok(Seal::Record(fresh_seal())),
                    Some(of) => {
                        let forward = journal.get(of);
                        match forward.and_then(|r| r.seal.as_deref()) {
                            Some(crate::records::UNKEPT) => Err(crate::records::NOT_KEPT),
                            s => match s.and_then(crate::records::parse_hex) {
                                None => Err(crate::records::NO_SEAL),
                                Some(_) if forward.is_some_and(|r| crate::records::expired(r.time, now)) => Err(crate::records::EXPIRED_IN_APP),
                                Some(_) if forward.is_some_and(|r| crate::records::ahead(r.time, now)) => Err(crate::records::AHEAD_IN_APP),
                                Some(id) => Ok(Seal::Undo(id)),
                            },
                        }
                    }
                };
                match seal {
                    Ok(s) => {
                        items.push(it);
                        seals.push(s);
                    }
                    Err(why) => done.push(Done { item: it, status: Some(Status::Failed(why.into())) }),
                }
            }
            if items.is_empty() {
                continue;
            }
            let mut recs: Vec<Record> = items.iter().map(|it| self.record(it, Status::Pending)).collect();
            for (r, s) in recs.iter_mut().zip(&seals) {
                if let Seal::Record(id) = s {
                    r.seal = Some(crate::records::hex(id));
                }
            }
            let changes: Vec<crate::helper::Sealed> = items.iter().map(|it| it.change.clone()).zip(seals.iter().copied()).collect();
            let wrote = AtomicBool::new(false);
            // The pending records go out right before the request (none for a declined prompt);
            // when they cannot go first the request is not sent (false): nothing is done, the
            // changes stay queued.
            let connected = || {
                if let Err(b) = self.write_first(&recs) {
                    busy.set(Some(b));
                    return false;
                }
                wrote.store(true, Ordering::SeqCst);
                true
            };
            let ans = self.elevator.run(job, epoch, &changes, hwnd, &connected);
            let outs: Vec<Option<crate::helper::ItemResult>> = match ans {
                Ok(Answer::Items(o)) if o.len() == items.len() => o,
                Ok(_) => vec![None; items.len()],
                Err(e) => {
                    if e == ElevError::Declined {
                        declined = true;
                    }
                    // Not sent because a file not VibeScamCheck's sits at the journal's lock name:
                    // said in those words, not as a busy journal.
                    if busy.get() == Some(crate::store_lock::Blocked::NotOurs) {
                        errors.push(format!("Not done: {JOURNAL_NOT_OURS}."));
                    } else {
                        errors.push(e.words());
                    }
                    vec![None; items.len()]
                }
            };
            let wrote = wrote.load(Ordering::SeqCst);
            // What the helper did not answer is read and settled, in one step.
            crate::autostart::sys::step(|| {
                for ((it, rec), out) in items.into_iter().zip(recs.iter_mut()).zip(outs) {
                    if !wrote {
                        done.push(Done { item: it, status: None });
                        continue;
                    }
                    match out {
                        Some((o, f, note)) => {
                            Ctx::found(rec, f, &mut notes);
                            rec.status = Ctx::status_of(&o);
                            match (&o, note) {
                                // Done, but the helper could not keep its record: said now,
                                // and its Undo says so later with no prompt.
                                (Outcome::Done, Some(why)) if rec.seal.is_some() => {
                                    rec.seal = Some(crate::records::UNKEPT.into());
                                    unkept.push((rec.name.clone(), crate::text::app_words(&why)));
                                }
                                // Undone, but its record could not be closed.
                                (Outcome::Done, Some(why)) if rec.undo_of.is_some() => unclosed.push((rec.name.clone(), crate::text::app_words(&why))),
                                _ => {}
                            }
                        }
                        None => {
                            if let Some((status, note)) = actions::settle(&*self.m, rec, &self.local_data) {
                                rec.status = status;
                                rec.settled = Some(note.replace("at start", "after the helper ended"));
                            }
                        }
                    }
                    self.write(rec);
                    done.push(Done { item: it, status: Some(rec.status.clone()) });
                }
            });
        }
        let warn = [crate::records::unkept_note(&unkept), crate::records::unclosed_note(&unclosed)].into_iter().flatten().collect();
        Msg::Changed { done, errors, notes, warn, declined }
    }

    /// The program's own uninstaller, run until it ends; journaled as done when it ran.
    fn uninstall(&self, key: String, name: String, u: Uninstaller, hwnd: isize) -> Msg {
        let it = Item { key, name: name.clone(), change: Change::Uninstall { name, command: u.shown.clone() }, undo_of: None, read: None };
        let mut rec = self.record(&it, Status::Pending);
        // Its record on disk first, or the uninstaller is not run.
        if let Err(b) = self.write_first(std::slice::from_ref(&rec)) {
            return Msg::Changed { done: vec![Done { item: it, status: Some(Status::Failed(blocked_words(b).into())) }], errors: Vec::new(), notes: Vec::new(), warn: Vec::new(), declined: false };
        }
        let r = self.m.run_and_wait(&u.program, &u.args, hwnd, UNINSTALL_WAIT);
        rec.status = match &r {
            Ok(()) => Status::Done,
            Err(e) => Status::Failed(e.clone()),
        };
        self.write(&rec);
        Msg::Changed { done: vec![Done { item: it, status: Some(rec.status) }], errors: Vec::new(), notes: Vec::new(), warn: Vec::new(), declined: false }
    }

    /// End each file's processes (this user's, by PID and start time) and move it to the Recycle
    /// Bin; each file is read again first (gone or changed: refused). One journal record each.
    fn recycle(&self, key: String, name: String, files: Vec<crate::findings::Bin>, hwnd: isize) -> Msg {
        let mut done = Vec::new();
        // The journal's record could not go first once (busy, or a lock not ours): the rest are
        // refused in the same words without a wait each, as in `run`.
        let mut busy: Option<crate::store_lock::Blocked> = None;
        for crate::findings::Bin { path, procs, key: was, size, created } in files {
            let shown = path.file_name().map(|n| text::clean(&n.to_string_lossy())).unwrap_or_else(|| name.clone());
            let it = Item { key: key.clone(), name: shown, change: Change::Recycle { path: path.clone(), ended: procs.iter().map(|p| p.0).collect() }, undo_of: None, read: None };
            match self.m.stat(&path) {
                Ok(Some(st)) if !st.dir => {
                    // The very file the scan saw: by its identity once the signer
                    // read it, else by the listing's size and creation.
                    let same = match was {
                        Some(k) => self.m.file(&path).key == Some(k),
                        None => size.is_none_or(|s| s == st.size) && (created.is_none() || st.created.and_then(dates::unix_from_filetime) == created),
                    };
                    if !same {
                        done.push(Done { item: it, status: Some(Status::Failed(crate::autostart::switch::CHANGED.into())) });
                        continue;
                    }
                }
                Ok(_) => {
                    done.push(Done { item: it, status: Some(Status::Failed(crate::autostart::switch::GONE.into())) });
                    continue;
                }
                Err(e) => {
                    done.push(Done { item: it, status: Some(Status::Failed(format!("could not be read ({e})"))) });
                    continue;
                }
            }
            let mut rec = self.record(&it, Status::Pending);
            // Its record on disk first, or nothing is ended or moved.
            if let Some(b) = busy.or_else(|| self.write_first(std::slice::from_ref(&rec)).err()) {
                busy = Some(b);
                done.push(Done { item: it, status: Some(Status::Failed(blocked_words(b).into())) });
                continue;
            }
            let ended = procs.iter().try_for_each(|(pid, start)| self.m.end_process(*pid, *start));
            rec.status = match ended {
                Err(e) => Status::Failed(format!("its program could not be ended ({e}): nothing was moved")),
                Ok(()) => match self.m.recycle(&path, hwnd) {
                    Ok(()) => match self.m.stat(&path) {
                        Ok(None) => Status::Done,
                        Ok(Some(_)) => Status::Failed("it is still there".into()),
                        Err(e) => Status::Failed(format!("it could not be read back ({e})")),
                    },
                    Err(e) => Status::Failed(e),
                },
            };
            self.write(&rec);
            done.push(Done { item: it, status: Some(rec.status) });
        }
        Msg::Changed { done, errors: Vec::new(), notes: Vec::new(), warn: Vec::new(), declined: false }
    }

    /// Whether the browser runs now.
    fn browser_state(m: &dyn Machine, browser: Kind, dir: &Path) -> BrowserState {
        match browser {
            Kind::Firefox => match running::firefox(dir) {
                Ok(true) => BrowserState::Running(Vec::new(), false),
                Ok(false) => BrowserState::Closed,
                Err(e) => BrowserState::Unknown(e),
            },
            _ => match m.processes() {
                Ok(p) => {
                    let exe = crate::browsers::exe_path(m, browser);
                    let (own, others) = running::chromium(browser, &p, exe.as_deref());
                    if own.is_empty() && !others { BrowserState::Closed } else { BrowserState::Running(own, others) }
                }
                Err(e) => BrowserState::Unknown(e),
            },
        }
    }

    /// The clean-up: the browser closed (checked again), the backup, the change, read back.
    fn clean(&self, d: CleanDlg) -> Msg {
        // A window run as administrator does the whole job on the folder it holds (below), never
        // again by the scan's path: a link above the AppData folder on that path is not held, and
        // another program of the account could swap it. The record keeps the scan's path.
        let work = if self.elevated { real_profile_folder(&*self.m, &d.dir) } else { d.dir.clone() };
        let plan = Plan { browser: d.browser, dir: work.clone(), folder: d.folder.clone(), sites: d.sites.iter().filter(|s| s.3).map(|s| s.0.clone()).collect(), stop_asking: d.stop };
        let mut item = Item { key: format!("notif|{}", d.profile), name: d.display.clone(), change: Change::Clean(cleaner::Done { browser: d.browser, dir: d.dir.clone(), folder: d.folder.clone(), sites: Vec::new(), default: None, user_js: None, skipped: Vec::new(), backup: None, hashes: Vec::new(), since: Vec::new(), pc_name: None }), undo_of: None, read: None };
        let fail = |item: Item, why: String| Msg::Changed { done: vec![Done { item, status: Some(Status::Failed(why)) }], errors: Vec::new(), notes: Vec::new(), warn: Vec::new(), declined: false };
        match Ctx::browser_state(&*self.m, d.browser, &work) {
            BrowserState::Closed => {}
            BrowserState::Running(..) => return fail(item, format!("{} is running: close it first", d.browser.name())),
            BrowserState::Unknown(e) => return fail(item, format!("whether {} runs could not be told ({e})", d.browser.name())),
            BrowserState::Checking => return fail(item, "not checked".into()),
        }
        // A window run as administrator takes the profile folder as the command line's apply
        // does: walked with no link on the way below the account's AppData folders
        // (`real_profile_folder`) and held, then proved the same folder after the
        // backup and before the change. Another program of the account could otherwise swap it
        // for a link to a folder only an administrator may read or write.
        let held = if self.elevated {
            match crate::cli::hold_profile(&work) {
                Ok(h) => Some(h),
                Err(why) => return fail(item, profile_refused(why, false)),
            }
        } else {
            None
        };
        let moved = || held.as_ref().is_some_and(|h| !crate::cli::still(h));
        let mut rec = self.record(&item, Status::Pending);
        let now = (self.now)();
        let name = cleaner::backup_name(now + (self.offset)(now), &id6(&rec.id));
        let dest = cleaner::backup_dir(&self.local_data, &self.guid, d.browser, &d.folder, &name);
        // A failed backup removes only the folder it made itself. A window run as administrator
        // makes and writes it by handle, as the command line's apply does: the data folder is the
        // account's own, and another program of the account could turn a path in it elsewhere.
        // The walk starts at the data folder's real place: the folder above it is taken at its
        // final path (by handle), so AppData moved with a symbolic link or a junction still works,
        // while a link at the data folder itself or below it is still refused.
        let made = if self.elevated {
            let real = real_data_folder(&self.local_data);
            cleaner::backup_held(&plan, &real, &cleaner::backup_dir(&real, &self.guid, d.browser, &d.folder, &name))
        } else {
            cleaner::backup(&plan, &dest)
        };
        let hashes = match made {
            Ok(h) => h,
            Err(e) => return fail(item, format!("the backup failed ({e}): nothing was changed")),
        };
        if moved() {
            cleaner::remove_backups(&self.local_data, std::slice::from_ref(&dest));
            return fail(item, format!("{}: nothing was changed", crate::cli::PROFILE_MOVED));
        }
        // The PC's name goes with the backup, so the start-up dialog can say where a kept one came
        // from.
        let pc_name = Some(text::clean_max(&self.m.computer_name(), 60)).filter(|n| !n.trim().is_empty());
        if let Change::Clean(dn) = &mut rec.change {
            dn.backup = Some(dest.clone());
            dn.hashes = hashes.clone();
            dn.pc_name = pc_name.clone();
        }
        // Its record on disk first, or nothing is changed and the backup just made goes. A
        // backup that cannot be deleted then has no record to name it: said as a warning (the
        // only place its path is shown), with where it is.
        if let Err(b) = self.write_first(std::slice::from_ref(&rec)) {
            let warn = if cleaner::remove_backups(&self.local_data, std::slice::from_ref(&dest)) == 1 { Vec::new() } else { vec![format!("{}: its backup could not be deleted, and the Journal has no record of it: it is in {}. Delete that folder by hand.", item.name, text::clean(&dest.to_string_lossy()))] };
            return Msg::Changed { done: vec![Done { item, status: Some(Status::Failed(blocked_words(b).into())) }], errors: Vec::new(), notes: Vec::new(), warn, declined: false };
        }
        // The backup (the customer's whole Preferences or Firefox files: the
        // account, the sites visited) lives only while its clean-up runs. Once the job is closed
        // it goes, this one's only: done (its Undo is the recorded inverse edit, never the
        // backup), or failed with the files as they were. Kept only when a failure may have
        // changed them, and said so.
        // A delete that fails (a file held open) is said: the copy stays until it is deleted in
        // the Journal or by Delete when a start asks about it.
        let drop_backup = |rec: &mut Record, notes: &mut Vec<String>| {
            if let Change::Clean(dn) = &mut rec.change {
                if cleaner::remove_backups(&self.local_data, std::slice::from_ref(&dest)) == 1 {
                    dn.backup = None;
                } else {
                    notes.push(format!("{}: its backup could not be deleted, so it is kept. {}", rec.name, backup_goes(self.portable)));
                }
            }
        };
        if moved() {
            rec.status = Status::Failed(format!("{}: nothing was changed", crate::cli::PROFILE_MOVED));
            self.write(&rec);
            let mut notes = Vec::new();
            drop_backup(&mut rec, &mut notes);
            self.write(&rec);
            return Msg::Changed { done: vec![Done { item, status: Some(rec.status) }], errors: Vec::new(), notes, warn: Vec::new(), declined: false };
        }
        let r = cleaner::apply(&plan, now, &id6(&rec.id));
        match r {
            Ok((mut dn, left)) => {
                dn.dir = d.dir.clone();
                dn.backup = Some(dest.clone());
                dn.hashes = hashes;
                dn.pc_name = pc_name;
                let skipped = dn.skipped.clone();
                rec.change = Change::Clean(dn);
                rec.status = Status::Done;
                self.write(&rec);
                let mut notes = if skipped.is_empty() { Vec::new() } else { vec![format!("{} changed since the scan and was left as it is: {}", crate::text::count(skipped.len(), "site", "sites"), skipped.join(", "))] };
                notes.extend(left);
                drop_backup(&mut rec, &mut notes);
                self.write(&rec);
                item.change = rec.change.clone();
                Msg::Changed { done: vec![Done { item, status: Some(Status::Done) }], errors: Vec::new(), notes, warn: Vec::new(), declined: false }
            }
            Err(e) => {
                let kept = !cleaner::unchanged(&plan, &hashes);
                rec.status = Status::Failed(if kept { format!("{e}. It may have changed the files, so its backup is kept, as the way back: the files as they were before (Journal › Open backup folder). {}", backup_goes(self.portable)) } else { e });
                self.write(&rec);
                let mut notes = Vec::new();
                if !kept {
                    drop_backup(&mut rec, &mut notes);
                    self.write(&rec);
                }
                Msg::Changed { done: vec![Done { item, status: Some(rec.status) }], errors: Vec::new(), notes, warn: Vec::new(), declined: false }
            }
        }
    }

    /// Undo a clean-up: the browser closed, then the inverse edit. `busy`: the batch's journal
    /// answer so far (`undo_batch`): once its record could not go first, the next clean-ups are
    /// refused in the same words without a wait each, as in `run`.
    fn clean_undo(&self, of: Record, busy: &std::cell::Cell<Option<crate::store_lock::Blocked>>) -> Msg {
        let Change::Clean(dn) = &of.change else { return Msg::Told("not a clean-up".into(), ToastKind::Error) };
        let mut item = Item { key: of.key.clone(), name: of.name.clone(), change: Change::CleanUndo { left: Vec::new(), restored: 0 }, undo_of: Some(of.id.clone()), read: None };
        // In a window run as administrator, done on the folder it holds, as `clean` does: the
        // record's own path (the scan's) is not used again.
        let work = if self.elevated { cleaner::Done { dir: real_profile_folder(&*self.m, &dn.dir), ..dn.clone() } } else { dn.clone() };
        let dn = &work;
        match Ctx::browser_state(&*self.m, dn.browser, &dn.dir) {
            BrowserState::Closed => {}
            BrowserState::Running(..) => return Msg::Told(format!("Not undone: {} is running. Close it, then undo.", dn.browser.name()), ToastKind::Error),
            BrowserState::Unknown(e) => return Msg::Told(format!("Not undone: whether {} runs could not be told ({e}).", dn.browser.name()), ToastKind::Error),
            BrowserState::Checking => return Msg::Told("Not undone.".into(), ToastKind::Error),
        }
        // Held as the clean-up holds it (`clean`), in a window run as administrator.
        let held = if self.elevated {
            match crate::cli::hold_profile(&dn.dir) {
                Ok(h) => Some(h),
                Err(why) => return Msg::Told(format!("{} ({}): not undone: {}.", text::clean(&of.name), of.change.words(), profile_refused(why, true)), ToastKind::Error),
            }
        } else {
            None
        };
        let mut rec = self.record(&item, Status::Pending);
        // Its record on disk first, or nothing is undone.
        if let Some(b) = busy.get().or_else(|| self.write_first(std::slice::from_ref(&rec)).err()) {
            busy.set(Some(b));
            // Named, so several clean-ups refused in one batch are told apart.
            return Msg::Told(format!("{} ({}): not undone: {}.", text::clean(&of.name), of.change.words(), blocked_words(b)), ToastKind::Error);
        }
        let mut notes = Vec::new();
        let undone = if held.as_ref().is_some_and(|h| !crate::cli::still(h)) { Err(format!("{}: nothing was changed", crate::cli::PROFILE_MOVED)) } else { cleaner::undo(dn, &id6(&rec.id)) };
        match undone {
            Ok(u) => {
                if !u.left.is_empty() {
                    notes.push(format!("{} changed {} since: left as {}: {}", dn.browser.name(), crate::text::count(u.left.len(), "site", "sites"), if u.left.len() == 1 { "it is" } else { "they are" }, u.left.join(", ")));
                }
                if u.default == Some(false) {
                    notes.push(format!("{}'s default for other sites changed since: left as it is.", dn.browser.name()));
                }
                rec.change = Change::CleanUndo { left: u.left, restored: u.restored };
                rec.status = Status::Done;
            }
            Err(e) => rec.status = Status::Failed(e),
        }
        self.write(&rec);
        item.change = rec.change.clone();
        Msg::Changed { done: vec![Done { item, status: Some(rec.status) }], errors: Vec::new(), notes, warn: Vec::new(), declined: false }
    }

    /// An undo of several changes, in one worker and one answer: the clean-ups one
    /// after the other, in the order given (newest first), since each one reads and rewrites the
    /// whole Preferences file; then the rest as a batch (`run`). A clean-up not undone is said
    /// as a warning of its own.
    fn undo_batch(&self, cleans: Vec<Record>, direct: Vec<Item>, admin: Vec<(Job, Vec<Item>)>, epoch: u64, hwnd: isize) -> Msg {
        let (mut done, mut errors, mut notes, mut warn, mut declined) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), false);
        let mut take = |m: Msg| match m {
            Msg::Changed { done: d, errors: e, notes: n, warn: w, declined: x } => {
                done.extend(d);
                errors.extend(e);
                notes.extend(n);
                warn.extend(w);
                declined |= x;
            }
            Msg::Told(t, _) => warn.push(t),
            _ => {}
        };
        // One busy answer for the whole batch: the clean-ups and the rest after them.
        let busy = std::cell::Cell::new(None);
        for r in cleans {
            take(self.clean_undo(r, &busy));
        }
        if !direct.is_empty() || !admin.is_empty() {
            take(self.run(direct, admin, epoch, hwnd, busy.get()));
        }
        Msg::Changed { done, errors, notes, warn, declined }
    }
}

impl App {
    /// Wire the controller to a window made by `crate::window`, and start the first scan.
    pub fn attach(ui: &AppWindow, store: Store<Prefs>, svc: Services) -> Rc<App> {
        let prefs = store.load().sanitized();
        let prefs_pending = Arc::new(AtomicUsize::new(0));
        let prefs_tx = prefs_writer(store.clone(), prefs_pending.clone());
        let local = svc.setup.paths.local_data.clone();
        let session = fresh_id((svc.now)());
        let app = Rc::new(App {
            ui: ui.as_weak(),
            // VibeScamCheck-cli.exe writes the journal too (plan/apply/undo): every write under its lock.
            journal_store: Store::new(local.join("journal.json")).locked(),
            seen_store: Store::new(local.join("seen.json")),
            // VibeScamCheck-cli.exe's `keep` writes kept.json too: every write under its lock.
            kept_store: Store::new(local.join("kept.json")).locked(),
            session,
            svc,
            store,
            st: RefCell::new(State { prefs, ..State::default() }),
            prefs_tx,
            prefs_pending,
            toasts: Rc::new(VecModel::default()),
            rows: Rc::new(VecModel::default()),
            pairs: Rc::new(VecModel::default()),
            acts: Rc::new(VecModel::default()),
            jrows: Rc::new(VecModel::default()),
            sites: Rc::new(VecModel::default()),
            me: RefCell::new(std::rc::Weak::new()),
            inbox: Arc::new(Mutex::new(Vec::new())),
            held: RefCell::new(Vec::new()),
            scroll_seq: Cell::new(0),
            sign_cache: Arc::new(Mutex::new(HashMap::new())),
            check_rows: Rc::new(VecModel::default()),
            check_timer: Timer::default(),
        });
        *app.me.borrow_mut() = Rc::downgrade(&app);
        APP.with(|a| *a.borrow_mut() = Rc::downgrade(&app));
        ui.set_toasts(ModelRc::from(app.toasts.clone()));
        ui.set_rows(ModelRc::from(app.rows.clone()));
        ui.set_detail_pairs(ModelRc::from(app.pairs.clone()));
        ui.set_detail_actions(ModelRc::from(app.acts.clone()));
        ui.set_journal_rows(ModelRc::from(app.jrows.clone()));
        ui.set_clean_sites(ModelRc::from(app.sites.clone()));
        let days = app.st.borrow().prefs.days();
        ui.set_period(PERIODS.iter().position(|d| *d == days).unwrap_or(2) as i32);
        if let Some((dir, _)) = &app.svc.setup.portable {
            ui.set_portable(s(portable_words(&text::clean(&dir.to_string_lossy()))));
        }
        ui.set_full_tip(s("Read every scheduled task, the ones hidden from this account too (one Windows prompt for administrator rights)"));
        // The remote-access list's date (it was in About): under the summary when the list is
        // older than six months, where a finding is read; the sheet and the report always say it.
        let l = &app.svc.list;
        let (y, m, d) = l.checked;
        let stale = l.stale((app.svc.now)());
        ui.set_list_line(s(format!("The list of remote-access tools was checked {d:02}.{m:02}.{y}{}.", if stale { ": older than six months, look for a newer VibeScamCheck" } else { "" })));
        ui.set_list_warn(stale);
        ui.set_check_rows(ModelRc::from(app.check_rows.clone()));
        app.show_rows(&Rows::idle());
        let bits = if cfg!(target_pointer_width = "64") { "64-bit" } else { "32-bit" };
        let how = if app.svc.setup.portable.is_some() { "portable" } else { "installed for you" };
        ui.set_about_line(s(format!("version {} · {bits} · {how}", crate::VERSION)));
        app.wire(ui);
        ui.set_scanning(true);
        app.rebuild();
        app.load_state();
        app
    }

    fn wire(self: &Rc<Self>, ui: &AppWindow) {
        macro_rules! on {
            ($setter:ident, |$a:ident $(, $arg:ident)*| $body:expr) => {{
                let w = Rc::downgrade(self);
                ui.$setter(move |$($arg),*| {
                    let Some($a) = w.upgrade() else { return Default::default() };
                    $body
                });
            }};
        }
        on!(on_toggle_theme, |a| a.toggle_theme());
        on!(on_copy_text, |a, t| (a.svc.copy)(&t));
        on!(on_toast_dismissed, |a, id| a.drop_toast(id));
        on!(on_toast_action, |a, id| a.toast_action(id));
        on!(on_dialogs_closed, |a| a.dialogs_closed());
        on!(on_check_install, |a| a.check_install());
        on!(on_open_site, |a| (a.svc.open_url)(crate::check::SITE));
        on!(on_scan, |a| a.scan());
        on!(on_full_scan, |a| a.full_scan());
        on!(on_period_changed, |a, i| a.period_changed(i));
        on!(on_open_journal, |a| a.open_journal());
        on!(on_copy_report, |a| a.copy_report());
        on!(on_save_sheet, |a| a.save_sheet());
        on!(on_row_clicked, |a, i| a.row_clicked(i));
        on!(on_detail_act, |a, i| a.detail_act(i));
        on!(on_detail_keep, |a| a.detail_keep());
        on!(on_detail_unkeep, |a| a.detail_unkeep());
        on!(on_apply, |a| a.apply());
        on!(on_discard, |a| a.discard());
        on!(on_journal_picked, |a, id| a.journal_picked(&id));
        on!(on_journal_moved, |a, d| a.journal_moved(d));
        on!(on_journal_undo, |a| a.journal_undo());
        on!(on_journal_undo_all, |a| a.journal_undo_all());
        on!(on_journal_open_backup, |a| a.journal_open_backup());
        on!(on_journal_delete_backups, |a| a.journal_delete_backups());
        on!(on_confirm_ok, |a| a.confirm_ok());
        on!(on_confirm_cancel, |a| a.confirm_cancel());
        on!(on_clean_site_toggled, |a, i| a.clean_site_toggled(i));
        on!(on_clean_stop_toggled, |a| a.clean_stop_toggled());
        on!(on_clean_end, |a| a.clean_end());
        on!(on_clean_go, |a| a.clean_go());
        on!(on_clean_open_settings, |a| a.clean_open_settings());
        on!(on_clean_cancel, |a| a.clean_cancel());
        on!(on_save_go, |a| a.save_go());
        on!(on_save_cancel, |a| a.save_cancel());
        on!(on_key, |a, t, c, sh| a.key(&t, c, sh));
    }

    fn ui(&self) -> Option<AppWindow> {
        self.ui.upgrade()
    }

    fn now(&self) -> i64 {
        (self.svc.now)()
    }

    fn local(&self, t: i64) -> i64 {
        t + (self.svc.offset)(t)
    }

    // ---------- prefs ----------

    pub fn prefs(&self) -> Prefs {
        self.st.borrow().prefs.clone()
    }

    pub fn save_prefs(&self, change: impl Fn(&mut Prefs) + Send + Sync + 'static) {
        let f: PrefsChange = Arc::new(change);
        f(&mut self.st.borrow_mut().prefs);
        // Queued on the store (no disk here) before its wake; the prefs thread writes a burst once.
        self.store.queue(Arc::new(move |p: &mut Prefs| {
            *p = std::mem::take(p).sanitized();
            f(p);
        }));
        self.prefs_pending.fetch_add(1, Ordering::SeqCst);
        if self.prefs_tx.send(()).is_err() {
            self.prefs_pending.fetch_sub(1, Ordering::SeqCst);
        }
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(PREFS_TELL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.tell_garbled();
            }
        });
    }

    fn tell_garbled(&self) {
        if self.store.take_garbled() {
            self.toast("prefs.json was damaged: it is kept as prefs.json.broken, and this window's settings are saved in its place.", ToastKind::Error, None);
        }
        for (g, name) in [(self.journal_store.take_garbled(), "journal.json"), (self.seen_store.take_garbled(), "seen.json"), (self.kept_store.take_garbled(), "kept.json")] {
            if g {
                self.toast(&format!("{name} was damaged: it is kept as {name}.broken, and what this window knows is saved in its place."), ToastKind::Error, None);
            }
        }
    }

    /// At exit (and in tests): let the prefs thread hand its last change to the store (at most
    /// two seconds), then write what is unwritten, the app's own records first.
    ///
    /// The last writes run on a thread of its own, waited for at most two seconds: a prefs file
    /// on a share that stopped answering never holds the window's thread for good (as in
    /// VibePing). The journal, the seen list and the kept list are always written,
    /// before prefs (as in VibePath): a journal write that failed earlier gets its last
    /// try even while prefs hang, so its Undo is there next time. A prefs thread still busy after
    /// its two seconds is not waited for, and prefs are then not written: the prefs store is
    /// stopped (`Store::stop`, the prefs store only, never the journal's, the seen list's or the
    /// kept list's), so its writer writes nothing more, and the changes it had not written are
    /// lost, unsaid, as when the process ends. The same when the last writes are not done in
    /// their two seconds. After this returns, the only prefs write that can still land is one
    /// already inside `write_atomic`; a caller that removes the folder waits for it first with
    /// `Store::settle`.
    pub fn finish_prefs(&self) {
        let limit = PREFS_FINISH;
        // Gave up on the prefs writer (the prefs store is stopped): only the prefs flush is
        // skipped; the journal's, the seen list's and the kept list's below run as always.
        let store = wait_for_prefs(&self.store, &self.prefs_pending, limit).then(|| self.store.clone());
        let (journal_store, seen_store, kept_store) = (self.journal_store.clone(), self.seen_store.clone(), self.kept_store.clone());
        let (tx, rx) = channel::<()>();
        // seen.json and kept.json first, then the journal with its lock waited for briefly
        // (`flush_at_exit`: a companion holding it must not use up the two seconds), all before
        // prefs.
        std::thread::spawn(move || {
            seen_store.flush();
            kept_store.flush_at_exit();
            journal_store.flush_at_exit();
            if let Some(store) = store {
                store.flush();
            }
            let _ = tx.send(());
        });
        if rx.recv_timeout(limit).is_err() {
            // The prefs store only: a journal, seen or kept write still under way on that thread
            // goes on.
            self.store.stop();
        }
    }

    fn toggle_theme(&self) {
        let Some(ui) = self.ui() else { return };
        let theme = ui.global::<Theme>();
        let dark = !theme.get_dark();
        theme.set_dark(dark);
        self.save_prefs(move |p| p.theme = Some(if dark { "dark" } else { "light" }.into()));
    }

    // ---------- About's install check ----------

    /// "Check this install": one at a time, on a worker (it reads the files and may go online);
    /// the window looks for the answer every CHECK_POLL_MS meanwhile and goes on. Closing About
    /// leaves it running: the answer lands in the rows, which About shows when it opens again.
    fn check_install(&self) {
        let Some(ui) = self.ui() else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            if st.check_rx.is_some() {
                return;
            }
            st.check_seq += 1;
            st.check_seq
        };
        let (tx, rx) = channel();
        self.st.borrow_mut().check_rx = Some(rx);
        ui.set_checking(true);
        let (inspect, fetch, release) = (self.svc.inspect.clone(), self.svc.fetch.clone(), self.svc.release.clone());
        let installed = self.svc.setup.portable.is_none();
        std::thread::spawn(move || {
            let local = inspect(&installed);
            // The exe updated or replaced under this one while it ran: nothing to compare.
            let rows = if local.replaced {
                crate::check::replaced_rows(&release, &local)
            } else {
                let fetched = fetch_within(fetch, crate::check::list_path(release.app), release.wait);
                crate::check::rows(&release, &local, fetched)
            };
            let _ = tx.send((seq, rows));
        });
        let w = self.me.borrow().clone();
        self.check_timer.start(TimerMode::Repeated, Duration::from_millis(CHECK_POLL_MS), move || {
            if let Some(a) = w.upgrade() {
                a.poll_check();
            }
        });
    }

    /// The check's answer, once it is there: the rows, and the button back.
    fn poll_check(&self) {
        let got = {
            let st = self.st.borrow();
            let Some(rx) = st.check_rx.as_ref() else { return };
            match rx.try_recv() {
                Ok((seq, rows)) => Some((seq == st.check_seq).then_some(rows)),
                Err(TryRecvError::Empty) => None,
                Err(TryRecvError::Disconnected) => Some(Some(Rows::stopped())),
            }
        };
        let Some(rows) = got else { return };
        self.check_timer.stop();
        self.st.borrow_mut().check_rx = None;
        if let Some(rows) = rows {
            self.show_rows(&rows);
        }
        if let Some(ui) = self.ui() {
            ui.set_checking(false);
            ui.set_checked(true);
        }
    }

    fn show_rows(&self, rows: &Rows) {
        let dot = |d: Dot| match d {
            Dot::Idle => CheckDot::Idle,
            Dot::Ok => CheckDot::Ok,
            Dot::Warn => CheckDot::Warn,
            Dot::Danger => CheckDot::Danger,
        };
        let all: Vec<CheckRow> = rows.all().iter().map(|(name, r)| CheckRow { name: s(name), text: s(&r.text), dot: dot(r.dot) }).collect();
        self.check_rows.set_vec(all);
    }

    fn period_changed(&self, i: i32) {
        let Some(&days) = PERIODS.get(i.max(0) as usize) else { return };
        if let Some(ui) = self.ui() {
            ui.set_period(i);
        }
        self.save_prefs(move |p| p.days = Some(days));
        self.rebuild();
    }

    fn days(&self) -> i64 {
        self.st.borrow().prefs.days()
    }

    // ---------- workers ----------

    fn bg(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        if self.svc.manual {
            if self.svc.hold.get() {
                self.held.borrow_mut().push(Box::new(work));
            } else {
                let m = work();
                self.handle(m);
            }
            return;
        }
        self.worker(work);
    }

    /// `work` on a worker thread, its answer handled on the window's thread (`drain`).
    fn worker(&self, work: impl FnOnce() -> Msg + Send + 'static) {
        let inbox = self.inbox.clone();
        let _ = std::thread::Builder::new().name("worker".into()).stack_size(2 * 1024 * 1024).spawn(move || {
            let m = work();
            lock(&inbox).push(m);
            let _ = slint::invoke_from_event_loop(|| {
                APP.with(|a| {
                    if let Some(app) = a.borrow().upgrade() {
                        app.drain();
                    }
                })
            });
        });
    }

    /// Tests: hold the jobs started from now on (`release` lets them answer), or run them at once.
    pub fn set_hold(&self, on: bool) {
        self.svc.hold.set(on);
    }

    /// Tests: the jobs held back so far.
    pub fn held(&self) -> usize {
        self.held.borrow().len()
    }

    /// Tests: let the held jobs answer, in the order they were started.
    pub fn release(&self) {
        let jobs = std::mem::take(&mut *self.held.borrow_mut());
        for j in jobs {
            let m = j();
            self.handle(m);
        }
    }

    fn drain(&self) {
        let msgs = std::mem::take(&mut *lock(&self.inbox));
        for m in msgs {
            self.handle(m);
        }
    }

    /// One message, as if a worker had brought it.
    pub fn handle(&self, m: Msg) {
        match m {
            Msg::State { guid, user, sid, elevated, pc_name, journal, kept, seen, told, writable, due } => self.state_loaded(guid, (user, sid, elevated), pc_name, journal, kept, seen, told, writable, due),
            Msg::Part { epoch, part } => self.part(epoch, part),
            Msg::Signed { epoch, results } => self.signed(epoch, results),
            Msg::FullScan { epoch, result } => self.full_scan_done(epoch, result),
            Msg::Changed { done, errors, notes, warn, declined } => self.changed(done, errors, notes, warn, declined),
            Msg::UninstallReady { key, name, result } => self.uninstall_ready(key, name, result),
            Msg::CleanState { seq, state, ended } => self.clean_state(seq, state, ended),
            Msg::Saved(Ok(p)) => {
                (self.svc.open_page)(&p);
                let name = p.file_name().map(|n| text::clean(&n.to_string_lossy())).unwrap_or_default();
                self.toast(&format!("Saved {name}, and opened it in your browser to print."), ToastKind::Ok, Some(p));
            }
            Msg::Saved(Err(e)) => self.toast(&format!("The sheet could not be saved: {e}"), ToastKind::Error, None),
            // Never ends a busy job: only the jobs that set busy answer for it.
            Msg::Told(t, k) => self.toast(&t, k, None),
            Msg::Deleted(t, k) => {
                self.st.borrow_mut().journal = self.journal_store.current();
                self.refresh_journal();
                self.toast(&t, k, None);
            }
            Msg::Built { seq, epoch, built } => self.build_done(seq, epoch, *built),
        }
    }

    // ---------- start: the state files ----------

    fn load_state(&self) {
        let m = self.svc.m.clone();
        let (journal, seen, kept) = (self.journal_store.clone(), self.seen_store.clone(), self.kept_store.clone());
        let portable = self.svc.setup.portable.clone();
        let writable = self.svc.writable.clone();
        let local = self.svc.setup.paths.local_data.clone();
        let now = self.now();
        let prefs = self.store.clone();
        self.bg(move || {
            // A portable copy that cannot write its data folder (a stick that takes no write, or
            // a data folder that is a link) is read-only for as long as it runs: asked before
            // anything below could write, and from then on the state files stay in memory (no
            // file made, none moved aside), as the window says.
            let writable = portable.as_ref().map(|(dir, _)| writable(dir));
            let read_only = writable == Some(false);
            if read_only {
                prefs.keep_in_memory();
                journal.keep_in_memory();
                seen.keep_in_memory();
                kept.keep_in_memory();
            }
            let guid = m.machine_guid().unwrap_or_else(|| "unknown-pc".into());
            let mut told = Vec::new();
            // A store that writes nothing (read-only, or a link) moves no garbled file aside.
            let aside = |name: &str, store_writes: bool| if store_writes { format!("the old file will be kept as {name}.broken") } else { "the old file is left as it is".to_string() };
            // Said here, once a portable copy knows whether it writes, not at the window's start.
            if prefs.broken() {
                told.push((format!("prefs.json could not be read: the settings are back to their defaults, and {}.", aside("prefs.json", !prefs.writes_nothing())), ToastKind::Error));
            }
            let j = journal.load();
            if journal.broken() {
                told.push((format!("journal.json could not be read: the journal starts empty here, and {}.", aside("journal.json", !journal.writes_nothing())), ToastKind::Error));
            } else if journal.unreadable_now() {
                told.push(("journal.json cannot be read right now: this session's changes are kept and saved once it can be.".to_string(), ToastKind::Error));
            }
            let sn = seen.load();
            if seen.broken() {
                told.push((format!("seen.json could not be read: nothing is \"new\" this time, and {}.", aside("seen.json", !seen.writes_nothing())), ToastKind::Error));
            }
            kept.load();
            // The order this stick was used in (`kept::stale_pcs`).
            let pc = guid.clone();
            kept.change(Arc::new(move |x: &mut Kept| x.started(&pc)));
            if kept.broken() {
                told.push((format!("kept.json could not be read: nothing is kept this time, and {}.", aside("kept.json", !kept.writes_nothing())), ToastKind::Error));
            }
            // A pending change from a crash: checked against the live data and settled, all in
            // one step (a journal of many records on files that do not answer costs the first
            // scan at most 25 s per kind of read, `sys::STEP_WAIT` and its grace, never one limit
            // each; those not read stay pending).
            // A record whose writer still runs is not settled; the write settles a record only
            // while the journal, read again under its lock, still holds it pending with its writer
            // gone (`settle_orphan`).
            let settled = crate::autostart::sys::step(|| {
                let mut settled = 0;
                for r in j.pending(&guid).into_iter().filter(|r| r.owner.as_ref().is_none_or(Owner::gone)) {
                    let mut r = r.clone();
                    if let Some((status, note)) = actions::settle(&*m, &r, &local) {
                        r.status = status;
                        r.settled = Some(note);
                        let rr = r.clone();
                        journal.change(Arc::new(move |x: &mut Journal| {
                            x.settle_orphan(rr.clone(), &Owner::gone);
                        }));
                        settled += 1;
                    }
                }
                settled
            });
            if settled > 0 {
                told.push((format!("{settled} change{} left pending when VibeScamCheck last stopped {} checked and settled (see the Journal).", if settled == 1 { "" } else { "s" }, if settled == 1 { "was" } else { "were" }), ToastKind::Info));
            }
            // Ted's rules (2026-10-29): this start counts on every kept backup another PC
            // made; a kept backup of any PC is due once it is 30 days old by this PC's clock and,
            // on a stick, the app has started on 3 other PCs since; installed, the age alone.
            // Ted's call (2026-10-29): a due backup is never deleted silently; it is
            // listed below and asked about.
            let pc = guid.clone();
            if j.clone().started_on(&pc) {
                journal.change(Arc::new(move |x: &mut Journal| {
                    x.started_on(&pc);
                }));
            }
            // The Firefox read copies a VibeScamCheck no longer running left (a read-only copy
            // deletes nothing).
            let running: Option<HashSet<u32>> = if read_only { None } else { m.processes().ok().map(|p| p.iter().map(|x| x.pid).collect()) };
            if let Some(running) = running {
                crate::browsers::firefox::sweep_copies(&local, &|pid| running.contains(&pid));
            }
            // The PCs past the `kept::MAX_PCS` used most recently go from the
            // state files, judged only on all three read whole at this start (never on a
            // broken or unreadable one), and said once. No clock decides it.
            // A companion's rename of the journal is not "cannot be read" (`unreadable_now`).
            let whole = [(journal.broken(), journal.unreadable_now()), (seen.broken(), seen.unreadable_now()), (kept.broken(), kept.unreadable_now())].iter().all(|(broken, blind)| !broken && !blind);
            let stale = if whole { crate::kept::stale_pcs(&sn, &journal.current(), &kept.current(), &guid) } else { Vec::new() };
            // The kept backups due by age, and every one of a dropped PC, are asked about
            // (`Msg::State::due`); none is deleted here. One already gone from the data folder is
            // only forgotten; one whose record names no folder of ours is never touched.
            let due = journal.current().due(now, portable.is_some(), &stale.iter().cloned().collect());
            // A PC left only for kept backups was said as removed when it was
            // dropped: never again, whichever way its last backup goes.
            let (jc, kc) = (journal.current(), kept.current());
            let (held, dropped): (Vec<String>, Vec<String>) = stale.into_iter().partition(|pc| !sn.pcs.contains_key(pc) && !kc.pcs.contains_key(pc) && jc.only_backups(pc));
            forget_gone(&journal, &local, due.iter().map(|d| d.backup.clone()).collect());
            // A read-only copy deletes nothing, so it does not ask to.
            let due: Vec<actions::Due> = due.into_iter().filter(|d| !read_only && crate::browsers::cleaner::backup_here(&local, &d.backup).is_some() && !crate::browsers::cleaner::backup_gone(&local, &d.backup)).collect();
            if !held.is_empty() || !dropped.is_empty() {
                let place = if portable.is_some() { "this stick" } else { "VibeScamCheck's records" };
                if !dropped.is_empty() {
                    told.push((format!("{} used longest ago {} removed from {place}: it keeps the {} PCs it was used on most recently.", text::count(dropped.len(), "PC", "PCs"), if dropped.len() == 1 { "was" } else { "were" }, crate::kept::MAX_PCS), ToastKind::Info));
                }
                // Their records go, but a clean-up's that still names a backup (`forget_pcs`):
                // enough to find and list it again at the next start.
                let s = Arc::new([held, dropped].concat());
                let (a, b, c) = (s.clone(), s.clone(), s.clone());
                seen.change(Arc::new(move |x: &mut Seen| {
                    let a: HashSet<&str> = a.iter().map(String::as_str).collect();
                    x.pcs.retain(|pc, _| !a.contains(pc.as_str()));
                }));
                kept.change(Arc::new(move |x: &mut Kept| x.forget(&b)));
                journal.change(Arc::new(move |x: &mut Journal| x.forget_pcs(&c)));
            }
            // The kept changes of this start (`started`, `forget`) refused by a lock file that is
            // not VibeScamCheck's: said once now, as a Keep click says it later.
            if kept.take_not_ours() {
                told.push((KEPT_NOT_OURS.to_string(), ToastKind::Error));
            }
            let account = m.account();
            let (user, sid) = (account.name, account.sid);
            let elevated = m.elevated();
            let pc_name = m.computer_name();
            Msg::State { guid, user, sid, elevated, pc_name, journal: journal.current(), kept: kept.current(), seen: sn, told, writable, due }
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn state_loaded(&self, guid: String, (user, sid, elevated): (String, String, bool), pc_name: String, j: Journal, kept: Kept, seen: Seen, told: Vec<(String, ToastKind)>, writable: Option<bool>, due: Vec<actions::Due>) {
        {
            let mut st = self.st.borrow_mut();
            st.loaded = true;
            st.due = due;
            st.baseline = seen.baseline(&guid, &sid);
            st.guid = guid;
            st.user = user;
            st.sid = sid;
            st.elevated = elevated;
            st.pc_name = pc_name;
            st.journal = j;
            st.kept = kept;
            st.read_only = writable == Some(false);
        }
        for (t, k) in told {
            self.toast(&t, k, None);
        }
        if writable == Some(false) {
            self.toast("Portable, read-only: the journal and backups cannot be kept, so the cleaner is off.", ToastKind::Info, None);
        }
        self.record_seen();
        self.rebuild();
        if self.st.borrow().scan.epoch == 0 {
            self.scan();
        }
        self.ask_due();
    }

    /// Ted's call (2026-10-29): the kept backups due at start, listed (the PC each came
    /// from, the day it was made, its age); Delete (the default) deletes them and says how it
    /// went, Keep leaves them and the next start asks again. Asked once no other dialog is open.
    fn ask_due(&self) {
        if self.dialog_open() || self.st.borrow().due.is_empty() {
            return;
        }
        let (due, guid) = {
            let mut st = self.st.borrow_mut();
            (std::mem::take(&mut st.due), st.guid.clone())
        };
        let portable = self.svc.setup.portable.is_some();
        let (now, offset) = (self.now(), self.svc.offset.clone());
        let local = move |t: i64| t + offset(t);
        let place = if portable { "this stick" } else { "VibeScamCheck's records" };
        let list: Vec<String> = due.iter().map(|d| due_line(d, &guid, now, &local, place)).collect();
        let n = due.len();
        let body = format!("{} of browser files (the signed-in account and sites visited) {} kept on {} as the way back, and {} due to be deleted. Keep leaves {}, and VibeScamCheck asks again at the next start.", if n == 1 { "This copy".to_string() } else { format!("These {n} copies") }, if n == 1 { "was" } else { "were" }, if portable { "this stick" } else { "this PC" }, if n == 1 { "it is" } else { "they are" }, if n == 1 { "it" } else { "them" });
        self.st.borrow_mut().confirm = Some(Confirm::Due(due));
        self.show_confirm(ConfirmInfo { shown: true, title: s(if n == 1 { "Delete a kept backup?" } else { "Delete kept backups?" }), body: s(body), detail: s(""), list: s(list.join("\n")), ok: s("Delete"), cancel: s("Keep"), danger: true });
    }

    // ---------- the scan ----------

    /// Look at every place again (a Full scan's tasks are read again only by Full scan).
    pub fn scan(&self) {
        if self.st.borrow().busy {
            return;
        }
        let epoch = {
            let mut st = self.st.borrow_mut();
            let epoch = st.scan.epoch + 1;
            st.scan = ScanState { epoch, look: Arc::new(Look { started: (self.svc.now)(), ..Look::default() }), ..ScanState::default() };
            st.full = false;
            // The old Full scan's count goes with it.
            st.hidden_tasks = None;
            epoch
        };
        if let Some(ui) = self.ui() {
            ui.set_scanning(true);
        }
        self.rebuild();
        let now = self.now();
        // The Firefox read copies go below the local data folder; a read-only portable copy makes
        // no folder on the stick, so its scan is given a place where none can be made.
        let nowhere = if self.st.borrow().read_only { std::env::current_exe().ok().map(|e| crate::portable::nowhere(&crate::portable::final_path(&e))) } else { None };
        let scratch = nowhere.unwrap_or_else(|| self.svc.setup.paths.local_data.clone());
        for i in 0..scan::PARTS {
            let m = self.svc.m.clone();
            let list = self.svc.list.clone();
            let scratch = scratch.clone();
            self.bg(move || Msg::Part { epoch, part: scan::part(i, &*m, &list, now, &scratch, &|_| false) });
        }
    }

    fn part(&self, epoch: u64, part: Part) {
        {
            let mut st = self.st.borrow_mut();
            if st.scan.epoch != epoch {
                return;
            }
            scan::take(Arc::make_mut(&mut st.scan.look), part);
            st.scan.parts += 1;
            if st.scan.look.complete() && st.scan.finished.is_none() {
                st.scan.finished = Some((self.svc.now)());
            }
        }
        self.sign_new(epoch);
        if self.st.borrow().scan.finished.is_some() {
            if let Some(ui) = self.ui() {
                ui.set_scanning(false);
            }
            self.record_seen();
        }
        self.rebuild();
    }

    /// Sign the files the look names that nobody asked about yet: four workers, results batched
    /// (one wake-up per batch), cached by file identity.
    fn sign_new(&self, epoch: u64) {
        let todo: Vec<PathBuf> = {
            let mut st = self.st.borrow_mut();
            let win = self.svc.m.folders().windows;
            let all = scan::to_sign(&st.scan.look, win.as_deref());
            let mut todo = Vec::new();
            for p in all {
                let k = p.to_string_lossy().to_lowercase();
                if st.scan.asked.insert(k) {
                    todo.push(p);
                }
            }
            st.scan.sign_total += todo.len();
            todo
        };
        if todo.is_empty() {
            return;
        }
        let cache = self.sign_cache.clone();
        let sign_one = move |m: &dyn Machine, p: &Path| -> (SignInfo, Option<FileKey>) { scan::sign_with_key(m, &cache, p) };
        // The batch is one step, shared by its workers (`sys::SIGN_STEP` of waiting in all: about
        // 300 s of checks, at most 360 s, about 90 s on the clock with four workers): held files
        // cost the batch that much at most, the rest are unknown with that reason. Never on the
        // window's thread.
        let step = crate::autostart::sys::Step::new(crate::autostart::sys::SIGN_STEP);
        if self.svc.manual {
            let m = self.svc.m.clone();
            self.bg(move || Msg::Signed { epoch, results: step.run(|| todo.into_iter().map(|p| { let (i, k) = sign_one(&*m, &p); (p.to_string_lossy().to_lowercase(), i, k) }).collect()) });
            return;
        }
        let queue = Arc::new(Mutex::new(VecDeque::from(todo)));
        let out: Arc<Mutex<Vec<SignedTarget>>> = Arc::new(Mutex::new(Vec::new()));
        let wake = Arc::new(AtomicBool::new(false));
        let sign_one = Arc::new(sign_one);
        for _ in 0..SIGNERS {
            let (m, queue, out, wake, sign_one, step) = (self.svc.m.clone(), queue.clone(), out.clone(), wake.clone(), sign_one.clone(), step.clone());
            let _ = std::thread::Builder::new().name("signer".into()).stack_size(1024 * 1024).spawn(move || {
                step.run(|| loop {
                    let Some(p) = lock(&queue).pop_front() else { break };
                    let (info, k) = sign_one(&*m, &p);
                    lock(&out).push((p.to_string_lossy().to_lowercase(), info, k));
                    if !wake.swap(true, Ordering::SeqCst) {
                        let (out, wake) = (out.clone(), wake.clone());
                        let _ = slint::invoke_from_event_loop(move || {
                            wake.store(false, Ordering::SeqCst);
                            let results = std::mem::take(&mut *lock(&out));
                            APP.with(|a| {
                                if let Some(app) = a.borrow().upgrade() {
                                    app.handle(Msg::Signed { epoch, results });
                                }
                            })
                        });
                    }
                })
            });
        }
    }

    fn signed(&self, epoch: u64, results: Vec<SignedTarget>) {
        {
            let mut st = self.st.borrow_mut();
            if st.scan.epoch != epoch {
                return;
            }
            st.scan.add_signs(results);
        }
        self.rebuild();
    }

    /// First seen: once per scan, when every place answered and the state files are in.
    fn record_seen(&self) {
        let (guid, account, now, keys, answered, in_part, full) = {
            let mut st = self.st.borrow_mut();
            if !st.loaded || st.scan.finished.is_none() || st.scan.seen_recorded || st.read_only {
                return;
            }
            st.scan.seen_recorded = true;
            let failed: HashSet<Location> = st.scan.look.failed.iter().map(|(l, _)| *l).collect();
            let answered: Vec<Location> = st.scan.look.answered.iter().copied().filter(|l| !failed.contains(l)).collect();
            // A window started as administrator reads every task, as a Full scan does.
            let full = (st.full || st.elevated || crate::findings::every_task(&st.scan.look)) && answered.contains(&Location::LogonTask);
            // A place with a row that could not be read (a walk cut short ends in one too): it
            // says what was there, never what went away.
            let in_part: Vec<Location> = answered.iter().copied().filter(|l| st.scan.look.entries.iter().any(|e| e.location == *l && e.anonymous())).collect();
            // A row with no identity (a task that could not be read at all) is never recorded.
            (st.guid.clone(), st.sid.clone(), st.scan.finished.unwrap_or(0), st.scan.look.entries.iter().filter(|e| !e.anonymous()).map(|e| e.key.clone()).collect::<Vec<_>>(), answered, in_part, full)
        };
        let seen = self.seen_store.clone();
        let f = move || {
            seen.change(Arc::new(move |s: &mut Seen| if full { s.record_full(&guid, &account, now, &keys, &answered, &in_part) } else { s.record(&guid, &account, now, &keys, &answered, &in_part) }));
        };
        if self.svc.manual {
            f();
        } else {
            std::thread::spawn(f);
        }
    }

    fn full_scan(&self) {
        if self.st.borrow().busy || self.st.borrow().scan.finished.is_none() {
            return;
        }
        let epoch = self.st.borrow().scan.epoch;
        self.set_busy(true, "Full scan: Windows asks for administrator rights…");
        let (m, el) = (self.svc.m.clone(), self.svc.elevator.clone());
        let hwnd = (self.svc.hwnd)();
        self.bg(move || match el.run(Job::ScanTasks, epoch, &[], hwnd, &|| true) {
            Ok(Answer::Tasks(list, unread, own)) => Msg::FullScan { epoch, result: Ok((scan::tasks_from(&*m, Ok((list, unread)), true), own)) },
            Ok(Answer::Items(_)) => Msg::FullScan { epoch, result: Err("The full scan failed: the helper answered something else.".into()) },
            Err(e) => Msg::FullScan { epoch, result: Err(e.words().replace("Not done:", "Full scan not done:")) },
        });
    }

    fn full_scan_done(&self, epoch: u64, result: Result<(Part, Vec<(u8, bool)>), String>) {
        self.set_busy(false, "");
        if self.st.borrow().scan.epoch != epoch {
            return;
        }
        match result {
            Err(e) => self.toast(&e, ToastKind::Error, None),
            Ok((part, own)) => {
                let (hidden, unread) = {
                    let mut st = self.st.borrow_mut();
                    if st.scan.view.is_none() {
                        let view = st.scan.look.entries.iter().filter(|e| e.location == Location::LogonTask && !e.anonymous()).map(|e| e.key.clone()).collect();
                        st.scan.view = Some(Arc::new(view));
                    }
                    let look = Arc::make_mut(&mut st.scan.look);
                    scan::take(look, part);
                    // A key this account is denied by design, read now: quiet or a warning.
                    crate::unlisted::settle(&mut look.services_unlisted, &own);
                    st.full = true;
                    let h = st.scan.look.tasks.as_ref().and_then(|t| t.as_ref().ok()).and_then(|t| t.hidden);
                    st.hidden_tasks = h;
                    (h, st.scan.look.tasks_unread())
                };
                self.sign_new(epoch);
                // "Every" only beside a list read whole.
                let words = if unread == 0 {
                    format!("Full scan: every scheduled task read ({} hidden from this account).", hidden.unwrap_or(0))
                } else {
                    format!("Full scan: scheduled tasks read with administrator rights; {unread} could not be read ({} hidden from this account).", hidden.unwrap_or(0))
                };
                self.toast(&words, if unread == 0 { ToastKind::Ok } else { ToastKind::Info }, None);
                self.rebuild();
            }
        }
    }

    // ---------- the view ----------

    /// What one findings build needs, taken from the state (the look and the signers shared,
    /// not copied).
    fn build_input(&self) -> BuildIn {
        self.st.borrow_mut().scan.settle_signs();
        let st = self.st.borrow();
        BuildIn {
            look: st.scan.look.clone(),
            signs: st.scan.signs.clone(),
            kept: st.kept.prints(&st.guid),
            baseline: (!st.baseline.known.is_empty() || st.baseline.last_look.is_some()).then(|| st.baseline.clone()),
            elevated: st.elevated,
            view: st.scan.view.clone(),
            list: self.svc.list.clone(),
            now: self.now(),
            days: st.prefs.days(),
            offset: self.svc.offset.clone(),
        }
    }

    /// The findings are built off the window's thread. A request arms a short
    /// timer (a burst of signer batches is one build); one build runs at a time, and what was
    /// asked meanwhile is built once after it; a build for an older scan is never shown. The
    /// tests' manual mode builds at once. Returns whether the build is done (manual).
    fn request_build(&self) -> bool {
        if self.svc.manual {
            let b = self.build_input().run();
            let mut st = self.st.borrow_mut();
            st.built = b;
            st.built_signs = st.scan.signed_count();
            return true;
        }
        if self.st.borrow_mut().builds.request() {
            self.arm_build();
        }
        false
    }

    fn arm_build(&self) {
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(BUILD_DEBOUNCE_MS), move || {
            if let Some(a) = w.upgrade() {
                a.start_build();
            }
        });
    }

    fn start_build(&self) {
        let (seq, epoch) = {
            let mut st = self.st.borrow_mut();
            (st.builds.start(), st.scan.epoch)
        };
        let input = self.build_input();
        {
            let mut st = self.st.borrow_mut();
            st.building_signs = st.scan.signed_count();
        }
        self.bg(move || Msg::Built { seq, epoch, built: Box::new(input.run()) });
    }

    fn build_done(&self, seq: u64, epoch: u64, built: Built) {
        let (show, again) = {
            let mut st = self.st.borrow_mut();
            let (show, again) = st.builds.done(seq);
            let show = show && epoch == st.scan.epoch;
            if show {
                st.built = built;
                st.built_signs = st.building_signs;
            }
            (show, again)
        };
        if again {
            self.arm_build();
        }
        if show {
            self.render();
        }
    }

    fn sev_int(f: &crate::findings::Finding) -> i32 {
        if f.kept {
            return 3;
        }
        match f.severity {
            Severity::Important => 0,
            Severity::Look => 1,
            Severity::Info => 2,
        }
    }

    fn finding_row(&self, f: &crate::findings::Finding, selected: bool) -> FindRow {
        let when = f.when.as_ref().map(|w| dates::day_text(self.local(w.at))).unwrap_or_else(|| "unknown".into());
        let tip = f.when.as_ref().map(|w| format!("{}: {}", w.source, dates::time_text(self.local(w.at)))).unwrap_or_else(|| "When it was added is not known".into());
        // As many chips as fit the column (about 6.5 px a character, 14 px of frame and gap);
        // the rest as "+N" (all of them are in the detail panel and the row's description).
        let mut chips: Vec<ChipItem> = Vec::new();
        let mut used = 0.0f32;
        for (i, (t, tone)) in f.chips.iter().enumerate() {
            let w = t.chars().count() as f32 * 6.5 + 14.0;
            let left = f.chips.len() - i - 1;
            if used + w + if left > 0 { 34.0 } else { 0.0 } > CHIPS_PX {
                chips.push(ChipItem { text: s(format!("+{}", f.chips.len() - i)), tone: 0 });
                break;
            }
            used += w;
            chips.push(ChipItem { text: s(t), tone: i32::from(*tone) });
        }
        let tone = if f.signed.starts_with("signature broken") { 3 } else if f.signed == "not signed" || f.signed == "not from the store" { 2 } else { 0 };
        let sev = if f.kept { "kept on this PC" } else { f.severity.words() };
        let chip_words: Vec<&str> = f.chips.iter().map(|c| c.0.as_str()).collect();
        FindRow {
            id: 0,
            kind: 2,
            title: s(&f.what),
            sub: s(&when),
            sev: App::sev_int(f),
            chips: ModelRc::new(VecModel::from(chips)),
            signed: s(&f.signed),
            tip: s(&tip),
            tone,
            selected,
            a11y: s(format!("{sev}{}{}, {}", if chip_words.is_empty() { String::new() } else { format!(", {}", chip_words.join(", ")) }, if f.signed.is_empty() { String::new() } else { format!(", {}", f.signed) }, tip)),
        }
    }

    /// The findings may have changed (a part, a signer batch, the period, Keep): build them
    /// again; the window follows when the build is in (at once in manual mode).
    fn rebuild(&self) {
        if self.request_build() {
            self.render();
        } else {
            // What does not wait for the findings (busy, the admin bar, the status line).
            self.render_bars();
        }
    }

    fn render_bars(&self) {
        let Some(ui) = self.ui() else { return };
        {
            let st = self.st.borrow();
            ui.set_admin_text(s(self.queue_text(&st.queue)));
            ui.set_admin_busy(st.busy);
            ui.set_has_report(st.report_ready());
        }
        self.refresh_status();
    }

    /// Everything the window shows from the findings built last: rows, summary, admin bar,
    /// detail, status.
    fn render(&self) {
        let Some(ui) = self.ui() else { return };
        let built = std::mem::take(&mut self.st.borrow_mut().built);
        let days = self.days();
        let (models, refs, summary, tone, checked, empty) = {
            let st = self.st.borrow();
            let complete = built.complete;
            let mut models: Vec<FindRow> = Vec::new();
            let mut refs: Vec<RowRef> = Vec::new();
            let head = |g: Group, sub: String, sev: i32, tone: i32| FindRow { kind: 0, title: s(g.title(days)), sub: s(&sub), sev, tone, a11y: s(format!("{}, {sub}", g.title(days))), ..FindRow::default() };
            let note = |text: String, tone: i32| FindRow { kind: 3, sub: s(&text), tone, a11y: s(&text), title: s(&text), sev: -1, ..FindRow::default() };
            let counts = |fs: &[&crate::findings::Finding]| -> (String, i32) {
                let imp = fs.iter().filter(|f| !f.kept && f.severity == Severity::Important).count();
                let lk = fs.iter().filter(|f| !f.kept && f.severity == Severity::Look).count();
                let inf = fs.iter().filter(|f| !f.kept && f.severity == Severity::Info).count();
                let kept = fs.iter().filter(|f| f.kept).count();
                let mut parts = Vec::new();
                if imp > 0 {
                    parts.push(format!("{imp} important"));
                }
                if lk > 0 {
                    parts.push(format!("{lk} to look at"));
                }
                if inf > 0 {
                    parts.push(format!("{inf} for information"));
                }
                if kept > 0 {
                    parts.push(format!("{kept} kept"));
                }
                let worst = if imp > 0 { 0 } else if lk > 0 { 1 } else if inf > 0 { 2 } else if kept > 0 { 3 } else { -1 };
                (parts.join(" · "), worst)
            };
            for g in Group::ALL {
                let fs: Vec<&crate::findings::Finding> = built.findings.iter().filter(|f| f.group == g).collect();
                if g == Group::Kept && fs.is_empty() {
                    continue;
                }
                let (c, worst) = counts(&fs);
                let sub = if !complete && fs.is_empty() { "Scanning…".to_string() } else if fs.is_empty() { "nothing found".to_string() } else { c };
                models.push(head(g, sub, worst, 0));
                refs.push(RowRef::Head(g));
                if g == Group::Browsers {
                    // A head per profile (every profile read), its findings under it.
                    let mut shown_subs: Vec<String> = Vec::new();
                    for b in st.scan.look.browsers.as_deref().unwrap_or(&[]) {
                        match &b.profiles {
                            Err(e) => {
                                models.push(FindRow { kind: 1, title: s(b.kind.name()), sub: s(format!("could not be read: {}", text::clean(e))), tone: 3, a11y: s(format!("{}: could not be read: {e}", b.kind.name())), ..FindRow::default() });
                                refs.push(RowRef::Profile(b.kind.name().into()));
                            }
                            Ok(ps) => {
                                for p in ps {
                                    let label = p.label();
                                    let (sub, tone) = match &p.read {
                                        Err(e) => (format!("could not be read: {}", text::clean(e)), 3),
                                        Ok(r) => {
                                            let mut w = format!("{}, {} allowed to notify", text::count(r.extensions.len(), "extension", "extensions"), text::count(r.allowed().count(), "site", "sites"));
                                            if let Some(e) = &r.sites_error {
                                                w.push_str(&format!(" · notifications could not be read: {}", text::clean(e)));
                                            }
                                            for c in &r.cut {
                                                w.push_str(&format!(" · read in part: {c}"));
                                            }
                                            (w, if r.sites_error.is_some() || !r.cut.is_empty() { 2 } else { 0 })
                                        }
                                    };
                                    models.push(FindRow { kind: 1, title: s(&label), sub: s(&sub), tone, a11y: s(format!("{label}: {sub}")), ..FindRow::default() });
                                    refs.push(RowRef::Profile(p.key()));
                                    shown_subs.push(label.clone());
                                    for f in fs.iter().filter(|f| f.sub == label) {
                                        let sel = st.sel.as_deref() == Some(f.key.as_str());
                                        models.push(self.finding_row(f, sel));
                                        refs.push(RowRef::Finding(f.key.clone()));
                                    }
                                }
                            }
                        }
                    }
                    // Findings of no profile read (a policy whose extension no profile shows).
                    for f in fs.iter().filter(|f| !shown_subs.contains(&f.sub)) {
                        let sel = st.sel.as_deref() == Some(f.key.as_str());
                        models.push(self.finding_row(f, sel));
                        refs.push(RowRef::Finding(f.key.clone()));
                    }
                    continue;
                }
                for f in &fs {
                    let sel = st.sel.as_deref() == Some(f.key.as_str());
                    models.push(self.finding_row(f, sel));
                    refs.push(RowRef::Finding(f.key.clone()));
                }
                // A first look at this PC: a key's last change may be any
                // change, so "added" is said as not known until the next look can tell.
                let first_look = st.baseline.last_look.is_none() && st.baseline.known.is_empty();
                if g == Group::Added && complete && first_look && fs.iter().any(|f| f.when.as_ref().is_some_and(|w| w.source == crate::findings::KEY_CHANGED)) {
                    models.push(note(FIRST_LOOK.to_string(), 0));
                    refs.push(RowRef::Note);
                }
                if g == Group::Added && built.microsoft > 0 {
                    models.push(note(format!("{} from Microsoft (updates and Windows' own tasks): counted, not shown", built.microsoft), 0));
                    refs.push(RowRef::Note);
                }
                if g == Group::Remote && complete && fs.is_empty() {
                    // A kept tool did turn up: never "none turned up" beside it.
                    let kept: Vec<&str> = built.findings.iter().filter(|f| f.kept && matches!(f.about, crate::findings::About::Remote { .. } | crate::findings::About::QuickAssist { .. })).map(|f| f.what.as_str()).collect();
                    let words = if kept.is_empty() { crate::findings::remote_none(&built, self.svc.list.tools.len()) } else { format!("Nothing new: {} kept on purpose (under Kept).", kept.join(", ")) };
                    models.push(note(words, 0));
                    refs.push(RowRef::Note);
                }
                if g == Group::System {
                    // Each place not read whole, with why.
                    for (words, tone) in crate::findings::place_notes(&built) {
                        models.push(note(words, tone));
                        refs.push(RowRef::Note);
                    }
                }
            }
            for (i, m) in models.iter_mut().enumerate() {
                m.id = i as i32;
            }
            let summary = crate::findings::summary(&built);
            let tone = crate::findings::tone(&built);
            let mut checked = crate::findings::checked_line(&built);
            if st.scan.sign_total > 0 {
                let done = st.scan.signed_count().min(st.scan.sign_total);
                if done < st.scan.sign_total {
                    checked = format!("Checking signatures {done} of {} · {checked}", st.scan.sign_total);
                }
            }
            let empty = String::new();
            (models, refs, summary, tone, checked, empty)
        };
        {
            let mut st = self.st.borrow_mut();
            // A selection that went away (a new scan, kept moved it) stays by its key if there.
            if st.sel.as_ref().is_some_and(|k| !built.findings.iter().any(|f| &f.key == k)) && st.scan.finished.is_some() {
                st.sel = None;
            }
            st.rows = refs;
            st.built = built;
        }
        if self.rows.row_count() == models.len() {
            for (i, m) in models.into_iter().enumerate() {
                if self.rows.row_data(i).as_ref() != Some(&m) {
                    self.rows.set_row_data(i, m);
                }
            }
        } else {
            self.rows.set_vec(models);
        }
        ui.set_summary(s(summary));
        ui.set_summary_tone(tone);
        ui.set_checked_line(s(checked));
        ui.set_rows_empty(s(empty));
        {
            let st = self.st.borrow();
            ui.set_admin_text(s(self.queue_text(&st.queue)));
            ui.set_admin_busy(st.busy);
            ui.set_has_report(st.report_ready());
        }
        self.show_detail();
        self.refresh_status();
        self.refresh_journal();
    }

    fn queue_text(&self, q: &[Queued]) -> String {
        if q.is_empty() {
            return String::new();
        }
        let mut jobs: Vec<Job> = q.iter().map(|x| x.job).collect();
        jobs.sort();
        jobs.dedup();
        let kinds: Vec<&str> = jobs.iter().map(|j| j.words()).collect();
        format!("{} need{} administrator rights ({}): one Windows prompt per kind", text::count(q.len(), "action", "actions"), if q.len() == 1 { "s" } else { "" }, kinds.join(", "))
    }

    fn refresh_status(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        let mut parts: Vec<String> = Vec::new();
        if self.svc.setup.portable.is_some() {
            parts.push(if st.read_only { "Portable (read-only)".into() } else { "Portable".into() });
        }
        if st.busy {
            parts.push(st.busy_words.clone());
        } else if let Some(t) = st.scan.finished {
            let lt = self.local(t);
            let sec = lt.rem_euclid(86_400);
            parts.push(format!("Scanned {:02}:{:02}:{:02}", sec / 3600, (sec / 60) % 60, sec % 60));
        } else {
            parts.push("Scanning…".into());
        }
        if let Some(b) = &st.scan.look.browsers {
            let profiles: usize = b.iter().map(|x| x.profiles.as_ref().map(|p| p.len()).unwrap_or(0)).sum();
            parts.push(format!("{}, {}", text::count(b.len(), "browser", "browsers"), text::count(profiles, "profile", "profiles")));
        }
        if st.scan.look.tasks.is_some() && !st.busy {
            parts.push(match (st.full, st.hidden_tasks) {
                (true, Some(h)) => format!("{} hidden from this account (read by Full scan)", text::count(h, "task", "tasks")),
                _ => "tasks as this account sees them: Full scan reads the hidden ones".into(),
            });
        }
        ui.set_status_left(s(parts.join(" · ")));
        ui.set_status_right(s(format!("look back {} day{}", st.prefs.days(), if st.prefs.days() == 1 { "" } else { "s" })));
        ui.set_busy(st.busy);
    }

    fn set_busy(&self, on: bool, words: &str) {
        {
            let mut st = self.st.borrow_mut();
            st.busy = on;
            st.busy_words = words.to_string();
        }
        if let Some(ui) = self.ui() {
            ui.set_busy(on);
            ui.set_admin_busy(on);
        }
        self.refresh_status();
    }

    fn selected(&self) -> Option<crate::findings::Finding> {
        let st = self.st.borrow();
        let k = st.sel.as_ref()?;
        st.built.findings.iter().find(|f| &f.key == k).cloned()
    }

    fn queued_for(&self, key: &str, change: &Change) -> bool {
        self.st.borrow().queue.iter().any(|q| q.key == key && &q.change == change)
    }

    /// The buttons a finding offers, each with whether it can be pressed now.
    fn action_items(&self, f: &crate::findings::Finding) -> Vec<ActionItem> {
        let st = self.st.borrow();
        let installed = st.scan.look.installed.as_ref().map(|i| i.0.clone()).unwrap_or_default();
        drop(st);
        f.actions
            .iter()
            .map(|a| {
                let mut label = a.label();
                let mut tip = String::new();
                let mut enabled = true;
                match a {
                    Action::Uninstall { index, .. } => {
                        if let Some(p) = installed.get(*index) {
                            tip = format!("Runs {}'s own uninstaller", text::clean(&p.name));
                        }
                    }
                    Action::Clean { .. } if self.st.borrow().read_only => {
                        enabled = false;
                        tip = "Portable, read-only: no backup can be kept, so the cleaner is off".into();
                    }
                    _ => {}
                }
                let queued: Vec<Change> = self.changes_for(a).into_iter().map(|(c, _)| c).filter(|c| c.job().is_some()).collect();
                if !queued.is_empty() && queued.iter().all(|c| self.queued_for(&f.key, c)) {
                    label = format!("Take back: {}", label.trim_end_matches('…'));
                    tip = "Queued for administrator rights: press to take it back".into();
                }
                if a.admin() && tip.is_empty() {
                    tip = "Needs administrator rights: queued, and Apply asks once per kind".into();
                }
                ActionItem { label: s(label), enabled, tip: s(tip) }
            })
            .collect()
    }

    fn show_detail(&self) {
        let Some(ui) = self.ui() else { return };
        let Some(f) = self.selected() else {
            ui.set_detail(DetailInfo::default());
            self.pairs.set_vec(Vec::new());
            self.acts.set_vec(Vec::new());
            return;
        };
        let mut p: Vec<DetailPair> = Vec::new();
        let when = f.when.as_ref().map(|w| format!("{} ({})", dates::time_text(self.local(w.at)), w.source)).unwrap_or_else(|| "unknown".into());
        p.push(DetailPair { key: s("When"), value: s(when), mono: false, tone: 0 });
        if !f.signed.is_empty() {
            let tone = if f.signed.starts_with("signature broken") || f.signed == "file missing" { 3 } else if f.signed == "not signed" { 2 } else { 0 };
            p.push(DetailPair { key: s("Signed"), value: s(&f.signed), mono: false, tone });
        }
        if f.what.chars().count() > 40 {
            p.push(DetailPair { key: s("Name"), value: s(&f.what), mono: false, tone: 0 });
        }
        for (k, v) in &f.facts {
            let mono = v.contains('\\') || v.contains("://") || matches!(k.as_str(), "Command" | "Expanded" | "Target" | "Registry" | "File" | "Extension id" | "Line" | "SID");
            let tone = if k == "No valid signature" || k == "Running now" { 3 } else { 0 };
            p.push(DetailPair { key: s(k), value: s(v), mono, tone });
        }
        let sev = App::sev_int(&f);
        let mut note = String::new();
        if f.actions.is_empty() {
            note = "Nothing to do here but look: keep it, or leave it.".into();
        }
        // Keep waits for the signer; a kept one that changed can be
        // kept as it is now, or stopped keeping.
        let waits = self.keep_waits(&f);
        let keep = if f.kept {
            "Unkeep"
        } else if waits {
            "Checking signatures…"
        } else if f.changed.is_some() {
            "Keep the new state"
        } else {
            "Keep on this PC"
        };
        let unkeep = if f.changed.is_some() { "Stop keeping" } else { "" };
        ui.set_detail(DetailInfo { shown: true, title: s(&f.what), severity: s(if f.kept { "Kept on this PC" } else { f.severity.words() }), sev, why: s(&f.why), note: s(note), keep: s(keep), keep_ok: !waits, unkeep: s(unkeep) });
        self.pairs.set_vec(p);
        let acts = self.action_items(&f);
        self.acts.set_vec(acts);
    }

    // ---------- input ----------

    fn row_clicked(&self, n: i32) {
        let row = self.st.borrow().rows.get(n.max(0) as usize).cloned();
        if let Some(RowRef::Finding(k)) = row {
            self.select(k);
        }
    }

    /// Pick a finding by its key (as a click on its row does).
    pub fn pick(&self, key: &str) {
        self.select(key.to_string());
    }

    /// A new pick: only the two rows whose mark changes and the detail panel (a
    /// click never builds or lays out the whole list).
    fn select(&self, key: String) {
        let (old, new) = {
            let mut st = self.st.borrow_mut();
            let pos = |rows: &[RowRef], k: &str| rows.iter().position(|r| matches!(r, RowRef::Finding(x) if x == k));
            let old = st.sel.as_deref().and_then(|k| pos(&st.rows, k));
            let new = pos(&st.rows, &key);
            st.sel = Some(key);
            (old, new)
        };
        for (i, on) in [(old, false), (new, true)] {
            if let Some(i) = i
                && let Some(mut r) = self.rows.row_data(i)
                && r.selected != on
            {
                r.selected = on;
                self.rows.set_row_data(i, r);
            }
        }
        self.show_detail();
    }

    /// The registry and service changes an action makes, from the look as read (empty: none, or
    /// nothing to change: already off, a switch of a form the app does not touch, or what it is
    /// could not be read). Each switch and service change is bound to the entry as the list read
    /// it (`actions::switch_off`, `actions::service_off`), and carries that reading.
    fn changes_for(&self, a: &Action) -> Vec<(Change, Option<actions::Read>)> {
        let st = self.st.borrow();
        match a {
            Action::DisableService { name, start, delayed } => {
                // The scanner's row when it lists the service (none with no reading: a Windows
                // service by name whose settings could not all be read, `scan::UNREAD_HOSTED`, has
                // no switch); else the service list's own reading (a manual one).
                let entry = st.scan.look.entries.iter().find(|e| e.location == Location::Service && e.service.as_ref().is_some_and(|s| s.name.eq_ignore_ascii_case(name)));
                let read = match entry {
                    Some(e) => e.reading(),
                    None => st.scan.look.services.as_ref().and_then(|s| s.as_ref().ok()).and_then(|all| all.iter().find(|x| x.s.name.eq_ignore_ascii_case(name))).and_then(|x| x.read.clone()),
                };
                read.map(|r| actions::service_off(name, *start, *delayed, &r)).map(|(c, r)| (c, Some(r))).into_iter().collect()
            }
            Action::SwitchOff { keys, .. } => keys.iter().filter_map(|k| st.scan.look.entries.iter().find(|e| &e.key == k)).filter_map(|e| actions::switch_off(e, self.svc.m.now())).map(|(c, r)| (c, Some(r))).collect(),
            Action::RemovePolicy { forced } => match (forced.hive, forced.value.clone()) {
                (Some(hive), Some(value)) => vec![(Change::PolicyRemove { browser: forced.browser, hive, value, data: forced.data.clone() }, None)],
                _ => Vec::new(),
            },
            _ => Vec::new(),
        }
    }

    fn detail_act(&self, i: i32) {
        let Some(f) = self.selected() else { return };
        let Some(a) = f.actions.get(i.max(0) as usize).cloned() else { return };
        if self.st.borrow().busy {
            return;
        }
        match &a {
            Action::Uninstall { index, name } => {
                let p = self.st.borrow().scan.look.installed.as_ref().and_then(|x| x.0.get(*index).cloned());
                let Some(p) = p else { return };
                let (m, key, name) = (self.svc.m.clone(), f.key.clone(), name.clone());
                self.bg(move || {
                    // Read the entry again first: it may be gone since the scan.
                    let (now, _) = crate::recent::installed(&*m);
                    let result = match now.into_iter().find(|x| x.base == p.base && x.key.eq_ignore_ascii_case(&p.key)) {
                        None => Err("its Uninstall entry is gone since the scan: scan again".to_string()),
                        Some(cur) => crate::recent::uninstaller(&*m, &cur),
                    };
                    Msg::UninstallReady { key, name, result }
                });
            }
            Action::Recycle { files } => {
                let names: Vec<String> = files.iter().map(|b| b.path.file_name().map(|n| text::clean(&n.to_string_lossy())).unwrap_or_default()).collect();
                let running: usize = files.iter().map(|b| b.procs.len()).sum();
                let (title, ok) = if running > 0 { ("End it and move it to the Recycle Bin?", "End it and move it") } else { ("Move to the Recycle Bin?", "Move to Recycle Bin") };
                let body = if running > 0 {
                    format!("{} {} running: {} ended first ({}), then {} to the Recycle Bin, where {} can be restored from.", names.join(", "), if names.len() == 1 { "is" } else { "are" }, if names.len() == 1 { "it is" } else { "they are" }, text::count(running, "process", "processes"), if names.len() == 1 { "it goes" } else { "they go" }, if names.len() == 1 { "it" } else { "they" })
                } else {
                    format!("{} {} to the Recycle Bin; {} can be restored from there.", names.join(", "), if names.len() == 1 { "goes" } else { "go" }, if names.len() == 1 { "it" } else { "they" })
                };
                let detail = files.iter().map(|b| text::path(&b.path)).collect::<Vec<_>>().join("\n");
                self.st.borrow_mut().confirm = Some(Confirm::Recycle { key: f.key.clone(), name: f.what.clone(), files: files.clone() });
                self.show_confirm(ConfirmInfo { shown: true, title: s(title), body: s(body), detail: s(detail), ok: s(ok), danger: true, ..ConfirmInfo::default() });
            }
            Action::OpenExtensions { browser, folder, id } => self.open_browser(*browser, folder, &browser.extension_page(id)),
            Action::OpenNotifications { profile } => {
                if let Some((b, folder)) = self.profile_of(profile) {
                    self.open_browser(b, &folder, b.notification_page());
                }
            }
            Action::Clean { profile } => self.open_clean(profile),
            Action::OpenSettings { uri } => {
                let m = self.svc.m.clone();
                let uri = uri.clone();
                self.bg(move || match m.shell_open(&uri) {
                    Ok(()) => Msg::Told(String::new(), ToastKind::Info),
                    Err(e) => Msg::Told(format!("Settings could not be opened: {e}"), ToastKind::Error),
                });
            }
            Action::OpenFolder { path } => (self.svc.reveal)(path),
            Action::DisableService { .. } | Action::SwitchOff { .. } | Action::RemovePolicy { .. } => {
                let changes = self.changes_for(&a);
                if changes.is_empty() {
                    self.toast(&format!("{}: nothing to switch (it is off already, its switch has a form VibeScamCheck does not touch, or what it runs could not be read).", f.what), ToastKind::Info, None);
                    return;
                }
                // Queued ones toggle (pressing again takes them back); the rest run at once (a
                // task of the user's own too, as its "Switch off" says).
                let changes: Vec<_> = {
                    let st = self.st.borrow();
                    changes.into_iter().map(|(c, r)| (c.route(&st.scan.look.entries), c, r)).collect()
                };
                let all_queued = changes.iter().filter(|(j, ..)| j.is_some()).all(|(_, c, _)| self.queued_for(&f.key, c)) && changes.iter().any(|(j, ..)| j.is_some());
                let mut direct = Vec::new();
                {
                    let mut st = self.st.borrow_mut();
                    for (job, change, read) in changes {
                        match job {
                            Some(job) => {
                                if all_queued {
                                    st.queue.retain(|q| !(q.key == f.key && q.change == change));
                                } else if !st.queue.iter().any(|q| q.key == f.key && q.change == change) {
                                    st.queue.push(Queued { key: f.key.clone(), name: f.what.clone(), job, change, read });
                                }
                            }
                            None if !all_queued => direct.push(Item { key: f.key.clone(), name: f.what.clone(), change, undo_of: None, read }),
                            None => {}
                        }
                    }
                }
                if direct.is_empty() {
                    self.render();
                } else {
                    self.run_batch(direct, Vec::new(), "Changing…");
                }
            }
        }
    }

    fn profile_of(&self, profile: &str) -> Option<(Kind, String)> {
        let st = self.st.borrow();
        for b in st.scan.look.browsers.as_deref().unwrap_or(&[]) {
            if let Ok(ps) = &b.profiles {
                for p in ps {
                    if p.key() == profile {
                        return Some((b.kind, p.launch_name()));
                    }
                }
            }
        }
        None
    }

    /// Start a browser on a page, in a profile (Chromium's `--profile-directory`).
    fn open_browser(&self, b: Kind, folder: &str, page: &str) {
        let m = self.svc.m.clone();
        let (folder, page) = (folder.to_string(), page.to_string());
        self.bg(move || {
            let Some(exe) = crate::browsers::exe_path(&*m, b) else { return Msg::Told(format!("{}'s program could not be found.", b.name()), ToastKind::Error) };
            let args = if b == Kind::Firefox { vec![page] } else { vec![format!("--profile-directory={folder}"), page] };
            match m.start(&exe, &args) {
                Ok(()) => Msg::Told(String::new(), ToastKind::Info),
                Err(e) => Msg::Told(format!("{} could not be started: {e}", b.name()), ToastKind::Error),
            }
        });
    }

    /// Keep is not offered while the signer still checks any of the finding's
    /// files (its identity, size or signer not known yet): a print without them is no keep.
    fn keep_waits(&self, f: &crate::findings::Finding) -> bool {
        !f.kept && self.st.borrow().scan.signs_pending() > 0 && f.print.files.iter().any(|x| x.id.is_none() || x.size.is_none() || x.signer.is_none())
    }

    /// Keep the selected finding as it is now, or (kept) unkeep it.
    fn detail_keep(&self) {
        let Some(f) = self.selected() else { return };
        if self.keep_waits(&f) {
            return;
        }
        self.set_kept(&f, !f.kept);
    }

    /// "Stop keeping" a kept finding that changed: judged afresh, not kept again.
    fn detail_unkeep(&self) {
        let Some(f) = self.selected() else { return };
        if f.kept || f.changed.is_some() {
            self.set_kept(&f, false);
        }
    }

    fn set_kept(&self, f: &crate::findings::Finding, keep: bool) {
        let guid = self.st.borrow().guid.clone();
        if guid.is_empty() {
            return;
        }
        let kept = !keep;
        {
            let mut st = self.st.borrow_mut();
            if kept {
                st.kept.unkeep(&guid, &f.key);
            } else {
                st.kept.keep(&guid, &f.key, f.print.clone());
            }
        }
        let store = self.kept_store.clone();
        let (g, k, print) = (guid, f.key.clone(), f.print.clone());
        let work = move || {
            store.change(Arc::new(move |x: &mut Kept| if kept { x.unkeep(&g, &k) } else { x.keep(&g, &k, print.clone()) }));
            // A read-only file planted at kept.json's lock name: the change waits in memory and
            // the window says so once (the family's rule; empty: nothing to say).
            Msg::Told(if store.take_not_ours() { KEPT_NOT_OURS.to_string() } else { String::new() }, ToastKind::Error)
        };
        if self.svc.manual {
            let m = work();
            self.handle(m);
        } else {
            self.worker(work);
        }
        self.toast(&if kept { format!("{} is no longer kept: it is judged again.", f.what) } else { format!("{} is kept on this PC: it moves to Kept and the sheet lists it as kept on purpose.", f.what) }, ToastKind::Ok, None);
        self.rebuild();
    }

    fn ctx(&self) -> Ctx {
        let st = self.st.borrow();
        Ctx { m: self.svc.m.clone(), elevator: self.svc.elevator.clone(), journal: self.journal_store.clone(), guid: if st.guid.is_empty() { "unknown-pc".into() } else { st.guid.clone() }, session: self.session.clone(), now: self.svc.now.clone(), offset: self.svc.offset.clone(), local_data: self.svc.setup.paths.local_data.clone(), portable: self.svc.setup.portable.is_some(), elevated: st.elevated }
    }

    fn run_batch(&self, direct: Vec<Item>, admin: Vec<(Job, Vec<Item>)>, words: &str) {
        self.run_undo(Vec::new(), direct, admin, words);
    }

    /// A batch, with clean-ups to undo first (`Ctx::undo_batch`): one worker, one answer, so
    /// the window stays busy until all of it is done.
    fn run_undo(&self, cleans: Vec<Record>, direct: Vec<Item>, admin: Vec<(Job, Vec<Item>)>, words: &str) {
        if cleans.is_empty() && direct.is_empty() && admin.is_empty() {
            return;
        }
        let words = if admin.is_empty() { words.to_string() } else { format!("{words} Windows asks for administrator rights ({} prompt{})", admin.len(), if admin.len() == 1 { "" } else { "s" }) };
        self.st.borrow_mut().busy_keys = cleans.iter().map(|r| r.key.clone()).chain(direct.iter().chain(admin.iter().flat_map(|(_, v)| v.iter())).map(|i| i.key.clone())).collect();
        self.set_busy(true, &words);
        self.render();
        let ctx = self.ctx();
        let epoch = self.st.borrow().scan.epoch;
        let hwnd = (self.svc.hwnd)();
        self.bg(move || ctx.undo_batch(cleans, direct, admin, epoch, hwnd));
    }

    fn apply(&self) {
        if self.st.borrow().busy {
            return;
        }
        let queue = self.st.borrow().queue.clone();
        let mut jobs: Vec<(Job, Vec<Item>)> = Vec::new();
        for q in queue {
            let it = Item { key: q.key, name: q.name, change: q.change, undo_of: None, read: q.read };
            match jobs.iter_mut().find(|(j, v)| *j == q.job && v.len() < crate::helper::MAX_ITEMS) {
                Some((_, v)) => v.push(it),
                None => jobs.push((q.job, vec![it])),
            }
        }
        jobs.sort_by_key(|(j, _)| *j);
        self.run_batch(Vec::new(), jobs, "Applying…");
    }

    fn discard(&self) {
        if self.st.borrow().busy {
            return;
        }
        self.st.borrow_mut().queue.clear();
        self.render();
    }

    /// A batch came back: the queue lets go of what was tried, the journal is read again,
    /// anything not done is said, and the PC is scanned again.
    fn changed(&self, done: Vec<Done>, errors: Vec<String>, notes: Vec<String>, warn: Vec<String>, declined: bool) {
        let mut not_done: Vec<String> = Vec::new();
        let mut queued: Vec<String> = Vec::new();
        let mut any = false;
        {
            let mut st = self.st.borrow_mut();
            for d in &done {
                match &d.status {
                    None => {}
                    Some(status) => {
                        st.queue.retain(|q| !(q.key == d.item.key && q.change == d.item.change));
                        match status {
                            Status::Done => any = true,
                            // A task of the user's own Windows would not let this account switch:
                            // the helper's, as 0.2.5 sent every task.
                            Status::Failed(w) if w == actions::TASK_NEEDS_ADMIN && d.item.undo_of.is_none() && d.item.change.job() == Some(Job::TaskSet) => {
                                st.queue.push(Queued { key: d.item.key.clone(), name: d.item.name.clone(), job: Job::TaskSet, change: d.item.change.clone(), read: d.item.read.clone() });
                                queued.push(d.item.name.clone());
                            }
                            Status::Failed(w) => not_done.push(format!("{}: {w}", d.item.name)),
                            Status::Pending => not_done.push(format!("{}: unknown whether it was made (the journal settles it at the next start)", d.item.name)),
                        }
                    }
                }
            }
            st.busy = false;
            st.busy_words.clear();
            st.busy_keys.clear();
            st.journal = self.journal_store.current();
        }
        for e in &errors {
            self.toast(e, if declined { ToastKind::Info } else { ToastKind::Error }, None);
        }
        for n in &notes {
            self.toast(n, ToastKind::Info, None);
        }
        if !queued.is_empty() {
            let words = if queued.len() == 1 { format!("{}, so it waits for Apply, which asks for administrator rights.", actions::TASK_NEEDS_ADMIN) } else { "Windows lets only an administrator change these tasks, so they wait for Apply, which asks for administrator rights.".to_string() };
            self.toast(&format!("{}: {words}", queued.join(", ")), ToastKind::Info, None);
        }
        if !not_done.is_empty() {
            let tried = done.iter().filter(|d| d.status.is_some()).count();
            let head = if tried == 1 { "Not done".to_string() } else { format!("{} of {tried} changes were not made", not_done.len()) };
            self.toast(&format!("{head}: {}", not_done.join("; ")), ToastKind::Error, None);
        } else if any {
            let n = done.iter().filter(|d| d.status == Some(Status::Done)).count();
            self.toast(&format!("Done: {}. Every change is in the Journal.", if n == 1 { done.iter().find(|d| d.status == Some(Status::Done)).map(|d| d.item.change.words()).unwrap_or_default() } else { format!("{n} changes") }), ToastKind::Ok, None);
        }
        // After the batch's own toast, as errors (10 s), one each (never evicted by a
        // note per item, never hidden behind the green "Done").
        for w in &warn {
            self.toast(w, ToastKind::Error, None);
        }
        if !self.st.borrow().read_only && self.journal_store.unwritten() > 0 {
            self.toast("The journal could not be saved: it is kept in memory, and Undo works until VibeScamCheck closes.", ToastKind::Error, None);
        }
        self.tell_garbled();
        self.set_busy(false, "");
        self.close_dialogs_after_change();
        if any {
            self.scan();
        } else {
            self.render();
        }
    }

    fn close_dialogs_after_change(&self) {
        let had_clean = self.st.borrow_mut().clean.take().is_some();
        if had_clean && let Some(ui) = self.ui() {
            ui.set_clean(CleanInfo::default());
        }
    }

    // ---------- confirm ----------

    fn show_confirm(&self, c: ConfirmInfo) {
        if let Some(ui) = self.ui() {
            ui.set_confirm(c);
        }
    }

    fn uninstall_ready(&self, key: String, name: String, result: Result<Uninstaller, String>) {
        match result {
            Err(e) => self.toast(&format!("{name} cannot be uninstalled from here: {e}. Settings, Apps, can try."), ToastKind::Error, None),
            Ok(u) => {
                let shown = u.shown.clone();
                self.st.borrow_mut().confirm = Some(Confirm::Uninstall { key, name: name.clone(), u });
                self.show_confirm(ConfirmInfo { shown: true, title: s(format!("Uninstall {name}?")), body: s("Its own uninstaller starts and may ask for administrator rights itself. When it ends, the PC is scanned again. There is no undo: to have it back, reinstall it from the maker's site."), detail: s(shown), ok: s("Uninstall"), danger: true, ..ConfirmInfo::default() });
            }
        }
    }

    fn confirm_ok(&self) {
        let c = self.st.borrow_mut().confirm.take();
        self.show_confirm(ConfirmInfo::default());
        let Some(c) = c else { return };
        let ctx = self.ctx();
        let hwnd = (self.svc.hwnd)();
        match c {
            Confirm::Uninstall { key, name, u } => {
                self.set_busy(true, &format!("Uninstalling {name}: its uninstaller is running…"));
                self.bg(move || ctx.uninstall(key, name, u, hwnd));
            }
            Confirm::Recycle { key, name, files } => {
                self.set_busy(true, "Moving to the Recycle Bin…");
                self.bg(move || ctx.recycle(key, name, files, hwnd));
            }
            Confirm::DeleteBackups => {
                // A backup left is said, with why and where, never a green count.
                let (list, guid) = {
                    let st = self.st.borrow();
                    (self.own_kept(&st), st.guid.clone())
                };
                self.delete_due(list, guid, "Delete backups in the Journal can try again.");
            }
            Confirm::Due(list) => {
                let guid = self.st.borrow().guid.clone();
                self.delete_due(list, guid, "VibeScamCheck asks again at the next start.");
            }
        }
    }

    /// Delete these kept backups in the background and say how it went (`delete_kept`). A
    /// dropped PC's records that no longer name a backup go too (it was said as removed
    /// once, when it was dropped).
    fn delete_due(&self, list: Vec<actions::Due>, guid: String, then: &'static str) {
        if self.st.borrow().read_only {
            self.toast("Portable, read-only: nothing is deleted here, so the kept backups stay.", ToastKind::Info, None);
            return;
        }
        let local = self.svc.setup.paths.local_data.clone();
        let journal = self.journal_store.clone();
        let portable = self.svc.setup.portable.is_some();
        let offset = self.svc.offset.clone();
        self.bg(move || {
            let local_time = move |t: i64| t + offset(t);
            let (words, kind) = delete_kept(&local, &journal, &list, &guid, &local_time, portable, then);
            let dropped: Vec<String> = list.iter().filter(|d| d.dropped).map(|d| d.pc.clone()).collect();
            if !dropped.is_empty() {
                journal.change(Arc::new(move |x: &mut Journal| x.forget_pcs(&dropped)));
            }
            Msg::Deleted(words, kind)
        });
    }

    fn confirm_cancel(&self) {
        self.st.borrow_mut().confirm = None;
        self.show_confirm(ConfirmInfo::default());
    }

    // ---------- the notification cleaner ----------

    fn open_clean(&self, profile: &str) {
        let found = {
            let st = self.st.borrow();
            let mut out = None;
            for b in st.scan.look.browsers.as_deref().unwrap_or(&[]) {
                if let Ok(ps) = &b.profiles {
                    for p in ps {
                        if p.key() == profile
                            && let Ok(r) = &p.read {
                                let sites: Vec<(String, String, Option<i64>, bool)> = r.allowed().map(|x| (x.key.clone(), x.shown.clone(), x.modified, true)).collect();
                                out = Some(CleanDlg { seq: 0, profile: profile.to_string(), browser: b.kind, dir: p.dir.clone(), folder: p.folder.clone(), display: p.display.clone(), sites, stop: true, state: BrowserState::Checking });
                            }
                    }
                }
            }
            out
        };
        let Some(mut d) = found else { return };
        let seq = {
            let mut st = self.st.borrow_mut();
            st.clean_seq += 1;
            st.clean_seq
        };
        d.seq = seq;
        let (m, b, dir) = (self.svc.m.clone(), d.browser, d.dir.clone());
        self.st.borrow_mut().clean = Some(d);
        self.show_clean();
        self.bg(move || Msg::CleanState { seq, state: Ctx::browser_state(&*m, b, &dir), ended: false });
    }

    fn show_clean(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        let Some(d) = &st.clean else {
            ui.set_clean(CleanInfo::default());
            return;
        };
        let b = d.browser.name();
        let (state, tone, end) = match &d.state {
            BrowserState::Checking => (format!("Checking whether {b} is running…"), 1, String::new()),
            BrowserState::Closed => (format!("{b} is closed: its files can be changed."), 0, String::new()),
            BrowserState::Running(own, others) if !own.is_empty() => (format!("{b} is running ({}{}). It must be closed first: close it, or end its processes here ({b} will close, background ones included).", text::count(own.len(), "process", "processes"), if *others { ", and another account's" } else { "" }), 2, format!("End {b}'s processes")),
            BrowserState::Running(_, true) => (format!("{b} is running for another account: it cannot be ended from here. Clean up when that account has closed it."), 3, String::new()),
            BrowserState::Running(..) => (format!("{b} is running on this profile: close it first, then come back."), 2, String::new()),
            BrowserState::Unknown(e) => (format!("Whether {b} is running could not be told ({e}): nothing is changed while that is not known."), 3, String::new()),
        };
        let ticked = d.sites.iter().filter(|x| x.3).count();
        let can = d.state == BrowserState::Closed && (ticked > 0 || d.stop) && !st.read_only;
        let note = if st.read_only { "Portable, read-only: no backup can be kept, so the cleaner is off.".to_string() } else { clean_note(self.svc.setup.portable.is_some()) };
        ui.set_clean(CleanInfo { shown: true, title: s(format!("Clean up notifications · {b} · {}", d.display)), state: s(state), state_tone: tone, stop_asking: d.stop, can_clean: can, end: s(end), note: s(note) });
        let rows: Vec<SiteRow> = d.sites.iter().enumerate().map(|(i, x)| SiteRow { id: i as i32, origin: s(&x.1), when: s(x.2.map(|t| dates::day_text(self.local(t))).unwrap_or_default()), ticked: x.3 }).collect();
        drop(st);
        self.sites.set_vec(rows);
    }

    fn clean_state(&self, seq: u64, state: BrowserState, ended: bool) {
        // The job that ended the browser's processes set busy: it ends here, also when the dialog
        // was cancelled meanwhile (Cancel or Esc while "Ending the browser's
        // processes…" left the window busy until a restart).
        if ended {
            self.set_busy(false, "");
        }
        {
            let mut st = self.st.borrow_mut();
            match st.clean.as_mut() {
                Some(d) if d.seq == seq => d.state = state,
                _ => return,
            }
        }
        self.set_busy(false, "");
        self.show_clean();
    }

    fn clean_site_toggled(&self, i: i32) {
        if let Some(d) = self.st.borrow_mut().clean.as_mut()
            && let Some(x) = d.sites.get_mut(i.max(0) as usize) {
                x.3 = !x.3;
            }
        self.show_clean();
    }

    fn clean_stop_toggled(&self) {
        if let Some(d) = self.st.borrow_mut().clean.as_mut() {
            d.stop = !d.stop;
        }
        self.show_clean();
    }

    fn clean_end(&self) {
        let (seq, procs, b, dir) = {
            let mut st = self.st.borrow_mut();
            let Some(d) = st.clean.as_mut() else { return };
            let BrowserState::Running(own, _) = &d.state else { return };
            let procs = own.clone();
            d.state = BrowserState::Checking;
            (d.seq, procs, d.browser, d.dir.clone())
        };
        self.set_busy(true, "Ending the browser's processes…");
        self.show_clean();
        let m = self.svc.m.clone();
        self.bg(move || {
            for p in &procs {
                let _ = m.end_process(p.pid, p.start);
            }
            std::thread::sleep(Duration::from_millis(if procs.is_empty() { 0 } else { 300 }));
            Msg::CleanState { seq, state: Ctx::browser_state(&*m, b, &dir), ended: true }
        });
    }

    fn clean_go(&self) {
        let d = {
            let st = self.st.borrow();
            match &st.clean {
                Some(d) if d.state == BrowserState::Closed && !st.read_only => d.clone(),
                _ => return,
            }
        };
        self.set_busy(true, &format!("Cleaning up {}'s notifications…", d.browser.name()));
        let ctx = self.ctx();
        self.bg(move || ctx.clean(d));
    }

    /// Not while a job runs: a browser started on the profile being cleaned up would
    /// write its own settings back over the clean-up when it closes.
    fn clean_open_settings(&self) {
        if self.st.borrow().busy {
            return;
        }
        let d = self.st.borrow().clean.clone();
        if let Some(d) = d {
            let launch = d.dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or(d.folder);
            self.open_browser(d.browser, &launch, d.browser.notification_page());
        }
    }

    fn clean_cancel(&self) {
        self.st.borrow_mut().clean = None;
        if let Some(ui) = self.ui() {
            ui.set_clean(CleanInfo::default());
        }
    }

    // ---------- the journal ----------

    fn open_journal(&self) {
        {
            let mut st = self.st.borrow_mut();
            st.journal = self.journal_store.current();
            st.journal_sel = None;
        }
        self.refresh_journal();
        if let Some(ui) = self.ui() {
            ui.set_journal_open(true);
        }
    }

    fn refresh_journal(&self) {
        let Some(ui) = self.ui() else { return };
        let st = self.st.borrow();
        let recs = st.journal.newest_first(&st.guid);
        let mut rows = Vec::with_capacity(recs.len());
        for r in &recs {
            let undone = st.journal.undone_by(&r.id).is_some();
            let (status, tone) = match (&r.status, undone) {
                (Status::Done, true) => ("undone".to_string(), 3),
                (Status::Done, false) => (if r.undo_of.is_some() { "done (an undo)".to_string() } else { "done".to_string() }, 0),
                (Status::Pending, _) => ("pending".to_string(), 1),
                (Status::Failed(w), _) => (format!("not done: {}", text::clean_max(w, 80)), 2),
            };
            let what = text::clean(&r.name);
            let change = format!("{}{}", r.change.words(), r.settled.as_ref().map(|n| format!(" · {n}")).unwrap_or_default());
            let when = dates::time_text(self.local(r.time));
            rows.push(JournalRow { id: s(&r.id), when: s(&when), what: s(&what), change: s(&change), status: s(&status), tone, selected: st.journal_sel.as_deref() == Some(r.id.as_str()), a11y: s(format!("{when}, {status}, {change}")) });
        }
        let sel = st.journal_sel.as_deref();
        let (can, tip) = match sel.map(|id| st.journal.can_undo(id)) {
            Some(Ok(_)) => (true, "Put back what was there, only while it still holds what VibeScamCheck wrote".to_string()),
            Some(Err(e)) => (false, e.words().to_string()),
            None => (false, "Pick a change first".to_string()),
        };
        let any_session = recs.iter().any(|r| r.session == self.session && st.journal.can_undo(&r.id).is_ok());
        // The same rule as `own_kept`: only a path the app makes is offered; any other is
        // said in the tip, never opened.
        let recorded = sel.and_then(|id| st.journal.get(id)).and_then(|r| if let Change::Clean(d) = &r.change { d.backup.as_deref() } else { None });
        let has_backup = recorded.is_some_and(|b| cleaner::backup_here(&self.svc.setup.paths.local_data, b).is_some());
        let backup_tip = if recorded.is_some() && !has_backup { "Its backup's path is not one VibeScamCheck makes, so it is not opened from here" } else { "The browser files as they were before the clean-up" };
        let kept_backups = self.own_kept(&st).len();
        let has_backups = kept_backups > 0;
        let mut note = if recs.is_empty() {
            "Every change VibeScamCheck makes on this PC is written here first, with what was there before.".to_string()
        } else {
            format!("{} on this PC, newest first. Undo puts back what was there, only while it still holds what VibeScamCheck wrote.", text::count(recs.len(), "change", "changes"))
        };
        // When a kept backup goes, said where it is kept.
        if has_backups {
            note.push_str(&format!(" {} kept, as the way back. {}", text::count(kept_backups, "clean-up backup", "clean-up backups"), backup_goes(self.svc.setup.portable.is_some())));
        }
        drop(st);
        self.jrows.set_vec(rows);
        ui.set_journal_note(s(note));
        ui.set_journal_can_undo(can);
        ui.set_journal_undo_tip(s(tip));
        ui.set_journal_can_undo_all(any_session);
        ui.set_journal_has_backup(has_backup);
        ui.set_journal_backup_tip(s(backup_tip));
        ui.set_journal_has_backups(has_backups);
    }

    fn journal_picked(&self, id: &str) {
        self.st.borrow_mut().journal_sel = Some(id.to_string());
        self.refresh_journal();
    }

    /// A key in the journal's list: `delta` rows down (up when negative; Home and End
    /// send a big one), from the picked row, kept inside the list; with none picked, the first
    /// row (the last for End). The row now picked, as the list shows it; -1 for an empty list.
    fn journal_moved(&self, delta: i32) -> i32 {
        let (ids, cur) = {
            let st = self.st.borrow();
            let ids: Vec<String> = st.journal.newest_first(&st.guid).iter().map(|r| r.id.clone()).collect();
            let cur = st.journal_sel.as_ref().and_then(|s| ids.iter().position(|i| i == s));
            (ids, cur)
        };
        let Some(last) = ids.len().checked_sub(1) else { return -1 };
        let to = match cur {
            Some(c) => (c as i64 + i64::from(delta)).clamp(0, last as i64) as usize,
            None if delta > 1 => last,
            None => 0,
        };
        self.journal_picked(&ids[to]);
        to as i32
    }

    /// Undo `ids`: clean-ups in the app, the rest routed (direct or by admin job).
    fn undo(&self, ids: &[String]) {
        if self.st.borrow().busy {
            return;
        }
        let mut direct = Vec::new();
        let mut admin: Vec<(Job, Vec<Item>)> = Vec::new();
        let mut cleans: Vec<Record> = Vec::new();
        {
            let st = self.st.borrow();
            for id in ids {
                let Ok(change) = st.journal.undo_change(id) else { continue };
                let Some(r) = st.journal.get(id) else { continue };
                if matches!(change, Change::CleanUndo { .. }) {
                    cleans.push(r.clone());
                    continue;
                }
                let item = Item { key: r.key.clone(), name: r.name.clone(), change: change.clone(), undo_of: Some(id.clone()), read: None };
                // A task of the user's own goes direct; every other task through the helper, and
                // so does an own task whose switch the helper made (its record names the
                // helper's: as 0.2.5 made it, or because Windows would not let this account).
                match change.route(&st.scan.look.entries).or_else(|| r.seal.as_ref().and(change.job())) {
                    Some(job) => match admin.iter_mut().find(|(j, v)| *j == job && v.len() < crate::helper::MAX_ITEMS) {
                        Some((_, v)) => v.push(item),
                        None => admin.push((job, vec![item])),
                    },
                    _ => direct.push(item),
                }
            }
        }
        admin.sort_by_key(|(j, _)| *j);
        let words = if direct.is_empty() && admin.is_empty() { "Undoing the clean-up…" } else { "Undoing…" };
        self.run_undo(cleans, direct, admin, words);
    }

    fn journal_undo(&self) {
        let Some(id) = self.st.borrow().journal_sel.clone() else { return };
        self.undo(&[id]);
    }

    fn journal_undo_all(&self) {
        let ids: Vec<String> = {
            let st = self.st.borrow();
            st.journal.newest_first(&st.guid).into_iter().filter(|r| r.session == self.session && st.journal.can_undo(&r.id).is_ok()).map(|r| r.id.clone()).collect()
        };
        self.undo(&ids);
    }

    fn journal_open_backup(&self) {
        let dir = {
            let st = self.st.borrow();
            st.journal_sel.as_deref().and_then(|id| st.journal.get(id)).and_then(|r| if let Change::Clean(d) = &r.change { d.backup.clone() } else { None })
        };
        // Where it is now, whatever letter the stick had when it was made.
        if let Some(d) = dir.and_then(|d| cleaner::backup_here(&self.svc.setup.paths.local_data, &d)) {
            (self.svc.reveal)(&d);
        }
    }

    /// This PC's kept backups as the window counts and offers them: only those whose
    /// recorded path is one VibeScamCheck makes (`cleaner::backup_here`), as the start-up list.
    /// A record naming any other path is never counted, offered or touched, and stays as it is.
    fn own_kept(&self, st: &State) -> Vec<actions::Due> {
        let local = &self.svc.setup.paths.local_data;
        st.journal
            .records
            .iter()
            .filter(|r| r.pc == st.guid)
            .filter_map(|r| if let Change::Clean(d) = &r.change { d.backup.clone().map(|b| actions::Due { backup: b, pc: r.pc.clone(), browser: d.browser, time: r.time, dropped: false }) } else { None })
            .filter(|d| cleaner::backup_here(local, &d.backup).is_some())
            .collect()
    }

    fn journal_delete_backups(&self) {
        self.st.borrow_mut().confirm = Some(Confirm::DeleteBackups);
        self.show_confirm(ConfirmInfo { shown: true, title: s("Delete the backups for this PC?"), body: s("The clean-ups' backups hold this PC's browser settings. Once they are gone, the Journal's Undo still works (it does not need them), but the files as they were before cannot be looked at."), detail: s(""), ok: s("Delete backups"), danger: true, ..ConfirmInfo::default() });
    }

    // ---------- keys ----------

    /// Up/Down/Home/End/PageUp/PageDown move the pick among findings; F5 scans.
    pub fn key(&self, t: &str, _ctrl: bool, _shift: bool) -> bool {
        use slint::platform::Key;
        let k = |key: Key| t == SharedString::from(key).as_str();
        // As the toolbar's Scan again: not while a scan runs, or each key repeat
        // would start another full run.
        if k(Key::F5) {
            if self.st.borrow().scan.finished.is_some() {
                self.scan();
            }
            return true;
        }
        let pickable: Vec<usize> = self.st.borrow().rows.iter().enumerate().filter(|(_, r)| matches!(r, RowRef::Finding(_))).map(|(n, _)| n).collect();
        if pickable.is_empty() {
            return false;
        }
        let cur = {
            let st = self.st.borrow();
            st.rows.iter().position(|r| matches!((r, &st.sel), (RowRef::Finding(a), Some(b)) if a == b))
        };
        let at = cur.and_then(|c| pickable.iter().position(|&p| p == c));
        let target = if k(Key::DownArrow) {
            Some(at.map_or(0, |a| (a + 1).min(pickable.len() - 1)))
        } else if k(Key::UpArrow) {
            Some(at.map_or(0, |a| a.saturating_sub(1)))
        } else if k(Key::Home) {
            Some(0)
        } else if k(Key::End) {
            Some(pickable.len() - 1)
        } else if k(Key::PageDown) {
            Some(at.map_or(0, |a| (a + 10).min(pickable.len() - 1)))
        } else if k(Key::PageUp) {
            Some(at.map_or(0, |a| a.saturating_sub(10)))
        } else {
            None
        };
        let Some(tgt) = target else { return false };
        let n = pickable[tgt];
        let key = match self.st.borrow().rows.get(n) {
            Some(RowRef::Finding(k)) => k.clone(),
            _ => return true,
        };
        self.select(key);
        self.scroll_to(n);
        true
    }

    fn scroll_to(&self, n: usize) {
        let Some(ui) = self.ui() else { return };
        ui.set_scroll_to(n as i32);
        self.scroll_seq.set(self.scroll_seq.get() + 1);
        ui.set_scroll_seq(self.scroll_seq.get());
    }

    // ---------- the sheet and the report ----------

    fn sheet_input<'a>(&'a self, st: &'a State, customer: Option<&'a str>, local: &'a dyn Fn(i64) -> i64) -> crate::sheet::Input<'a> {
        let did: Vec<&Record> = st.journal.newest_first(&st.guid).into_iter().filter(|r| r.session == self.session).rev().collect();
        let finished = st.scan.finished.unwrap_or_else(|| self.now());
        crate::sheet::Input {
            pc_name: &st.pc_name,
            user: &st.user,
            when: self.local(finished),
            days: st.prefs.days(),
            customer,
            tech: st.prefs.tech.as_deref(),
            built: &st.built,
            did,
            kept_backup: self.svc.setup.portable.is_some() && !self.own_kept(st).is_empty(),
            list_checked: self.svc.list.checked,
            list_stale: self.svc.list.stale(self.now()),
            hidden_tasks: st.hidden_tasks,
            not_checked: None,
            version: crate::VERSION,
            local,
        }
    }

    /// The technician's report as English text (Copy report).
    pub fn report(&self) -> String {
        let st = self.st.borrow();
        let offset = self.svc.offset.clone();
        let local = move |t: i64| t + offset(t);
        crate::sheet::tech_text(&self.sheet_input(&st, None, &local))
    }

    /// The sheet as HTML (tests and Save sheet).
    pub fn sheet(&self, customer: Option<&str>) -> String {
        let st = self.st.borrow();
        let offset = self.svc.offset.clone();
        let local = move |t: i64| t + offset(t);
        crate::sheet::build(&self.sheet_input(&st, customer, &local))
    }

    fn copy_report(&self) -> bool {
        if !self.st.borrow().report_ready() {
            return false;
        }
        let r = self.report();
        let ok = (self.svc.copy)(&r);
        if !ok {
            self.toast("The report could not be copied (the clipboard is busy).", ToastKind::Error, None);
        }
        ok
    }

    fn save_sheet(&self) {
        if !self.st.borrow().report_ready() {
            return;
        }
        let Some(ui) = self.ui() else { return };
        ui.set_save_customer(s(""));
        ui.set_save_tech(s(self.st.borrow().prefs.tech.clone().unwrap_or_default()));
        ui.set_save(SaveInfo { shown: true });
    }

    fn save_go(&self) {
        let Some(ui) = self.ui() else { return };
        let customer = ui.get_save_customer().to_string();
        let tech = text::clean_max(&ui.get_save_tech(), 200);
        if self.st.borrow().prefs.tech.as_deref().unwrap_or("") != tech {
            let t = tech.clone();
            self.save_prefs(move |p| p.tech = (!t.is_empty()).then(|| t.clone()));
        }
        ui.set_save(SaveInfo::default());
        let finished = self.st.borrow().scan.finished.unwrap_or_else(|| self.now());
        let name = crate::sheet::file_name(&self.st.borrow().pc_name, self.local(finished));
        let Some(path) = (self.svc.save_dialog)(&name) else { return };
        // A new scan started while the dialog was open: no sheet from a build still reading.
        if !self.st.borrow().report_ready() {
            return;
        }
        let html = self.sheet((!customer.trim().is_empty()).then_some(customer.as_str()));
        self.bg(move || Msg::Saved(crate::prefs::write_atomic(&path, html.as_bytes()).map(|_| path).map_err(|e| text::clean(&e.to_string()))));
    }

    fn save_cancel(&self) {
        if let Some(ui) = self.ui() {
            ui.set_save(SaveInfo::default());
        }
    }

    // ---------- toasts ----------

    /// A toast, bottom right: errors stay 10 s, the rest 5 s. With `reveal` it offers "Show".
    pub fn toast(&self, text: &str, kind: ToastKind, reveal: Option<PathBuf>) {
        if text.is_empty() {
            return;
        }
        let id = {
            let mut st = self.st.borrow_mut();
            st.toast_seq += 1;
            let id = st.toast_seq;
            if let Some(p) = reveal.clone() {
                st.toast_paths.insert(id, p);
            }
            id
        };
        while self.toasts.row_count() >= 3 {
            let old = self.toasts.row_data(0).map(|t| t.id).unwrap_or(0);
            self.drop_toast(old);
        }
        self.toasts.push(ToastItem { id, text: s(crate::text::clean_max(&crate::text::app_words(text), 600)), kind, action: if reveal.is_some() { s("Show") } else { s("") } });
        self.arm_toast(id, if kind == ToastKind::Error { 10_000 } else { 5_000 });
    }

    fn dialog_open(&self) -> bool {
        self.ui().is_some_and(|ui| ui.get_about_open() || ui.get_journal_open() || ui.get_confirm().shown || ui.get_clean().shown || ui.get_save().shown)
    }

    fn arm_toast(&self, id: i32, ms: u64) {
        let generation = {
            let mut st = self.st.borrow_mut();
            let t = st.toast_time.entry(id).or_insert((0, ms));
            t.0 += 1;
            t.0
        };
        let w = self.me.borrow().clone();
        Timer::single_shot(Duration::from_millis(ms), move || {
            let Some(a) = w.upgrade() else { return };
            let current = a.st.borrow().toast_time.get(&id).is_some_and(|t| t.0 == generation);
            if current && !a.dialog_open() {
                a.drop_toast(id);
            }
        });
    }

    fn dialogs_closed(&self) {
        let all: Vec<(i32, u64)> = self.st.borrow().toast_time.iter().map(|(id, t)| (*id, t.1)).collect();
        for (id, ms) in all {
            self.arm_toast(id, ms);
        }
        self.ask_due();
    }

    fn drop_toast(&self, id: i32) {
        if let Some(i) = self.toasts.iter().position(|t| t.id == id) {
            self.toasts.remove(i);
        }
        self.st.borrow_mut().toast_time.remove(&id);
        self.st.borrow_mut().toast_paths.remove(&id);
    }

    fn toast_action(&self, id: i32) {
        let p = self.st.borrow().toast_paths.get(&id).cloned();
        if let Some(p) = p {
            (self.svc.reveal)(&p);
        }
        self.drop_toast(id);
    }

    // ---------- for tests ----------

    pub fn findings(&self) -> Vec<crate::findings::Finding> {
        self.st.borrow().built.findings.clone()
    }

    pub fn queued(&self) -> Vec<String> {
        self.st.borrow().queue.iter().map(|q| q.key.clone()).collect()
    }

    pub fn journal(&self) -> Journal {
        self.journal_store.current()
    }

    pub fn session(&self) -> String {
        self.session.clone()
    }

    pub fn key_of(&self, what: &str) -> Option<String> {
        self.st.borrow().built.findings.iter().find(|f| f.what == what).map(|f| f.key.clone())
    }

    /// The signers checked so far (tests: whether every one answered).
    pub fn signs_pending(&self) -> usize {
        self.st.borrow().scan.signs_pending()
    }
}
