//! VibeScamCheck-cli.exe's writer: the window's actions on a finding (`plan off|disable|policy|
//! uninstall|recycle|clean <key>...`, then `apply <plan id>`), the Journal's Undo (`undo <batch> |
//! --record <id>`), the start-up settling of a change left pending (`recover`), Keep on this PC
//! (`keep <key>... [--off]`) and the Journal's Delete backups (`backups [--delete]`). The family's
//! contract 2 and its writer rules, at window parity (the owner's direction of
//! 2026-11-25: what the person can do in the window, the companion can do, the way the window
//! does it):
//!
//! - KEYS ARE ROUTES: every `<key>` selects a finding of a FRESH scan (the one `scan` prints, by
//!   its key exactly as printed, masked or not), and the change is the window's for that finding's
//!   action, made from the look as read (`changes_for`'s rules: `actions::switch_off`,
//!   `actions::service_off`, a policy's forcelist value, `recent::uninstaller`, the finding's
//!   files and processes, the browser profile's allowed sites). Typed text never reaches a
//!   registry, service, file or program call.
//! - ROUTES: the window's direct routes are made here (this user's Run key and Startup folder,
//!   this user's policy value, a file to the Recycle Bin, this user's processes, a browser
//!   profile's notification settings, an uninstaller). What the window sends to its administrator
//!   helper (machine-wide startup entries, every scheduled task, a service, a machine-wide policy)
//!   is made in-process by the helper's own job (`helper::item`, with the helper's admin-only
//!   undo records) ONLY when the shell is already elevated; otherwise it is `needs_admin`. The
//!   command line never raises itself: no prompt, no helper process, no second start of itself.
//! - UNINSTALL: the program and arguments come from the machine's own Uninstall entry, read
//!   afresh at plan and at apply (`recent::installed`, `recent::uninstaller`, as the window reads
//!   it), never from the caller or the plan file, and only a program FILE (`.exe`/`.com` with a
//!   program's header; anything else is the window's: `needs_window`) on this PC's own disks by
//!   the strict gate (`direct::Direct`: no share, no cloud file kept online only, no drive of
//!   another kind), with `lpApplicationName` that very file (never a search). The
//!   window starts it through the shell (`run_and_wait`: the shell's "open" verb, whose shell
//!   shows an elevation prompt for a program that needs one). The command line starts the very
//!   same program and arguments with `CreateProcessW` (`Machine::start_and_wait`), waits the
//!   window's 30 minutes, and never prompts: a machine-wide program (its entry under HKLM) is
//!   `needs_admin` unless the shell is elevated, and a program Windows says needs administrator
//!   rights is not started (`needs_admin`). The uninstaller's own window and its own questions
//!   are the uninstaller's, as in the window. This is the one place the command line starts a
//!   program (besides its own background copy).
//! - THE STATE IS BOUND: a plan saves per row the change the window would make (its binding
//!   reads included). `apply` trusts nothing in the plan file: it scans afresh, plans each row
//!   again by the same rules, and acts only when the fresh row is the saved one (else `changed`).
//!   Each change then checks itself against a fresh read right before it writes (the engine's own
//!   checks).
//! - THE JOURNAL: one batch per command (`cli-<time>-<random>`); all its pending records in ONE
//!   `store_lock::update_locked` (on disk before any change: a batch whose records cannot be
//!   written first changes nothing), the outcomes in one more. The records are the window's
//!   (`actions::Record`, with `Owner`), so the window's Undo takes a command-line batch back and
//!   `undo` takes a window session back. Pending records of programs that have ended are settled at
//!   the start of `plan`, `apply`, `undo`, `keep` and `recover` (`settle_first`: the window's
//!   start-up rule, `actions::settle`, re-decided under the lock by `Journal::settle_orphan`).
//! - A plan is applied once (`<id>.applied` in the own plans folder, `<id>.lock` held while it
//!   runs) and expires 24 hours after it was made; plan files go after 30 days.

use super::{APP, DETAIL_CAP, ID_CAP, KEY_CAP, Masker, NAME_CAP, PATH_CAP, STATE_CAP, Scratch, Services, StateFile, VALUE_CAP, Who, cut_chars, read_state, real_build, record_name, scan_pc, tx, why_not_word, window_files};
use crate::actions::{self, Change, Journal, Owner, Record, Status};
use crate::autostart::switch::{self, Outcome};
use crate::autostart::{FileKey, Hive, Location};
use crate::browsers::Kind;
use crate::browsers::cleaner;
use crate::cli_core::{self as core, Failure, J, Outcome as Done_, Usage};
use crate::cli_guard as guard;
use crate::findings::{Action, Built, Finding};
use crate::kept::Kept;
use crate::machine::Machine;
use crate::machine::direct::Allow;
use crate::store_lock;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The most keys one plan takes, and the most changes one batch makes (the window's helper takes
/// 64 items a run too).
pub const MAX_ITEMS: usize = crate::helper::MAX_ITEMS;
/// How long a plan may be applied after it was made.
const PLAN_VALID_MS: i64 = 24 * 3_600_000;
/// Plan files and their marks older than this go (by the time in their id).
const PLAN_KEEP_MS: i64 = 30 * 86_400_000;
/// The most bytes of a plan file read.
const PLAN_CAP: u64 = 4 << 20;
/// The plan file's own format.
const PLAN_FORMAT: u32 = 1;
/// The longest key taken, in characters (a saved file's key holds its whole path).
pub const KEY_MAX: usize = PATH_CAP + 64;
/// The most `--site` values (a profile lists at most this many allowed sites in one dialog).
pub const SITES_MAX: usize = 500;
/// How long an uninstaller may run before the command line stops waiting (the window's).
const UNINSTALL_WAIT: Duration = Duration::from_secs(30 * 60);
/// The words a pending record settled by the command line carries.
pub const SETTLED_BY: &str = "settled by VibeScamCheck-cli.exe";
/// The kept-on-this-PC file (`kept.json`), written under its lock as the journal is.
const KEPT_FILE: &str = "kept.json";

// ---------- the line ----------

/// What `plan` plans: the window's action on a finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Act {
    /// Switch off (startup entries: this user's direct, the rest the helper's).
    Off,
    /// Disable the service (the helper's).
    Disable,
    /// Remove the policy (this user's direct, all users' the helper's).
    Policy,
    Uninstall,
    /// End it and move it to the Recycle Bin.
    Recycle,
    /// Clean up notifications.
    Clean,
}

/// The words `plan` takes, in `Act`'s order.
pub const ACT_WORDS: &[&str] = &["off", "disable", "policy", "uninstall", "recycle", "clean"];

impl Act {
    pub fn of(w: &str) -> Option<Act> {
        Some(match w {
            "off" => Act::Off,
            "disable" => Act::Disable,
            "policy" => Act::Policy,
            "uninstall" => Act::Uninstall,
            "recycle" => Act::Recycle,
            "clean" => Act::Clean,
            _ => return None,
        })
    }

    pub fn word(self) -> &'static str {
        ACT_WORDS[self as usize]
    }
}

/// `plan`'s line.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlanArgs {
    pub act: Act,
    pub keys: Vec<String>,
    pub days: i64,
    /// Clean up: the sites to block (empty: every site allowed, as the window's dialog opens).
    pub sites: Vec<String>,
    /// Clean up: leave "other sites may ask" as it is (the dialog's box unticked).
    pub keep_asking: bool,
    /// Clean up: end the browser's own processes first (the dialog's button).
    pub end_browser: bool,
    pub private: bool,
}

/// What `undo` takes back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UndoTarget {
    Batch(String),
    Record(String),
}

fn hex_n(s: &str, min: usize, max: usize) -> bool {
    (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A plan id: 16 lowercase hex digits (checked before it goes near the file system).
pub fn is_plan_id(s: &str) -> bool {
    hex_n(s, 16, 16)
}

/// A batch id as the window's sessions (`<time>-<8 hex>`) and the command line's batches
/// (`cli-<time>-<8 hex>`) are written.
pub fn is_batch_id(s: &str) -> bool {
    let s = s.strip_prefix("cli-").unwrap_or(s);
    s.split_once('-').is_some_and(|(a, b)| hex_n(a, 1, 16) && hex_n(b, 8, 8))
}

/// A record id: the window's (`<time>-<8 hex>`) or the command line's (its batch, `-` and two
/// digits).
pub fn is_record_id(s: &str) -> bool {
    is_batch_id(s) || s.rsplit_once('-').is_some_and(|(b, n)| s.starts_with("cli-") && is_batch_id(b) && n.len() == 2 && n.bytes().all(|c| c.is_ascii_digit()))
}

/// The keys of a line (`plan`, `keep`): at most 64, none twice, none longer than `KEY_MAX`.
pub fn keys_of(p: &core::Parsed, cmd: &'static str, from: usize) -> Result<Vec<String>, Usage> {
    if p.args.len().saturating_sub(from) > MAX_ITEMS {
        return Err(core::usage(&APP, Some(cmd), "At most 64 keys are taken at once.", None));
    }
    let mut keys = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    for k in from..p.args.len() {
        let s = p.arg_str(k)?.unwrap_or_default();
        let raw = p.args.get(k).map(|a| a.as_os_str());
        if s.chars().count() > KEY_MAX || s.chars().any(char::is_control) {
            return Err(core::usage(&APP, Some(cmd), "A key is a finding's key as scan printed it, without control characters.", raw));
        }
        if !seen.insert(s.to_string()) {
            return Err(core::usage(&APP, Some(cmd), "A key is given twice.", raw));
        }
        keys.push(s.to_string());
    }
    Ok(keys)
}

/// `plan`'s line as VibeScamCheck takes it (`prepare`).
pub fn plan_args(p: &core::Parsed) -> Result<PlanArgs, Usage> {
    let act = p.arg_str(0)?.and_then(Act::of).ok_or_else(|| core::usage(&APP, Some("plan"), "plan takes one of off, disable, policy, uninstall, recycle or clean first.", p.args.first().map(|a| a.as_os_str())))?;
    let keys = keys_of(p, "plan", 1)?;
    let mut sites = Vec::new();
    for v in p.texts("--site") {
        match v.to_str().filter(|s| !s.is_empty() && s.chars().count() <= 2048 && !s.chars().any(char::is_control)) {
            Some(s) => sites.push(s.to_string()),
            None => return Err(core::usage(&APP, Some("plan"), "--site takes a site as scan or the browser lists it, without control characters.", Some(v))),
        }
    }
    let clean_only = !sites.is_empty() || p.flag("--keep-asking") || p.flag("--end-browser");
    if clean_only && act != Act::Clean {
        return Err(core::usage(&APP, Some("plan"), "--site, --keep-asking and --end-browser go with plan clean.", None));
    }
    Ok(PlanArgs { act, keys, days: p.word("--days").and_then(|d| d.parse().ok()).unwrap_or(14), sites, keep_asking: p.flag("--keep-asking"), end_browser: p.flag("--end-browser"), private: p.flag("--private") })
}

/// `undo`'s line: a batch id or `--record` with a record id (the table makes it exactly one).
pub fn undo_target(p: &core::Parsed) -> Result<UndoTarget, Usage> {
    if let Some(b) = p.arg_str(0)? {
        if !is_batch_id(b) {
            return Err(core::usage(&APP, Some("undo"), "undo takes a batch id as apply or journal printed it (like cli-6ad91c40-0a1b2c3d).", p.args.first().map(|a| a.as_os_str())));
        }
        return Ok(UndoTarget::Batch(b.to_string()));
    }
    let r = p.str("--record")?.unwrap_or_default();
    if !is_record_id(r) {
        return Err(core::usage(&APP, Some("undo"), "--record takes a record id as journal printed it.", p.text("--record")));
    }
    Ok(UndoTarget::Record(r.to_string()))
}

// ---------- the plan file ----------

/// A file's identity as the plan keeps it (`FileKey`, its 128-bit id in hex).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ident {
    pub serial: u64,
    pub id: String,
    pub size: u64,
    pub written: u64,
}

impl Ident {
    fn of(k: &FileKey) -> Ident {
        Ident { serial: k.serial, id: k.id.iter().map(|b| format!("{b:02x}")).collect(), size: k.size, written: k.written }
    }

    fn key(&self) -> Option<FileKey> {
        let mut id = [0u8; 16];
        if self.id.len() != 32 {
            return None;
        }
        for (i, b) in id.iter_mut().enumerate() {
            *b = u8::from_str_radix(self.id.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        Some(FileKey { serial: self.serial, id, size: self.size, written: self.written })
    }
}

/// One change a row makes, as the window would make it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum Item {
    /// A registry or service change (`actions::apply`; the helper's job when `admin`), bound by
    /// its reading.
    Change { change: Change, read: Option<actions::Read>, admin: bool },
    /// The program's own uninstaller, from its Uninstall entry (`hive`, `base`, `key`): the program
    /// and its arguments as `recent::uninstaller` reads them, as shown; `machine`: a machine-wide
    /// entry (HKLM).
    Uninstall { hive: Hive, base: String, key: String, program: PathBuf, args: String, shown: String },
    /// A file to the Recycle Bin, its processes (pid, start) ended first, the very file the scan
    /// saw (its identity, or its size and creation).
    Recycle { path: PathBuf, procs: Vec<(u32, u64)>, ident: Option<Ident>, size: Option<u64>, created: Option<i64> },
    /// The notification cleaner on one browser profile: the sites to block (their keys as read),
    /// "stop asking", and the browser's own processes to end first.
    Clean { profile: String, browser: Kind, dir: PathBuf, folder: String, display: String, sites: Vec<String>, stop: bool, end: Vec<(u32, u64)> },
}

impl Item {
    /// The administrator's (made only in an elevated shell).
    fn admin(&self) -> bool {
        match self {
            Item::Change { admin, .. } => *admin,
            Item::Uninstall { hive, .. } => *hive == Hive::Machine,
            _ => false,
        }
    }
}

/// What a planned row comes to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RowResult {
    Change,
    NeedsAdmin,
    Nothing,
    NotFound,
    Refused,
    /// The window's (its shell opens a file that is not a program with its file type's program).
    NeedsWindow,
}

/// The words of `RowResult`, for help.
pub const ROW_VALUES: &[&str] = &["change", "needs_admin", "nothing", "not_found", "refused", "needs_window"];

impl RowResult {
    pub fn word(self) -> &'static str {
        ROW_VALUES[self as usize]
    }
}

/// A row as the plan file keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    /// The key as given.
    pub given: String,
    /// The finding's own key, when found.
    pub key: Option<String>,
    /// The finding's name (cleaned), when found.
    pub name: String,
    pub result: RowResult,
    pub why: Option<String>,
    pub item: Option<Item>,
}

/// A plan as the plans folder keeps it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlanFile {
    pub app: String,
    pub format: u32,
    pub id: String,
    pub made_ms: i64,
    pub pc: String,
    pub account: String,
    pub act: Act,
    pub days: i64,
    pub sites: Vec<String>,
    pub keep_asking: bool,
    pub end_browser: bool,
    pub rows: Vec<Row>,
}

/// A plan file as this build writes it: its own id and time, at most 64 rows, its days one of the
/// window's periods, every change row whole. Anything else is not taken (its rows are planned
/// again anyway).
fn sound(p: &PlanFile, id: &str) -> bool {
    p.app == APP.name
        && p.format == PLAN_FORMAT
        && p.id == id
        && plan_time(id) == Some(p.made_ms)
        && p.rows.len() <= MAX_ITEMS
        && crate::PERIODS.contains(&p.days)
        && p.sites.len() <= SITES_MAX
        && p.rows.iter().all(|r| (r.result == RowResult::Change) == r.item.is_some() || r.result == RowResult::NeedsAdmin)
}

/// The time a plan id was made at (ms since 1970): its first 11 hex digits.
fn plan_time(id: &str) -> Option<i64> {
    i64::from_str_radix(id.get(..11)?, 16).ok()
}

fn random32() -> u32 {
    crate::helper::sys::random16().map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])).unwrap_or_else(|| {
        let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
        t ^ Owner::me().map_or(0, |o| o.pid)
    })
}

/// A new plan id: the time (ms, 11 hex digits) and 5 random hex digits.
fn new_plan_id(now_ms: i64) -> String {
    format!("{:011x}{:05x}", now_ms.max(0), random32() & 0xF_FFFF)
}

/// A new batch id, as the window's session ids (`<unix seconds>-<8 hex>`) with `cli-` before.
fn new_batch_id(now_s: i64) -> String {
    format!("cli-{:x}-{:08x}", now_s.max(0), random32())
}

/// The plans folder, held as itself (`own_folder`: walked from the drive down, no link taken).
fn plans_folder(svc: &Services, make: bool) -> Result<guard::OwnFolder, guard::WalkRefusal> {
    guard::own_folder(svc.local_data(), &["plans"], make)
}

fn plans_refused(r: guard::WalkRefusal) -> Failure {
    Failure::refused("VibeScamCheck's plans folder could not be reached as itself, so nothing was done.", "plans_folder").with_detail(r.word())
}

/// Plan files, marks and leftover locks over 30 days old (by the time in their id), and the held
/// writer's temporary files over a day old, deleted by the folder's handle.
fn prune_plans(plans: &guard::OwnFolder, now_ms: i64) {
    let cutoff = now_ms - PLAN_KEEP_MS;
    let old = |n: &OsStr| n.to_str().and_then(|n| n.strip_suffix(".json").or_else(|| n.strip_suffix(".applied")).or_else(|| n.strip_suffix(".lock"))).filter(|id| is_plan_id(id)).and_then(plan_time).is_some_and(|t| t < cutoff);
    let _ = plans.prune(&old, Duration::ZERO);
    let temp = |n: &OsStr| n.to_str().is_some_and(|s| s.len() == 17 && s.starts_with('~') && s.ends_with(".tmp") && s[1..13].bytes().all(|b| b.is_ascii_hexdigit()));
    let _ = plans.prune(&temp, Duration::from_secs(86_400));
}

// ---------- the journal ----------

fn journal_path(svc: &Services) -> PathBuf {
    svc.local_data().join("journal.json")
}

/// The window's journal as it stands (read-only, capped): Some (an empty one when there is none
/// yet), None when it is there but cannot be read as one.
fn journal_now(svc: &Services) -> Option<Journal> {
    match read_state::<Journal>(svc, &journal_path(svc), STATE_CAP) {
        StateFile::Read(j) => Some(j),
        StateFile::Missing => Some(Journal::default()),
        StateFile::Unreadable => None,
    }
}

fn journal_damaged() -> Failure {
    Failure::refused("The journal cannot be read as one, so nothing was changed: the window repairs it.", "journal_damaged")
}

/// The journal could not take the batch's pending records: nothing was changed.
fn journal_refusal(r: store_lock::Refused<&'static str>) -> Failure {
    match r {
        store_lock::Refused::Busy | store_lock::Refused::Declined(_) => Failure::new("busy", "The journal is held by VibeScamCheck's window or another VibeScamCheck program, so nothing was changed; try again."),
        store_lock::Refused::Damaged => journal_damaged(),
        store_lock::Refused::Unavailable(w) | store_lock::Refused::Unreadable(w) | store_lock::Refused::Unwritten(w) => {
            Failure::refused("The journal could not take the records that are written before a change, so nothing was changed.", "journal_unwritable").with_detail(w)
        }
    }
}

/// A pending record whose program has ended (or that names none: written before owners were
/// kept): cut short, to be settled.
pub fn interrupted(r: &Record) -> bool {
    r.status == Status::Pending && r.owner.as_ref().is_none_or(Owner::gone)
}

/// Who made a batch, by its id.
pub fn by_word(session: &str) -> &'static str {
    if session.starts_with("cli-") { "command_line" } else { "window" }
}

/// The words of `by_word`, for help.
pub const BY_VALUES: &[&str] = &["command_line", "window"];

/// This PC's pending records whose program has ended, settled by what is there now (the window's
/// start-up rule, `actions::settle`; one that cannot be told stays pending), in one step of
/// bounded waits. `settle_orphan` decides again under the lock on the file as it is then.
fn orphans(j: &Journal, guid: &str, m: &dyn Machine, local: &Path) -> Vec<Record> {
    crate::autostart::sys::step(|| {
        j.pending(guid)
            .into_iter()
            .filter(|r| interrupted(r))
            .filter_map(|r| {
                let (status, note) = actions::settle(m, r, local)?;
                Some(Record { status, settled: Some(note.replace("settled at start", SETTLED_BY)), owner: None, ..r.clone() })
            })
            .collect()
    })
}

/// The first step of `plan`, `apply`, `undo`, `keep` and `recover`: this PC's pending
/// records whose program has ended are settled by what is there now, in their own write of the
/// journal (only when there is one to settle), and the journal is read again, so every rule after
/// this judges the settled journal. Ok: the records settled, and the journal as it is now (None:
/// there but not readable as one). Err: the settle could not be written; nothing was changed.
fn settle_first(svc: &Services, m: &dyn Machine, guid: &str) -> Result<(Vec<Record>, Option<Journal>), Failure> {
    let Some(j) = journal_now(svc) else { return Ok((Vec::new(), None)) };
    let settled = orphans(&j, guid, m, svc.local_data());
    if settled.is_empty() {
        return Ok((Vec::new(), Some(j)));
    }
    let done = store_lock::update_locked::<Journal, Vec<Record>, &'static str>(&journal_path(svc), store_lock::COMPANION_WAIT, STATE_CAP, |j| Ok(settled.iter().filter(|s| j.settle_orphan((*s).clone(), &Owner::gone)).cloned().collect())).map_err(journal_refusal)?;
    Ok((done, journal_now(svc)))
}

/// One command's batch: its id, its time (unix seconds) and this PC's MachineGuid.
struct Batch<'a> {
    id: &'a str,
    now_s: i64,
    guid: &'a str,
}

impl Batch<'_> {
    /// Its `n`-th record (from 1: `<batch>-NN`), pending, owned by this process.
    fn record(&self, n: usize, key: &str, name: &str, change: Change, read: Option<actions::Read>, undo_of: Option<String>) -> Record {
        Record { id: format!("{}-{n:02}", self.id), time: self.now_s, pc: self.guid.to_string(), session: self.id.to_string(), key: key.to_string(), name: name.to_string(), change, status: Status::Pending, undo_of, settled: None, seal: None, read, owner: Owner::me() }
    }
}

/// The batch's pending records in ONE write of the journal, on disk before this returns.
fn write_pending(svc: &Services, batch: &str, recs: &[Record]) -> Result<(), Failure> {
    store_lock::update_locked::<Journal, (), &'static str>(&journal_path(svc), store_lock::COMPANION_WAIT, STATE_CAP, |j| {
        // A batch id is fresh (time and 32 random bits); one met again is refused, never merged.
        if j.records.iter().any(|r| r.session == batch) {
            return Err("collision");
        }
        for r in recs {
            j.upsert(r.clone());
        }
        Ok(())
    })
    .map_err(journal_refusal)
}

/// The batch's outcomes in one more write (no owner kept once a record is no longer pending).
/// False: they could not be written; the records stay pending, naming this process, and are
/// settled by what is there once it has ended.
fn write_outcomes(svc: &Services, recs: &[Record]) -> bool {
    store_lock::update_locked::<Journal, (), ()>(&journal_path(svc), store_lock::COMPANION_WAIT, STATE_CAP, |j| {
        for r in recs {
            let mut r = r.clone();
            if r.status != Status::Pending {
                r.owner = None;
            }
            j.upsert(r);
        }
        Ok(())
    })
    .is_ok()
}

/// Live checks only: stay at a step a while (`VIBESCAMCHECK_DEV_PAUSE=pending|change`), after
/// saying so by a file in the data folder, so a script can kill the process right there. Never
/// shipped.
#[cfg(feature = "dev-hooks")]
fn dev_pause(svc: &Services, at: &str) {
    if std::env::var("VIBESCAMCHECK_DEV_PAUSE").as_deref() == Ok(at) {
        if let Ok(f) = guard::own_folder(svc.local_data(), &[], false) {
            let _ = f.write(&format!("dev-paused-{at}"), b"", true);
        }
        std::thread::sleep(Duration::from_secs(30));
    }
}

#[cfg(not(feature = "dev-hooks"))]
fn dev_pause(_: &Services, _: &str) {}

// ---------- the fresh view a plan, an apply and a keep work on ----------

/// One fresh scan as the writer sees it: the machine it read, this PC's id, the look as read, the
/// findings built from it (the window's build, with this PC's kept prints), and the masker the
/// keys were printed with (`np`: not private, its names learned from this PC) and the one this
/// command's output uses.
struct View {
    m: Arc<dyn Machine>,
    guid: String,
    look: crate::look::Look,
    built: Built,
    np: Masker,
    mk: Masker,
    complete: bool,
}

fn view(svc: &Services, days: i64, private: bool, now: i64) -> Result<View, Failure> {
    let m = (svc.machine)();
    svc.not_checked.clear();
    let scratch = Scratch::new(svc, true)?;
    let sc = scan_pc(svc, m.clone(), now, &scratch.0, &mut |_| false);
    let guid = m.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    let files = window_files(svc, &guid, &m.account().sid);
    let built = real_build(&sc, &files, svc, now, days);
    let who = Who::of(&*m, &svc.list);
    let since = now - days * 86_400;
    let mut np = Masker::new(false, since);
    let _ = np.look_all(&sc.look, &who);
    let mut mk = Masker::new(private, since);
    let _ = mk.look_all(&sc.look, &who);
    drop(scratch);
    Ok(View { complete: built.complete, m, guid, look: sc.look, built, np, mk })
}

/// The finding a given key names: its own key exactly, else the one whose key masked as scan
/// prints it (`np`) is exactly the text given. Err: not found, or two findings print alike.
fn find<'a>(v: &'a View, given: &str) -> Result<&'a Finding, &'static str> {
    if let Some(f) = v.built.findings.iter().find(|f| f.key == given) {
        return Ok(f);
    }
    // The scan's own finding of a place it did not open (its key starts `redirected|`): a key
    // scan printed, but nothing the window's findings hold, so there is nothing to keep or change.
    if given.starts_with("redirected|") {
        return Err("not_offered");
    }
    let mut hits = v.built.findings.iter().filter(|f| cut_chars(&v.np.text(&f.key), KEY_CAP).0 == given);
    match (hits.next(), hits.next()) {
        (Some(f), None) => Ok(f),
        (Some(_), Some(_)) => Err("ambiguous"),
        _ => Err(if given.contains(crate::cli_mask::MASK) { "masked_not_found" } else { "not_found" }),
    }
}

/// A plain row that changes nothing.
fn no(given: &str, f: Option<&Finding>, result: RowResult, why: &str) -> Row {
    Row { given: given.to_string(), key: f.map(|f| f.key.clone()), name: f.map(|f| crate::text::clean(&f.what)).unwrap_or_default(), result, why: Some(why.to_string()), item: None }
}

/// A row that is a change (or the administrator's when not elevated).
fn yes(given: &str, f: &Finding, item: Item, elevated: bool) -> Row {
    let admin = item.admin() && !elevated;
    Row { given: given.to_string(), key: Some(f.key.clone()), name: crate::text::clean(&f.what), result: if admin { RowResult::NeedsAdmin } else { RowResult::Change }, why: admin.then(|| "needs_admin".to_string()), item: Some(item) }
}

/// What the plan's options say beside the keys (`plan`'s, as the plan file keeps them).
struct Opts<'a> {
    act: Act,
    sites: &'a [String],
    keep_asking: bool,
    end_browser: bool,
    elevated: bool,
}

/// The rows one given key comes to, by the window's rules for its action on that finding (the
/// same at plan and at apply).
fn rows_for(v: &View, given: &str, o: &Opts) -> Vec<Row> {
    let f = match find(v, given) {
        Ok(f) => f,
        Err(why) => return vec![no(given, None, if matches!(why, "ambiguous" | "not_offered") { RowResult::Refused } else { RowResult::NotFound }, why)],
    };
    let look = &v.look;
    let offered: Vec<&Action> = f
        .actions
        .iter()
        .filter(|a| {
            matches!((o.act, a), (Act::Off, Action::SwitchOff { .. }) | (Act::Disable, Action::DisableService { .. }) | (Act::Policy, Action::RemovePolicy { .. }) | (Act::Uninstall, Action::Uninstall { .. }) | (Act::Recycle, Action::Recycle { .. }) | (Act::Clean, Action::Clean { .. }))
        })
        .collect();
    if offered.is_empty() {
        return vec![no(given, Some(f), RowResult::Refused, "not_offered")];
    }
    let mut rows = Vec::new();
    for a in offered {
        match a {
            Action::SwitchOff { keys, .. } => {
                for k in keys {
                    let Some(e) = look.entries.iter().find(|e| &e.key == k) else { continue };
                    match actions::switch_off(e, v.m.now()) {
                        None => rows.push(no(given, Some(f), RowResult::Nothing, "nothing_to_switch")),
                        Some((Change::Switch(r), _)) if r.def == switch::UNBOUND => rows.push(no(given, Some(f), RowResult::Refused, "not_read_in_time")),
                        Some((c, read)) => {
                            // A task of the user's own is made here, as the window's Switch off.
                            let admin = c.route(&look.entries).is_some();
                            rows.push(yes(given, f, Item::Change { change: c, read: Some(read), admin }, o.elevated));
                        }
                    }
                }
            }
            Action::DisableService { name, start, delayed } => {
                // The scanner's row when it lists the service, else the service list's own reading
                // (the window's `changes_for`).
                let entry = look.entries.iter().find(|e| e.location == Location::Service && e.service.as_ref().is_some_and(|s| s.name.eq_ignore_ascii_case(name)));
                let read = match entry {
                    Some(e) => e.reading(),
                    None => look.services.as_ref().and_then(|s| s.as_ref().ok()).and_then(|all| all.iter().find(|x| x.s.name.eq_ignore_ascii_case(name))).and_then(|x| x.read.clone()),
                };
                match read {
                    None => rows.push(no(given, Some(f), RowResult::Nothing, "nothing_to_switch")),
                    Some(r) => {
                        let (c, read) = actions::service_off(name, *start, *delayed, &r);
                        rows.push(yes(given, f, Item::Change { change: c, read: Some(read), admin: true }, o.elevated));
                    }
                }
            }
            Action::RemovePolicy { forced } => match (forced.hive, forced.value.clone()) {
                (Some(hive), Some(value)) => {
                    let c = Change::PolicyRemove { browser: forced.browser, hive, value, data: forced.data.clone() };
                    let admin = c.job().is_some();
                    rows.push(yes(given, f, Item::Change { change: c, read: None, admin }, o.elevated));
                }
                _ => rows.push(no(given, Some(f), RowResult::Nothing, "nothing_to_switch")),
            },
            Action::Uninstall { index, .. } => {
                let Some(p) = look.installed.as_ref().and_then(|x| x.0.get(*index)) else {
                    rows.push(no(given, Some(f), RowResult::Refused, "no_uninstaller"));
                    continue;
                };
                // The entry read again, as the window reads it when Uninstall is pressed.
                let (now, _) = crate::recent::installed(&*v.m);
                let Some(cur) = now.into_iter().find(|x| x.base == p.base && x.key.eq_ignore_ascii_case(&p.key)) else {
                    rows.push(no(given, Some(f), RowResult::Refused, "gone"));
                    continue;
                };
                match (cur.hive, crate::recent::uninstaller(&*v.m, &cur)) {
                    (Some(_), Ok(u)) if !program_name(&u.program) => rows.push(no(given, Some(f), RowResult::NeedsWindow, "not_a_program")),
                    (Some(hive), Ok(u)) => rows.push(yes(given, f, Item::Uninstall { hive, base: cur.base.clone(), key: cur.key.clone(), program: u.program, args: u.args, shown: u.shown }, o.elevated)),
                    _ => rows.push(no(given, Some(f), RowResult::Refused, "no_uninstaller")),
                }
            }
            Action::Recycle { files } => {
                for b in files {
                    rows.push(yes(given, f, Item::Recycle { path: b.path.clone(), procs: b.procs.clone(), ident: b.key.as_ref().map(Ident::of), size: b.size, created: b.created }, o.elevated));
                }
            }
            Action::Clean { profile } => rows.push(clean_row(v, given, f, profile, o)),
            _ => {}
        }
    }
    if rows.is_empty() {
        rows.push(no(given, Some(f), RowResult::Nothing, "nothing_to_switch"));
    }
    rows
}

/// The clean-up of one profile, as the window's dialog opens it (every site allowed ticked, "stop
/// asking" on), narrowed by `--site` (each matched against the sites the profile allows now: never
/// a typed site written as given), with the browser's state: closed, or its own processes to end
/// with `--end-browser`.
fn clean_row(v: &View, given: &str, f: &Finding, profile: &str, o: &Opts) -> Row {
    let found = v.look.browsers.as_deref().unwrap_or(&[]).iter().find_map(|b| b.profiles.as_ref().ok()?.iter().find(|p| p.key() == profile).map(|p| (b.kind, p)));
    let Some((browser, p)) = found else { return no(given, Some(f), RowResult::Refused, "not_offered") };
    let Ok(r) = &p.read else { return no(given, Some(f), RowResult::Refused, "unreadable") };
    if let Err(why) = hold_profile(&p.dir) {
        return no(given, Some(f), RowResult::Refused, why);
    }
    let allowed: Vec<(&String, &String)> = r.allowed().map(|x| (&x.key, &x.shown)).collect();
    let mut sites: Vec<String> = Vec::new();
    if o.sites.is_empty() {
        sites = allowed.iter().map(|(k, _)| (*k).clone()).collect();
    } else {
        for s in o.sites {
            match allowed.iter().find(|(k, shown)| k.eq_ignore_ascii_case(s) || shown.eq_ignore_ascii_case(s)) {
                Some((k, _)) if !sites.contains(k) => sites.push((*k).clone()),
                Some(_) => {}
                None => return no(given, Some(f), RowResult::Refused, "site_not_allowed"),
            }
        }
    }
    let stop = !o.keep_asking;
    if sites.is_empty() && !stop {
        return no(given, Some(f), RowResult::Nothing, "nothing_to_clean");
    }
    let end = match browser_state(&*v.m, browser, &p.dir) {
        BrowserState::Closed => Vec::new(),
        BrowserState::Running(_, true) => return no(given, Some(f), RowResult::Refused, "browser_other_account"),
        BrowserState::Running(own, false) if o.end_browser && !own.is_empty() => own.iter().map(|x| (x.pid, x.start)).collect(),
        BrowserState::Running(..) => return no(given, Some(f), RowResult::Refused, "browser_running"),
        BrowserState::Unknown => return no(given, Some(f), RowResult::Refused, "browser_unknown"),
    };
    yes(given, f, Item::Clean { profile: profile.to_string(), browser, dir: p.dir.clone(), folder: p.folder.clone(), display: p.display.clone(), sites, stop, end }, o.elevated)
}

/// Whether a browser runs now (the window's `Ctx::browser_state`): closed, running (this user's
/// own processes of it, and whether another account's run too), or not known.
enum BrowserState {
    Closed,
    Running(Vec<crate::machine::Proc>, bool),
    Unknown,
}

fn browser_state(m: &dyn Machine, browser: Kind, dir: &Path) -> BrowserState {
    match browser {
        Kind::Firefox => match crate::browsers::running::firefox(dir) {
            Ok(true) => BrowserState::Running(Vec::new(), false),
            Ok(false) => BrowserState::Closed,
            Err(_) => BrowserState::Unknown,
        },
        _ => match m.processes() {
            Ok(p) => {
                let exe = crate::browsers::exe_path(m, browser);
                let (own, others) = crate::browsers::running::chromium(browser, &p, exe.as_deref());
                if own.is_empty() && !others { BrowserState::Closed } else { BrowserState::Running(own, others) }
            }
            Err(_) => BrowserState::Unknown,
        },
    }
}

/// An item in words, as the journal will say it (masked as every output).
fn item_words(it: &Item, mk: &Masker) -> String {
    let words = match it {
        Item::Change { change, .. } => change.words(),
        // The command as read from the uninstall entry (its program and arguments, never the
        // cleaned `shown` form): the masker judges the raw text (`shape_of` caps it by characters
        // and says when it was cut), only its output is cleaned.
        Item::Uninstall { program, args, .. } => {
            let raw = if args.is_empty() { format!("\"{}\"", program.to_string_lossy()) } else { format!("\"{}\" {args}", program.to_string_lossy()) };
            return format!("uninstaller: {}", mk.shape_of(&raw, false));
        }
        Item::Recycle { path, procs, .. } => Change::Recycle { path: path.clone(), ended: procs.iter().map(|p| p.0).collect() }.words(),
        Item::Clean { browser, sites, stop, end, .. } => {
            let mut s = format!("{}: {} to block{}", browser.name(), crate::text::count(sites.len(), "site", "sites"), if *stop { ", other sites stopped from asking" } else { "" });
            if !end.is_empty() {
                s.push_str(&format!(" ({} of {} ended first)", crate::text::count(end.len(), "process", "processes"), browser.name()));
            }
            s
        }
    };
    mk.text(&words)
}

/// A row's key and name as a document shows them.
fn head(mk: &Masker, given: &str, key: Option<&str>, name: &str) -> Vec<(&'static str, J)> {
    let shown = match key {
        Some(k) => cut_chars(&mk.text(k), KEY_CAP).0,
        None => cut_chars(&mk.text(given), KEY_CAP).0,
    };
    vec![("key", J::from(shown)), ("name", if name.is_empty() { J::Null } else { J::from(tx(&mk.text(name), NAME_CAP)) })]
}

// ---------- plan ----------

pub fn plan_cmd(a: &PlanArgs, svc: &Services) -> Done_<J> {
    let now_ms = (svc.now_ms)();
    let now = now_ms.div_euclid(1000);
    let m = (svc.machine)();
    let guid = m.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    let settled = match settle_first(svc, &*m, &guid) {
        Ok((s, _)) => s,
        Err(f) => return Done_::fail(f),
    };
    let v = match view(svc, a.days, a.private, now) {
        Ok(v) => v,
        Err(f) => return Done_::fail(f),
    };
    let elevated = svc.elevated == Some(true);
    let o = Opts { act: a.act, sites: &a.sites, keep_asking: a.keep_asking, end_browser: a.end_browser, elevated };
    let mut rows: Vec<Row> = Vec::new();
    let mut taken: BTreeSet<String> = BTreeSet::new();
    for g in &a.keys {
        for r in rows_for(&v, g, &o) {
            // One finding given twice (its key and its masked key): planned once.
            if let Some(k) = &r.key
                && r.item.is_some()
                && !taken.insert(format!("{k}\u{0}{}", r.item.as_ref().map(item_id).unwrap_or_default()))
            {
                rows.push(Row { result: RowResult::Refused, why: Some("duplicate".into()), item: None, ..r });
                continue;
            }
            rows.push(r);
        }
    }
    if rows.len() > MAX_ITEMS {
        return Done_::fail(Failure::refused("Those keys come to more than 64 changes: plan them in smaller groups.", "too_many"));
    }
    let plans = match plans_folder(svc, true) {
        Ok(p) => p,
        Err(r) => return Done_::fail(plans_refused(r)),
    };
    prune_plans(&plans, now_ms);
    let id = new_plan_id(now_ms);
    let file = PlanFile { app: APP.name.into(), format: PLAN_FORMAT, id: id.clone(), made_ms: now_ms, pc: guid.clone(), account: m.account().sid, act: a.act, days: a.days, sites: a.sites.clone(), keep_asking: a.keep_asking, end_browser: a.end_browser, rows };
    let body = match serde_json::to_vec_pretty(&file) {
        Ok(b) if b.len() as u64 <= PLAN_CAP => b,
        _ => return Done_::fail(Failure::new("io", "The plan could not be saved.")),
    };
    if let Err(e) = plans.write(&format!("{id}.json"), &body, false) {
        return Done_::fail(Failure::new("io", "The plan could not be saved.").with_path(plans.path()).with_detail(e.word()));
    }
    // The elevated-shell rule: a plan an elevated shell applies rests on its bytes' SHA-256 in the
    // helper's administrator-only records, never on the plan file alone.
    if elevated && let Err(e) = bind(svc, PLAN_KIND, &id, &body, now) {
        return Done_::fail(Failure::refused("The plan could not be bound in VibeScamCheck's administrator-only records, so this elevated shell cannot apply it.", "plan_unbound").with_detail(e));
    }
    let mk = &v.mk;
    let count = |r: RowResult| file.rows.iter().filter(|x| x.result == r).count();
    let ready = !file.rows.is_empty() && file.rows.iter().all(|r| r.result == RowResult::Change);
    let items: Vec<J> = file
        .rows
        .iter()
        .map(|r| {
            let mut x = head(mk, &r.given, r.key.as_deref(), &r.name);
            x.extend([
                ("change", J::from(r.item.as_ref().map(|i| tx(&item_words(i, mk), VALUE_CAP)))),
                ("admin", J::from(r.item.as_ref().is_some_and(Item::admin))),
                ("result", J::from(r.result.word())),
                ("why", J::from(r.why.clone())),
            ]);
            J::obj(x)
        })
        .collect();
    let change = count(RowResult::Change);
    let n = file.rows.len();
    let mut summary = format!("Planned: {change} of {} to {}.", crate::text::count(n, "change", "changes"), plan_verb(a.act));
    if change < n {
        summary.push_str(" The rest will not be made (see items).");
    }
    summary.push_str(" Nothing was changed: apply makes the plan's changes.");
    if !v.complete {
        summary = format!("The scan did not read every place, so the plan may miss something. {summary}");
    }
    let shown_file = mk.text(&svc.local_data().join("plans").join(format!("{id}.json")).to_string_lossy());
    let mut result = J::result(
        summary,
        vec![(
            "plan",
            J::obj(vec![
                ("id", J::from(id.clone())),
                ("file", J::from(shown_file)),
                ("made", J::from(svc.iso(now))),
                ("expires", J::from(svc.iso((now_ms + PLAN_VALID_MS) / 1000))),
                ("action", J::from(a.act.word())),
                ("days", J::from(a.days)),
                ("ready", J::from(ready)),
                ("bound", J::from(elevated)),
                ("counts", J::obj(vec![("change", J::from(change)), ("needs_admin", J::from(count(RowResult::NeedsAdmin))), ("nothing", J::from(count(RowResult::Nothing))), ("not_found", J::from(count(RowResult::NotFound))), ("refused", J::from(count(RowResult::Refused)))])),
                ("items", J::Arr(items)),
            ]),
        )],
    );
    result.set("settled", settled.len());
    result.set("withheld", core::withheld(a.private, super::JOURNAL_WITHHELD));
    Done_::ok(result)
}

fn plan_verb(a: Act) -> &'static str {
    match a {
        Act::Off => "switch off",
        Act::Disable => "disable",
        Act::Policy => "remove",
        Act::Uninstall => "uninstall",
        Act::Recycle => "move to the Recycle Bin",
        Act::Clean => "clean up",
    }
}

// ---------- apply ----------

/// A plan's applied mark, `<id>.applied` in the plans folder (`{"state": "claimed"|"started"|
/// "done", "batch": <id>}`), with `<id>.lock` held while the apply runs. A mark that ends before
/// anything was journaled is removed (the plan stays applicable); once its batch's pending records
/// are in the journal it stays. `claimed` whose batch the journal does not hold never journaled
/// anything and is claimed again; anything else is a plan applied.
struct Claim {
    _lock: guard::Lock,
    plans: guard::OwnFolder,
    mark: String,
    batch: String,
    keep: bool,
}

impl Drop for Claim {
    fn drop(&mut self) {
        if !self.keep {
            let _ = guard::delete_at(self.plans.held(), OsStr::new(&self.mark));
        }
    }
}

impl Claim {
    fn set(&self, state: &str) -> Result<(), guard::AtError> {
        let body = serde_json::to_vec_pretty(&serde_json::json!({ "state": state, "batch": self.batch })).unwrap_or_default();
        self.plans.write(&self.mark, &body, true)
    }
}

fn claim(plans: guard::OwnFolder, id: &str, batch: &str, j: &Journal) -> Result<Claim, Failure> {
    let busy = || Failure::new("busy", "Another apply of this plan is running, so nothing was changed.").with_state("running");
    let lock = match plans.lock(&format!("{id}.lock")) {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Err(busy()),
        Err(e) => return Err(Failure::refused("The plan's lock file could not be taken as VibeScamCheck's own, so nothing was changed.", "plans_folder").with_detail(e.word())),
    };
    let mark = format!("{id}.applied");
    let fresh = match plans.read_capped(&mark, 4096) {
        Err(guard::ReadRefusal::Missing) => true,
        Ok(bytes) => {
            let v = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
            let field = |k: &str| v.as_ref().and_then(|v| v.get(k)).and_then(|s| s.as_str()).map(str::to_string);
            match (field("state").as_deref(), field("batch")) {
                (Some("claimed"), Some(b)) if is_batch_id(&b) && !j.records.iter().any(|r| r.session == b) => false,
                (_, b) => return Err(Failure::refused("This plan was applied already: a plan is applied once. Make a new plan.", "done").with_detail(b.unwrap_or_default())),
            }
        }
        Err(_) => return Err(Failure::refused("This plan was applied already: a plan is applied once. Make a new plan.", "done")),
    };
    let mut c = Claim { _lock: lock, plans, mark, batch: batch.to_string(), keep: true };
    let body = serde_json::to_vec_pretty(&serde_json::json!({ "state": "claimed", "batch": batch })).unwrap_or_default();
    match c.plans.write(&c.mark, &body, !fresh) {
        Ok(()) => {
            c.keep = false;
            Ok(c)
        }
        Err(guard::AtError::Exists) => Err(busy()),
        Err(e) => Err(Failure::new("io", "The plan could not be marked as applied, so nothing was changed.").with_detail(e.word())),
    }
}

/// What an item changes, without the moment a switch would be made (to tell one given twice).
fn item_id(it: &Item) -> String {
    match it {
        Item::Change { change: Change::Switch(r), .. } => format!("switch {:?} {:?}", r.location, r.ident),
        other => format!("{other:?}"),
    }
}

/// Whether a fresh row is the saved one: the same finding, result and change, its binding reads
/// included. A switch-off's new bytes carry the moment it is made (Task Manager's form), so of
/// them only the direction is compared (VibeBoot's rule), and the fresh one is what apply writes.
/// A clean-up's browser processes come and go by the second (renderers, helpers), so of them only
/// this is compared: a plan that ends the browser still ends the fresh processes, or none when the
/// browser was closed since; a plan that ended nothing never ends a browser opened since.
fn same_row(fresh: &Row, saved: &Row) -> bool {
    let items = match (&fresh.item, &saved.item) {
        (Some(Item::Change { change: Change::Switch(a), read: ra, admin: aa }), Some(Item::Change { change: Change::Switch(b), read: rb, admin: ab })) => {
            // A plan saved by 0.2.5 sent a task of the user's own to the helper; it is made here now.
            let own_task_then = *ab && !*aa && a.location == Location::LogonTask;
            a.location == b.location && a.ident == b.ident && a.def == b.def && a.old == b.old && a.new.on() == b.new.on() && ra == rb && (aa == ab || own_task_then)
        }
        (Some(a @ Item::Clean { end: fe, .. }), Some(b @ Item::Clean { end: se, .. })) => {
            let mut a = a.clone();
            if let Item::Clean { end, .. } = &mut a {
                end.clone_from(se);
            }
            a == *b && (fe.is_empty() || !se.is_empty())
        }
        (a, b) => a == b,
    };
    items && fresh.given == saved.given && fresh.key == saved.key && fresh.name == saved.name && fresh.result == saved.result && fresh.why == saved.why
}

/// One row of an apply or undo, as made.
struct Did {
    /// A row that was to change something; else a row that changes nothing (`unchanged`).
    change: bool,
    given: String,
    key: Option<String>,
    name: String,
    words: Option<String>,
    done: bool,
    why: Option<String>,
    detail: Option<String>,
    record: Option<String>,
    of: Option<String>,
}

fn did_json(d: &Did, mk: &Masker, undo: bool) -> J {
    let mut v = Vec::new();
    if undo {
        v.push(("record", J::from(d.of.as_deref().map(|s| tx(s, ID_CAP)))));
    }
    v.extend(head(mk, &d.given, d.key.as_deref(), &d.name));
    v.extend([
        ("change", J::from(d.words.clone())),
        ("result", J::from(if d.done { "done" } else if d.change { "not_done" } else { "unchanged" })),
        ("why", J::from(d.why.clone())),
        ("detail", J::from(d.detail.as_deref().map(|s| tx(&mk.text(s), DETAIL_CAP)))),
        (if undo { "undo_record" } else { "record" }, J::from(d.record.clone())),
    ]);
    J::obj(v)
}

/// An engine outcome's reason as a code (the words go beside it, in `detail`).
fn why_of(w: &str) -> &'static str {
    if w == switch::CHANGED || w.starts_with("changed since") {
        "changed"
    } else if w == switch::GONE || w.starts_with("gone") {
        "gone"
    } else if w == crate::machine::ELEVATION_REQUIRED || w == actions::TASK_NEEDS_ADMIN {
        "needs_admin"
    } else if [crate::records::NOT_RECORDED, crate::records::USED, crate::records::EXPIRED, crate::records::AHEAD, crate::records::OLD_RECORD, crate::records::NOT_AS_RECORDED, crate::records::NO_RECORDS, NO_PROOF].contains(&w) {
        "no_record"
    } else if w == crate::machine::NOT_A_PROGRAM {
        "not_a_program"
    } else if w == PROFILE_MOVED || w.starts_with(PROFILE_MOVED) || w == "link" || w == crate::machine::LINK_LED {
        "link"
    } else if w == crate::machine::NOT_THIS_PROFILE || w == crate::machine::direct::REFUSED || w == "not_local" || w.starts_with("the dev seam refuses") {
        "not_allowed"
    } else if w == crate::machine::direct::NOT_LOCAL {
        "not_local"
    } else if w.contains("is running") {
        "browser_running"
    } else {
        "failed"
    }
}

/// What a batch came to: done rows first in the summary, then the change rows not done, then the
/// rows that changed nothing; the error only for change rows not done (`partial` with some done;
/// `changed` or `refused` with none).
fn finish(undo: bool, rows: &[Did], outcomes_written: bool) -> (String, Option<Failure>) {
    let n_changes = |n: usize| crate::text::count(n, "change", "changes");
    let verb = if undo { "undone" } else { "made" };
    let changes: Vec<&Did> = rows.iter().filter(|d| d.change).collect();
    let done = changes.iter().filter(|d| d.done).count();
    let not = changes.len() - done;
    let same = rows.len() - changes.len();
    let mut s = match (done, not) {
        (0, 0) => format!("Nothing was {verb}: no row was a change to make (see items)."),
        (d, 0) => format!("{} {verb}.", n_changes(d)),
        (0, n) => format!("Nothing was {verb}: {} not {verb} (see items).", n_changes(n)),
        (d, n) => format!("{} {verb}; {} not {verb} (see items).", n_changes(d), n_changes(n)),
    };
    if same > 0 && !changes.is_empty() {
        s.push_str(&format!(" {} unchanged (nothing to do, or not planned as a change).", crate::text::count(same, "row", "rows")));
    }
    if !outcomes_written {
        s.push_str(" The journal could not take the outcomes: its records stay pending and are settled by what is there.");
        return (s, Some(Failure::new("partial", "The changes were made as said, but their outcomes could not be written to the journal.").with_state("outcome_unwritten")));
    }
    let judged: Vec<&Did> = if changes.is_empty() { rows.iter().collect() } else { changes.clone() };
    let err = match (done, not) {
        (d, 0) if d > 0 => None,
        (d, _) if d > 0 => Some(Failure::new("partial", "Some changes were made and some were not (see items).")),
        _ => {
            let whys: BTreeSet<&str> = judged.iter().filter_map(|d| d.why.as_deref()).collect();
            if !whys.is_empty() && whys.iter().all(|w| matches!(*w, "changed" | "gone")) {
                Some(Failure::new("changed", "Nothing was done: every row changed since (see items)."))
            } else {
                let state = match whys.iter().copied().collect::<Vec<_>>().as_slice() {
                    ["needs_admin"] => "needs_admin",
                    ["not_a_program"] => "needs_window",
                    _ => "not_done",
                };
                Some(Failure::refused("Nothing was done (see items).", state))
            }
        }
    };
    (s, err)
}

fn counts_of(out: &[Did]) -> J {
    let n = |f: &dyn Fn(&Did) -> bool| J::from(out.iter().filter(|d| f(d)).count());
    J::obj(vec![("done", n(&|d| d.done)), ("not_done", n(&|d| d.change && !d.done)), ("unchanged", n(&|d| !d.change))])
}

/// The last six hex digits of a record id (a backup folder's and a temp file's owner, as the
/// window names them).
fn id6(id: &str) -> String {
    let h: String = id.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    h[h.len().saturating_sub(6)..].to_ascii_lowercase()
}

/// The writes one batch may make (`direct::Allow`), exactly its items.
fn allow_of(items: &[&Item], elevated: bool) -> Allow {
    let mut a = Allow::none();
    for it in items {
        match it {
            Item::Change { change, admin, .. } => {
                a.records |= *admin && elevated;
                allow_change(&mut a, change);
            }
            Item::Uninstall { program, args, .. } => a.start.push((program.clone(), args.clone())),
            Item::Recycle { path, procs, .. } => {
                a.recycle.push(path.clone());
                a.ends.extend(procs.iter().copied());
            }
            Item::Clean { end, dir, .. } => {
                a.ends.extend(end.iter().copied());
                a.clean.push(dir.clone());
            }
        }
    }
    a
}

/// The writes one registry or service change makes (its undo's too: the same places).
fn allow_change(a: &mut Allow, c: &Change) {
    use crate::autostart::Ident;
    match c {
        Change::Switch(r) => match (&r.ident, r.location) {
            (Ident::Value { name }, l) | (Ident::File { name, .. }, l) => {
                let hive = if matches!(l, Location::RunUser | Location::RunOnceUser | Location::PolicyRunUser | Location::StartupUser) { Hive::User } else { Hive::Machine };
                a.approved.push((hive, name.clone()));
            }
            (Ident::Task { path }, _) => a.tasks.push(path.clone()),
            _ => {}
        },
        Change::ServiceDisable { name, .. } | Change::ServiceRestore { name, .. } => a.services.push(name.clone()),
        Change::PolicyRemove { browser, hive, value, .. } | Change::PolicyRestore { browser, hive, value, .. } => a.policies.push((*hive, crate::browsers::policies::forcelist_key(*browser, *hive), value.encode_utf16().collect())),
        _ => {}
    }
}

/// The record a change of an item writes before it is made.
fn change_of(it: &Item) -> (Change, Option<actions::Read>) {
    match it {
        Item::Change { change, read, .. } => (change.clone(), read.clone()),
        Item::Uninstall { shown, key, .. } => (Change::Uninstall { name: key.clone(), command: shown.clone() }, None),
        Item::Recycle { path, procs, .. } => (Change::Recycle { path: path.clone(), ended: procs.iter().map(|p| p.0).collect() }, None),
        Item::Clean { browser, dir, folder, .. } => (Change::Clean(cleaner::Done { browser: *browser, dir: dir.clone(), folder: folder.clone(), sites: Vec::new(), default: None, user_js: None, skipped: Vec::new(), backup: None, hashes: Vec::new(), since: Vec::new(), pc_name: None }), None),
    }
}

/// What one item's own work came to: its status for the journal, its record's change as made
/// (a clean-up's sites, a service's "ran"), and a note.
struct Made {
    status: Status,
    change: Option<Change>,
    seal: Option<String>,
    note: Option<String>,
}

fn status_of(o: &Outcome) -> Status {
    match o {
        Outcome::Done => Status::Done,
        Outcome::Refused(w) | Outcome::Failed(w) => Status::Failed(crate::text::app_words(w)),
    }
}

pub fn apply_cmd(id: &str, private: bool, svc: &Services) -> Done_<J> {
    let now_ms = (svc.now_ms)();
    let now = now_ms.div_euclid(1000);
    let gone = || Failure::new("not_found", "There is no plan with that id: it was never made here, or it is older than 30 days.");
    let plans = match plans_folder(svc, false) {
        Ok(p) => p,
        Err(guard::WalkRefusal::Missing { .. }) => return Done_::fail(gone()),
        Err(r) => return Done_::fail(plans_refused(r)),
    };
    let bytes = match plans.read_capped(&format!("{id}.json"), PLAN_CAP) {
        Ok(b) => b,
        Err(guard::ReadRefusal::Missing) => return Done_::fail(gone()),
        Err(r) => return Done_::fail(Failure::refused("The plan file is not a file VibeScamCheck can read as its own, so nothing was changed.", "plan_damaged").with_detail(r.word())),
    };
    let plan = match serde_json::from_slice::<PlanFile>(&bytes) {
        Ok(p) if sound(&p, id) => p,
        _ => return Done_::fail(Failure::refused("That plan is damaged or was changed by hand, so nothing was changed.", "plan_damaged")),
    };
    let made = plan_time(id).unwrap_or(0);
    if made + PLAN_VALID_MS < now_ms || made > now_ms + 300_000 {
        return Done_::fail(Failure::refused("That plan has expired (a plan is applied within 24 hours of being made). Make a new plan.", "expired"));
    }
    let m = (svc.machine)();
    let guid = m.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    if plan.pc != guid {
        return Done_::fail(Failure::refused("That plan was made on another PC, so nothing was changed.", "other_pc"));
    }
    if plan.account != m.account().sid {
        return Done_::fail(Failure::refused("That plan was made by another account, so nothing was changed.", "other_account"));
    }
    let (settled, j0) = match settle_first(svc, &*m, &guid) {
        Ok((s, Some(j))) => (s, j),
        Ok((_, None)) => return Done_::fail(journal_damaged()),
        Err(f) => return Done_::fail(f),
    };
    let batch = new_batch_id(now);
    let elevated = svc.elevated == Some(true);
    let unbound = || Failure::refused("This shell is elevated and the plan is not bound in VibeScamCheck's administrator-only records (made unelevated, changed since, or applied already), so nothing was changed. Make the plan again in this shell.", "plan_unbound");
    if elevated && !is_bound(svc, PLAN_KIND, id, &bytes) {
        return Done_::fail(unbound());
    }
    let mut claim = match claim(plans, id, &batch, &j0) {
        Ok(c) => c,
        Err(f) => return Done_::fail(f),
    };
    // Consumed before anything is changed: a bound plan is applied once in an elevated shell.
    if elevated && unbind(svc, PLAN_KIND, id).is_err() {
        return Done_::fail(unbound());
    }
    // Every row planned again by the same rules, on a fresh scan; nothing of the plan file's rows
    // but their given keys is used, and a row acts only when it comes out exactly as saved.
    let v = match view(svc, plan.days, private, now) {
        Ok(v) => v,
        Err(f) => return Done_::fail(f),
    };
    let o = Opts { act: plan.act, sites: &plan.sites, keep_asking: plan.keep_asking, end_browser: plan.end_browser, elevated };
    let mut out: Vec<Did> = Vec::new();
    let mut go: Vec<(usize, Row)> = Vec::new();
    let mut fresh_by_key: Vec<(String, Vec<Row>)> = Vec::new();
    for row in &plan.rows {
        let base = Did { change: row.result == RowResult::Change, given: row.given.clone(), key: row.key.clone(), name: row.name.clone(), words: None, done: false, why: row.why.clone(), detail: None, record: None, of: None };
        if row.result != RowResult::Change {
            out.push(base);
            continue;
        }
        let fresh = match fresh_by_key.iter().find(|(k, _)| *k == row.given) {
            Some((_, f)) => f.clone(),
            None => {
                let f = rows_for(&v, &row.given, &o);
                fresh_by_key.push((row.given.clone(), f.clone()));
                f
            }
        };
        let Some(same) = fresh.into_iter().find(|f| same_row(f, row)) else {
            out.push(Did { why: Some("changed".into()), ..base });
            continue;
        };
        let words = same.item.as_ref().map(|i| tx(&item_words(i, &v.mk), VALUE_CAP));
        go.push((out.len(), same));
        out.push(Did { words, key: row.key.clone(), why: None, ..base });
    }
    let mut written = true;
    let mut notes: Vec<String> = Vec::new();
    if !go.is_empty() {
        let items: Vec<&Item> = go.iter().filter_map(|(_, r)| r.item.as_ref()).collect();
        let w = (svc.writer)(allow_of(&items, elevated));
        let b = Batch { id: &batch, now_s: now, guid: &guid };
        // A clean-up asked to end the browser ends its own processes first, as the dialog's button
        // does before Clean is pressed (not a journaled change of its own); `make` checks the
        // browser closed again right before it changes anything.
        let ends: Vec<(u32, u64)> = items.iter().filter_map(|i| if let Item::Clean { end, .. } = i { Some(end.clone()) } else { None }).flatten().collect();
        for (pid, start) in &ends {
            let _ = w.end_process(*pid, *start);
        }
        if !ends.is_empty() {
            std::thread::sleep(Duration::from_millis(300));
        }
        // Clean-ups first make their backup (the window's order: the record names it), each in the
        // own data folder; one that fails is not done and nothing else of it happens.
        let mut recs: Vec<Record> = Vec::new();
        let mut slots: Vec<usize> = Vec::new();
        let mut backups: Vec<Option<Backup>> = Vec::new();
        for (k, (slot, row)) in go.iter().enumerate() {
            let it = row.item.as_ref().expect("a change row has its item");
            let (change, read) = change_of(it);
            let mut rec = b.record(k + 1, row.key.as_deref().unwrap_or_default(), &row.name, change, read, None);
            if let Item::Change { admin: true, .. } = it {
                rec.seal = Some(crate::records::hex(&fresh_seal()));
            }
            let mut backup = None;
            if let Item::Uninstall { .. } = it {
                // Not started yet: so a command killed before the start is settled as not made
                // (cleared right before the start, `make`).
                rec.settled = Some(actions::UNINSTALL_NOT_STARTED.into());
            }
            if let Item::Clean { browser, dir, folder, sites, stop, .. } = it {
                let held = match w.may_write_profile(dir).and_then(|()| hold_profile(dir).map_err(str::to_string)) {
                    Ok(h) => h,
                    Err(e) => {
                        let d = &mut out[*slot];
                        d.why = Some(why_of(&e).to_string());
                        d.detail = Some(e);
                        continue;
                    }
                };
                let p = cleaner::Plan { browser: *browser, dir: dir.clone(), folder: folder.clone(), sites: sites.clone(), stop_asking: *stop };
                let name = cleaner::backup_name(svc.local(now), &id6(&rec.id));
                let dest = cleaner::backup_dir(svc.local_data(), &guid, *browser, folder, &name);
                // By handle, through the shared guard: an apply may run as administrator, and the
                // backup folder is the account's own.
                match cleaner::backup_held(&p, svc.local_data(), &dest) {
                    Ok(h) => {
                        if let Change::Clean(dn) = &mut rec.change {
                            dn.backup = Some(dest.clone());
                            dn.hashes = h.clone();
                            dn.pc_name = Some(crate::text::clean_max(&v.m.computer_name(), 60)).filter(|n| !n.trim().is_empty());
                        }
                        if !still(&held) {
                            cleaner::remove_backups(svc.local_data(), std::slice::from_ref(&dest));
                            let d = &mut out[*slot];
                            d.why = Some("link".into());
                            d.detail = Some(PROFILE_MOVED.into());
                            continue;
                        }
                        backup = Some((dest, h, p, held));
                    }
                    Err(e) => {
                        let d = &mut out[*slot];
                        d.why = Some("backup_failed".into());
                        d.detail = Some(e);
                        continue;
                    }
                }
            }
            recs.push(rec);
            slots.push(*slot);
            backups.push(backup);
        }
        if !recs.is_empty() {
            // The batch's records, all in one write, on disk before any change.
            if let Err(f) = write_pending(svc, &batch, &recs) {
                let made: Vec<PathBuf> = backups.iter().flatten().map(|b| b.0.clone()).collect();
                cleaner::remove_backups(svc.local_data(), &made);
                return Done_::fail(f);
            }
            claim.keep = true;
            if claim.set("started").is_err() {
                let refused: Vec<Record> = recs.iter().map(|r| Record { status: Status::Failed("not made: its plan could not be marked as started".into()), ..r.clone() }).collect();
                let _ = write_outcomes(svc, &refused);
                let made: Vec<PathBuf> = backups.iter().flatten().map(|b| b.0.clone()).collect();
                cleaner::remove_backups(svc.local_data(), &made);
                return Done_::fail(Failure::new("io", "The plan could not be marked as applied, so nothing was changed."));
            }
            dev_pause(svc, "pending");
            let mut finished: Vec<Record> = Vec::new();
            let items_of: Vec<&Item> = slots.iter().map(|s| go.iter().find(|(x, _)| x == s).and_then(|(_, r)| r.item.as_ref()).expect("a slot names a row")).collect();
            for (k, ((rec, slot), it)) in recs.iter().zip(&slots).zip(&items_of).enumerate() {
                let made = make(&*w, svc, it, rec, backups[k].as_ref(), now);
                if k == 0 {
                    dev_pause(svc, "change");
                }
                let d = &mut out[*slot];
                d.record = Some(rec.id.clone());
                d.done = made.status == Status::Done;
                if let Status::Failed(why) = &made.status {
                    d.why = Some(why_of(why).to_string());
                    d.detail = Some(why.clone());
                }
                if let Some(n) = made.note {
                    notes.push(n);
                }
                let mut r = Record { status: made.status, settled: None, ..rec.clone() };
                if let Some(c) = made.change {
                    r.change = c;
                }
                if made.seal.is_some() {
                    r.seal = made.seal;
                }
                finished.push(r);
            }
            if elevated {
                for r in finished.iter().filter(|r| r.status == Status::Done && r.seal.is_none() && matches!(r.change, Change::Switch(_) | Change::PolicyRemove { .. } | Change::Clean(_))) {
                    if bind(svc, RECORD_KIND, &r.id, &change_bytes(&r.change), now).is_err() {
                        notes.push(format!("{}: done, but its proof in the administrator-only records could not be written, so an elevated shell cannot undo it (an unelevated one or the window can)", r.name));
                    }
                }
            }
            written = write_outcomes(svc, &finished);
            let _ = claim.set("done");
        }
    }
    let (summary, err) = finish(false, &out, written);
    let items: Vec<J> = out.iter().map(|d| did_json(d, &v.mk, false)).collect();
    let mut result = J::result(summary, vec![("applied", J::obj(vec![("plan", J::from(id)), ("batch", J::from(out.iter().any(|d| d.record.is_some()).then(|| batch.clone()))), ("counts", counts_of(&out)), ("items", J::Arr(items))]))]);
    result.set("notes", J::Arr(notes.iter().map(|n| J::from(tx(&v.mk.text(n), DETAIL_CAP))).collect()));
    result.set("settled", settled.len());
    result.set("withheld", core::withheld(private, super::JOURNAL_WITHHELD));
    Done_ { result: Some(result), error: err }
}

/// The elevated-shell rule's records in the helper's administrator-only store (`records`:
/// `HKLM\SOFTWARE\VibeScamCheck`, admin-only and checked so before every use; on the scripted PC
/// its map): a kind of their own, named `<kind>-<id>`, holding only the kind, the id, a SHA-256
/// and the time. The helper's own records are named by 32 hex digits and never collide; its
/// pruning leaves other names alone, so a plan bound and never applied stays (a few bytes).
const PLAN_KIND: &str = "plan";
/// An elevated apply's proof of a change it made directly (its record's change, hashed).
const RECORD_KIND: &str = "record";
/// What an elevated undo of a direct change without that proof says.
const NO_PROOF: &str = "no administrator-only record of this change: an elevated shell undoes only what an elevated apply recorded (undo it from an unelevated shell or in the window)";

#[derive(Serialize, Deserialize, PartialEq, Eq, Debug)]
struct Bound {
    kind: String,
    id: String,
    sha256: String,
    at: i64,
}

fn bound_name(kind: &str, id: &str) -> String {
    format!("{kind}-{id}")
}

/// The writer's machine with only the helper's records let through (an elevated shell's).
fn admin_store(svc: &Services) -> Arc<dyn Machine> {
    let mut a = Allow::none();
    a.records = true;
    (svc.writer)(a)
}

/// The bytes a record's change is proved by (its JSON, as the journal keeps it).
fn change_bytes(c: &Change) -> Vec<u8> {
    serde_json::to_vec(c).unwrap_or_default()
}

/// Writes the proof of `bytes` under `<kind>-<id>` (create-new).
fn bind(svc: &Services, kind: &str, id: &str, bytes: &[u8], now: i64) -> Result<(), String> {
    let sha256 = cleaner::sha256_hex(bytes).ok_or("the hash could not be made")?;
    let b = serde_json::to_vec(&Bound { kind: kind.into(), id: id.into(), sha256, at: now }).map_err(|e| e.to_string())?;
    admin_store(svc).undo_record_put(&bound_name(kind, id), &b)
}

/// Whether `<kind>-<id>` is there and proves exactly `bytes`.
fn is_bound(svc: &Services, kind: &str, id: &str, bytes: &[u8]) -> bool {
    let Ok(Some(raw)) = admin_store(svc).undo_record_get(&bound_name(kind, id)) else { return false };
    let Ok(b) = serde_json::from_slice::<Bound>(&raw) else { return false };
    b.kind == kind && b.id == id && Some(b.sha256) == cleaner::sha256_hex(bytes)
}

fn unbind(svc: &Services, kind: &str, id: &str) -> Result<(), String> {
    admin_store(svc).undo_record_delete(&bound_name(kind, id))
}

/// What a clean-up says when its profile folder is not the one it walked any more.
pub const PROFILE_MOVED: &str = "the browser profile folder is not the one walked before (it was moved or replaced)";

/// A browser profile folder taken only as itself: walked from its drive down with no junction or
/// link anywhere on the way (the guard's default walk: a junction is `link` here, also one that
/// moves a whole data folder), every step seen, and its last folder held open, so it and every
/// folder above it cannot be renamed or moved while the clean-up works in it. `cleaner` works by
/// path; `still` proves the folder's identity again before and after each step.
pub fn hold_profile(dir: &Path) -> Result<Held, &'static str> {
    let c = guard::check_path(dir, Path::new(""), &guard::NoPlaces).map_err(|_| "not_local")?;
    let walk = match guard::walk(&c, guard::WalkRules::default()) {
        Ok(w) if w.is_folder() && w.steps_unseen() == 0 => w,
        Ok(_) => return Err("not_local"),
        Err(guard::WalkRefusal::Link) => return Err("link"),
        Err(_) => return Err("not_local"),
    };
    // The folder itself pinned WITHOUT delete sharing (the guard's walk handle shares delete): no
    // one can rename, move or replace it, and no folder above it can be renamed either while a
    // handle below is open. Opened by the walked names, never following a link at its own name,
    // and proved to be the very folder the walk reached (volume serial and file id).
    let (pin, id) = pin_folder(walk.as_path()).ok_or("not_local")?;
    if folder_id(walk.as_path()) != Some(id) {
        return Err("link");
    }
    let held = Held { walk, _pin: pin, id };
    if !still(&held) {
        return Err("link");
    }
    Ok(held)
}

/// A browser profile folder as a clean-up holds it (`hold_profile`): the walk, and the folder
/// itself pinned without delete sharing, with its identity.
pub struct Held {
    walk: guard::Walked,
    _pin: std::fs::File,
    id: (u32, u64),
}

/// The folder at `p` opened as itself (backup semantics, no reparse point followed at its own
/// name), sharing read and write but NOT delete; a plain folder only. With its identity.
fn pin_folder(p: &Path) -> Option<(std::fs::File, (u32, u64))> {
    use std::os::windows::fs::OpenOptionsExt;
    const READ_ATTRIBUTES: u32 = 0x80;
    // A data right: a handle with attribute rights alone takes no part in the sharing check.
    const LIST_DIRECTORY: u32 = 0x1;
    const BACKUP_SEMANTICS: u32 = 0x0200_0000;
    const OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    let f = std::fs::OpenOptions::new().access_mode(READ_ATTRIBUTES | LIST_DIRECTORY).share_mode(1 | 2).custom_flags(BACKUP_SEMANTICS | OPEN_REPARSE_POINT).open(p).ok()?;
    let (attrs, id) = handle_id(&f)?;
    (attrs & 0x10 != 0 && attrs & 0x400 == 0).then_some((f, id))
}

/// A folder's identity (volume serial, file index) as reached by the path now, nothing followed
/// at its own name; None when it is not a plain folder or cannot be opened.
fn folder_id(p: &Path) -> Option<(u32, u64)> {
    use std::os::windows::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new().access_mode(0x80).share_mode(7).custom_flags(0x0200_0000 | 0x0020_0000).open(p).ok()?;
    let (attrs, id) = handle_id(&f)?;
    (attrs & 0x10 != 0 && attrs & 0x400 == 0).then_some(id)
}

/// The attributes and the identity of an open file or folder.
fn handle_id(f: &std::fs::File) -> Option<(u32, (u32, u64))> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    // SAFETY: a zeroed plain struct the call fills, for an open handle.
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) } == 0 {
        return None;
    }
    Some((info.dwFileAttributes, (info.dwVolumeSerialNumber, (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow))))
}

/// Whether the profile folder held is still the very same folders, step by step, and its own
/// identity the pinned one.
pub fn still(held: &Held) -> bool {
    held.walk.rewalk().is_ok_and(|now| now.same_as(&held.walk)) && folder_id(held.walk.as_path()) == Some(held.id)
}

/// Whether an uninstaller's program is a program file by its name (`.exe`, `.com`); the machine
/// checks its header too before it starts it.
fn program_name(p: &Path) -> bool {
    p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.eq_ignore_ascii_case("exe") || e.eq_ignore_ascii_case("com"))
}

/// A clean-up's backup as made before its record: the folder, its files' hashes, the plan.
type Backup = (PathBuf, Vec<(String, String)>, cleaner::Plan, Held);

/// One item's own work, after its pending record is on disk, as the window's `Ctx` does it.
fn make(w: &dyn Machine, svc: &Services, it: &Item, rec: &Record, backup: Option<&Backup>, now: i64) -> Made {
    let plain = |status: Status| Made { status, change: None, seal: None, note: None };
    // A service that ran and did not stop when asked: said, in the window's words, so a row that
    // reads done is not taken for a tool that is off now.
    let still_runs = |c: &Change, found: Option<actions::ServiceFound>| match (c, found) {
        (Change::ServiceDisable { .. }, Some(f)) if f.ran && !f.stopped => Some(format!("{}: it did not stop within 20 s, but it will not start again (Disabled).", rec.name)),
        _ => None,
    };
    match it {
        Item::Change { change, admin: false, .. } => {
            let (o, found) = actions::apply(w, change);
            // A task of the user's own that Windows will not let this account switch is the
            // administrator's (`needs_admin`), as 0.2.5 planned every task.
            let o = if svc.elevated != Some(true) && actions::task_denied(change, &o) { Outcome::Failed(actions::TASK_NEEDS_ADMIN.into()) } else { o };
            let mut c = change.clone();
            if let (Change::ServiceDisable { ran, .. }, Some(f)) = (&mut c, found) {
                *ran = Some(f.ran);
            }
            let note = still_runs(&c, found);
            Made { status: status_of(&o), change: Some(c), seal: None, note }
        }
        Item::Change { change, admin: true, .. } => {
            // The helper's own job, in this already elevated process: the change, then its
            // admin-only undo record under the seal the journal names.
            let Some(id) = rec.seal.as_deref().and_then(crate::records::parse_hex) else { return plain(Status::Failed(crate::records::NO_SEAL.into())) };
            let (o, found, unkept) = crate::helper::item(w, change, &crate::helper::Seal::Record(id));
            let mut c = change.clone();
            if let (Change::ServiceDisable { ran, .. }, Some(f)) = (&mut c, found) {
                *ran = Some(f.ran);
            }
            let (seal, note) = match (&o, unkept) {
                (Outcome::Done, Some(why)) => (Some(crate::records::UNKEPT.to_string()), Some(format!("{}: done, but the record that lets it be undone as administrator could not be kept ({})", rec.name, crate::text::app_words(&why)))),
                _ => (None, None),
            };
            let note = match (still_runs(&c, found), note) {
                (Some(a), Some(b)) => Some(format!("{a} {b}")),
                (a, b) => a.or(b),
            };
            Made { status: status_of(&o), change: Some(c), seal, note }
        }
        Item::Uninstall { program, args, .. } => {
            // The record says it is starting now (its "not started yet" mark taken off), on disk
            // before the start; when that cannot be written, nothing is started.
            let id = rec.id.clone();
            let marked = store_lock::update_locked::<Journal, (), ()>(&journal_path(svc), store_lock::COMPANION_WAIT, STATE_CAP, |j| {
                if let Some(r) = j.records.iter_mut().find(|r| r.id == id && r.status == Status::Pending) {
                    r.settled = None;
                }
                Ok(())
            });
            if marked.is_err() {
                return plain(Status::Failed("not made: its record could not be marked as starting".into()));
            }
            match w.start_and_wait(program, args, UNINSTALL_WAIT) {
                Ok(()) => plain(Status::Done),
                Err(e) => plain(Status::Failed(e)),
            }
        }
        Item::Recycle { path, procs, ident, size, created } => {
            // The very file the scan saw: by its identity once the signer read it,
            // else by the listing's size and creation; then its processes, then the move.
            match w.stat(path) {
                Ok(Some(st)) if !st.dir => {
                    let same = match ident.as_ref().and_then(Ident::key) {
                        Some(k) => w.file(path).key == Some(k),
                        None => size.is_none_or(|s| s == st.size) && (created.is_none() || st.created.and_then(crate::autostart::dates::unix_from_filetime) == *created),
                    };
                    if !same {
                        return plain(Status::Failed(switch::CHANGED.into()));
                    }
                }
                Ok(_) => return plain(Status::Failed(switch::GONE.into())),
                Err(e) => return plain(Status::Failed(format!("could not be read ({e})"))),
            }
            if let Err(e) = procs.iter().try_for_each(|(pid, start)| w.end_process(*pid, *start)) {
                return plain(Status::Failed(format!("its program could not be ended ({e}): nothing was moved")));
            }
            plain(match w.recycle(path, 0) {
                Ok(()) => match w.stat(path) {
                    Ok(None) => Status::Done,
                    Ok(Some(_)) => Status::Failed("it is still there".into()),
                    Err(e) => Status::Failed(format!("it could not be read back ({e})")),
                },
                Err(e) => Status::Failed(e),
            })
        }
        Item::Clean { browser, dir, .. } => {
            let Some((dest, hashes, plan, held)) = backup else { return plain(Status::Failed("its backup was not made: nothing was changed".into())) };
            let drop_backup = |c: &mut Change| -> Option<String> {
                if cleaner::remove_backups(svc.local_data(), std::slice::from_ref(dest)) == 1 {
                    if let Change::Clean(dn) = c {
                        dn.backup = None;
                    }
                    None
                } else {
                    Some(format!("{}: its backup could not be deleted, so it is kept (backups --delete can try again)", rec.name))
                }
            };
            // The browser closed, checked again.
            let not = match browser_state(w, *browser, dir) {
                BrowserState::Closed => None,
                BrowserState::Running(..) => Some(format!("{} is running: close it first", browser.name())),
                BrowserState::Unknown => Some(format!("whether {} runs could not be told", browser.name())),
            };
            if let Some(why) = not {
                let mut c = rec.change.clone();
                let note = drop_backup(&mut c);
                return Made { status: Status::Failed(why), change: Some(c), seal: None, note };
            }
            // The profile folder still the one walked (and held) before the backup, and still one
            // the writer's machine allows.
            if let Err(why) = w.may_write_profile(dir).and_then(|()| if still(held) { Ok(()) } else { Err(PROFILE_MOVED.into()) }) {
                let mut c = rec.change.clone();
                let note = drop_backup(&mut c);
                return Made { status: Status::Failed(why), change: Some(c), seal: None, note };
            }
            let applied = cleaner::apply(plan, now, &id6(&rec.id));
            let moved = !still(held);
            match applied {
                Ok(_) if moved => Made { status: Status::Failed(format!("{PROFILE_MOVED}: the change was made, look at the browser's notification settings")), change: None, seal: None, note: None },
                Ok((mut dn, left)) => {
                    dn.backup = Some(dest.clone());
                    dn.hashes = hashes.clone();
                    if let Change::Clean(was) = &rec.change {
                        dn.pc_name = was.pc_name.clone();
                    }
                    let skipped = (!dn.skipped.is_empty()).then(|| format!("{} changed since the scan and was left as it is: {}", crate::text::count(dn.skipped.len(), "site", "sites"), dn.skipped.join(", ")));
                    let mut c = Change::Clean(dn);
                    let kept = drop_backup(&mut c);
                    let note = match (kept.or(skipped), left) {
                        (Some(a), Some(b)) => Some(format!("{a} {b}")),
                        (a, b) => a.or(b),
                    };
                    Made { status: Status::Done, change: Some(c), seal: None, note }
                }
                Err(e) => {
                    let kept = !cleaner::unchanged(plan, hashes);
                    let mut c = rec.change.clone();
                    let note = if kept { None } else { drop_backup(&mut c) };
                    let why = if kept { format!("{e}. It may have changed the files, so its backup is kept, as the way back: the files as they were before") } else { e };
                    Made { status: Status::Failed(why), change: Some(c), seal: None, note }
                }
            }
        }
    }
}

// ---------- undo ----------

pub fn undo_cmd(target: &UndoTarget, private: bool, svc: &Services) -> Done_<J> {
    let now_ms = (svc.now_ms)();
    let now = now_ms.div_euclid(1000);
    let m = (svc.machine)();
    let guid = m.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    let (settled, j) = match settle_first(svc, &*m, &guid) {
        Ok((s, Some(j))) => (s, j),
        Ok((_, None)) => return Done_::fail(journal_damaged()),
        Err(f) => return Done_::fail(f),
    };
    let (of, picked): (String, Vec<&Record>) = match target {
        UndoTarget::Batch(b) => (b.clone(), j.newest_first(&guid).into_iter().filter(|r| r.session == *b).collect()),
        UndoTarget::Record(id) => (id.clone(), j.get(id).filter(|r| r.pc == guid).into_iter().collect()),
    };
    if picked.is_empty() {
        return Done_::fail(Failure::new("not_found", "There is no such batch or record in this PC's journal."));
    }
    let mk = journal_masker(&j, &guid, &*m, private, svc);
    let mut left: Vec<J> = Vec::new();
    let mut todo: Vec<(&Record, Change)> = Vec::new();
    for r in &picked {
        match j.undo_change(&r.id) {
            Ok(c) => todo.push((r, c)),
            Err(n) => left.push(J::obj(vec![("record", J::from(tx(&r.id, ID_CAP))), ("why_not", J::from(why_not_word(&n)))])),
        }
    }
    if let UndoTarget::Record(_) = target
        && todo.is_empty()
    {
        let why = left.first().and_then(|l| l.get("why_not")).cloned().unwrap_or(J::Null);
        return Done_::fail(Failure::refused("That record cannot be undone (its reason in items).", "not_undoable").with_items(vec![why]));
    }
    if todo.len() > MAX_ITEMS {
        return Done_::fail(Failure::refused("That batch has more than 64 changes to undo: undo them by --record.", "too_many"));
    }
    let elevated = svc.elevated == Some(true);
    // A task's Undo is direct only for this user's own task (the window's rule, by the task's
    // identity): told by a fresh read of the tasks, only when the batch holds one.
    let tasks: Vec<crate::autostart::Entry> = if todo.iter().any(|(_, c)| matches!(c, Change::Switch(r) if r.location == Location::LogonTask)) {
        crate::autostart::scan::tasks(&*m, m.tasks()).part.entries
    } else {
        Vec::new()
    };
    let batch = new_batch_id(now);
    let b = Batch { id: &batch, now_s: now, guid: &guid };
    let mut out: Vec<Did> = Vec::new();
    struct Go<'a> {
        slot: usize,
        forward: &'a Record,
        change: Change,
        admin: Option<crate::records::Id>,
    }
    let mut go: Vec<Go> = Vec::new();
    for (r, change) in &todo {
        let words = Some(tx(&mk.text(&change.words()), VALUE_CAP));
        let base = Did { change: true, given: r.key.clone(), key: Some(r.key.clone()), name: record_name(r, &j, &mk), words, done: false, why: None, detail: None, record: None, of: Some(r.id.clone()) };
        // An own task's switch-off made through the helper (as 0.2.5 made it, or because Windows
        // would not let this account switch it) keeps its helper's record: undone by that record
        // in an elevated shell, as before, and needs_admin in one that is not, as in 0.2.5.
        let admin = change.job().is_some() && (change.route(&tasks).is_some() || r.seal.is_some());
        let seal = if admin {
            if !elevated {
                out.push(Did { why: Some("needs_admin".into()), ..base });
                continue;
            }
            // The helper's record of the change it undoes (its rules, checked here first as the
            // window checks them before its prompt).
            let seal = match r.seal.as_deref() {
                Some(crate::records::UNKEPT) => Err(crate::records::NOT_KEPT),
                s => match s.and_then(crate::records::parse_hex) {
                    None => Err(crate::records::NO_SEAL),
                    Some(_) if crate::records::expired(r.time, now) => Err(crate::records::EXPIRED_IN_APP),
                    Some(_) if crate::records::ahead(r.time, now) => Err(crate::records::AHEAD_IN_APP),
                    Some(id) => Ok(id),
                },
            };
            match seal {
                Ok(id) => Some(id),
                Err(why) => {
                    out.push(Did { why: Some("no_record".into()), detail: Some(why.into()), ..base });
                    continue;
                }
            }
        } else {
            // In an elevated shell even a change the window makes at once is undone only with the
            // proof an elevated apply wrote of it (the journal is the account's to write).
            if elevated && !is_bound(svc, RECORD_KIND, &r.id, &change_bytes(&r.change)) {
                out.push(Did { why: Some("no_record".into()), detail: Some(NO_PROOF.into()), ..base });
                continue;
            }
            None
        };
        go.push(Go { slot: out.len(), forward: r, change: change.clone(), admin: seal });
        out.push(base);
    }
    let mut written = true;
    let mut notes: Vec<String> = Vec::new();
    if !go.is_empty() {
        let mut allow = Allow::none();
        for g in &go {
            allow_change(&mut allow, &g.change);
            allow.records |= g.admin.is_some();
            if let (Change::CleanUndo { .. }, Change::Clean(dn)) = (&g.change, &g.forward.change) {
                allow.clean.push(dn.dir.clone());
            }
        }
        let w = (svc.writer)(allow);
        let recs: Vec<Record> = go.iter().enumerate().map(|(k, g)| b.record(k + 1, &g.forward.key, &g.forward.name, g.change.clone(), None, Some(g.forward.id.clone()))).collect();
        if let Err(f) = write_pending(svc, &batch, &recs) {
            return Done_::fail(f);
        }
        dev_pause(svc, "pending");
        let mut finished: Vec<Record> = Vec::new();
        for (k, (g, rec)) in go.iter().zip(&recs).enumerate() {
            let (status, change) = match (&g.change, g.admin) {
                (Change::CleanUndo { .. }, _) => {
                    let (status, change, note) = clean_undo(&*w, g.forward, rec);
                    notes.extend(note);
                    (status, change)
                }
                (c, Some(id)) => {
                    let (o, found, unclosed) = crate::helper::item(&*w, c, &crate::helper::Seal::Undo(id));
                    if let (Outcome::Done, Some(why)) = (&o, unclosed) {
                        notes.push(format!("{}: undone, but the helper's record of it could not be closed ({})", rec.name, crate::text::app_words(&why)));
                    }
                    let _ = found;
                    (status_of(&o), None)
                }
                (c, None) => {
                    let (o, _) = actions::undo(&*w, c);
                    // An own task Windows will not let this account switch back: the
                    // administrator's, as its switch-off is (`make`).
                    let o = if !elevated && actions::task_denied(c, &o) { Outcome::Failed(actions::TASK_NEEDS_ADMIN.into()) } else { o };
                    (status_of(&o), None)
                }
            };
            if k == 0 {
                dev_pause(svc, "change");
            }
            let d = &mut out[g.slot];
            d.record = Some(rec.id.clone());
            d.done = status == Status::Done;
            if let Status::Failed(why) = &status {
                d.why = Some(why_of(why).to_string());
                d.detail = Some(why.clone());
            }
            if elevated && status == Status::Done && g.admin.is_none() {
                let _ = unbind(svc, RECORD_KIND, &g.forward.id);
            }
            let mut r = Record { status, ..rec.clone() };
            if let Some(c) = change {
                // What the undo did, as made (a clean-up's sites allowed again).
                d.words = Some(tx(&mk.text(&c.words()), VALUE_CAP));
                r.change = c;
            }
            finished.push(r);
        }
        written = write_outcomes(svc, &finished);
    }
    let (summary, err) = finish(true, &out, written);
    let items: Vec<J> = out.iter().map(|d| did_json(d, &mk, true)).collect();
    let mut result = J::result(summary, vec![("undo", J::obj(vec![("of", J::from(tx(&of, ID_CAP))), ("batch", J::from(out.iter().any(|d| d.record.is_some()).then(|| batch.clone()))), ("counts", counts_of(&out)), ("items", J::Arr(items)), ("left_alone", J::Arr(left))]))]);
    result.set("notes", J::Arr(notes.iter().map(|n| J::from(tx(&mk.text(n), DETAIL_CAP))).collect()));
    result.set("settled", settled.len());
    result.set("withheld", core::withheld(private, super::JOURNAL_WITHHELD));
    let err = match err {
        _ if out.is_empty() => Some(Failure::refused("Nothing in that batch can be undone (see left_alone).", "not_undoable")),
        e => e,
    };
    Done_ { result: Some(result), error: err }
}

/// A clean-up's undo (the window's `Ctx::clean_undo`): the browser closed, then the inverse edit;
/// with the window's note when the browser's default for other sites changed since and was left.
fn clean_undo(m: &dyn Machine, of: &Record, rec: &Record) -> (Status, Option<Change>, Option<String>) {
    let Change::Clean(dn) = &of.change else { return (Status::Failed("not a clean-up".into()), None, None) };
    match browser_state(m, dn.browser, &dn.dir) {
        BrowserState::Closed => {}
        BrowserState::Running(..) => return (Status::Failed(format!("{} is running: close it, then undo", dn.browser.name())), None, None),
        BrowserState::Unknown => return (Status::Failed(format!("whether {} runs could not be told", dn.browser.name())), None, None),
    }
    let held = match m.may_write_profile(&dn.dir).and_then(|()| hold_profile(&dn.dir).map_err(str::to_string)) {
        Ok(h) => h,
        Err(e) => return (Status::Failed(e), None, None),
    };
    let undone = cleaner::undo(dn, &id6(&rec.id));
    if !still(&held) {
        return (Status::Failed(format!("{PROFILE_MOVED}: look at the browser's notification settings")), None, None);
    }
    match undone {
        Ok(u) => {
            let note = (u.default == Some(false)).then(|| format!("{}'s default for other sites changed since: left as it is.", dn.browser.name()));
            (Status::Done, Some(Change::CleanUndo { left: u.left, restored: u.restored }), note)
        }
        Err(e) => (Status::Failed(e), None, None),
    }
}

/// The masker of a command that shows journal records (the account's and profile folders' names
/// as words; the Firefox folders of clean-up records), as `journal` masks.
fn journal_masker(j: &Journal, guid: &str, m: &dyn Machine, private: bool, svc: &Services) -> Masker {
    let mut mk = Masker::new(private, 0);
    if !private {
        let who = Who::of(m, &svc.list);
        let mut names = who.profiles.clone();
        names.push(who.account.name.rsplit('\\').next().unwrap_or(&who.account.name).to_string());
        let mut n = 0;
        for r in j.newest_first(guid) {
            if let Change::Clean(d) = &r.change
                && d.browser == Kind::Firefox
            {
                n += 1;
                mk.firefox_folder(&crate::text::clean(&d.folder), &d.folder, n, &svc.list);
            }
        }
        mk.learn(names, &svc.list);
    }
    mk
}

// ---------- recover ----------

/// `recover`: this PC's pending records whose program has ended, settled by what is there now
/// (the window's start-up rule), and the records still pending.
pub fn recover_cmd(private: bool, svc: &Services) -> Done_<J> {
    let m = (svc.machine)();
    let guid = m.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    let (settled, j) = match settle_first(svc, &*m, &guid) {
        Ok((s, Some(j))) => (s, j),
        Ok((_, None)) => return Done_::fail(journal_damaged()),
        Err(f) => return Done_::fail(f),
    };
    let mk = journal_masker(&j, &guid, &*m, private, svc);
    let still: Vec<&Record> = j.pending(&guid);
    let left_cut = still.iter().filter(|r| interrupted(r)).count();
    let rows: Vec<J> = settled.iter().map(|r| super::record_json(r, &j, &mk, svc)).collect();
    let summary = match (settled.len(), still.len()) {
        (0, 0) => "No change was left pending on this PC.".to_string(),
        (0, n) => format!("Nothing was settled: {} still pending ({left_cut} of them cut short, and what is there cannot be told yet).", crate::text::count(n, "change is", "changes are")),
        (s, 0) => format!("{} left pending {} settled by what is there now.", crate::text::count(s, "change", "changes"), if s == 1 { "was" } else { "were" }),
        (s, n) => format!("{} left pending {} settled by what is there now; {} still pending.", crate::text::count(s, "change", "changes"), if s == 1 { "was" } else { "were" }, crate::text::count(n, "is", "are")),
    };
    let mut result = J::result(summary, vec![("settled", J::Arr(rows)), ("pending", J::from(still.len())), ("interrupted", J::from(left_cut))]);
    result.set("withheld", core::withheld(private, super::JOURNAL_WITHHELD));
    Done_::ok(result)
}

// ---------- keep ----------

/// `keep <key>... [--off]`: Keep on this PC (or the new state of a kept finding that changed), or
/// Unkeep / Stop keeping, as the window's `set_kept`: the finding's print as read now (never from
/// the caller), into kept.json under its lock in one write.
pub fn keep_cmd(keys: &[String], off: bool, days: i64, private: bool, svc: &Services) -> Done_<J> {
    let now = (svc.now_ms)().div_euclid(1000);
    {
        let m = (svc.machine)();
        let guid = m.machine_guid().unwrap_or_else(|| "unknown-pc".into());
        if let Err(f) = settle_first(svc, &*m, &guid) {
            return Done_::fail(f);
        }
    }
    let v = match view(svc, days, private, now) {
        Ok(v) => v,
        Err(f) => return Done_::fail(f),
    };
    let mut rows: Vec<(String, Option<&Finding>, &'static str)> = Vec::new();
    let mut todo: Vec<(String, Option<crate::kept::Print>)> = Vec::new();
    for g in keys {
        match find(&v, g) {
            Err(why) => rows.push((g.clone(), None, why)),
            Ok(f) if off => {
                if f.kept || f.changed.is_some() {
                    todo.push((f.key.clone(), None));
                    rows.push((g.clone(), Some(f), "unkept"));
                } else {
                    rows.push((g.clone(), Some(f), "not_kept"));
                }
            }
            Ok(f) if f.kept => rows.push((g.clone(), Some(f), "already")),
            Ok(f) => {
                todo.push((f.key.clone(), Some(f.print.clone())));
                rows.push((g.clone(), Some(f), if f.changed.is_some() { "kept_new_state" } else { "kept" }));
            }
        }
    }
    if !todo.is_empty() {
        let guid = v.guid.clone();
        let r = store_lock::update_locked::<Kept, (), ()>(&svc.local_data().join(KEPT_FILE), store_lock::COMPANION_WAIT, STATE_CAP, |k| {
            for (key, print) in &todo {
                match print {
                    Some(p) => k.keep(&guid, key, p.clone()),
                    None => k.unkeep(&guid, key),
                }
            }
            Ok(())
        });
        if let Err(e) = r {
            let f = match e {
                store_lock::Refused::Busy | store_lock::Refused::Declined(_) => Failure::new("busy", "kept.json is held by VibeScamCheck's window or another VibeScamCheck program, so nothing was kept or unkept; try again."),
                store_lock::Refused::Damaged => Failure::refused("kept.json cannot be read as one, so nothing was kept or unkept: the window repairs it.", "kept_damaged"),
                other => Failure::refused("kept.json could not be written, so nothing was kept or unkept.", "kept_unwritable").with_detail(other.word()),
            };
            return Done_::fail(f);
        }
    }
    let mk = &v.mk;
    let items: Vec<J> = rows
        .iter()
        .map(|(g, f, r)| {
            let mut x = head(mk, g, f.map(|f| f.key.as_str()), &f.map(|f| crate::text::clean(&f.what)).unwrap_or_default());
            x.push(("result", J::from(*r)));
            J::obj(x)
        })
        .collect();
    let changed = rows.iter().filter(|r| matches!(r.2, "kept" | "kept_new_state" | "unkept")).count();
    let summary = if changed == 0 {
        "Nothing was kept or unkept (see items).".to_string()
    } else if off {
        format!("{} no longer kept: judged again from now on.", crate::text::count(changed, "finding is", "findings are"))
    } else {
        format!("{} kept on this PC: in group kept, and the sheet lists them as kept on purpose.", crate::text::count(changed, "finding", "findings"))
    };
    let err = (changed == 0).then(|| Failure::refused("Nothing was kept or unkept (see items).", "not_done"));
    let mut result = J::result(summary, vec![("items", J::Arr(items))]);
    result.set("withheld", core::withheld(private, super::JOURNAL_WITHHELD));
    Done_ { result: Some(result), error: err }
}

// ---------- backups ----------

/// `backups [--delete]`: this PC's kept clean-up backups (only a folder VibeScamCheck makes:
/// `cleaner::backup_here`, the window's rule), and with `--delete` each one deleted
/// (`cleaner::remove_backup`), its records no longer naming those gone.
pub fn backups_cmd(delete: bool, private: bool, svc: &Services) -> Done_<J> {
    let m = (svc.machine)();
    let guid = m.machine_guid().unwrap_or_else(|| "unknown-pc".into());
    let Some(j) = journal_now(svc) else { return Done_::fail(journal_damaged()) };
    let local = svc.local_data();
    let mk = journal_masker(&j, &guid, &*m, private, svc);
    let mine: Vec<(&Record, PathBuf)> = j.records.iter().filter(|r| r.pc == guid).filter_map(|r| if let Change::Clean(d) = &r.change { d.backup.clone().filter(|b| cleaner::backup_here(local, b).is_some()).map(|b| (r, b)) } else { None }).collect();
    let row = |r: &Record, b: &Path| {
        let browser = if let Change::Clean(d) = &r.change { d.browser.name() } else { "" };
        let at = cleaner::backup_here(local, b).unwrap_or_else(|| b.to_path_buf());
        J::obj(vec![("record", J::from(tx(&r.id, ID_CAP))), ("browser", J::from(browser)), ("made", J::from(svc.iso(r.time))), ("path", J::from(tx(&mk.text(&at.to_string_lossy()), PATH_CAP)))])
    };
    let listed: Vec<J> = mine.iter().map(|(r, b)| row(r, b)).collect();
    if !delete {
        let summary = if mine.is_empty() { "No clean-up backup is kept for this PC.".to_string() } else { format!("{} kept for this PC, as the way back.", crate::text::count(mine.len(), "clean-up backup is", "clean-up backups are")) };
        let mut result = J::result(summary, vec![("backups", J::Arr(listed)), ("deleted", J::Null), ("left", J::Null)]);
        result.set("withheld", core::withheld(private, super::JOURNAL_WITHHELD));
        return Done_::ok(result);
    }
    let mut left: Vec<J> = Vec::new();
    let mut gone: Vec<PathBuf> = Vec::new();
    for (r, b) in &mine {
        match cleaner::remove_backup(local, b) {
            Ok(()) => {}
            Err(why) => left.push(J::obj(vec![("record", J::from(tx(&r.id, ID_CAP))), ("why", J::from(tx(&mk.text(&why), DETAIL_CAP)))])),
        }
        if cleaner::backup_gone(local, b) {
            gone.push(b.clone());
        }
    }
    if !gone.is_empty() {
        // Their records stop naming them (the window's `forget_gone`), in one write.
        let g = gone.clone();
        if let Err(e) = store_lock::update_locked::<Journal, (), &'static str>(&journal_path(svc), store_lock::COMPANION_WAIT, STATE_CAP, |j| {
            j.forget_backups(&g);
            Ok(())
        }) {
            let mut f = journal_refusal(e);
            f.message = "The backups were deleted, but the journal could not be told: the window forgets them at its next start.".into();
            return Done_ { result: None, error: Some(f) };
        }
    }
    let n = mine.len();
    let summary = match (n, left.len()) {
        (0, _) => "No clean-up backup is kept for this PC: nothing to delete.".to_string(),
        (n, 0) => format!("{} deleted.", crate::text::count(n, "kept backup", "kept backups")),
        (n, l) if l == n => format!("None of the {n} kept backups could be deleted (see left)."),
        (n, l) => format!("{} deleted, but {l} could not be (see left).", crate::text::count(n - l, "kept backup", "kept backups")),
    };
    let err = (!left.is_empty()).then(|| if left.len() == n { Failure::refused("No kept backup could be deleted (see left).", "not_done") } else { Failure::new("partial", "Some kept backups could not be deleted (see left).") });
    let mut result = J::result(summary, vec![("backups", J::Arr(listed)), ("deleted", J::from(n - left.len())), ("left", J::Arr(left))]);
    result.set("withheld", core::withheld(private, super::JOURNAL_WITHHELD));
    Done_ { result: Some(result), error: err }
}

/// A fresh 128-bit id for the helper's record of an administrator change (`records`), as the
/// window makes one: random from the system, else time, process and a counter.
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

// ---------- the journal's batches ----------

/// This PC's batches, newest first: who made each, when, how many records, how many done, how
/// many undo can still take back.
pub fn batches_json(mine: &[&Record], j: &Journal, svc: &Services) -> Vec<J> {
    let mut order: Vec<&str> = Vec::new();
    for r in mine {
        if !order.contains(&r.session.as_str()) {
            order.push(&r.session);
        }
    }
    order
        .into_iter()
        .map(|b| {
            let rs: Vec<&&Record> = mine.iter().filter(|r| r.session == b).collect();
            J::obj(vec![
                ("id", J::from(tx(b, ID_CAP))),
                ("by", J::from(by_word(b))),
                ("time", J::from(rs.first().and_then(|r| svc.iso(r.time)))),
                ("records", J::from(rs.len())),
                ("done", J::from(rs.iter().filter(|r| r.status == Status::Done).count())),
                ("can_undo", J::from(rs.iter().filter(|r| j.can_undo(&r.id).is_ok()).count())),
            ])
        })
        .collect()
}
