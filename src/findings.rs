//! The findings, pure: from one look at the PC (`Look`), the remote list, the signers checked so
//! far, the look-back period and the kept keys, every finding with its severity, what, when
//! (date and its source), who signed it, why it matters, its raw facts and its actions; the
//! places checked with their counts; and the summary, which never says "clean".
//!
//! Severity (spec section 3). Important: a remote tool running now, with unattended access set
//! up or starting with Windows; Quick Assist running; an extension forced by a policy; an
//! unsigned or broken copy of a remote tool. Look at this: a remote tool installed or a portable
//! copy; anything added in the period that is unsigned, broken or runs a hidden command; an
//! extension not from a store, added in the period or switched off by the browser as harmful;
//! sites allowed to show notifications; the system signs. Information: signed things added in
//! the period, Quick Assist installed, every other extension. Microsoft's own additions are
//! counted, not listed.

use crate::autostart::seen::Baseline;
use crate::autostart::{DateFact, DateKind, Entry, FileKey, Location, SignInfo, Signer, dates, switch};
use crate::browsers::Kind;
use crate::browsers::policies::Forced;
use crate::findings_text::why;
use crate::kept::{FilePrint, Print};
use crate::look::Look;
use crate::recent::{Installed, Saved, TaskInfo};
use crate::remote::detect::{self, Hit, Way};
use crate::remote::list::List;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Group {
    Remote,
    Browsers,
    Added,
    System,
    Kept,
}

impl Group {
    pub const ALL: [Group; 5] = [Group::Remote, Group::Browsers, Group::Added, Group::System, Group::Kept];

    pub fn title(self, days: i64) -> String {
        match self {
            Group::Remote => "Remote access".into(),
            Group::Browsers => "Browsers".into(),
            Group::Added => format!("Added in the last {days} day{}", if days == 1 { "" } else { "s" }),
            Group::System => "System".into(),
            Group::Kept => "Kept on this PC".into(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    Important,
    Look,
    Info,
}

impl Severity {
    pub fn words(self) -> &'static str {
        match self {
            Severity::Important => "Important",
            Severity::Look => "Look at this",
            Severity::Info => "Information",
        }
    }
}

/// What a finding is about, for the sheet's sentences.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum About {
    Remote { tool: String, running: bool, unattended: bool, starts: bool, installed: bool, portable: bool, bad_copy: bool },
    QuickAssist { running: bool },
    /// Something added in the period: a program, service, task, startup entry or saved file.
    Added { kind: AddedKind, name: String, reason: String },
    Extension { browser: Kind, profile: String, name: String, forced: bool, flagged: bool, not_store: bool, added: bool },
    /// A policy forcing an extension no profile shows yet.
    Policy { browser: Kind, id: String },
    Notifications { browser: Kind, profile: String, count: usize },
    Rdp,
    Proxy,
    Hosts,
    Admin { name: String, never: bool },
    Antivirus,
    /// Something set to start with Windows whose value could not be read (too large, denied).
    Unread { name: String, place: String },
    /// A browser profile not on a drive of this PC: not read; on a share or a network
    /// drive (`share`), else at a path of an unusual form.
    FarProfile { browser: Kind, profile: String, share: bool },
    /// The command line's own: where a program, a shortcut, a download or a profile folder should
    /// be, a link, a share or a name Windows would change, so it was not opened (`path` as shown).
    Redirected { path: String },
    /// The command line's own: this many more such places, past the ones listed one by one.
    RedirectedMore { count: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddedKind {
    Program,
    Service,
    Task,
    Startup,
    Saved,
}

/// A date and where it comes from ("installed", "Run key last changed").
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct When {
    pub at: i64,
    pub source: String,
}

/// What the user can do about a finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// The program's own uninstaller (index into the look's installed programs).
    Uninstall { index: usize, name: String },
    /// End their processes (this user's) and move the files to the Recycle Bin.
    Recycle { files: Vec<Bin> },
    /// Stop the service and set it to Disabled (helper `service-disable`).
    DisableService { name: String, start: u32, delayed: bool },
    /// Switch scanner entries off (their keys; each request is made from its data then).
    /// `admin`: any of them needs the helper.
    SwitchOff { keys: Vec<String>, admin: bool },
    OpenExtensions { browser: Kind, folder: String, id: String },
    /// Remove a Chromium forcelist value (HKCU at once, HKLM through the helper).
    RemovePolicy { forced: Forced },
    /// The notification cleaner on a profile (`browser|folder`).
    Clean { profile: String },
    /// The browser's notification settings (where the cleaner does not apply).
    OpenNotifications { profile: String },
    OpenSettings { uri: String },
    OpenFolder { path: PathBuf },
}

impl Action {
    /// The button's words.
    pub fn label(&self) -> String {
        match self {
            Action::Uninstall { .. } => "Uninstall…".into(),
            Action::Recycle { files } if files.len() > 1 => format!("Move the {} copies to Recycle Bin…", files.len()),
            Action::Recycle { files } if files.iter().any(|f| !f.procs.is_empty()) => "End it and move to Recycle Bin…".into(),
            Action::Recycle { .. } => "Move to Recycle Bin…".into(),
            Action::SwitchOff { keys, .. } if keys.len() > 1 => format!("Switch off at startup ({} places)…", keys.len()),
            Action::DisableService { .. } => "Disable the service…".into(),
            Action::SwitchOff { admin: true, .. } => "Switch off…".into(),
            Action::SwitchOff { .. } => "Switch off".into(),
            Action::OpenExtensions { browser, .. } => format!("Open in {}", browser.name()),
            Action::RemovePolicy { forced } if forced.hive == Some(crate::autostart::Hive::Machine) => "Remove the policy…".into(),
            Action::RemovePolicy { .. } => "Remove the policy".into(),
            Action::Clean { .. } => "Clean up…".into(),
            Action::OpenNotifications { .. } => "Open notification settings".into(),
            Action::OpenSettings { .. } => "Open settings".into(),
            Action::OpenFolder { .. } => "Open folder".into(),
        }
    }

    /// Needs administrator rights (queued for the helper).
    pub fn admin(&self) -> bool {
        match self {
            Action::DisableService { .. } => true,
            Action::SwitchOff { admin, .. } => *admin,
            Action::RemovePolicy { forced } => forced.hive == Some(crate::autostart::Hive::Machine),
            _ => false,
        }
    }
}

/// A file to move to the Recycle Bin, as the scan saw it: the move is refused when the file at
/// that path is another one now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bin {
    pub path: PathBuf,
    /// Its processes of this user (PID, start time), ended first.
    pub procs: Vec<(u32, u64)>,
    /// Its identity as the signer read it (FILE_ID_INFO, size, last write).
    pub key: Option<FileKey>,
    /// Its size and creation (Unix seconds) as the folder listing had them: the check while
    /// the identity is not known yet.
    pub size: Option<u64>,
    pub created: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub key: String,
    pub group: Group,
    /// Browsers: the profile ("Chrome · Ola"); otherwise empty.
    pub sub: String,
    pub severity: Severity,
    pub kept: bool,
    pub what: String,
    pub when: Option<When>,
    pub signed: String,
    pub why: String,
    pub facts: Vec<(String, String)>,
    pub actions: Vec<Action>,
    /// Short flags for the row: (words, tone 1 accent, 2 warn, 3 danger).
    pub chips: Vec<(String, u8)>,
    pub about: About,
    /// What it is now, for "Keep on this PC" (`kept::Print`).
    pub print: Print,
    /// Kept on this PC, but changed since: what is new, in words.
    pub changed: Option<String>,
}

/// A place the scan reads, and how it went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Place {
    pub name: String,
    pub kind: PlaceKind,
    pub state: PlaceState,
}

/// What a place is. The verdict goes by this, never by the place's display name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlaceKind {
    Installed,
    Services,
    Tasks,
    Startup,
    Running,
    /// Downloads, Desktop or Temp.
    Saved,
    Browser,
    Policies,
    QuickAssist,
    System,
}

impl PlaceKind {
    /// Read in part, this place leaves the check not complete, so the verdict warns.
    /// That holds for the saved folders, the Run keys and startup folders, the browser
    /// policies, the installed programs and the services. It holds for the scheduled tasks only
    /// when they were read with administrator rights: there a list read in part is abnormal. A
    /// task list as this account sees it gets the quiet clause instead (`Built::tasks_as_seen`),
    /// and so does a browser read in part (`Built::quiet`).
    pub fn warns(self, tasks_full: bool) -> bool {
        match self {
            PlaceKind::Saved | PlaceKind::Startup | PlaceKind::Policies | PlaceKind::Installed | PlaceKind::Services => true,
            PlaceKind::Tasks => tasks_full,
            _ => false,
        }
    }

    /// Its name is a plural ("Services were read only in part").
    pub fn plural(self) -> bool {
        matches!(self, PlaceKind::Installed | PlaceKind::Services | PlaceKind::Tasks | PlaceKind::Startup | PlaceKind::Running | PlaceKind::Policies)
    }

    /// The remote detection reads it (`detect::Inputs`): installed programs, services, startup
    /// entries and tasks, processes, the saved folders.
    pub fn detects(self) -> bool {
        matches!(self, PlaceKind::Installed | PlaceKind::Services | PlaceKind::Tasks | PlaceKind::Startup | PlaceKind::Running | PlaceKind::Saved)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaceState {
    Reading,
    /// Read: the count in words ("214 programs").
    Read(String),
    /// Read in part: the count and what was left out.
    Partial(String, String),
    Failed(String),
}

/// Everything made from one look.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Built {
    pub findings: Vec<Finding>,
    /// Microsoft's own additions in the period: counted, not listed.
    pub microsoft: usize,
    pub places: Vec<Place>,
    pub complete: bool,
    /// Every scheduled task was read with administrator rights (a Full scan).
    pub tasks_full: bool,
    /// Services in the registry the service manager's list leaves out, not Windows' own hidden
    /// ones: not visible to this account. The verdict names them and warns.
    pub unlisted: Vec<String>,
    /// Windows' own hidden ones, each exactly as Windows ships it (`unlisted::BY_WINDOWS`): quiet,
    /// yet always named in the window and on the sheet, never dropped (defence in depth).
    pub by_windows: Vec<String>,
    /// Windows' own as far as this account can read, a key Windows denies it by design unread
    /// (`unlisted::Unlisted::partly`): named in a neutral line, neither quiet nor a warning, until
    /// a Full scan reads it (Ted's non-admin clause).
    pub partly: Vec<String>,
}

impl Built {
    pub fn count(&self, s: Severity) -> usize {
        self.findings.iter().filter(|f| !f.kept && f.severity == s).count()
    }

    pub fn unread(&self) -> Vec<&Place> {
        self.places.iter().filter(|p| matches!(p.state, PlaceState::Failed(_))).collect()
    }

    /// The places read only in part that leave the check not complete (`PlaceKind::warns`).
    /// Examples: a saved folder whose step ran out, that reached the cap or whose
    /// subfolders could not be read; a Run key, policy key, Uninstall key or service that could
    /// not be read. The verdict names them and its tone warns, as for a place that could not be
    /// read.
    pub fn partial(&self) -> Vec<&Place> {
        self.places.iter().filter(|p| matches!(p.state, PlaceState::Partial(..)) && p.kind.warns(self.tasks_full)).collect()
    }

    /// The browsers read in part (a profile, or its notification settings): the verdict says
    /// so in one quiet clause, with no warning.
    pub fn quiet(&self) -> Vec<&Place> {
        self.places.iter().filter(|p| matches!(p.state, PlaceState::Partial(..)) && p.kind == PlaceKind::Browser).collect()
    }

    /// The task list was read as this account sees it, with no Full scan. The verdict always
    /// ends with the quiet clause `v_tasks_as_seen`, so a scan without administrator rights never
    /// gives a bare all-clear.
    pub fn tasks_as_seen(&self) -> bool {
        !self.tasks_full && self.places.iter().any(|p| p.kind == PlaceKind::Tasks && matches!(p.state, PlaceState::Read(_) | PlaceState::Partial(..)))
    }

    /// Every scheduled task was read: with administrator rights, and nothing the walk could not
    /// read. Only then may a surface say "every".
    pub fn tasks_every(&self) -> bool {
        self.tasks_full && self.places.iter().any(|p| p.kind == PlaceKind::Tasks && matches!(p.state, PlaceState::Read(_)))
    }
}

/// What the build needs beside the look.
pub struct Ctx<'a> {
    pub list: &'a List,
    /// A file's signer as checked so far.
    pub sign: &'a dyn Fn(&Path) -> Option<SignInfo>,
    /// Unix seconds now, and the look-back in days.
    pub now: i64,
    pub days: i64,
    /// What was kept on this PC, by finding key.
    pub kept: &'a BTreeMap<String, Print>,
    /// A file's identity as the signer read it (None: not checked yet, or unreadable).
    pub ident: &'a dyn Fn(&Path) -> Option<FileKey>,
    pub baseline: Option<&'a Baseline>,
    /// This look read every scheduled task (a Full scan, an elevated shell, a window run as
    /// administrator): a task the account's own view never listed is then dated by the looks
    /// that read every task (`Baseline::evidence_every_task`, as `every_task_dates` says when).
    pub every_task: bool,
    /// The tasks this account's own view listed before a Full scan read every task (the window,
    /// not run as administrator): dated by that view's looks, as before the Full scan. None for
    /// a look made with administrator rights, which has no view of its own.
    pub view: Option<&'a BTreeSet<String>>,
    /// Shift a Unix time to local for showing dates in facts.
    pub local: &'a dyn Fn(i64) -> i64,
}

/// Who signed it, in words.
pub fn signer_words(s: Option<&SignInfo>) -> String {
    match s.map(|s| &s.signer) {
        None => "checking…".into(),
        Some(Signer::Microsoft) => "Microsoft".into(),
        Some(Signer::SignedBy(n)) => format!("signed by {}", crate::text::clean(n)),
        Some(Signer::NotSigned) => "not signed".into(),
        Some(Signer::Broken(w)) => format!("signature broken ({w})"),
        Some(Signer::Missing) => "file missing".into(),
        Some(Signer::Unknown(w)) => format!("unknown ({})", crate::text::app_words(w)),
    }
}

fn tone_of(s: Option<&SignInfo>) -> Option<(String, u8)> {
    match s.map(|s| &s.signer) {
        Some(Signer::NotSigned) => Some(("unsigned".into(), 2)),
        Some(Signer::Broken(_)) => Some(("signature broken".into(), 3)),
        Some(Signer::Missing) => Some(("file missing".into(), 2)),
        _ => None,
    }
}

/// Chips that say when or how something looks, not a risk: never "new" against a kept print.
const NOT_RISK: [&str; 6] = ["new since the last look", "recently added", "off", "file missing", "notifications", KEPT_CHANGED];

/// The chip of a kept finding that changed since it was kept.
pub const KEPT_CHANGED: &str = "kept, but changed";

/// What a finding is now, for "Keep on this PC": its risk chips and `extra`
/// facts, each file with its identity, size and signer as checked so far, and its copies.
fn print_of(ctx: &Ctx, chips: &[(String, u8)], extra: Vec<String>, files: &[&Path], copies: usize) -> Print {
    let mut facts: BTreeSet<String> = chips.iter().map(|c| c.0.clone()).filter(|c| !NOT_RISK.contains(&c.as_str())).collect();
    facts.extend(extra);
    let mut seen = BTreeSet::new();
    let files = files
        .iter()
        .filter(|p| seen.insert(p.to_string_lossy().to_lowercase()))
        .map(|p| {
            let key = (ctx.ident)(p).filter(FileKey::usable);
            // "unknown (…)" is no answer: it is not compared.
            let signer = (ctx.sign)(p).filter(|s| !matches!(s.signer, Signer::Unknown(_))).map(|s| signer_words(Some(&s)));
            FilePrint { path: crate::text::path(p), id: key.map(|k| format!("{:x}-{}", k.serial, k.id.iter().map(|b| format!("{b:02x}")).collect::<String>())), size: key.map(|k| k.size), signer }
        })
        .collect();
    Print { facts, files, copies }
}

/// An entry that runs a command written into itself (its target is the interpreter): never
/// "from Microsoft", whatever signed the interpreter (the scanner's one rule).
pub use crate::autostart::cmdline::inline;

/// The verdict for something added in the period: None for Microsoft's own (counted), else its
/// severity and why-key.
/// `through`: a Windows program handed someone else's file: never counted
/// as Microsoft's, worth a look (the file it runs was not checked).
fn added_verdict(sign: Option<&SignInfo>, hidden: bool, inline: bool, through: bool) -> Option<(Severity, &'static str)> {
    if hidden {
        return Some((Severity::Look, "added-hidden"));
    }
    match sign.map(|s| &s.signer) {
        Some(Signer::Microsoft) if !inline && !through => None,
        Some(Signer::Microsoft) if !inline => Some((Severity::Look, "added-unknown")),
        Some(Signer::NotSigned) => Some((Severity::Look, "added-unsigned")),
        Some(Signer::Broken(_)) => Some((Severity::Look, "added-broken")),
        Some(Signer::SignedBy(_)) => Some((Severity::Info, "added-signed")),
        _ if inline => Some((Severity::Look, "added-hidden")),
        _ => Some((Severity::Info, "added-unknown")),
    }
}

/// Who signed it, and what a Windows program is handed ("Microsoft · runs x.js through
/// wscript.exe"): the signer is the program's, not the file's.
fn through_words(signed: String, through: Option<&str>) -> String {
    match through {
        Some(w) => format!("{signed} · {}", crate::text::clean(&crate::text::app_words(w))),
        None => signed,
    }
}

fn day(ctx: &Ctx, t: i64) -> String {
    dates::time_text((ctx.local)(t))
}

fn fact(v: &mut Vec<(String, String)>, k: &str, val: impl Into<String>) {
    let s: String = val.into();
    if !s.is_empty() {
        v.push((k.to_string(), s));
    }
}

/// An entry's dates and what this PC's earlier looks say about when it came
/// (`Baseline::evidence`: first seen after a look that did not have it, or there since the
/// first look). A row with no identity has none of the latter.
fn entry_dates(ctx: &Ctx, e: &Entry) -> Vec<DateFact> {
    let mut ds = e.dates.clone();
    if let Some(b) = ctx.baseline
        && !e.anonymous()
        && let Some(d) = if every_task_dates(ctx, b, &e.key) { b.evidence_every_task(&e.key, e.location, ctx.now) } else { b.evidence(&e.key, e.location, ctx.now) }
    {
        ds.push(d);
    }
    ds
}

/// Whether an entry is dated by the looks that read every task (`Baseline::evidence_every_task`)
/// rather than by this account's view (`Baseline::evidence`). A task the account's own view
/// listed this session is the view's. A look with administrator rights has no view of its own:
/// until an earlier look read every task, nothing tells a hidden task from a visible one, so the
/// view's looks date it (a task none of them had came now, as 0.2.5 said).
fn every_task_dates(ctx: &Ctx, b: &Baseline, key: &str) -> bool {
    ctx.every_task
        && match ctx.view {
            Some(v) => !v.contains(key),
            None => b.answered.contains(crate::autostart::seen::FULL_TASKS),
        }
}

/// What a weak "added" date is called: only the key's last change, the entry may be older.
pub const KEY_CHANGED: &str = "added: not known, key changed";

/// When an entry was added, by the scanner's rule (`dates::added`): never old when any evidence
/// says new, never the program file's creation. Only the Run key's last change (`dates::weak`)
/// is said as "added: not known, key changed" and still counts for the period.
fn entry_when(ctx: &Ctx, e: &Entry) -> Option<When> {
    dates::added(&entry_dates(ctx, e)).map(|d| When { at: d.at, source: if dates::weak(&d) { KEY_CHANGED.to_string() } else { crate::text::app_words(d.kind.words()) } })
}

fn is_switchable(e: &Entry) -> bool {
    e.switch.on() == Some(true) && e.data.is_some() && matches!(e.location, Location::RunUser | Location::RunMachine | Location::RunMachine32 | Location::StartupUser | Location::StartupCommon | Location::LogonTask)
}

/// Whether switching `e` off needs the helper (HKLM; every logon task, the user's own too, since
/// its switch goes to the helper as every task's does).
pub fn switch_admin(e: &Entry) -> bool {
    !matches!(e.location, Location::RunUser | Location::StartupUser)
}

/// Build everything from the look.
/// Whether the look's task list is one that read every task (`look::Tasks::full`).
pub fn every_task(look: &Look) -> bool {
    matches!(&look.tasks, Some(Ok(t)) if t.full)
}

pub fn build(look: &Look, ctx: &Ctx) -> Built {
    let mut out: Vec<Finding> = Vec::new();
    let since = ctx.now - ctx.days * 86_400;
    let installed: &[Installed] = look.installed.as_ref().map(|i| i.0.as_slice()).unwrap_or(&[]);
    let procs = look.procs.as_ref().and_then(|p| p.as_ref().ok()).map(|v| v.as_slice()).unwrap_or(&[]);
    let services = look.services.as_ref().and_then(|s| s.as_ref().ok()).map(|v| v.as_slice()).unwrap_or(&[]);
    // The services the list leaves out, as the registry has them, go to the detection too
    // (Ted's call 2026-10-28): it can only add a tool's finding. Their "not visible"
    // warning comes from `services_unlisted.unknown` alone, whatever the detection makes of them.
    let with_hidden: Vec<detect::Svc> = services.iter().chain(&look.services_unlisted.services).cloned().collect();
    let saved = look.saved.as_deref().unwrap_or(&[]);
    let hints = look.hints.as_deref().unwrap_or(&[]);
    let inp = detect::Inputs { installed, services: &with_hidden, procs, entries: &look.entries, saved, hints, sign: ctx.sign };
    let hits = detect::detect(ctx.list, &inp);

    // What the remote findings cover is not listed again under "Added".
    let mut taken_installed: BTreeSet<usize> = BTreeSet::new();
    let mut taken_services: BTreeSet<String> = BTreeSet::new();
    let mut taken_entries: BTreeSet<String> = BTreeSet::new();
    let mut taken_paths: BTreeSet<String> = BTreeSet::new();
    let low = |p: &Path| p.to_string_lossy().to_lowercase();

    for h in &hits {
        let t = &ctx.list.tools[h.tool];
        if t.name == "Quick Assist" {
            continue; // its own finding below
        }
        for w in &h.ways {
            match w {
                Way::Installed { index, .. } => {
                    taken_installed.insert(*index);
                }
                Way::Service { name, .. } => {
                    taken_services.insert(name.to_lowercase());
                }
                Way::Starts { key, .. } => {
                    taken_entries.insert(key.clone());
                }
                Way::Portable { path, .. } => {
                    taken_paths.insert(low(path));
                }
                _ => {}
            }
        }
        out.push(remote_finding(ctx, look, h));
    }

    // Quick Assist.
    if let Some(q) = &look.quick
        && q.found() {
            let running = !q.running.is_empty();
            let mut facts = Vec::new();
            match &q.installed {
                Ok(Some(p)) => fact(&mut facts, "Installed", format!("{} (a Windows app)", crate::text::clean(p))),
                Ok(None) => {}
                Err(e) => fact(&mut facts, "Installed", format!("could not be read ({e})")),
            }
            for p in &q.running {
                fact(&mut facts, "Running now", format!("{}, PID {}{}", crate::text::clean(&p.name), p.pid, if p.own { "" } else { " (another account)" }));
            }
            // A walk cut short or with a folder it could not list is never shown as the newest
            // change alone: the date found is a lower bound then.
            match (q.activity, q.activity_whole) {
                (Some(a), true) => fact(&mut facts, "Last activity seen", format!("{} (the newest change in its app folder: an approximation)", day(ctx, a))),
                (Some(a), false) => fact(&mut facts, "Last activity seen", format!("at least {}; its app folder was read only in part", day(ctx, a))),
                (None, false) => fact(&mut facts, "Last activity seen", "could not be read"),
                (None, true) => {}
            }
            let mut chips = Vec::new();
            if running {
                chips.push(("running now".to_string(), 3));
            }
            let print = print_of(ctx, &chips, Vec::new(), &[], 0);
            out.push(Finding {
                print,
                changed: None,
                key: "remote|quick assist".into(),
                group: Group::Remote,
                sub: String::new(),
                severity: if running { Severity::Important } else { Severity::Info },
                kept: false,
                what: "Quick Assist".into(),
                when: q.activity.map(|a| When { at: a, source: if q.activity_whole { "last activity seen (approximate)" } else { "last activity seen (at least)" }.into() }),
                signed: "Microsoft".into(),
                why: why(if running { "quick-assist-running" } else { "quick-assist" }).unwrap_or("").into(),
                facts,
                actions: vec![Action::OpenSettings { uri: "ms-settings:appsfeatures".into() }],
                chips,
                about: About::QuickAssist { running },
            });
        }

    // Added in the period.
    let mut microsoft = 0usize;
    for (i, p) in installed.iter().enumerate() {
        if p.hidden || taken_installed.contains(&i) {
            continue;
        }
        let Some((at, src)) = p.date() else { continue };
        if at < since {
            continue;
        }
        let sign = p.icon.as_deref().and_then(ctx.sign);
        let Some((sev, wk)) = added_verdict(sign.as_ref(), false, false, false) else {
            microsoft += 1;
            continue;
        };
        let mut facts = Vec::new();
        fact(&mut facts, "Publisher", p.publisher.as_deref().map(|x| format!("{} (its own words, not checked)", crate::text::clean(x))).unwrap_or_default());
        fact(&mut facts, "Version", p.version.as_deref().map(crate::text::clean).unwrap_or_default());
        if src == "entry changed"
            && let Some(i) = p.installed
        {
            fact(&mut facts, "Install date", format!("{} (its own words, not checked)", dates::day_text((ctx.local)(i))));
        }
        fact(&mut facts, "Program", p.icon.as_deref().map(crate::text::path).unwrap_or_default());
        fact(&mut facts, "Registry", crate::text::clean(&p.place()));
        fact(&mut facts, "Uninstall command", p.uninstall.as_deref().map(crate::text::clean).unwrap_or_default());
        let mut chips = Vec::new();
        chips.extend(tone_of(sign.as_ref()));
        let print = print_of(ctx, &chips, Vec::new(), &p.icon.as_deref().into_iter().collect::<Vec<_>>(), 0);
        out.push(Finding {
            print,
            changed: None,
            key: p.finding_key(),
            group: Group::Added,
            sub: String::new(),
            severity: sev,
            kept: false,
            what: crate::text::clean(&p.name),
            when: Some(When { at, source: src.into() }),
            signed: if p.icon.is_some() { signer_words(sign.as_ref()) } else { "no program file named".into() },
            why: why(wk).unwrap_or("").into(),
            facts,
            actions: vec![Action::Uninstall { index: i, name: crate::text::clean(&p.name) }],
            chips,
            about: About::Added { kind: AddedKind::Program, name: crate::text::clean(&p.name), reason: wk.to_string() },
        });
    }
    for e in &look.entries {
        let kind = match e.location {
            Location::Service => AddedKind::Service,
            Location::LogonTask | Location::Driver => continue, // tasks from the full list below
            _ => AddedKind::Startup,
        };
        if taken_entries.contains(&e.key) || (kind == AddedKind::Service && matches!(&e.service, Some(s) if taken_services.contains(&s.name.to_lowercase()))) {
            continue;
        }
        if let Some(problem) = &e.unread {
            // What it runs cannot be told: a finding of its own, whenever it was added.
            out.push(unread_finding(ctx, e, problem));
            continue;
        }
        let Some(w) = entry_when(ctx, e) else { continue };
        if w.at < since {
            continue;
        }
        let sign = e.target.as_deref().and_then(ctx.sign);
        let il = inline(e.script, e.target.as_deref());
        let Some((sev, wk)) = added_verdict(sign.as_ref(), e.hidden, il, e.through.is_some()) else {
            microsoft += 1;
            continue;
        };
        let mut facts = Vec::new();
        fact(&mut facts, "Command", crate::text::clean(&e.raw));
        if e.expanded != e.raw {
            fact(&mut facts, "Expanded", crate::text::clean(&e.expanded));
        }
        fact(&mut facts, "Target", e.target.as_deref().map(crate::text::path).unwrap_or_default());
        fact(&mut facts, "Where", format!("{} · {}", e.location.label(), crate::text::clean(&e.place)));
        date_facts(ctx, e, &mut facts);
        if let Some(n) = &e.note {
            fact(&mut facts, "Note", crate::text::app_words(n));
        }
        let mut chips = Vec::new();
        chips.extend(tone_of(sign.as_ref()));
        if e.hidden {
            chips.push(("hidden command".into(), 2));
        }
        if ctx.baseline.is_some_and(|b| b.is_new(&e.key, e.location)) {
            chips.push(("new since the last look".into(), 1));
        }
        let mut actions = Vec::new();
        if kind == AddedKind::Service {
            // Windows' own services are left alone (the helper refuses them too): signed by
            // Microsoft, or on Windows' list with its program missing (a missing file is never
            // sent to the signer, so the scan's own word counts).
            let signer = if e.file == crate::autostart::FileState::Missing { Some(Signer::Missing) } else { sign.as_ref().map(|x| x.signer.clone()) };
            // A row with no switch (no reading: a Windows service by name whose settings could
            // not all be read, `scan::UNREAD_HOSTED`) gets no Disable either.
            if let Some(s) = &e.service
                && e.data.is_some() && s.start == 2 && signer.is_none_or(|x| switch::windows_service(&s.name, &x, e.borrowed()).is_none()) {
                    actions.push(Action::DisableService { name: s.name.clone(), start: s.start, delayed: s.delayed });
                }
        } else if is_switchable(e) {
            actions.push(Action::SwitchOff { keys: vec![e.key.clone()], admin: switch_admin(e) });
        }
        let print = print_of(ctx, &chips, vec![format!("command {}", crate::text::clean(&e.raw))], &e.target.as_deref().into_iter().collect::<Vec<_>>(), 0);
        out.push(Finding {
            print,
            changed: None,
            key: format!("entry|{}", e.key.to_lowercase()),
            group: Group::Added,
            sub: String::new(),
            severity: sev,
            kept: false,
            what: e.name.clone(),
            when: Some(w),
            signed: if il { "a command (no file of its own)".into() } else { through_words(signer_words(sign.as_ref()), e.through.as_deref()) },
            why: why(wk).unwrap_or("").into(),
            facts,
            actions,
            chips,
            about: About::Added { kind, name: e.name.clone(), reason: wk.to_string() },
        });
    }
    // Tasks with no date at all, not Microsoft's and not listed under Remote: counted with the
    // place, never dropped.
    let mut undated = 0usize;
    if let Some(Ok(tasks)) = &look.tasks {
        for t in &tasks.all {
            let date = t.date();
            if date.is_some_and(|(at, _)| at < since) || taken_entries.contains(&format!("LogonTask|{}", t.path)) {
                continue;
            }
            let sign = t.target.as_deref().and_then(ctx.sign);
            let il = inline(t.script, t.target.as_deref());
            let Some((sev, wk)) = added_verdict(sign.as_ref(), t.hidden, il, t.through.is_some()) else {
                microsoft += usize::from(date.is_some());
                continue;
            };
            let Some((at, src)) = date else {
                undated += 1;
                continue;
            };
            out.push(task_finding(ctx, look, t, at, src, sev, wk, sign.as_ref(), il));
        }
    }
    for f in saved {
        for s in &f.files {
            let Some(c) = s.created else { continue };
            if c < since || taken_paths.contains(&low(&s.path)) {
                continue;
            }
            let sign = (ctx.sign)(&s.path);
            let Some((sev, wk)) = added_verdict(sign.as_ref(), false, false, false) else {
                microsoft += 1;
                continue;
            };
            out.push(saved_finding(ctx, procs, s, c, sev, wk, sign.as_ref()));
        }
    }

    // Browsers.
    let forced_all: &[Forced] = look.forced.as_ref().map(|f| f.0.as_slice()).unwrap_or(&[]);
    let mut forced_seen: BTreeSet<usize> = BTreeSet::new();
    for b in look.browsers.as_deref().unwrap_or(&[]) {
        let Ok(profiles) = &b.profiles else { continue };
        for p in profiles {
            if let Some(far) = p.far {
                out.push(far_finding(ctx, p, far));
                continue;
            }
            let Ok(r) = &p.read else { continue };
            let label = p.label();
            for x in &r.extensions {
                let policy_idx: Vec<usize> = forced_all.iter().enumerate().filter(|(_, f)| f.browser == b.kind && f.id.as_deref().is_some_and(|id| id.eq_ignore_ascii_case(&x.id))).map(|(i, _)| i).collect();
                forced_seen.extend(policy_idx.iter().copied());
                let forced = x.forced || !policy_idx.is_empty();
                let added = x.installed.is_some_and(|t| t >= since);
                let not_store = !x.from_store;
                let (sev, wk) = if forced {
                    (Severity::Important, "ext-forced")
                } else if x.flagged.is_some() {
                    (Severity::Look, "ext-malware")
                } else if not_store {
                    (Severity::Look, "ext-not-store")
                } else if added {
                    (Severity::Look, "ext-added")
                } else {
                    (Severity::Info, "ext-ok")
                };
                let mut facts = Vec::new();
                fact(&mut facts, "Extension id", x.id.clone());
                fact(&mut facts, "Installed", x.how.clone());
                fact(&mut facts, "State", if x.enabled { "on".to_string() } else { "off".to_string() });
                if let Some(fl) = &x.flagged {
                    fact(&mut facts, "Browser says", fl.clone());
                }
                fact(&mut facts, "Source", x.source.clone().unwrap_or_default());
                fact(&mut facts, "Name", x.name_note.clone().unwrap_or_default());
                for i in &policy_idx {
                    fact(&mut facts, "Forced by", format!("{} value {}", forced_all[*i].place, forced_all[*i].value.clone().unwrap_or_default()));
                }
                fact(&mut facts, "Profile", format!("{} ({})", label, crate::text::path(&p.dir)));
                let mut chips = Vec::new();
                if forced {
                    chips.push(("forced by a policy".to_string(), 3));
                }
                if let Some(fl) = &x.flagged {
                    chips.push((if fl.contains("malware") || fl.contains("harmful") { "harmful".to_string() } else { "unwanted".to_string() }, 3));
                }
                if not_store {
                    chips.push(("not from the store".to_string(), 2));
                }
                if added {
                    chips.push(("recently added".to_string(), 1));
                }
                if !x.enabled {
                    chips.push(("off".to_string(), 0));
                }
                let mut actions = Vec::new();
                for i in &policy_idx {
                    if forced_all[*i].removable() {
                        actions.push(Action::RemovePolicy { forced: forced_all[*i].clone() });
                    }
                }
                actions.push(Action::OpenExtensions { browser: b.kind, folder: p.launch_name(), id: x.id.clone() });
                let mut extra = Vec::new();
                if x.enabled {
                    extra.push("on".to_string());
                }
                if let Some(t) = x.installed {
                    extra.push(format!("installed {}", day(ctx, t)));
                }
                let print = print_of(ctx, &chips, extra, &[], 0);
                out.push(Finding {
                    print,
                    changed: None,
                    key: format!("ext|{}|{}", p.key(), x.id.to_lowercase()),
                    group: Group::Browsers,
                    sub: label.clone(),
                    severity: sev,
                    kept: false,
                    what: x.name.clone(),
                    when: x.installed.map(|t| When { at: t, source: "installed".into() }),
                    signed: if x.from_store { format!("from {}", b.kind.store()) } else { "not from the store".into() },
                    why: why(wk).unwrap_or("").into(),
                    facts,
                    actions,
                    chips,
                    about: About::Extension { browser: b.kind, profile: p.display.clone(), name: x.name.clone(), forced, flagged: x.flagged.is_some(), not_store, added },
                });
            }
            let allowed: Vec<&crate::browsers::Site> = r.allowed().collect();
            if !allowed.is_empty() {
                let newest = allowed.iter().filter_map(|s| s.modified).max();
                let mut facts: Vec<(String, String)> = allowed.iter().map(|s| ("Allowed".to_string(), format!("{}{}", s.shown, s.modified.map(|m| format!(" (since {})", day(ctx, m))).unwrap_or_default()))).collect();
                fact(&mut facts, "Other sites", match r.default_notifications {
                    Some(2) => "blocked from asking".to_string(),
                    Some(1) => "allowed without asking".to_string(),
                    _ => "may ask".to_string(),
                });
                fact(&mut facts, "Profile", format!("{} ({})", label, crate::text::path(&p.dir)));
                let n = allowed.len();
                let chips = vec![("notifications".to_string(), 2)];
                let mut extra: Vec<String> = allowed.iter().map(|s| format!("site {}", s.shown)).collect();
                if r.default_notifications == Some(1) {
                    extra.push("other sites allowed without asking".into());
                }
                let print = print_of(ctx, &chips, extra, &[], 0);
                out.push(Finding {
                    print,
                    changed: None,
                    key: format!("notif|{}", p.key()),
                    group: Group::Browsers,
                    sub: label.clone(),
                    severity: Severity::Look,
                    kept: false,
                    what: format!("{} can show notifications", crate::text::count(n, "site", "sites")),
                    when: newest.map(|t| When { at: t, source: "newest allowed".into() }),
                    signed: String::new(),
                    why: why("notifications").unwrap_or("").into(),
                    facts,
                    actions: vec![Action::Clean { profile: p.key() }],
                    chips,
                    about: About::Notifications { browser: b.kind, profile: p.display.clone(), count: n },
                });
            }
        }
    }
    for (i, f) in forced_all.iter().enumerate() {
        if forced_seen.contains(&i) {
            continue;
        }
        let id = f.id.clone().or(f.url.clone()).unwrap_or_else(|| f.data.clone());
        let mut facts = Vec::new();
        fact(&mut facts, "Policy", format!("{}{}", f.place, f.value.as_ref().map(|v| format!(" value {v}")).unwrap_or_default()));
        fact(&mut facts, "Data", crate::text::clean_max(&f.data, 400));
        fact(&mut facts, "Note", "No profile shows this extension yet: the browser installs it the next time it starts.");
        let chips = vec![("forced by a policy".to_string(), 3)];
        let print = print_of(ctx, &chips, vec![format!("data {}", crate::text::clean_max(&f.data, 400))], &[], 0);
        out.push(Finding {
            print,
            changed: None,
            key: f.finding_key(),
            group: Group::Browsers,
            sub: f.browser.name().to_string(),
            severity: Severity::Important,
            kept: false,
            what: format!("A policy forces the extension {}", crate::text::clean_max(&id, 120)),
            when: None,
            signed: String::new(),
            why: why("ext-forced").unwrap_or("").into(),
            facts,
            actions: if f.removable() { vec![Action::RemovePolicy { forced: f.clone() }] } else { Vec::new() },
            chips: vec![("forced by a policy".into(), 3)],
            about: About::Policy { browser: f.browser, id: crate::text::clean_max(&id, 120) },
        });
    }

    // System signs.
    if let Some(s) = &look.system {
        if s.rdp == Ok(true) {
            out.push(system_finding("sys|rdp", "Remote Desktop is on", "rdp", vec![("Setting".into(), r"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Terminal Server fDenyTSConnections = 0".into())], Action::OpenSettings { uri: "ms-settings:remotedesktop".into() }, About::Rdp, None));
        }
        if let Ok(p) = &s.proxy
            && p.on() {
                let mut facts = Vec::new();
                fact(&mut facts, "Proxy server", if p.enabled { p.server.clone().unwrap_or_else(|| "(on, no server named)".into()) } else { String::new() });
                fact(&mut facts, "Set-up script", p.pac.clone().unwrap_or_default());
                out.push(system_finding("sys|proxy", "A proxy is set", "proxy", facts, Action::OpenSettings { uri: "ms-settings:network-proxy".into() }, About::Proxy, None));
            }
        if let Ok(h) = &s.hosts {
            let changed = h.written.is_some_and(|w| w >= since);
            if !h.lines.is_empty() || changed {
                let mut facts: Vec<(String, String)> = h.lines.iter().map(|l| ("Line".to_string(), l.clone())).collect();
                fact(&mut facts, "File", crate::text::path(&h.path));
                if let Some(w) = h.written {
                    fact(&mut facts, "Last changed", day(ctx, w));
                }
                let what = if h.lines.is_empty() { "The hosts file changed lately".to_string() } else { format!("The hosts file redirects {}", crate::text::count(h.lines.len(), "name", "names")) };
                let folder = h.path.parent().map(Path::to_path_buf).unwrap_or_default();
                out.push(system_finding("sys|hosts", &what, "hosts", facts, Action::OpenFolder { path: folder }, About::Hosts, h.written.filter(|_| changed).map(|w| When { at: w, source: "file changed".into() })));
            }
        }
        if let Ok(admins) = &s.admins {
            for a in admins {
                let new = a.profile_created.is_some_and(|c| c >= since);
                if !(new || a.never) {
                    continue;
                }
                let mut facts = Vec::new();
                fact(&mut facts, "Account", a.name.clone());
                fact(&mut facts, "SID", a.sid.clone());
                fact(&mut facts, "Profile folder created", a.profile_created.map(|c| day(ctx, c)).unwrap_or_else(|| "none: never signed in on this PC".into()));
                let what = if new { format!("New administrator account: {}", a.name) } else { format!("Administrator account never signed in: {}", a.name) };
                out.push(system_finding(&format!("sys|admin|{}", a.sid.to_lowercase()), &what, if new { "admin-new" } else { "admin-never" }, facts, Action::OpenSettings { uri: "ms-settings:otherusers".into() }, About::Admin { name: a.name.clone(), never: !new }, a.profile_created.filter(|_| new).map(|c| When { at: c, source: "profile created".into() })));
            }
        }
        if let Ok(h) = s.av
            && h != 0 {
                let state = match h {
                    1 => "not monitored",
                    2 => "poor: switched off or out of date",
                    3 => "snoozed",
                    _ => "not good",
                };
                out.push(system_finding("sys|antivirus", "The antivirus needs attention", "antivirus", vec![("Windows Security Center".into(), state.into())], Action::OpenSettings { uri: "windowsdefender://threat/".into() }, About::Antivirus, None));
            }
    }

    // Kept: only while nothing is new against what was kept. A kept finding that
    // changed stays where it belongs, at least worth a look, and says what is new.
    for f in &mut out {
        let Some(k) = ctx.kept.get(&f.key) else { continue };
        let diff = k.compare(&f.print);
        if diff.changed.is_empty() {
            f.kept = true;
            f.group = Group::Kept;
            if !diff.updated.is_empty() {
                f.facts.insert(0, ("Kept on this PC".to_string(), format!("updated since it was kept: {}", diff.updated.join(", "))));
            }
            continue;
        }
        let words = diff.changed.join(", ");
        f.chips.insert(0, (KEPT_CHANGED.to_string(), 3));
        f.facts.insert(0, ("Kept on this PC".to_string(), format!("kept, but changed since: {words}")));
        if f.severity == Severity::Info {
            f.severity = Severity::Look;
        }
        f.changed = Some(words);
    }
    sort(&mut out);
    let unlisted = if matches!(&look.services, Some(Ok(_))) { look.services_unlisted.unknown.clone() } else { Vec::new() };
    let by_windows = if matches!(&look.services, Some(Ok(_))) { look.services_unlisted.windows.clone() } else { Vec::new() };
    let partly = if matches!(&look.services, Some(Ok(_))) { look.services_unlisted.partly.clone() } else { Vec::new() };
    Built { findings: out, microsoft, places: places(look, undated), complete: look.complete(), tasks_full: matches!(&look.tasks, Some(Ok(t)) if t.full), unlisted, by_windows, partly }
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

/// An entry's dates as facts (a switch-off is not one), with "When added" when the only date is
/// the key's last change.
fn date_facts(ctx: &Ctx, e: &Entry, facts: &mut Vec<(String, String)>) {
    for d in entry_dates(ctx, e) {
        if d.kind != DateKind::Disabled {
            fact(facts, &capital(&crate::text::app_words(d.kind.words())), day(ctx, d.at));
        }
    }
    if let Some(w) = entry_when(ctx, e)
        && w.source == KEY_CHANGED
    {
        // A Run-style key is shared by every value in it; a service's key changes with any of its
        // settings (weak evidence too, as in VibeBoot).
        let why = if e.location == Location::Service { "any change to the service's settings, a switch included" } else { "shared by every value in it" };
        fact(facts, "When added", format!("not known: the key changed {} ({why})", day(ctx, w.at)));
    }
}

/// A startup entry whose value could not be read (too large, denied): what it runs cannot be
/// told, a trick to hide a command from tools that read the key whole. Always worth a look,
/// whenever it was added; never switched (its switch cannot be read either).
fn unread_finding(ctx: &Ctx, e: &Entry, problem: &str) -> Finding {
    let mut facts = Vec::new();
    fact(&mut facts, "Where", format!("{} · {}", e.location.label(), crate::text::clean(&e.place)));
    fact(&mut facts, "Value", crate::text::clean(&e.name));
    fact(&mut facts, "Problem", crate::text::app_words(problem));
    date_facts(ctx, e, &mut facts);
    if let Some(n) = &e.note {
        fact(&mut facts, "Note", crate::text::app_words(n));
    }
    let mut chips = vec![("could not be read".to_string(), 2)];
    if ctx.baseline.is_some_and(|b| b.is_new(&e.key, e.location)) {
        chips.push(("new since the last look".into(), 1));
    }
    let print = print_of(ctx, &chips, vec![format!("problem {}", crate::text::app_words(problem))], &[], 0);
    Finding {
        print,
        changed: None,
        key: format!("entry|{}", e.key.to_lowercase()),
        group: Group::System,
        sub: String::new(),
        severity: Severity::Look,
        kept: false,
        what: e.name.clone(),
        when: entry_when(ctx, e),
        signed: String::new(),
        why: why("startup-unread").unwrap_or("").into(),
        facts,
        actions: Vec::new(),
        chips,
        about: About::Unread { name: e.name.clone(), place: e.location.label().to_string() },
    }
}

/// A browser profile not on a drive of this PC: never read or cleaned, to check by
/// hand; said as far as its path tells.
fn far_finding(ctx: &Ctx, p: &crate::browsers::Profile, far: crate::browsers::Far) -> Finding {
    use crate::browsers::Far;
    let label = p.label();
    let share = far == Far::Share;
    let mut facts = Vec::new();
    fact(&mut facts, "Profile", format!("{label} ({})", crate::text::path(&p.dir)));
    fact(&mut facts, "Note", if share { "Not read and never cleaned: VibeScamCheck does not reach other computers. Check it by hand." } else { "Not read and never cleaned: VibeScamCheck reads only full paths on this PC's own drives. Check it by hand." });
    let chips = vec![(if share { "on a network share" } else { "unusual path" }.to_string(), 2)];
    let print = print_of(ctx, &chips, vec![format!("path {}", crate::text::path(&p.dir))], &[], 0);
    Finding {
        print,
        changed: None,
        key: format!("far|{}", p.key()),
        group: Group::Browsers,
        sub: label,
        severity: Severity::Look,
        kept: false,
        what: if share { format!("A {} profile on a network share", p.browser.name()) } else { format!("A {} profile at an unusual path", p.browser.name()) },
        when: None,
        signed: String::new(),
        why: why(if share { "profile-far" } else { "profile-odd" }).unwrap_or("").into(),
        facts,
        actions: Vec::new(),
        chips,
        about: About::FarProfile { browser: p.browser, profile: p.display.clone(), share },
    }
}

fn system_finding(key: &str, what: &str, wk: &str, facts: Vec<(String, String)>, action: Action, about: About, when: Option<When>) -> Finding {
    // What it holds (a hosts line, a proxy server, the antivirus' state) is what was kept.
    let print = Print { facts: facts.iter().filter(|(k, _)| matches!(k.as_str(), "Line" | "Proxy server" | "Set-up script" | "Windows Security Center")).map(|(k, v)| format!("{k}: {v}")).collect(), ..Print::default() };
    Finding { print, changed: None, key: key.into(), group: Group::System, sub: String::new(), severity: Severity::Look, kept: false, what: what.into(), when, signed: String::new(), why: why(wk).unwrap_or("").into(), facts, actions: vec![action], chips: Vec::new(), about }
}

#[allow(clippy::too_many_arguments)]
fn task_finding(ctx: &Ctx, look: &Look, t: &TaskInfo, at: i64, src: &str, sev: Severity, wk: &str, sign: Option<&SignInfo>, il: bool) -> Finding {
    let mut facts = Vec::new();
    fact(&mut facts, "Task", crate::text::clean(&t.path));
    fact(&mut facts, "Command", crate::text::clean(&t.command));
    fact(&mut facts, "Target", t.target.as_deref().map(crate::text::path).unwrap_or_default());
    fact(&mut facts, "Runs", if t.logon { "at sign-in or start-up" } else { "on a schedule or event" });
    fact(&mut facts, "Author", t.author.clone().unwrap_or_default());
    if let Some(r) = t.registered {
        fact(&mut facts, "Registered", day(ctx, r));
    }
    if let Some(c) = t.file_created {
        fact(&mut facts, "Task file created", day(ctx, c));
    }
    let note = match (t.unreadable.as_deref(), t.unknown) {
        (Some(u), _) => format!("its definition could not be read ({u})"),
        (None, Some(why)) => crate::text::app_words(&format!("what it runs could not be established: {why}")),
        (None, None) => String::new(),
    };
    fact(&mut facts, "Note", note);
    let mut chips = Vec::new();
    chips.extend(tone_of(sign));
    if t.hidden {
        chips.push(("hidden command".into(), 2));
    }
    let key = format!("LogonTask|{}", t.path);
    // Windows' own tasks are left alone (the helper refuses them too): no switch to offer.
    let actions = look
        .entries
        .iter()
        .find(|e| e.key == key)
        .filter(|e| is_switchable(e) && switch::windows_task(e.task.as_ref().is_some_and(|f| f.actions == 1), sign.map(|s| &s.signer), e.borrowed() || t.through.is_some()).is_none())
        .map(|e| vec![Action::SwitchOff { keys: vec![e.key.clone()], admin: switch_admin(e) }])
        .unwrap_or_default();
    let print = print_of(ctx, &chips, vec![format!("command {}", crate::text::clean(&t.command))], &t.target.as_deref().into_iter().collect::<Vec<_>>(), 0);
    Finding {
        print,
        changed: None,
        key: t.finding_key(),
        group: Group::Added,
        sub: String::new(),
        severity: sev,
        kept: false,
        what: t.name(),
        when: Some(When { at, source: src.into() }),
        signed: if il { "a command (no file of its own)".into() } else { through_words(signer_words(sign), t.through.as_deref()) },
        why: why(wk).unwrap_or("").into(),
        facts,
        actions,
        chips,
        about: About::Added { kind: AddedKind::Task, name: t.name(), reason: wk.to_string() },
    }
}

fn saved_finding(ctx: &Ctx, procs: &[crate::machine::Proc], s: &Saved, created: i64, sev: Severity, wk: &str, sign: Option<&SignInfo>) -> Finding {
    let mut facts = Vec::new();
    fact(&mut facts, "File", crate::text::path(&s.path));
    fact(&mut facts, "Size", format!("{} KB", s.size.div_ceil(1024)));
    fact(&mut facts, "Downloaded from", match &s.motw {
        Ok(Some(m)) => crate::machine::motw_host(m).unwrap_or_else(|| "no web address recorded".into()),
        Ok(None) => "no Mark of the Web".into(),
        Err(e) => format!("unknown (its Mark of the Web could not be read: {e})"),
    });
    let running: Vec<(u32, u64)> = procs.iter().filter(|p| p.own && p.image.as_deref().is_some_and(|i| i.to_string_lossy().eq_ignore_ascii_case(&s.path.to_string_lossy()))).map(|p| (p.pid, p.start)).collect();
    if !running.is_empty() {
        fact(&mut facts, "Running now", format!("{} process{}", running.len(), if running.len() == 1 { "" } else { "es" }));
    }
    let mut chips = Vec::new();
    chips.extend(tone_of(sign));
    if !running.is_empty() {
        chips.push(("running".into(), 2));
    }
    let print = print_of(ctx, &chips, Vec::new(), &[s.path.as_path()], 0);
    let bin = Bin { path: s.path.clone(), procs: running, key: (ctx.ident)(&s.path), size: Some(s.size), created: s.created };
    Finding {
        print,
        changed: None,
        key: s.finding_key(),
        group: Group::Added,
        sub: String::new(),
        severity: sev,
        kept: false,
        what: s.name.clone(),
        when: Some(When { at: created, source: format!("saved in {}", s.folder.words()) }),
        signed: signer_words(sign),
        why: why(wk).unwrap_or("").into(),
        facts,
        actions: vec![Action::Recycle { files: vec![bin] }],
        chips,
        about: About::Added { kind: AddedKind::Saved, name: s.name.clone(), reason: wk.to_string() },
    }
}

fn remote_finding(ctx: &Ctx, look: &Look, h: &Hit) -> Finding {
    let t = &ctx.list.tools[h.tool];
    let installed: &[Installed] = look.installed.as_ref().map(|i| i.0.as_slice()).unwrap_or(&[]);
    let mut facts = Vec::new();
    let mut actions = Vec::new();
    let mut dates_seen: Vec<When> = Vec::new();
    let mut main_file: Option<PathBuf> = None;
    let mut switch_keys: Vec<(String, bool)> = Vec::new();
    let mut copies: Vec<Bin> = Vec::new();
    // For "Keep on this PC": every file it names and the ways it shows.
    let mut files: Vec<PathBuf> = Vec::new();
    let mut extra: Vec<String> = Vec::new();
    for w in &h.ways {
        match w {
            Way::Installed { index, name, version, place } => {
                fact(&mut facts, "Installed", format!("{name}{} · {}", version.as_ref().map(|v| format!(" {v}")).unwrap_or_default(), crate::text::clean(place)));
                extra.push("installed".into());
                if let Some(p) = installed.get(*index) {
                    files.extend(p.icon.clone());
                    if let Some((at, src)) = p.date() {
                        dates_seen.push(When { at, source: src.into() });
                    }
                    if main_file.is_none() {
                        main_file = p.icon.clone();
                    }
                }
                actions.push(Action::Uninstall { index: *index, name: name.clone() });
            }
            Way::Service { name, display, start, delayed, state, image, relay, hidden } => {
                if *hidden {
                    // Read from the registry: this account cannot open it, so no state and no
                    // Disable.
                    fact(&mut facts, "Service", format!("{display} ({name}): {}, hidden from this account (read from the registry) · {image}", crate::autostart::switch::start_words(*start, *delayed)));
                } else {
                    fact(&mut facts, "Service", format!("{display} ({name}): {}, {} · {image}", crate::autostart::switch::start_words(*start, *delayed), crate::autostart::services::state_words(*state)));
                }
                extra.push(format!("service {}", name.to_lowercase()));
                if let Some(r) = relay {
                    fact(&mut facts, "Relay", format!("{r} (where it connects to)"));
                    extra.push(format!("relay {}", r.to_lowercase()));
                }
                if let Some(e) = look.entries.iter().find(|e| e.location == Location::Service && e.service.as_ref().is_some_and(|s| s.name.eq_ignore_ascii_case(name))) {
                    files.extend(e.target.clone());
                    if let Some(w) = entry_when(ctx, e) {
                        dates_seen.push(w);
                    }
                    if main_file.is_none() {
                        main_file = e.target.clone();
                    }
                }
                if *start != 4 && !*hidden {
                    actions.push(Action::DisableService { name: name.clone(), start: *start, delayed: *delayed });
                }
            }
            Way::Running { pid, name, image, own, .. } => {
                fact(&mut facts, "Running now", format!("{name}, PID {pid}{}{}", if *own { "" } else { " (another account)" }, image.as_deref().map(|i| format!(" · {}", crate::text::path(i))).unwrap_or_default()));
                files.extend(image.clone());
                if main_file.is_none() {
                    main_file = image.clone();
                }
            }
            Way::Starts { key, name, location } => {
                fact(&mut facts, "Starts with Windows", format!("{}: {name}", location.label()));
                let e = look.entries.iter().find(|e| &e.key == key);
                // Each start entry is its own fact (the entry and what it starts),
                // so a new one for a kept tool is new even when the tool already started with Windows.
                extra.push(format!("start entry {} → {}", key.to_lowercase(), e.and_then(|e| e.target.as_deref()).map(|t| crate::text::path(t).to_lowercase()).unwrap_or_default()));
                if let Some(e) = e {
                    files.extend(e.target.clone());
                    if let Some(w) = entry_when(ctx, e) {
                        dates_seen.push(w);
                    }
                    if is_switchable(e) {
                        switch_keys.push((key.clone(), switch_admin(e)));
                    }
                }
            }
            Way::Portable { path, folder, host, mark_error } => {
                let from = match (host, mark_error) {
                    (Some(h), _) => format!(" · downloaded from {h}"),
                    (None, Some(e)) => format!(" · its Mark of the Web could not be read ({e})"),
                    _ => String::new(),
                };
                fact(&mut facts, "Portable copy", format!("{}{from}", crate::text::path(path)));
                let saved = look.saved.as_deref().unwrap_or(&[]).iter().flat_map(|f| f.files.iter()).find(|s| &s.path == path);
                if let Some(c) = saved.and_then(|s| s.created) {
                    dates_seen.push(When { at: c, source: format!("saved in {}", folder.words()) });
                }
                if main_file.is_none() {
                    main_file = Some(path.clone());
                }
                files.push(path.clone());
                let procs = look.procs.as_ref().and_then(|p| p.as_ref().ok()).map(|v| v.as_slice()).unwrap_or(&[]);
                let running: Vec<(u32, u64)> = procs.iter().filter(|p| p.own && p.image.as_deref() == Some(path.as_path())).map(|p| (p.pid, p.start)).collect();
                copies.push(Bin { path: path.clone(), procs: running, key: (ctx.ident)(path), size: saved.map(|s| s.size), created: saved.and_then(|s| s.created) });
            }
            Way::Unattended { words, state, relays } => match state {
                Ok(true) => {
                    fact(&mut facts, "Unattended access", format!("set up: {words}"));
                    for r in relays {
                        extra.push(format!("relay {}", r.to_lowercase()));
                        if !facts.iter().any(|(k, v)| k == "Relay" && v.starts_with(r.as_str())) {
                            fact(&mut facts, "Relay", format!("{r} (where it connects to)"));
                        }
                    }
                }
                Ok(false) => {}
                Err(e) => fact(&mut facts, "Unattended access", format!("unknown: {words} could not be checked ({e})")),
            },
        }
    }
    let n_copies = copies.len();
    if !copies.is_empty() {
        actions.push(Action::Recycle { files: copies });
    }
    if !switch_keys.is_empty() {
        let admin = switch_keys.iter().any(|k| k.1);
        actions.push(Action::SwitchOff { keys: switch_keys.into_iter().map(|k| k.0).collect(), admin });
    }
    for (p, s) in &h.bad_copies {
        fact(&mut facts, "No valid signature", format!("{} ({})", crate::text::path(p), signer_words(Some(&SignInfo { signer: s.clone(), company: None }))));
        files.push(p.clone());
    }
    let running = h.running();
    let unattended = h.unattended();
    let starts = h.starts();
    let bad = !h.bad_copies.is_empty();
    // A tool's service hidden from the list (a DACL that denies the query, `sc sdset`): Important.
    let hidden = h.ways.iter().any(|w| matches!(w, Way::Service { hidden: true, .. }));
    let severity = if running || unattended || starts || bad || hidden { Severity::Important } else { Severity::Look };
    let mut chips = Vec::new();
    if running {
        chips.push(("running now".to_string(), 3));
    }
    if hidden {
        chips.push(("service hidden".to_string(), 3));
    }
    if unattended {
        chips.push(("unattended access".to_string(), 3));
    }
    if starts {
        chips.push(("starts with Windows".to_string(), 2));
    }
    if bad {
        chips.push(("no valid signature".to_string(), 3));
    }
    if h.portable() {
        chips.push(("portable copy".to_string(), 2));
    }
    let mut why_text = why(&t.why).unwrap_or("").to_string();
    if unattended {
        why_text.push(' ');
        why_text.push_str(crate::findings_text::UNATTENDED);
    }
    if bad {
        why_text.push(' ');
        why_text.push_str(crate::findings_text::BAD_COPY);
    }
    let sign = main_file.as_deref().and_then(ctx.sign);
    // The ways come installed, service, starts, portable: the first date is the most telling.
    let when = dates_seen.first().cloned();
    let print = print_of(ctx, &chips, extra, &files.iter().map(PathBuf::as_path).collect::<Vec<_>>(), n_copies);
    Finding {
        print,
        changed: None,
        key: t.key(),
        group: Group::Remote,
        sub: String::new(),
        severity,
        kept: false,
        what: t.name.clone(),
        when,
        signed: if main_file.is_some() { signer_words(sign.as_ref()) } else { String::new() },
        why: why_text,
        facts,
        actions,
        chips,
        about: About::Remote { tool: t.name.clone(), running, unattended, starts, installed: h.installed(), portable: h.portable(), bad_copy: bad },
    }
}

/// Group, profile, severity, newest first, then name and key: a total order (keys are unique).
pub fn sort(v: &mut [Finding]) {
    v.sort_by(|a, b| {
        a.group
            .cmp(&b.group)
            .then_with(|| a.sub.cmp(&b.sub))
            .then_with(|| a.severity.cmp(&b.severity))
            .then_with(|| b.when.as_ref().map(|w| w.at).cmp(&a.when.as_ref().map(|w| w.at)))
            .then_with(|| a.what.to_lowercase().cmp(&b.what.to_lowercase()))
            .then_with(|| a.key.cmp(&b.key))
    });
}

fn nice(n: usize) -> String {
    // "1 402": thin grouping with a plain space.
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(' ');
        }
        out.push(c);
    }
    out
}

/// Every place the scan reads, with its count or why not. `undated`: the tasks, not Microsoft's,
/// that nothing dates.
pub fn places(look: &Look, undated: usize) -> Vec<Place> {
    use PlaceKind as K;
    let mut v = Vec::new();
    let mut put = |name: &str, kind: PlaceKind, state: PlaceState| v.push(Place { name: name.into(), kind, state });
    // What the scanner could not read in its locations, each said once with the place it belongs
    // to: nothing in `look.failed` is dropped.
    let failed_in = |locs: &[Location]| -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for (l, w) in &look.failed {
            let w = crate::text::app_words(w);
            if locs.contains(l) && !out.contains(&w) {
                out.push(w);
            }
        }
        out
    };
    match &look.installed {
        None => put("Installed programs", K::Installed, PlaceState::Reading),
        Some((list, failed)) if failed.is_empty() => put("Installed programs", K::Installed, PlaceState::Read(crate::text::count(list.iter().filter(|p| !p.hidden).count(), "program", "programs"))),
        Some((list, failed)) => put("Installed programs", K::Installed, PlaceState::Partial(crate::text::count(list.iter().filter(|p| !p.hidden).count(), "program", "programs"), failed.iter().map(|(p, w)| format!("{p}: {w}")).collect::<Vec<_>>().join("; "))),
    }
    match &look.services {
        None => put("Services", K::Services, PlaceState::Reading),
        Some(Ok(s)) => {
            // A service this account could not open or read is said, never left out. The
            // list's own read first, then what the scanner's read of services and drivers could
            // not read, then the services the list leaves out altogether: a DACL that denies the
            // status query hides a service from the list itself (`sc sdset`).
            let mut why: Vec<String> = Vec::new();
            if let Some(w) = unread_services(&look.services_unread) {
                why.push(w);
            }
            for w in failed_in(&[Location::Service, Location::Driver]) {
                if !why.contains(&w) {
                    why.push(w);
                }
            }
            let ul = &look.services_unlisted;
            if !ul.unknown.is_empty() {
                why.push(format!("{} {} ({})", ul.unknown.len(), crate::unlisted::NOT_VISIBLE, crate::unlisted::names(&ul.unknown, &crate::unlisted::more_en)));
            }
            if let Some(c) = &ul.cut {
                why.push(c.clone());
            }
            let mut words = crate::text::count(s.len(), "service", "services");
            // Windows' own, hidden by Windows itself: said quietly with the count, every name.
            if !ul.windows.is_empty() {
                words = format!("{words}, {} {} ({})", ul.windows.len(), crate::unlisted::BY_WINDOWS_WORDS, ul.windows.join(", "));
            }
            // Windows' own with a key denied by design: neutral, with the count, every name.
            if !ul.partly.is_empty() {
                words = format!("{words}, {} {} ({})", ul.partly.len(), crate::unlisted::PARTLY_WORDS, ul.partly.join(", "));
            }
            put("Services", K::Services, if why.is_empty() { PlaceState::Read(words) } else { PlaceState::Partial(words, why.join("; ")) });
        }
        Some(Err(e)) => put("Services", K::Services, PlaceState::Failed(e.clone())),
    }
    match &look.tasks {
        None => put("Scheduled tasks", K::Tasks, PlaceState::Reading),
        Some(Ok(t)) => {
            let mut words = format!("{}{}", crate::text::count(t.all.len(), "task", "tasks"), if t.full { "" } else { " (as this account sees them)" });
            if undated > 0 {
                words = format!("{words}, {undated} with no date, so when {} added is not known", if undated == 1 { "it was" } else { "they were" });
            }
            // What the walk could not read (a folder's list, a task) is said, never dropped.
            let mut why: Vec<String> = match t.unread.as_slice() {
                [] => Vec::new(),
                [one] => vec![crate::text::clean(one)],
                [first, rest @ ..] => vec![format!("{}, and {} more could not be read", crate::text::clean(first), rest.len())],
            };
            why.extend(failed_in(&[Location::LogonTask]));
            put("Scheduled tasks", K::Tasks, if why.is_empty() { PlaceState::Read(words) } else { PlaceState::Partial(words, why.join("; ")) });
        }
        Some(Err(e)) => put("Scheduled tasks", K::Tasks, PlaceState::Failed(e.clone())),
    }
    let startup_locs = [Location::RunUser, Location::RunOnceUser, Location::RunMachine, Location::RunOnceMachine, Location::RunMachine32, Location::RunOnceMachine32, Location::PolicyRunUser, Location::PolicyRunMachine, Location::StartupUser, Location::StartupCommon];
    let answered = startup_locs.iter().filter(|l| look.answered.contains(l)).count();
    let failed: Vec<String> = look.failed.iter().filter(|(l, _)| startup_locs.contains(l)).map(|(l, w)| format!("{}: {}", l.label(), crate::text::app_words(w))).collect();
    let n = look.entries.iter().filter(|e| startup_locs.contains(&e.location)).count();
    if answered < startup_locs.len() {
        put("Run keys and startup folders", K::Startup, PlaceState::Reading);
    } else if failed.is_empty() {
        put("Run keys and startup folders", K::Startup, PlaceState::Read(crate::text::count(n, "entry", "entries")));
    } else {
        put("Run keys and startup folders", K::Startup, PlaceState::Partial(crate::text::count(n, "entry", "entries"), failed.join("; ")));
    }
    match &look.procs {
        None => put("Running programs", K::Running, PlaceState::Reading),
        Some(Ok(p)) => put("Running programs", K::Running, PlaceState::Read(crate::text::count(p.len(), "process", "processes"))),
        Some(Err(e)) => put("Running programs", K::Running, PlaceState::Failed(e.clone())),
    }
    match &look.saved {
        None => put("Downloads, Desktop and Temp", K::Saved, PlaceState::Reading),
        Some(folders) => {
            for f in folders {
                let name = f.folder.words();
                let entries = format!("{} {}", nice(f.read), if f.read == 1 { "entry" } else { "entries" });
                // Read in part says so in its own words, the window's line included, every
                // reason that applies. The cap's words hold also when it stopped with a
                // subfolder still to list, which may be empty.
                let mut why: Vec<String> = Vec::new();
                if f.slow {
                    why.push(FOLDER_SLOW.into());
                }
                if f.partial && (!f.slow || f.read >= crate::recent::MAX_ENTRIES) {
                    why.push(FOLDER_CAP.into());
                }
                if f.sub_errors > 0 {
                    why.push(format!("{} {FOLDER_SUBS}", f.sub_errors));
                }
                match &f.error {
                    Some(e) => put(name, K::Saved, PlaceState::Failed(e.clone())),
                    None if f.partial || f.sub_errors > 0 => put(name, K::Saved, PlaceState::Partial(format!("{entries}, read in part"), why.join("; "))),
                    None => put(name, K::Saved, PlaceState::Read(entries)),
                }
            }
        }
    }
    match &look.browsers {
        None => put("Browsers", K::Browser, PlaceState::Reading),
        Some(list) if list.is_empty() => put("Browsers", K::Browser, PlaceState::Read("none of Chrome, Edge, Brave or Firefox for this user".into())),
        Some(list) => {
            for b in list {
                match &b.profiles {
                    Err(e) => put(b.kind.name(), K::Browser, PlaceState::Failed(e.clone())),
                    Ok(ps) => {
                        let bad: Vec<String> = ps.iter().filter_map(|p| p.read.as_ref().err().map(|e| format!("{}: {e}", p.display))).collect();
                        let sites_bad: Vec<String> = ps.iter().filter_map(|p| p.read.as_ref().ok().and_then(|r| r.sites_error.clone()).map(|e| format!("{}: {e}", p.display))).collect();
                        // What a cap left out: read in part, never whole.
                        let cut: Vec<String> = b.cut.iter().cloned().chain(ps.iter().filter_map(|p| p.read.as_ref().ok().map(|r| (p, r))).flat_map(|(p, r)| r.cut.iter().map(move |c| format!("{}: {c}", p.display)))).collect();
                        let sites_bad: Vec<String> = sites_bad.into_iter().chain(cut).collect();
                        let ext: usize = ps.iter().filter_map(|p| p.read.as_ref().ok()).map(|r| r.extensions.len()).sum();
                        let words = format!("{}, {}", crate::text::count(ps.len(), "profile", "profiles"), crate::text::count(ext, "extension", "extensions"));
                        if bad.len() == ps.len() && !ps.is_empty() {
                            put(b.kind.name(), K::Browser, PlaceState::Failed(bad.join("; ")));
                        } else if bad.is_empty() && sites_bad.is_empty() {
                            put(b.kind.name(), K::Browser, PlaceState::Read(words));
                        } else {
                            put(b.kind.name(), K::Browser, PlaceState::Partial(words, bad.into_iter().chain(sites_bad).collect::<Vec<_>>().join("; ")));
                        }
                    }
                }
            }
        }
    }
    match &look.forced {
        None => put("Browser policies", K::Policies, PlaceState::Reading),
        Some((_, failed)) if failed.is_empty() => put("Browser policies", K::Policies, PlaceState::Read("read".into())),
        Some((_, failed)) => put("Browser policies", K::Policies, PlaceState::Partial("read in part".into(), failed.iter().map(|(p, w)| format!("{p}: {w}")).collect::<Vec<_>>().join("; "))),
    }
    match &look.quick {
        None => put("Quick Assist", K::QuickAssist, PlaceState::Reading),
        Some(q) => match &q.installed {
            Err(e) => put("Quick Assist", K::QuickAssist, PlaceState::Failed(e.clone())),
            Ok(_) => put("Quick Assist", K::QuickAssist, PlaceState::Read("checked".into())),
        },
    }
    match &look.system {
        None => put("System settings", K::System, PlaceState::Reading),
        Some(s) => {
            for (name, r) in [("Remote Desktop", s.rdp.as_ref().map(|_| ()).map_err(Clone::clone)), ("Proxy", s.proxy.as_ref().map(|_| ()).map_err(Clone::clone)), ("Hosts file", s.hosts.as_ref().map(|_| ()).map_err(Clone::clone)), ("Administrators", s.admins.as_ref().map(|_| ()).map_err(Clone::clone)), ("Antivirus", s.av.as_ref().map(|_| ()).map_err(Clone::clone))] {
                match r {
                    Ok(()) => put(name, K::System, PlaceState::Read("checked".into())),
                    Err(e) => put(name, K::System, PlaceState::Failed(e)),
                }
            }
        }
    }
    v
}

/// Why a saved folder was read in part, one reason each.
pub const FOLDER_SLOW: &str = "answered too slowly to be read whole";
pub const FOLDER_CAP: &str = "reached the 20 000-entry limit before all of it was read";
/// After a count: "2 of its folders could not be read".
pub const FOLDER_SUBS: &str = "of its folders could not be read";

/// The services the list's own read could not open or read, in the scanner's words
/// (`autostart::scan::services`), so that the same failure seen by both reads is said once.
fn unread_services(unread: &[(String, String)]) -> Option<String> {
    let (_, why) = unread.first()?;
    let names: Vec<String> = unread.iter().take(5).map(|(n, _)| crate::autostart::text::clean(n)).collect();
    let more = if unread.len() > 5 { format!(" and {} more", unread.len() - 5) } else { String::new() };
    Some(format!("{} could not be read ({}{more}): {}", unread.len(), names.join(", "), crate::autostart::text::clean(why)))
}

/// The text with no important or worth-a-look findings: never "clean".
pub const NOTHING: &str = "Nothing on our list turned up in the places we checked. That does not prove this PC is clean: VibeScamCheck is not an antivirus and does not look inside files.";

/// The verdict's parts after its head, each with whether it warns. In order:
/// - the places that could not be read, one part each;
/// - the places read only in part that leave the check not complete (`Built::partial`), named in
///   one part;
/// - the services the list leaves out that are not Windows' own hidden ones, by name;
/// - the browsers read in part, in one quiet part;
/// - Windows' own services with a key denied by design (`Built::partly`), by name, in a neutral
///   part (the non-admin clause);
/// - the task list as this account sees it (`Built::tasks_as_seen`), in the quiet last part.
///
/// Every surface that gives the verdict takes these parts from here: the window's summary and
/// Copy report and the sheet. The words are in `sheet_text`, so each one is written
/// once.
pub fn verdict_parts(b: &Built) -> Vec<(String, bool)> {
    use crate::sheet_text::{f, join, t};
    // "Downloads was", "Downloads and Temp were", "Services were".
    let read_in_part = |ps: &[&Place]| {
        let names: Vec<&str> = ps.iter().map(|p| p.name.as_str()).collect();
        let many = ps.len() > 1 || ps.iter().any(|p| p.kind.plural());
        f(if many { "v_part_many" } else { "v_part_one" }, &[&join(&names)])
    };
    let mut v: Vec<(String, bool)> = b.unread().iter().map(|p| (f("v_unread", &[&p.name]), true)).collect();
    let partial = b.partial();
    if !partial.is_empty() {
        v.push((f("v_not_complete", &[&read_in_part(&partial)]), true));
    }
    if !b.unlisted.is_empty() {
        let names = crate::unlisted::names(&b.unlisted, &|n| f("v_more", &[&n.to_string()]));
        v.push((if b.unlisted.len() == 1 { f("v_unlisted_one", &[&names]) } else { f("v_unlisted_many", &[&b.unlisted.len().to_string(), &names]) }, true));
    }
    let quiet = b.quiet();
    if !quiet.is_empty() {
        v.push((read_in_part(&quiet), false));
    }
    if !b.partly.is_empty() {
        let names = b.partly.join(", ");
        v.push((if b.partly.len() == 1 { f("v_partly_one", &[&names]) } else { f("v_partly_many", &[&b.partly.len().to_string(), &names]) }, false));
    }
    if b.tasks_as_seen() {
        v.push((t("v_tasks_as_seen").to_string(), false));
    }
    v
}

/// The summary line: what was found (or the never-clean sentence), then the verdict's parts
/// (`verdict_parts`): the places that could not be read, those read only in part, and the task
/// list as this account sees it. "Scanning…" until every place answered.
pub fn summary(b: &Built) -> String {
    if !b.complete {
        return "Scanning…".into();
    }
    let imp = b.count(Severity::Important);
    let look = b.count(Severity::Look);
    let kept: Vec<&str> = b.findings.iter().filter(|f| f.kept).map(|f| f.what.as_str()).collect();
    let mut s = if imp + look == 0 && kept.is_empty() {
        NOTHING.to_string()
    } else if imp + look == 0 {
        // What turned up is kept on purpose: never "nothing turned up" beside it.
        let names = if kept.len() <= 3 { kept.join(", ") } else { format!("{} and {} more", kept[..3].join(", "), kept.len() - 3) };
        format!("Nothing new on our list turned up in the places we checked; {} kept on purpose ({names}). That does not prove this PC is clean: VibeScamCheck is not an antivirus and does not look inside files.", crate::text::count(kept.len(), "finding is", "findings are"))
    } else {
        let mut parts = Vec::new();
        if imp > 0 {
            parts.push(format!("{imp} important"));
        }
        if look > 0 {
            parts.push(format!("{look} to look at"));
        }
        format!("Found {}. VibeScamCheck is not an antivirus: it shows what was added and what lets others in.", parts.join(" and "))
    };
    // Never "nothing turned up" alone beside a place not read whole.
    for (part, _) in verdict_parts(b) {
        s.push_str(" · ");
        s.push_str(&part);
    }
    s
}

/// The window's notes under System: each place that could not be read (tone 3), and each one
/// read only in part that leaves the check not complete (tone 2), with why; then the
/// services hidden by Windows itself, by name (tone 0): quiet, never dropped, so a fake one the
/// check missed still stands in front of whoever reads the report; then Windows' own with a key
/// denied by design (`Built::partly`), by name, neutral (tone 0).
pub fn place_notes(b: &Built) -> Vec<(String, i32)> {
    let partial = b.partial();
    let mut notes: Vec<(String, i32)> = b
        .places
        .iter()
        .filter_map(|p| match &p.state {
            PlaceState::Failed(w) => Some((format!("{}: could not be read ({})", p.name, crate::text::clean(w)), 3)),
            PlaceState::Partial(_, w) if partial.contains(&p) => Some((format!("{}: read only in part ({})", p.name, crate::text::clean(w)), 2)),
            _ => None,
        })
        .collect();
    if !b.by_windows.is_empty() {
        notes.push((format!("Services hidden by Windows itself: {}, each exactly as Windows ships it", b.by_windows.join(", ")), 0));
    }
    // Neutral (tone 0), never dropped: the window's own words for the Full scan.
    if !b.partly.is_empty() {
        let (what, it) = if b.partly.len() == 1 { ("1 Windows service".to_string(), "it") } else { (format!("{} Windows services", b.partly.len()), "them") };
        notes.push((format!("{what} could not be fully checked without administrator rights: {} · a Full scan checks {it}", b.partly.join(", ")), 0));
    }
    notes
}

/// The Remote group's note when nothing from the list turned up. It is never bare beside a place
/// the detection reads that was not read whole.
pub fn remote_none(b: &Built, tools: usize) -> String {
    // A Windows service not fully checked (`partly`: its `ServiceDll` unread) is a gap too:
    // the note never claims the whole list beside it.
    let gap = !b.partly.is_empty() || b.places.iter().any(|p| p.kind.detects() && matches!(p.state, PlaceState::Partial(..) | PlaceState::Failed(_)));
    format!("None of the {tools} remote-access tools on the list turned up{}.", if gap { " in the places that were read in full" } else { "" })
}

/// The summary's tone: 3 with an important finding, 2 with one to look at, a place that could
/// not be read or one read only in part that leaves the check not complete (`Built::partial`),
/// else 0 (and while scanning). The quiet parts of the verdict leave it as it is.
pub fn tone(b: &Built) -> i32 {
    if !b.complete {
        0
    } else if b.count(Severity::Important) > 0 {
        3
    } else if b.count(Severity::Look) > 0 || !b.unread().is_empty() || !b.partial().is_empty() {
        2
    } else {
        0
    }
}

/// What was checked, in one line ("Checked 214 programs, 312 services, …").
pub fn checked_line(b: &Built) -> String {
    let parts: Vec<String> = b
        .places
        .iter()
        .filter_map(|p| match &p.state {
            PlaceState::Read(w) | PlaceState::Partial(w, _) if w != "checked" && w != "read" => Some(format!("{}: {w}", p.name)),
            _ => None,
        })
        .collect();
    parts.join(" · ")
}
