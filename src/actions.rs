//! Every change the app makes, its journal and its undo. A change is written to the journal
//! ("pending") before it is made and "done" or "failed" after, with the exact old and new data;
//! every change reads its value, task, service or file again right before acting (changed since
//! the scan: refused). Undo puts the old data back only while the current data still equals
//! what the app wrote. A pending record found at start is checked against the live data and
//! settled. The registry and service changes are made by `apply`, which the elevated helper runs
//! too (its own fresh read, its own checks): no change takes a free path or command.
//!
//! Every change is bound to the entry as the list read it (`autostart::def`, the scanner's one
//! binding rule): a switch-off to which entry it is (`core`), a switch-on to all of what it runs
//! (`def`), and an entry part of whose run could not be established switches off only. Its
//! journal record keeps that reading (`Read`), so its Undo is bound by its direction too.
//!
//! `journal.json` is a state file (`state::Store`), one per app, records per PC (MachineGuid).
//! It is written under the journal's lock across processes (`store_lock`), and a pending
//! record names the program making its change (`owner`): only a record whose program is gone is
//! settled at start (`Journal::settle_orphan`).

use crate::autostart::def::{self, Def, Fresh};
use crate::autostart::switch::{self, Data, Outcome, Request};
use crate::autostart::{Hive, Ident, Location, Signer, approved};
use crate::browsers::Kind;
use crate::browsers::cleaner;
use crate::browsers::policies::{self, forcelist_key};
use crate::machine::Machine;
pub use crate::store_lock::Owner;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// The most records kept (the oldest settled ones go first; pending ones always stay).
pub const MAX_RECORDS: usize = 2_000;
/// A kept clean-up backup is due once it is this many days old by the clock of the PC doing the
/// check, and (both, on a stick) the app has started on `BACKUP_OTHER_PCS` other PCs since
/// (Ted's call 2026-10-29: `Journal::old_backups`). Due, it is listed at start and
/// deleted only when the user chooses Delete (Ted's call 2026-10-29: `Journal::due`).
pub const BACKUP_DAYS: i64 = 30;
pub const BACKUP_OTHER_PCS: usize = 3;
/// What a pending uninstall record of VibeScamCheck-cli.exe says until right before its program is
/// started (in `settled`, taken off then): a record still saying it was never started.
pub const UNINSTALL_NOT_STARTED: &str = "not started yet";
/// How long a service may take to stop.
pub const STOP_WAIT: std::time::Duration = std::time::Duration::from_secs(20);

/// The entry as the list read it (`def::Fresh`, with the encoding's version, `def::VERSION`):
/// kept with a change so that its Undo is bound by its direction (`Fresh::bound`: back on to all
/// of what the entry ran, back off to which entry it was) and refused when the change switched it
/// off only (`off_only`: switching it back on would be bound to what was never read).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Read {
    pub def: Def,
    pub core: Def,
    pub def_v: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub off_only: Option<String>,
}

impl Read {
    pub fn of(f: &Fresh) -> Read {
        Read { def: f.def, core: f.core, def_v: def::VERSION, off_only: f.off_only.clone() }
    }

    pub fn fresh(&self) -> Fresh {
        Fresh { def: self.def, core: self.core, off_only: self.off_only.clone() }
    }
}

/// What a change kept before changes carried their binding reads as (`Request::def`,
/// `ServiceDisable::def`): `switch::UNBOUND`, which no reading binds, so such a change is never
/// acted on, and its record (in the journal or the helper's key) is still read, shown and pruned.
fn unbound() -> Def {
    switch::UNBOUND
}

/// A switch as kept: one kept before the port reads as bound to `unbound()`.
fn kept_request<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Request, D::Error> {
    #[derive(Deserialize)]
    struct Kept {
        location: Location,
        ident: Ident,
        #[serde(default = "unbound")]
        def: Def,
        old: Data,
        new: Data,
    }
    let k = Kept::deserialize(d)?;
    Ok(Request { location: k.location, ident: k.ident, def: k.def, old: k.old, new: k.new })
}

/// One change, with everything needed to undo it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Change {
    /// A scanner switch (Run value, startup file, logon task), bound as its direction binds it.
    Switch(#[serde(deserialize_with = "kept_request")] Request),
    /// A service stopped and set to Disabled. `ran`: whether it was running (the helper says).
    /// `def`: which service it is (`Fresh::core`), what the switch-off is bound to.
    ServiceDisable {
        name: String,
        old_start: u32,
        old_delayed: bool,
        ran: Option<bool>,
        #[serde(default = "unbound")]
        def: Def,
    },
    /// A service given its start type back (an undo), started again when it had run. `def`: all
    /// of what it ran (`Fresh::def`), what switching it back on is bound to.
    ServiceRestore {
        name: String,
        start: u32,
        delayed: bool,
        start_now: bool,
        #[serde(default = "unbound")]
        def: Def,
    },
    /// A Chromium forcelist value removed; its data is kept to put back.
    PolicyRemove { browser: Kind, hive: Hive, value: String, data: String },
    PolicyRestore { browser: Kind, hive: Hive, value: String, data: String },
    /// The notification cleaner on one profile.
    Clean(cleaner::Done),
    /// Its undo (the clean-up is the record it undoes).
    CleanUndo { left: Vec<String>, restored: usize },
    /// A program's own uninstaller, run until it ended. No undo.
    Uninstall { name: String, command: String },
    /// A file moved to the Recycle Bin (its processes ended first). Undo is the Recycle Bin's.
    Recycle { path: PathBuf, ended: Vec<u32> },
}

impl Change {
    /// In words, for the journal: "Run key (this user): on → off".
    pub fn words(&self) -> String {
        match self {
            Change::Switch(r) => format!("{}: {} → {}", r.location.label(), r.old.short(), r.new.short()),
            Change::ServiceDisable { old_start, old_delayed, ran, .. } => format!("service: {}{} → Disabled", switch::start_words(*old_start, *old_delayed), match ran {
                Some(true) => ", stopped",
                _ => "",
            }),
            Change::ServiceRestore { start, delayed, start_now, .. } => format!("service: Disabled → {}{}", switch::start_words(*start, *delayed), if *start_now { ", started" } else { "" }),
            Change::PolicyRemove { browser, hive, value, .. } => format!("{} policy value {value} ({}) removed", browser.name(), if *hive == Hive::Machine { "all users" } else { "this user" }),
            Change::PolicyRestore { browser, value, .. } => format!("{} policy value {value} put back", browser.name()),
            Change::Clean(d) => format!("{}: {} blocked{}", d.browser.name(), crate::text::count(d.sites.len(), "site", "sites"), if d.default.is_some() { ", other sites stopped from asking" } else { "" }),
            Change::CleanUndo { restored, left } => format!("{} allowed again{}", crate::text::count(*restored, "site", "sites"), if left.is_empty() { String::new() } else { format!(", {} changed since: left as it is", crate::text::count(left.len(), "site", "sites")) }),
            Change::Uninstall { command, .. } => format!("uninstaller: {command}"),
            Change::Recycle { path, ended } => format!("{} to the Recycle Bin{}", crate::text::path(path), if ended.is_empty() { String::new() } else { format!(" ({} ended first)", crate::text::count(ended.len(), "process", "processes")) }),
        }
    }

    /// The administrator job this change goes to (None: made at once, in this process).
    pub fn job(&self) -> Option<crate::helper::Job> {
        use crate::autostart::Location;
        use crate::helper::Job;
        match self {
            Change::Switch(r) => match r.location {
                Location::RunMachine | Location::RunMachine32 | Location::StartupCommon => Some(Job::StartupSet),
                Location::LogonTask => Some(Job::TaskSet),
                _ => None,
            },
            Change::ServiceDisable { .. } => Some(Job::ServiceDisable),
            Change::ServiceRestore { .. } => Some(Job::ServiceRestore),
            Change::PolicyRemove { hive: Hive::Machine, .. } => Some(Job::PolicyRemove),
            Change::PolicyRestore { hive: Hive::Machine, .. } => Some(Job::PolicyRestore),
            _ => None,
        }
    }

    /// The administrator job this change goes to on this PC, `entries` as last read: none for a
    /// switch of a task of the user's own, which the app makes itself (`findings::switch_admin`),
    /// both ways.
    pub fn route(&self, entries: &[crate::autostart::Entry]) -> Option<crate::helper::Job> {
        let own_task = matches!(self, Change::Switch(req) if req.location == crate::autostart::Location::LogonTask
            && entries.iter().find(|e| matches!(&e.ident, crate::autostart::Ident::Task { .. }) && e.ident == req.ident).and_then(|e| e.task.as_ref()).is_some_and(|t| t.own));
        if own_task { None } else { self.job() }
    }
}

/// What a direct switch of a logon task says when Windows refuses it to this account with access
/// denied: the task is this user's by name, but whoever registered it left this account no right
/// to change it. It goes to the administrator step then (the window queues it for its helper, the
/// command line answers `needs_admin`), as 0.2.5 sent every task.
pub const TASK_NEEDS_ADMIN: &str = "Windows lets only an administrator change this task";

/// Whether a direct switch of a logon task was refused with access denied (`TASK_NEEDS_ADMIN`).
pub fn task_denied(c: &Change, o: &Outcome) -> bool {
    matches!(c, Change::Switch(r) if r.location == crate::autostart::Location::LogonTask) && matches!(o, Outcome::Refused(w) | Outcome::Failed(w) if w.contains("0x80070005"))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Pending,
    Done,
    Failed(String),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    /// Unix seconds.
    pub time: i64,
    /// The PC's MachineGuid.
    pub pc: String,
    /// The app run that made it ("this session").
    pub session: String,
    /// The finding it was about.
    pub key: String,
    /// What it was about, as shown then (cleaned).
    pub name: String,
    pub change: Change,
    pub status: Status,
    #[serde(default)]
    pub undo_of: Option<String>,
    #[serde(default)]
    pub settled: Option<String>,
    /// An admin change: the id (32 hex digits) of the helper's own record of it. An Undo names
    /// it; the helper trusts its record, not this file. `records::UNKEPT` when the helper made
    /// the change but could not keep its record (no undo as administrator).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal: Option<String>,
    /// A switch's or a service's reading when the change was made (`Read`), which its Undo is
    /// bound to. None: a change of another kind, or one recorded before it was kept (no Undo).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<Read>,
    /// While pending: the program making the change (pid and start), so nobody else settles
    /// it while that program runs. None once it has an outcome, and in records from before it was
    /// kept; never written when None, so other records keep their old shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Journal {
    pub records: Vec<Record>,
}

/// Why a record cannot be undone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NoUndo {
    NotDone,
    AlreadyUndone,
    IsAnUndo,
    UndoPending,
    /// The change has no undo here; the words say what to do instead.
    Never(&'static str),
    /// Recorded without the entry's reading: which entry it was cannot be told.
    NoDefinition,
    /// Recorded without which entry it was apart from what it runs (`core`), which an Undo that
    /// switches it back off is bound to.
    NoCore,
    /// Recorded by a VibeScamCheck that read the entry another way (`def::comparable`).
    OldDefinition,
    /// Switched off while part of what it runs could not be established: switching it back on is
    /// bound to all of what it runs, which this change never read (the one rule).
    OffOnly,
}

impl NoUndo {
    pub fn words(&self) -> &'static str {
        match self {
            NoUndo::NotDone => "it was not done",
            NoUndo::AlreadyUndone => "already undone",
            NoUndo::IsAnUndo => "an undo is not undone",
            NoUndo::UndoPending => "its undo is on its way",
            NoUndo::Never(w) => w,
            NoUndo::NoDefinition => "recorded before VibeScamCheck kept what the entry runs, so which entry it was cannot be told (switch it in Task Manager or Services instead)",
            NoUndo::NoCore => "recorded without which entry it was, so its undo cannot be bound to it",
            NoUndo::OldDefinition => "recorded by an earlier VibeScamCheck that read the entry another way, so this one cannot tell it is the same entry",
            NoUndo::OffOnly => "switched off while VibeScamCheck could not tell all of what it runs, and it never switches such an entry back on (Task Manager or Services can)",
        }
    }
}

impl Journal {
    pub fn upsert(&mut self, r: Record) {
        match self.records.iter_mut().find(|x| x.id == r.id) {
            Some(x) => *x = r,
            None => self.records.push(r),
        }
        if self.records.len() > MAX_RECORDS {
            let extra = self.records.len() - MAX_RECORDS;
            let mut dropped = 0;
            // A pending record, or a clean-up whose backup folder is still ours to prune (its
            // path is only here), is never dropped.
            self.records.retain(|x| {
                let keeps_backup = matches!(&x.change, Change::Clean(d) if d.backup.is_some());
                if dropped < extra && x.status != Status::Pending && !keeps_backup {
                    dropped += 1;
                    false
                } else {
                    true
                }
            });
        }
    }

    pub fn get(&self, id: &str) -> Option<&Record> {
        self.records.iter().find(|r| r.id == id)
    }

    /// This PC's records, newest first (time, then place in the file: a total order).
    pub fn newest_first(&self, pc: &str) -> Vec<&Record> {
        let mut v: Vec<(usize, &Record)> = self.records.iter().enumerate().filter(|(_, r)| r.pc == pc).collect();
        v.sort_by_key(|(i, r)| (std::cmp::Reverse(r.time), std::cmp::Reverse(*i)));
        v.into_iter().map(|(_, r)| r).collect()
    }

    pub fn undone_by(&self, id: &str) -> Option<&Record> {
        self.records.iter().find(|r| r.undo_of.as_deref() == Some(id) && r.status == Status::Done)
    }

    pub fn can_undo(&self, id: &str) -> Result<&Record, NoUndo> {
        let r = self.get(id).ok_or(NoUndo::NotDone)?;
        match r.change {
            Change::Uninstall { .. } => return Err(NoUndo::Never("no undo: reinstall it from the maker's site")),
            Change::Recycle { .. } => return Err(NoUndo::Never("restore it from the Recycle Bin")),
            _ => {}
        }
        if r.status != Status::Done {
            return Err(NoUndo::NotDone);
        }
        if r.undo_of.is_some() {
            return Err(NoUndo::IsAnUndo);
        }
        if self.undone_by(id).is_some() {
            return Err(NoUndo::AlreadyUndone);
        }
        if self.records.iter().any(|x| x.undo_of.as_deref() == Some(id) && x.status == Status::Pending) {
            return Err(NoUndo::UndoPending);
        }
        // Its Undo is bound as every change is, by its direction (`undo_of`).
        undo_of(&r.change, r.read.as_ref())?;
        Ok(r)
    }

    /// The change that undoes `id` (`undo_of`).
    pub fn undo_change(&self, id: &str) -> Result<Change, NoUndo> {
        let r = self.can_undo(id)?;
        undo_of(&r.change, r.read.as_ref())
    }

    pub fn pending(&self, pc: &str) -> Vec<&Record> {
        self.records.iter().filter(|r| r.pc == pc && r.status == Status::Pending).collect()
    }

    /// A pending record replaced by its settled form (`settled`, same id), only while THIS
    /// journal (the file as read just now, under the journal's lock) still holds it pending and
    /// its writer is gone (`gone` on its owner; a record without one was written before owners
    /// were kept): a record another program is still working on, or one it finished meanwhile,
    /// is never written over, and one no longer there is not put back. True when replaced.
    pub fn settle_orphan(&mut self, settled: Record, gone: &dyn Fn(&Owner) -> bool) -> bool {
        match self.records.iter_mut().find(|x| x.id == settled.id) {
            Some(x) if x.status == Status::Pending && x.owner.as_ref().is_none_or(gone) => {
                *x = Record { owner: None, ..settled };
                true
            }
            _ => false,
        }
    }

    /// Forget these PCs' records (`kept::stale_pcs`), but a clean-up's that still names its
    /// backup folder (its only name: it stops naming it only once the folder is really gone,
    /// `cleaner::backup_gone`).
    pub fn forget_pcs(&mut self, pcs: &[String]) {
        let pcs: std::collections::HashSet<&str> = pcs.iter().map(String::as_str).collect();
        self.records.retain(|r| !pcs.contains(r.pc.as_str()) || matches!(&r.change, Change::Clean(d) if d.backup.is_some()));
    }

    /// Whether all that is left of `pc` here is clean-ups that still name a backup: a PC dropped
    /// earlier whose backup could not be deleted (not said as removed again).
    pub fn only_backups(&self, pc: &str) -> bool {
        self.records.iter().filter(|r| r.pc == pc).all(|r| matches!(&r.change, Change::Clean(d) if d.backup.is_some()))
    }

    /// The backup folders this PC's clean-ups made.
    pub fn backups(&self, pc: &str) -> Vec<PathBuf> {
        self.records.iter().filter(|r| r.pc == pc).filter_map(|r| if let Change::Clean(d) = &r.change { d.backup.clone() } else { None }).collect()
    }

    /// Backup folders that are gone (pruned, deleted): their records no longer name them, so
    /// the journal's cap may drop those records again.
    pub fn forget_backups(&mut self, gone: &[PathBuf]) {
        for r in &mut self.records {
            if let Change::Clean(d) = &mut r.change
                && d.backup.as_ref().is_some_and(|b| gone.contains(b))
            {
                d.backup = None;
            }
        }
    }

    /// The app started on `pc`: every kept backup another PC made counts it as one of
    /// the other PCs since, once, up to `BACKUP_OTHER_PCS`. The app's own order of use, no clock.
    /// Whether any record changed.
    pub fn started_on(&mut self, pc: &str) -> bool {
        let mut any = false;
        for r in &mut self.records {
            if let Change::Clean(d) = &mut r.change
                && d.backup.is_some()
                && r.pc != pc
                && d.since.len() < BACKUP_OTHER_PCS
                && !d.since.iter().any(|p| p == pc)
            {
                d.since.push(pc.to_string());
                any = true;
            }
        }
        any
    }

    /// The kept backups due at `now` (Ted's rules 2026-10-29), any PC's: older than
    /// `BACKUP_DAYS` by the clock of the PC doing the check, and, on a stick (`portable`), the
    /// app has started on `BACKUP_OTHER_PCS` other PCs since it was kept (`started_on`); both
    /// must hold there. The age compares this PC's clock with the stamp the making PC's clock
    /// wrote, so one wrong clock can make a fresh backup due as soon as the 3 starts are in
    ///; nothing is deleted before the user sees its date and age (`due`). Installed,
    /// there is one PC and one clock: the age alone.
    pub fn old_backups(&self, now: i64, portable: bool) -> Vec<PathBuf> {
        self.records
            .iter()
            .filter(|r| now.saturating_sub(r.time) > BACKUP_DAYS * 86_400)
            .filter_map(|r| if let Change::Clean(d) = &r.change && (!portable || d.since.len() >= BACKUP_OTHER_PCS) { d.backup.clone() } else { None })
            .collect()
    }

    /// The kept backups to ask about at start (Ted's call 2026-10-29): those due by
    /// age (`old_backups`) and every one of a PC dropped from the 100 (`dropped`), oldest first.
    /// None is deleted here.
    pub fn due(&self, now: i64, portable: bool, dropped: &std::collections::HashSet<String>) -> Vec<Due> {
        let old: std::collections::HashSet<PathBuf> = self.old_backups(now, portable).into_iter().collect();
        let mut v: Vec<Due> = self
            .records
            .iter()
            .filter_map(|r| match &r.change {
                Change::Clean(d) => d.backup.as_ref().filter(|b| old.contains(*b) || dropped.contains(&r.pc)).map(|b| Due { backup: b.clone(), pc: r.pc.clone(), browser: d.browser, time: r.time, dropped: dropped.contains(&r.pc) }),
                _ => None,
            })
            .collect();
        v.sort_by_key(|d| d.time);
        v
    }
}

/// A kept clean-up backup that is due (`Journal::due`), as the start-up dialog lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Due {
    /// The folder as its record names it (found where the data folder is now: `cleaner::backup_here`).
    pub backup: PathBuf,
    /// The MachineGuid of the PC it came from.
    pub pc: String,
    pub browser: Kind,
    /// When it was made (Unix seconds, by that PC's clock).
    pub time: i64,
    /// Its PC is no longer one of the `kept::MAX_PCS` the stick was used on most recently.
    pub dropped: bool,
}

/// The change that undoes `c`, made on the entry as `read` (the change's own reading) says: from
/// what was written back to what was there, bound by its direction (`Fresh::bound`, the one
/// binding rule): back on to all of what the entry ran, back off to which entry it was. One that
/// switched off only (`Read::off_only`) has none: it is never switched back on. A switch with no
/// StartupApproved value before gets Task Manager's "on" bytes (nothing is deleted). The
/// journal's Undo and the helper's check of its own record (`records::check_undo`) both use this
/// one rule (the helper with its own reading).
pub fn undo_of(c: &Change, read: Option<&Read>) -> Result<Change, NoUndo> {
    let bound = |loc: Location, on: bool| -> Result<Def, NoUndo> {
        let r = read.ok_or(if on { NoUndo::NoDefinition } else { NoUndo::NoCore })?;
        if !def::comparable(loc, r.def_v) {
            return Err(NoUndo::OldDefinition);
        }
        if on && r.off_only.is_some() {
            return Err(NoUndo::OffOnly);
        }
        Ok(r.fresh().bound(on))
    };
    Ok(match c {
        Change::Switch(req) => {
            let back = match &req.old {
                Data::Approved(None) => Data::Approved(Some(approved::enable_bytes().to_vec())),
                other => other.clone(),
            };
            // Back to what was there: on, unless it was off.
            let def = bound(req.location, req.old.on() != Some(false))?;
            Change::Switch(Request { location: req.location, ident: req.ident.clone(), def, old: req.new.clone(), new: back })
        }
        Change::ServiceDisable { name, old_start, old_delayed, ran, .. } => Change::ServiceRestore { name: name.clone(), start: *old_start, delayed: *old_delayed, start_now: ran.unwrap_or(false), def: bound(Location::Service, true)? },
        Change::PolicyRemove { browser, hive, value, data } => Change::PolicyRestore { browser: *browser, hive: *hive, value: value.clone(), data: data.clone() },
        Change::Clean(_) => Change::CleanUndo { left: Vec::new(), restored: 0 },
        _ => return Err(NoUndo::IsAnUndo),
    })
}

// ---------- checks and changes (the app's and the helper's) ----------

/// What a service change found: the old start type, whether it ran, whether it stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceFound {
    pub old_start: u32,
    pub old_delayed: bool,
    pub ran: bool,
    pub stopped: bool,
}

/// A service name as the service manager gives it.
pub fn valid_service_name(n: &str) -> bool {
    switch::valid_service_name(n)
}

/// Make one registry or service change: check against a fresh read, act, read back. The
/// helper runs this for its forward jobs; the app for HKCU ones. Clean-ups, uninstalls and
/// recycling are not made here (they run in the app: `clean`, `uninstall`, `recycle`).
pub fn apply(m: &dyn Machine, c: &Change) -> (Outcome, Option<ServiceFound>) {
    make(m, c, false)
}

/// Make the Journal Undo of one of the app's own changes (`undo_of`): as `apply`, except that a
/// switch goes through `switch::undo`, which lets the Windows-own task lock put back a task the
/// app switched off (and nothing else), and the outcome is in an Undo's words
/// (`switch::for_undo`). That the change is such an Undo is the caller's to know: the app's for
/// what it does as the user, the helper's only from its own admin-only record
/// (`records::check_undo`), never from the journal's word.
pub fn undo(m: &dyn Machine, c: &Change) -> (Outcome, Option<ServiceFound>) {
    let (o, found) = make(m, c, true);
    (switch::for_undo(o), found)
}

fn make(m: &dyn Machine, c: &Change, undo: bool) -> (Outcome, Option<ServiceFound>) {
    match c {
        Change::Switch(r) if undo => (switch::undo(m, r), None),
        Change::Switch(r) => (switch::apply(m, r), None),
        // One step each (`sys::step`, as `switch::apply`): their reads wait at most 25 s in all
        // per kind, their signer check its own `sys::sign_step`.
        Change::ServiceDisable { name, old_start, old_delayed, def, .. } => crate::autostart::sys::step(|| service_disable(m, name, *old_start, *old_delayed, *def)),
        Change::ServiceRestore { name, start, delayed, start_now, def } => (crate::autostart::sys::step(|| service_restore(m, name, *start, *delayed, *start_now, *def)), None),
        Change::PolicyRemove { browser, hive, value, data } => (policy_remove(m, *browser, *hive, value, data), None),
        Change::PolicyRestore { browser, hive, value, data } => (policy_restore(m, *browser, *hive, value, data), None),
        _ => (Outcome::Refused("not a change made here".into()), None),
    }
}

/// A service read now: its settings, its reading (`def::service`: which service it is, all of
/// what it runs, what of that could not be read), its program file and whether it runs anything
/// of someone else's. Err: the refusal.
pub fn service_now(m: &dyn crate::autostart::pc::Pc, name: &str) -> Result<(crate::autostart::pc::Service, Fresh, Option<PathBuf>, bool), Outcome> {
    let s = match m.service(name) {
        Ok(Some(s)) => s,
        Ok(None) => return Err(Outcome::Refused(switch::GONE.into())),
        Err(e) => return Err(Outcome::Refused(format!("could not be read ({e})"))),
    };
    if s.driver() {
        return Err(Outcome::Refused("a driver: VibeScamCheck does not switch drivers".into()));
    }
    let target = crate::autostart::services::target(m, &s);
    let hosted = target.as_ref().is_some_and(crate::autostart::services::hosted);
    let borrowed = target.as_ref().is_some_and(|t| t.borrowed());
    // What its command could not establish (nested past `cmdline::MAX_NESTING`, more ends than
    // `cmdline::MAX_TRIES`) is a gap of the reading, as the list's (`scan::service_entry`) and
    // VibeBoot's `switch::apply` fold it in: off only, so a restore is refused.
    let fresh = crate::autostart::run::with_unknown(def::service(m, &s, hosted), target.as_ref().and_then(|t| t.cmd.unknown));
    Ok((s, fresh, target.and_then(|t| t.target), borrowed))
}

fn service_disable(m: &dyn Machine, name: &str, expected: u32, expected_delayed: bool, def: Def) -> (Outcome, Option<ServiceFound>) {
    if !valid_service_name(name) || !matches!(expected, 2 | 3) {
        return (Outcome::Refused("not a change VibeScamCheck makes".into()), None);
    }
    // The service as the list read it, still (read again right before the write: its signer
    // check can take seconds). The one binding rule: a switch-off is bound to which service it is
    // (`core`) alone, never to what it runs, so whoever cycles its DLL cannot refuse it. Off is
    // passed as such: Disabled (4) reads as neither on nor off (`Data::on`), which would bind it
    // to all of what it runs.
    let still = || -> Result<_, Outcome> {
        let (s, fresh, target, borrowed) = service_now(m, name)?;
        if s.start != expected || (s.start == 2 && s.delayed != expected_delayed) || !fresh.binds(def, Some(false)) {
            return Err(Outcome::Refused(switch::CHANGED.into()));
        }
        Ok((s, fresh, target, borrowed))
    };
    let (_, fresh, target, borrowed) = match still() {
        Ok(x) => x,
        Err(o) => return (o, None),
    };
    match target {
        Some(t) => match crate::autostart::sys::sign_step(|| m.sign(&t).0.signer) {
            Signer::Unknown(e) => return (Outcome::Refused(format!("its program's signer could not be checked ({})", crate::text::app_words(&e))), None),
            // Windows' own (signed by Microsoft and running nothing of someone else's, or on
            // Windows' list with its program missing). One part of whose run could not be read
            // is never Windows' own: its program's signer says nothing of its DLL.
            sig => {
                if let Some(why) = switch::windows_service(name, &sig, borrowed || fresh.off_only.is_some()) {
                    return (Outcome::Refused(why.into()), None);
                }
            }
        },
        None => return (Outcome::Refused("its program could not be told from its settings".into()), None),
    }
    let s = match still() {
        Ok((s, ..)) => s,
        Err(o) => return (o, None),
    };
    let ran = s.state != 1;
    let stopped = if ran { m.service_stop(name, STOP_WAIT).is_ok() } else { true };
    let found = ServiceFound { old_start: s.start, old_delayed: s.delayed, ran, stopped };
    if let Err(e) = m.set_service_start(name, 4, false) {
        return (Outcome::Failed(e), Some(found));
    }
    match m.service(name) {
        Ok(Some(after)) if after.start == 4 => (Outcome::Done, Some(found)),
        Ok(Some(after)) => (Outcome::Failed(format!("it reads back as {}", switch::start_words(after.start, after.delayed))), Some(found)),
        Ok(None) => (Outcome::Failed("it is gone".into()), Some(found)),
        Err(e) => (Outcome::Failed(format!("it could not be read back ({e})")), Some(found)),
    }
}

fn service_restore(m: &dyn Machine, name: &str, start: u32, delayed: bool, start_now: bool, def: Def) -> Outcome {
    if !valid_service_name(name) || !matches!((start, delayed), (2, _) | (3, false)) {
        return Outcome::Refused("not a change VibeScamCheck makes".into());
    }
    let (s, fresh, ..) = match service_now(m, name) {
        Ok(x) => x,
        Err(o) => return o,
    };
    if s.start != 4 {
        return Outcome::Refused("changed since: it is not Disabled any more".into());
    }
    // Back on, bound to all of what it ran (the one binding rule), and never on a reading part of
    // which could not be established (the one rule: off only).
    if !fresh.binds(def, Some(true)) {
        return Outcome::Refused(switch::CHANGED.into());
    }
    if let Some(why) = &fresh.off_only {
        return Outcome::Refused(switch::off_only_words(why));
    }
    if let Err(e) = m.set_service_start(name, start, delayed) {
        return Outcome::Failed(e);
    }
    if start_now
        && let Err(e) = m.service_start(name) {
            return Outcome::Failed(format!("its start type is back, but it did not start ({e})"));
        }
    match m.service(name) {
        Ok(Some(after)) if after.start == start && after.delayed == delayed => Outcome::Done,
        Ok(Some(after)) => Outcome::Failed(format!("it reads back as {}", switch::start_words(after.start, after.delayed))),
        Ok(None) => Outcome::Failed("it is gone".into()),
        Err(e) => Outcome::Failed(format!("it could not be read back ({e})")),
    }
}

fn policy_value(m: &dyn Machine, browser: Kind, hive: Hive, value: &str) -> Result<Option<String>, String> {
    let n: Vec<u16> = value.encode_utf16().collect();
    Ok(m.reg_value(hive, &forcelist_key(browser, hive), &n)?.map(|(k, d)| crate::autostart::pc::reg_text(k, &d).unwrap_or_default()))
}

fn policy_ok(browser: Kind, value: &str) -> bool {
    browser != Kind::Firefox && policies::valid_value_name(value)
}

fn policy_remove(m: &dyn Machine, browser: Kind, hive: Hive, value: &str, expected: &str) -> Outcome {
    if !policy_ok(browser, value) || !policies::valid_expected_data(expected) {
        return Outcome::Refused("not a change VibeScamCheck makes".into());
    }
    match policy_value(m, browser, hive, value) {
        Ok(Some(d)) if d == expected => {}
        Ok(Some(_)) => return Outcome::Refused(switch::CHANGED.into()),
        Ok(None) => return Outcome::Refused(switch::GONE.into()),
        Err(e) => return Outcome::Refused(format!("could not be read ({e})")),
    }
    let n: Vec<u16> = value.encode_utf16().collect();
    if let Err(e) = m.reg_delete_value(hive, &forcelist_key(browser, hive), &n) {
        return Outcome::Failed(e);
    }
    match policy_value(m, browser, hive, value) {
        Ok(None) => Outcome::Done,
        Ok(Some(_)) => Outcome::Failed("it is still there".into()),
        Err(e) => Outcome::Failed(format!("it could not be read back ({e})")),
    }
}

fn policy_restore(m: &dyn Machine, browser: Kind, hive: Hive, value: &str, data: &str) -> Outcome {
    if !policy_ok(browser, value) || !policies::valid_restore_data(data) {
        return Outcome::Refused("not a change VibeScamCheck makes".into());
    }
    match policy_value(m, browser, hive, value) {
        Ok(None) => {}
        Ok(Some(_)) => return Outcome::Refused("changed since: the value is there again".into()),
        Err(e) => return Outcome::Refused(format!("could not be read ({e})")),
    }
    let n: Vec<u16> = value.encode_utf16().collect();
    if let Err(e) = m.reg_set_sz(hive, &forcelist_key(browser, hive), &n, data) {
        return Outcome::Failed(e);
    }
    match policy_value(m, browser, hive, value) {
        Ok(Some(d)) if d == data => Outcome::Done,
        Ok(_) => Outcome::Failed("it does not read back".into()),
        Err(e) => Outcome::Failed(format!("it could not be read back ({e})")),
    }
}

/// How a pending record stands against the live data (None: it cannot be told now; it stays
/// pending).
pub fn settle(m: &dyn Machine, r: &Record, scratch: &std::path::Path) -> Option<(Status, String)> {
    let at = "settled at start";
    match &r.change {
        Change::Switch(req) => {
            let (data, exists) = switch::read(m, req.location, &req.ident).ok()?;
            Some(if !exists {
                (Status::Failed("gone since".into()), format!("{at}: the entry is gone"))
            } else if data == req.new {
                (Status::Done, format!("{at}: the change had been made"))
            } else if data == req.old {
                (Status::Failed("not made: VibeScamCheck stopped before the change".into()), format!("{at}: the change had not been made"))
            } else {
                (Status::Failed("changed since by something else".into()), format!("{at}: neither the old nor the new data is there"))
            })
        }
        Change::ServiceDisable { name, old_start, .. } => {
            let s = m.service(name).ok()?;
            Some(match s {
                None => (Status::Failed("gone since".into()), format!("{at}: the service is gone")),
                Some(s) if s.start == 4 => (Status::Done, format!("{at}: the service is disabled")),
                Some(s) if s.start == *old_start => (Status::Failed("not made: VibeScamCheck stopped before the change".into()), format!("{at}: the change had not been made")),
                Some(_) => (Status::Failed("changed since by something else".into()), format!("{at}: neither the old nor the new start type is there")),
            })
        }
        Change::ServiceRestore { name, start, .. } => {
            let s = m.service(name).ok()?;
            Some(match s {
                None => (Status::Failed("gone since".into()), format!("{at}: the service is gone")),
                Some(s) if s.start == *start => (Status::Done, format!("{at}: the start type is back")),
                Some(s) if s.start == 4 => (Status::Failed("not made".into()), format!("{at}: the change had not been made")),
                Some(_) => (Status::Failed("changed since by something else".into()), format!("{at}: neither")),
            })
        }
        Change::PolicyRemove { browser, hive, value, data } => {
            let v = policy_value(m, *browser, *hive, value).ok()?;
            Some(match v {
                None => (Status::Done, format!("{at}: the value is gone")),
                Some(d) if &d == data => (Status::Failed("not made".into()), format!("{at}: the value is still there")),
                Some(_) => (Status::Failed("changed since by something else".into()), format!("{at}: the value holds something else")),
            })
        }
        Change::PolicyRestore { browser, hive, value, data } => {
            let v = policy_value(m, *browser, *hive, value).ok()?;
            Some(match v {
                Some(d) if &d == data => (Status::Done, format!("{at}: the value is back")),
                None => (Status::Failed("not made".into()), format!("{at}: the value is not there")),
                Some(_) => (Status::Failed("changed since by something else".into()), format!("{at}: the value holds something else")),
            })
        }
        Change::Clean(d) if d.sites.is_empty() && d.default.is_none() => Some((Status::Failed("not known whether it finished: look at the browser's notification settings (the backup is kept)".into()), format!("{at}: VibeScamCheck stopped during the clean-up"))),
        Change::Clean(d) => {
            let state = clean_state(d, scratch)?;
            Some(match state {
                (n, _) if n == d.sites.len() && n > 0 => (Status::Done, format!("{at}: the sites are blocked")),
                (0, true) if d.sites.is_empty() => (Status::Done, format!("{at}: the default is set")),
                (0, false) => (Status::Failed("not made: VibeScamCheck stopped before the change".into()), format!("{at}: nothing had changed")),
                (n, _) => (Status::Failed(format!("partly made: {n} of {} sites blocked", d.sites.len())), format!("{at}: part of the change had been made")),
            })
        }
        Change::CleanUndo { .. } => Some((Status::Failed("not known whether it finished: look at the browser's notification settings".into()), format!("{at}: VibeScamCheck stopped during the undo"))),
        // VibeScamCheck-cli.exe marks its uninstall record "not started yet" until right before the
        // start: one that still says so was never started.
        Change::Uninstall { .. } if r.settled.as_deref() == Some(UNINSTALL_NOT_STARTED) => Some((Status::Failed("not made: VibeScamCheck stopped before the uninstaller started".into()), format!("{at}: the uninstaller had not been started"))),
        Change::Uninstall { .. } => Some((Status::Failed("not known whether it finished: look in Settings, Apps".into()), format!("{at}: VibeScamCheck stopped while the uninstaller ran"))),
        Change::Recycle { path, .. } => Some(match m.stat(path) {
            Ok(None) => (Status::Done, format!("{at}: the file is gone")),
            Ok(Some(_)) => (Status::Failed("not made: the file is still there".into()), format!("{at}: the file is still there")),
            Err(_) => return None,
        }),
    }
}

/// How many of a clean-up's sites carry our block now, and whether the default is ours.
fn clean_state(d: &cleaner::Done, scratch: &std::path::Path) -> Option<(usize, bool)> {
    match d.browser {
        Kind::Firefox => {
            let rows = crate::browsers::firefox::read_sites(&d.dir, scratch).ok()?;
            let n = d.sites.iter().filter(|s| rows.iter().any(|r| r.key == s.key && r.setting == 2 && r.modified == s.new_modified.parse::<i64>().ok().map(|ms| ms / 1000))).count();
            Some((n, crate::browsers::firefox::default_pref(&d.dir) == Some(2)))
        }
        _ => {
            let v = crate::browsers::chromium::read_json(&d.dir.join("Preferences")).ok()??;
            let ex = v.get("profile").and_then(|x| x.get("content_settings")).and_then(|x| x.get("exceptions")).and_then(|x| x.get("notifications"));
            let n = d.sites.iter().filter(|s| ex.and_then(|e| e.get(&s.key)).is_some_and(|e| e.get("setting").and_then(|x| x.as_i64()) == Some(2) && e.get("last_modified").map(|x| x.as_str().map(str::to_string).unwrap_or_else(|| x.to_string())).as_deref() == Some(s.new_modified.as_str()))).count();
            let def = v.get("profile").and_then(|x| x.get("default_content_setting_values")).and_then(|x| x.get("notifications")).and_then(|x| x.as_i64()) == Some(2);
            Some((n, def))
        }
    }
}

/// The entry's reading a change is bound to (`Entry::reading`). A startup file whose identity
/// was not read because its step's wait ran out (off only, no definition) reads as
/// `switch::UNBOUND`: its off is bound when it is made (`switch::bind_now`), never its on.
pub fn reading(e: &crate::autostart::Entry) -> Option<Fresh> {
    e.reading().or_else(|| {
        let late = matches!(e.location, Location::StartupUser | Location::StartupCommon) && e.def.is_none() && e.data.is_some();
        late.then(|| e.off_only.clone()).flatten().map(|why| Fresh { def: switch::UNBOUND, core: switch::UNBOUND, off_only: Some(why) })
    })
}

/// The Switch change a scanner entry gets to go off, bound to the entry as the list read it
/// (`reading`, never its `def` alone), with that reading for its Undo. None: no switch, already
/// off, or what it is could not be read.
pub fn switch_off(e: &crate::autostart::Entry, now_ft: u64) -> Option<(Change, Read)> {
    let data = e.data.as_ref()?;
    let read = reading(e)?;
    switch::request_for(e.location, &e.ident, &read, data, false, now_ft).map(|r| (Change::Switch(r), Read::of(&read)))
}

/// The change that disables a service, bound to it as the list read it (its core: the one
/// binding rule, `Fresh::bound(false)`), with that reading for its Undo.
pub fn service_off(name: &str, start: u32, delayed: bool, read: &Fresh) -> (Change, Read) {
    (Change::ServiceDisable { name: name.into(), old_start: start, old_delayed: delayed, ran: None, def: read.bound(false) }, Read::of(read))
}
