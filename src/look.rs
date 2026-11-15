//! One look at this PC: every part the scan reads, filled in as its worker answers (None: still
//! being read). The findings, the summary, the window and the sheet are all made from it.

use crate::autostart::scan::Part;
use crate::autostart::{Entry, Location};
use crate::browsers::BrowserRead;
use crate::browsers::policies::Forced;
use crate::machine::Proc;
use crate::recent::{Installed, SavedFolder, TaskInfo};
use crate::remote::detect::{HintRead, Svc};
use crate::remote::quickassist::QuickAssist;
use crate::system::System;

/// Places a part could not read: (place, why).
pub type Unread = Vec<(String, String)>;

/// The tasks as read: this account's view, or every task (a Full scan through the helper).
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Tasks {
    pub all: Vec<TaskInfo>,
    /// Read with administrator rights (the helper's `scan-tasks`).
    pub full: bool,
    /// Tasks this account cannot see, as a Full scan counted them.
    pub hidden: Option<usize>,
    /// What the task walk could not read (a folder's list, a task): the place is read in part.
    pub unread: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Look {
    /// The scan's start (Unix seconds).
    pub started: i64,
    /// The scanner's entries (Run keys, startup folders, logon tasks, services, drivers).
    pub entries: Vec<Entry>,
    pub answered: Vec<Location>,
    pub failed: Vec<(Location, String)>,
    pub installed: Option<(Vec<Installed>, Unread)>,
    pub procs: Option<Result<Vec<Proc>, String>>,
    pub services: Option<Result<Vec<Svc>, String>>,
    /// Services the list's read could not open or read, and why (RSC4-2: the place is read in
    /// part, never left whole).
    pub services_unread: Unread,
    /// Services in the registry the list leaves out (RSC5-1: hidden from this account).
    pub services_unlisted: crate::unlisted::Unlisted,
    pub tasks: Option<Result<Tasks, String>>,
    pub saved: Option<Vec<SavedFolder>>,
    pub hints: Option<Vec<HintRead>>,
    pub quick: Option<QuickAssist>,
    pub browsers: Option<Vec<BrowserRead>>,
    pub forced: Option<(Vec<Forced>, Unread)>,
    pub system: Option<System>,
}

impl Look {
    /// Every part answered (the scanner's thirteen locations too).
    pub fn complete(&self) -> bool {
        self.answered.len() >= Location::ALL.len()
            && self.installed.is_some()
            && self.procs.is_some()
            && self.services.is_some()
            && self.tasks.is_some()
            && self.saved.is_some()
            && self.hints.is_some()
            && self.quick.is_some()
            && self.browsers.is_some()
            && self.forced.is_some()
            && self.system.is_some()
    }

    /// How many things the task read could not read: the walk's notes and the scanner's logon
    /// task failures (0: the list was read whole, so a Full scan may say "every", RSC5-3).
    pub fn tasks_unread(&self) -> usize {
        let walk = self.tasks.as_ref().and_then(|t| t.as_ref().ok()).map_or(0, |t| t.unread.len());
        walk + self.failed.iter().filter(|(l, _)| *l == Location::LogonTask).count()
    }

    /// Take a scanner part in.
    pub fn take_part(&mut self, p: Part) {
        self.answered.extend(p.answered);
        self.failed.extend(p.failed);
        self.entries.extend(p.entries);
    }

    /// Replace the logon tasks (a Full scan read them all).
    pub fn replace_tasks(&mut self, p: Part) {
        self.entries.retain(|e| e.location != Location::LogonTask);
        self.failed.retain(|(l, _)| *l != Location::LogonTask);
        self.answered.retain(|l| *l != Location::LogonTask);
        self.take_part(p);
    }
}
