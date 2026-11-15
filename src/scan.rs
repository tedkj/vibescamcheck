//! The scan's parts, each one bounded job for a worker: the scanner's registry, startup folders
//! and services; the tasks (the scanner's logon ones and every task for "added"); installed
//! programs; processes with Quick Assist; the service list with the remote hints; the saved
//! files; the browsers with their policies; the system signs. `all` runs them one after another
//! (tests, and the sheet's tests); the window runs them on workers.

use crate::autostart::pc::TaskRaw;
use crate::autostart::scan::{self, Part};
use crate::autostart::{FileKey, SignInfo};
use crate::look::{Look, Tasks};
use crate::machine::Machine;
use crate::remote::detect::{self, HintRead, Svc};
use crate::remote::list::List;
use crate::remote::quickassist::{self, QuickAssist};
use std::path::Path;

/// What one part brought back.
#[derive(Clone, Debug)]
pub enum Answer {
    Scanner(Part),
    /// The scanner's logon tasks and every task (`full`: read by the helper).
    Tasks(Part, Result<Tasks, String>),
    Installed(Vec<crate::recent::Installed>, Vec<(String, String)>),
    Procs(Result<Vec<crate::machine::Proc>, String>, QuickAssist),
    /// The services, those that could not be opened or read (said, never dropped: RSC4-2), those
    /// in the registry the list leaves out (RSC5-1), and the remote hints.
    Services(Result<Vec<Svc>, String>, Vec<(String, String)>, crate::unlisted::Unlisted, Vec<HintRead>),
    Saved(Vec<crate::recent::SavedFolder>),
    Browsers(Vec<crate::browsers::BrowserRead>, (Vec<crate::browsers::policies::Forced>, Vec<(String, String)>)),
    System(crate::system::System),
}

/// The parts, in the order the window starts them.
pub const PARTS: usize = 10;

/// The tasks from a list (this account's, or the helper's full read).
pub fn tasks_from(m: &dyn Machine, list: Result<(Vec<TaskRaw>, Vec<String>), String>, full: bool) -> Answer {
    match list {
        Err(e) => {
            let tp = scan::tasks(m, Err(e.clone()));
            Answer::Tasks(tp.part, Err(e))
        }
        Ok((raw, unread)) => {
            let all = crate::recent::tasks_all(m, &raw);
            let tp = scan::tasks(m, Ok((raw, unread)));
            Answer::Tasks(tp.part, Ok(Tasks { all, full, hidden: None, unread: tp.unread }))
        }
    }
}

/// Who signed a file, from the cache when this very file (identity, size and last write) was
/// checked before. An answer is cached only under the identity of the file the signer itself
/// opened, and only when that is the file read just before: one replaced in between is not.
pub fn sign_cached(m: &dyn Machine, cache: &std::sync::Mutex<std::collections::HashMap<FileKey, SignInfo>>, p: &Path) -> SignInfo {
    sign_with_key(m, cache, p).0
}

/// `sign_cached` with the identity the answer is for (FILE_ID_INFO, size, last write): None when
/// the file the signer opened was not the one read just before (replaced in between).
pub fn sign_with_key(m: &dyn Machine, cache: &std::sync::Mutex<std::collections::HashMap<FileKey, SignInfo>>, p: &Path) -> (SignInfo, Option<FileKey>) {
    let lock = || cache.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let before = m.file(p).key;
    if let Some(k) = before
        && let Some(hit) = lock().get(&k).cloned()
    {
        return (hit, before);
    }
    let (info, checked) = m.sign(p);
    if info.signer.definite()
        && let Some(k) = checked
        && before == Some(k)
        && k.usable()
    {
        lock().insert(k, info.clone());
    }
    let key = before.filter(|b| checked == Some(*b));
    (info, key)
}

/// Part `i` of the scan (0..PARTS). `switched_off`: services this app disabled (listed so they
/// can be switched back on).
pub fn part(i: usize, m: &dyn Machine, list: &List, now: i64, scratch: &Path, switched_off: &dyn Fn(&str) -> bool) -> Answer {
    match i {
        0 => Answer::Scanner(scan::registry(m)),
        1 => Answer::Scanner(scan::startup_folders(m)),
        2 => Answer::Scanner(scan::services(m, switched_off)),
        3 => tasks_from(m, m.tasks(), false),
        4 => {
            let (i, f) = crate::recent::installed(m);
            Answer::Installed(i, f)
        }
        5 => {
            let procs = m.processes();
            let q = quickassist::read(m, procs.as_deref().unwrap_or(&[]));
            Answer::Procs(procs, q)
        }
        6 => {
            let (svcs, unread, unlisted) = match m.services() {
                Ok((all, unread)) => {
                    // Every name the list gave, those it could not open too (RSC5-1).
                    let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).chain(unread.iter().map(|(n, _)| n.as_str())).collect();
                    let unlisted = crate::unlisted::read(m, &names);
                    (Ok(detect::services_with_targets(m, all)), unread, unlisted)
                }
                Err(e) => (Err(e), Vec::new(), crate::unlisted::Unlisted::default()),
            };
            // The hints see the hidden ones too (RSC6-6): a ScreenConnect service hidden from the
            // list still names its relay.
            let seen: Vec<Svc> = svcs.as_deref().unwrap_or(&[]).iter().chain(&unlisted.services).cloned().collect();
            let hints = detect::read_hints(m, list, &seen);
            Answer::Services(svcs, unread, unlisted, hints)
        }
        7 => Answer::Saved(crate::recent::saved(m, now)),
        8 => {
            let f = m.folders();
            // One step: the browsers' own file reads wait at most 25 s in all per kind.
            let b = crate::autostart::sys::step(|| crate::browsers::read_all(f.local_appdata.as_deref(), f.appdata.as_deref(), now, scratch));
            Answer::Browsers(b, crate::browsers::policies::read(m))
        }
        _ => Answer::System(crate::system::read(m)),
    }
}

/// Put an answer into the look.
pub fn take(look: &mut Look, a: Answer) {
    match a {
        Answer::Scanner(p) => look.take_part(p),
        Answer::Tasks(p, t) => {
            let full = t.as_ref().is_ok_and(|t| t.full);
            if full {
                let visible = look.tasks.as_ref().and_then(|t| t.as_ref().ok()).filter(|t| !t.full).map(|t| t.all.len());
                look.replace_tasks(p);
                look.tasks = Some(t.map(|mut t| {
                    t.hidden = visible.map(|v| t.all.len().saturating_sub(v));
                    t
                }));
            } else {
                look.take_part(p);
                look.tasks = Some(t);
            }
        }
        Answer::Installed(i, f) => look.installed = Some((i, f)),
        Answer::Procs(p, q) => {
            look.procs = Some(p);
            look.quick = Some(q);
        }
        Answer::Services(s, u, x, h) => {
            look.services = Some(s);
            look.services_unread = u;
            look.services_unlisted = x;
            look.hints = Some(h);
        }
        Answer::Saved(s) => look.saved = Some(s),
        Answer::Browsers(b, f) => {
            look.browsers = Some(b);
            look.forced = Some(f);
        }
        Answer::System(s) => look.system = Some(s),
    }
}

/// The whole look, one part after another.
pub fn all(m: &dyn Machine, list: &List, now: i64, scratch: &Path) -> Look {
    let mut look = Look { started: now, ..Look::default() };
    for i in 0..PARTS {
        take(&mut look, part(i, m, list, now, scratch, &|_| false));
    }
    look
}

/// The files whose signers the findings need: every scanner target, every service binary not
/// in System32 or SysWOW64, every process image not there, each Uninstall entry's program, every
/// task's target and every saved file. Lower-cased keys, each once.
pub fn to_sign(look: &Look, windows: Option<&Path>) -> Vec<std::path::PathBuf> {
    let protected: Vec<String> = windows.map(|w| vec![w.join("System32").to_string_lossy().to_lowercase() + "\\", w.join("SysWOW64").to_string_lossy().to_lowercase() + "\\"]).unwrap_or_default();
    let skip = |p: &Path| {
        let l = p.to_string_lossy().to_lowercase();
        protected.iter().any(|x| l.starts_with(x.as_str()))
    };
    let mut out: Vec<std::path::PathBuf> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut add = |p: &Path, out: &mut Vec<std::path::PathBuf>| {
        if p.is_absolute() && seen.insert(p.to_string_lossy().to_lowercase()) {
            out.push(p.to_path_buf());
        }
    };
    for e in &look.entries {
        if let Some(t) = &e.target
            && e.file == crate::autostart::FileState::Present {
                add(t, &mut out);
            }
    }
    if let Some(Ok(s)) = &look.services {
        for x in s.iter().chain(&look.services_unlisted.services) {
            if let Some(t) = &x.target
                && !skip(t) {
                    add(t, &mut out);
                }
        }
    }
    if let Some(Ok(p)) = &look.procs {
        for x in p {
            if let Some(i) = &x.image
                && !skip(i) {
                    add(i, &mut out);
                }
        }
    }
    if let Some((list, _)) = &look.installed {
        for p in list {
            if let Some(i) = &p.icon {
                add(i, &mut out);
            }
        }
    }
    if let Some(Ok(t)) = &look.tasks {
        for x in &t.all {
            if let Some(tg) = &x.target {
                add(tg, &mut out);
            }
        }
    }
    if let Some(s) = &look.saved {
        for f in s {
            for x in &f.files {
                add(&x.path, &mut out);
            }
        }
    }
    out
}
