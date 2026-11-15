//! Quick Assist, Windows' own remote help: installed (its package under the user's AppModel
//! repository), running now (`QuickAssist.exe`), and "last activity seen": the newest write time
//! in its package folder under %LOCALAPPDATA%\Packages (an approximation, labelled so).

use crate::autostart::{Hive, dates};
use crate::machine::{Machine, Proc};
use std::path::PathBuf;

pub const PACKAGES: &str = r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
pub const FAMILY: &str = "MicrosoftCorporationII.QuickAssist_8wekyb3d8bbwe";
const PREFIX: &str = "MicrosoftCorporationII.QuickAssist_";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuickAssist {
    /// Ok(Some(full package name)): installed; Ok(None): not; Err: the repository could not be read.
    pub installed: Result<Option<String>, String>,
    pub running: Vec<Proc>,
    /// The newest write time in its package folder (Unix seconds), when there is one.
    pub activity: Option<i64>,
    /// The walk read every folder it set out to read (RSC4-8). False when a listing failed or
    /// was cut short, or the budget or the step ended the walk: `activity` is then a lower bound
    /// (or None: nothing could be read).
    pub activity_whole: bool,
}

impl Default for QuickAssist {
    fn default() -> Self {
        QuickAssist { installed: Ok(None), running: Vec::new(), activity: None, activity_whole: true }
    }
}

impl QuickAssist {
    pub fn found(&self) -> bool {
        matches!(self.installed, Ok(Some(_))) || !self.running.is_empty()
    }
}

/// Read Quick Assist's state; `procs` is the scan's process list.
pub fn read(m: &dyn Machine, procs: &[Proc]) -> QuickAssist {
    let installed = m.reg_subkeys(Hive::User, PACKAGES).map(|v| v.unwrap_or_default().into_iter().find(|k| k.starts_with(PREFIX)));
    let running = procs.iter().filter(|p| p.name.eq_ignore_ascii_case("QuickAssist.exe")).cloned().collect();
    // One step (`sys::step`, as each saved folder is, RSC3-3): the walk's listings wait at most
    // 25 s in all, never `FILE_WAIT` per batch of each folder.
    let (activity, activity_whole) = match m.folders().local_appdata {
        Some(local) => crate::autostart::sys::step(|| newest(m, local.join("Packages").join(FAMILY))),
        None => (None, true),
    };
    QuickAssist { installed, running, activity, activity_whole }
}

/// The newest write time under `root` (Unix seconds), three levels down, at most 5 000 entries,
/// and whether every folder the walk set out to read was read whole (RSC4-8). A folder not there
/// (the root included: no app folder) leaves nothing out.
fn newest(m: &dyn Machine, root: PathBuf) -> (Option<i64>, bool) {
    let mut activity = None;
    let mut whole = true;
    let mut stack: Vec<(PathBuf, usize)> = vec![(root, 0)];
    let mut budget = 5_000usize;
    while let Some((d, depth)) = stack.pop() {
        let (items, more) = match m.list_max(&d, budget) {
            Ok(Some(l)) => l,
            Ok(None) => continue,
            Err(_) => {
                whole = false;
                continue;
            }
        };
        whole &= !more;
        budget = budget.saturating_sub(items.len());
        use std::os::windows::ffi::OsStringExt;
        for it in items {
            if let Some(w) = it.written.and_then(dates::unix_from_filetime) {
                activity = Some(activity.map_or(w, |a: i64| a.max(w)));
            }
            if it.dir && !it.link && depth < 3 {
                stack.push((d.join(std::ffi::OsString::from_wide(&it.name)), depth + 1));
            }
        }
        if budget == 0 {
            whole &= stack.is_empty();
            break;
        }
    }
    (activity, whole)
}
