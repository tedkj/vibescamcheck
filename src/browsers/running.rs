//! Whether a browser runs, before its files are changed. Chromium: any process of the browser's
//! program (its install path's `...\Application\<exe>`) for this user, background ones too
//! (Edge's startup boost, Chrome's background apps): the user may end those (their own
//! processes only, by PID and start time). Firefox: the profile's `parent.lock` cannot be
//! opened exclusively while it runs.

use super::Kind;
use crate::machine::Proc;
use std::path::Path;

/// The user's own processes of a Chromium browser, and whether another account's run too (which
/// this app cannot end). `exe`: the browser's program as `exe_path` finds it (App Paths, then
/// the usual folders): a process running that very file is the browser wherever it was
/// installed; besides, any image under the browser's usual install path.
pub fn chromium(kind: Kind, procs: &[Proc], exe: Option<&Path>) -> (Vec<Proc>, bool) {
    let mut own = Vec::new();
    let mut others = false;
    let exe = exe.map(|e| e.to_string_lossy().to_lowercase());
    for p in procs {
        let is = match &p.image {
            Some(img) => {
                let l = img.to_string_lossy().to_lowercase();
                exe.as_deref() == Some(l.as_str()) || (l.contains(kind.install_part()) && l.ends_with(&format!("\\{}", kind.exe())))
            }
            None => p.name.eq_ignore_ascii_case(kind.exe()),
        };
        if !is {
            continue;
        }
        if p.own {
            own.push(p.clone());
        } else {
            others = true;
        }
    }
    (own, others)
}

/// Firefox runs on this profile: `parent.lock` exists and cannot be opened exclusively. Err:
/// the lock could not be asked.
pub fn firefox(profile: &Path) -> Result<bool, String> {
    use std::os::windows::fs::OpenOptionsExt;
    let lock = profile.join("parent.lock");
    match std::fs::OpenOptions::new().read(true).share_mode(0).open(&lock) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) if e.raw_os_error() == Some(32) || e.raw_os_error() == Some(33) => Ok(true),
        Err(e) => Err(crate::text::clean(&e.to_string())),
    }
}
