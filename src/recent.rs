//! What was added lately, beyond the scanner's own entries: installed programs (the three
//! Uninstall keys), every scheduled task (not only the logon ones), and programs and scripts
//! saved in Downloads, the Desktop and Temp (top level and one level down) with their Mark of the
//! Web. Each date comes with its source. Reads go through `Machine`; the rules are pure.

use crate::autostart::pc::{Pc, TaskRaw, reg_text};
use crate::autostart::{Hive, cmdline, dates, taskxml};
use crate::machine::{Machine, Mark, ReadErr};
use std::path::{Path, PathBuf};

/// The Uninstall keys: everyone's (64- and 32-bit) and the signed-in user's.
pub const UNINSTALL: [(Hive, &str); 3] = [
    (Hive::Machine, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    (Hive::Machine, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    (Hive::User, r"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
];

/// A program in Programs and Features.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Installed {
    pub hive: Option<Hive>,
    pub base: String,
    /// The key's name (an MSI product code for Windows Installer programs).
    pub key: String,
    /// DisplayName as Windows has it (raw: matched against the remote list).
    pub name: String,
    pub publisher: Option<String>,
    pub version: Option<String>,
    /// `InstallDate` (local midnight) as Unix seconds.
    pub installed: Option<i64>,
    /// The key's last write as Unix seconds.
    pub changed: Option<i64>,
    pub uninstall: Option<String>,
    pub msi: bool,
    /// `DisplayIcon`'s program, when it names an .exe.
    pub icon: Option<PathBuf>,
    /// A component or update Programs and Features does not list (`SystemComponent` 1, a
    /// `ParentKeyName`).
    pub hidden: bool,
}

impl Installed {
    /// The finding key ("installed|HKLM|SOFTWARE\...\Uninstall|{GUID}").
    pub fn finding_key(&self) -> String {
        format!("installed|{}|{}", self.base.to_lowercase(), self.key.to_lowercase())
    }

    /// The registry path in full, for the details.
    pub fn place(&self) -> String {
        format!(r"{}\{}\{}", self.hive.map(|h| h.name()).unwrap_or(""), self.base, self.key)
    }

    /// The best date and its words: "installed" from InstallDate, else "entry changed". The
    /// key's last write wins when it is on a later day than the InstallDate (the installer
    /// writes that date, any date): never old when any evidence says new (the scanner's rule,
    /// as for tasks). A write on the InstallDate's own day agrees with it.
    pub fn date(&self) -> Option<(i64, &'static str)> {
        match (self.installed, self.changed) {
            (Some(i), Some(c)) if c >= i + 86_400 => Some((c, "entry changed")),
            (Some(i), _) => Some((i, "installed")),
            (None, c) => c.map(|t| (t, "entry changed")),
        }
    }
}

fn text_value(m: &dyn Machine, hive: Hive, key: &str, name: &str) -> Option<String> {
    let n: Vec<u16> = name.encode_utf16().collect();
    let (kind, data) = m.reg_value(hive, key, &n).ok()??;
    reg_text(kind, &data).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn dword_value(m: &dyn Machine, hive: Hive, key: &str, name: &str) -> Option<u32> {
    let n: Vec<u16> = name.encode_utf16().collect();
    let (kind, data) = m.reg_value(hive, key, &n).ok()??;
    (kind == 4 && data.len() >= 4).then(|| u32::from_le_bytes([data[0], data[1], data[2], data[3]]))
}

/// `yyyymmdd` (some installers write `yyyy-mm-dd` or `mm/dd/yyyy`; only the first is trusted).
pub fn parse_install_date(s: &str) -> Option<(i32, u32, u32)> {
    let s = s.trim();
    if s.len() != 8 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (y, m, d) = (s[..4].parse::<i32>().ok()?, s[4..6].parse::<u32>().ok()?, s[6..].parse::<u32>().ok()?);
    ((1990..=2100).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d)).then_some((y, m, d))
}

/// `DisplayIcon`'s program: `"C:\x\a.exe",0` → `C:\x\a.exe`, only when it is an .exe.
pub fn icon_exe(s: &str) -> Option<PathBuf> {
    let t = s.trim();
    let t = match t.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?,
        None => t.rsplit_once(',').filter(|(_, n)| n.trim().trim_start_matches('-').bytes().all(|b| b.is_ascii_digit())).map(|(p, _)| p).unwrap_or(t),
    };
    let t = t.trim();
    (t.len() > 4 && t.to_ascii_lowercase().ends_with(".exe")).then(|| PathBuf::from(t))
}

/// Every Uninstall entry with a name, and the keys and entries that could not be read (place, why).
pub fn installed(m: &dyn Machine) -> (Vec<Installed>, Vec<(String, String)>) {
    let mut out = Vec::new();
    let mut failed = Vec::new();
    for (hive, base) in UNINSTALL {
        let subs = match m.reg_subkeys(hive, base) {
            Ok(Some(s)) => s,
            Ok(None) => continue,
            Err(e) => {
                failed.push((format!(r"{}\{base}", hive.name()), e));
                continue;
            }
        };
        for k in subs {
            let path = format!(r"{base}\{k}");
            // An entry that cannot be read may be a program hidden from this account: said. One
            // with no name (a component) is none.
            if let Err(e) = m.reg_value(hive, &path, &"DisplayName".encode_utf16().collect::<Vec<u16>>()) {
                failed.push((format!(r"{}\{path}", hive.name()), e));
                continue;
            }
            let Some(name) = text_value(m, hive, &path, "DisplayName") else { continue };
            let installed = text_value(m, hive, &path, "InstallDate").and_then(|d| parse_install_date(&d)).and_then(|(y, mo, d)| m.local_to_unix(y, mo, d, 0, 0, 0));
            let changed = m.reg_last_write(hive, &path).ok().flatten().and_then(dates::unix_from_filetime);
            out.push(Installed {
                hive: Some(hive),
                base: base.to_string(),
                key: k.clone(),
                name,
                publisher: text_value(m, hive, &path, "Publisher"),
                version: text_value(m, hive, &path, "DisplayVersion"),
                installed,
                changed,
                uninstall: text_value(m, hive, &path, "UninstallString"),
                msi: dword_value(m, hive, &path, "WindowsInstaller") == Some(1),
                icon: text_value(m, hive, &path, "DisplayIcon").map(|s| cmdline::expand(&s, &|v| m.env(v))).and_then(|s| icon_exe(&s)),
                hidden: dword_value(m, hive, &path, "SystemComponent") == Some(1) || text_value(m, hive, &path, "ParentKeyName").is_some(),
            });
        }
    }
    (out, failed)
}

/// A key name that is an MSI product code: `{8-4-4-4-12}` hex.
pub fn product_code(key: &str) -> Option<&str> {
    let b = key.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' || ![9, 14, 19, 24].iter().all(|&i| b[i] == b'-') {
        return None;
    }
    b[1..37].iter().enumerate().all(|(i, c)| [8, 13, 18, 23].contains(&i) || c.is_ascii_hexdigit()).then_some(key)
}

/// How a program is uninstalled: the program, its arguments, and the command as shown.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Uninstaller {
    pub program: PathBuf,
    pub args: String,
    pub shown: String,
}

/// The program's own uninstaller: Windows Installer (`msiexec.exe /x {ProductCode}` from the key
/// name), else `UninstallString` parsed as Windows starts it. Err: why there is none (no
/// command, its file missing).
pub fn uninstaller(m: &dyn Machine, p: &Installed) -> Result<Uninstaller, String> {
    let sys = m.sys_dirs();
    if p.msi
        && let Some(code) = product_code(&p.key) {
            let prog = sys.first().cloned().unwrap_or_else(|| PathBuf::from(r"C:\Windows\System32")).join("msiexec.exe");
            let args = format!("/x {code}");
            return Ok(Uninstaller { shown: shown(&prog, &args), program: prog, args });
        }
    let raw = p.uninstall.as_deref().ok_or("its entry names no uninstaller")?;
    let expanded = cmdline::expand(raw, &|v| m.env(v));
    let c = cmdline::resolve(&expanded, &sys, &|x| m.exists(x));
    let mut prog = c.program.ok_or("its uninstall command names no program")?;
    // A bare or relative name that is not in Windows' own folders would be taken from the
    // current folder (this app's, on a stick anyone's): never started, only a full path.
    // A bare `powershell` is Windows PowerShell in its own System32 folder (an
    // administrator-only folder); winget's alias lives in the user's own folder: refused, said.
    if !prog.is_absolute() {
        let bare = prog.to_string_lossy().to_ascii_lowercase();
        let bare = bare.strip_suffix(".exe").unwrap_or(&bare);
        let ps = sys.first().map(|s| s.join(r"WindowsPowerShell\v1.0\powershell.exe")).filter(|x| m.exists(x));
        match (bare, ps) {
            ("powershell", Some(ps)) => prog = ps,
            ("winget", _) => return Err("its uninstall command runs winget, which is not in a Windows folder of its own (Settings › Apps can uninstall it)".into()),
            _ => return Err(format!("its uninstall command names no program file with its full path ({})", crate::text::clean(&prog.to_string_lossy()))),
        }
    }
    match m.file(&prog).state {
        crate::autostart::FileState::Present => {}
        crate::autostart::FileState::Missing => return Err(format!("its uninstaller is missing ({})", crate::text::path(&prog))),
        crate::autostart::FileState::Unknown(w) => return Err(format!("its uninstaller could not be checked ({w})")),
        crate::autostart::FileState::NoTarget => return Err("its uninstall command names no program".into()),
    }
    // Shown as it runs (the program found, quoted, and its arguments), not as the
    // entry wrote it: an unquoted path with spaces may start another file.
    Ok(Uninstaller { shown: shown(&prog, &c.args), program: prog, args: c.args })
}

/// A program and its arguments as the process gets them.
fn shown(prog: &Path, args: &str) -> String {
    crate::text::clean(format!("\"{}\" {args}", prog.display()).trim_end())
}

// ---------- every scheduled task ----------

/// A scheduled task, any trigger.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct TaskInfo {
    pub path: String,
    pub enabled: bool,
    /// RegistrationInfo/Date as Unix seconds.
    pub registered: Option<i64>,
    /// The task file's creation time.
    pub file_created: Option<i64>,
    /// The first Exec action as written.
    pub command: String,
    pub target: Option<PathBuf>,
    pub script: bool,
    pub hidden: bool,
    /// A Windows program handed someone else's file ("runs x.js through wscript.exe"), or a
    /// command whose run is not established (`unknown`), or a task with any action besides its
    /// one Exec (`other_actions`): never Windows' own.
    pub through: Option<String>,
    /// What its command runs could not be established (`cmdline::Command::unknown`: nested
    /// deeper than `cmdline::MAX_NESTING`, more name ends than `cmdline::MAX_TRIES`), and why:
    /// said in its Note, and in `through` too (too many ends can
    /// leave a missing `rundll32` whose argument is a Microsoft DLL, which the signer would call
    /// Microsoft's).
    pub unknown: Option<&'static str>,
    pub author: Option<String>,
    /// It has a logon or boot trigger (the scanner lists it too).
    pub logon: bool,
    /// Its definition could not be read.
    pub unreadable: Option<String>,
}

impl TaskInfo {
    pub fn finding_key(&self) -> String {
        format!("task|{}", self.path.to_lowercase())
    }

    /// When it was added: the newer of its registration and its task file's creation (the
    /// scanner's rule: never old when any evidence says new; a definition can claim any date).
    pub fn date(&self) -> Option<(i64, &'static str)> {
        match (self.registered, self.file_created) {
            (Some(r), Some(c)) if c > r => Some((c, "task file created")),
            (Some(r), _) => Some((r, "registered")),
            (None, c) => c.map(|c| (c, "task file created")),
        }
    }

    pub fn name(&self) -> String {
        crate::text::clean(crate::autostart::tasks::name_of(&self.path))
    }
}

/// When a task's file was made (FILETIME): None when this account may not look at it.
pub fn task_file_created(pc: &dyn Pc, task: &str) -> Option<u64> {
    pc.file(&PathBuf::from(format!(r"{}\System32\Tasks{task}", pc.env("SystemRoot")?))).created
}

/// Every task in `raw` with its date, command and target.
pub fn tasks_all(pc: &dyn Pc, raw: &[TaskRaw]) -> Vec<TaskInfo> {
    raw.iter()
        .map(|t| {
            let mut i = TaskInfo { path: t.path.clone(), enabled: t.enabled, ..TaskInfo::default() };
            i.file_created = t.file_created.or_else(|| task_file_created(pc, &t.path)).and_then(dates::unix_from_filetime);
            match taskxml::parse(&t.xml) {
                Err(e) => i.unreadable = Some(e),
                Ok(def) => {
                    i.logon = def.starts_with_pc();
                    i.author = def.author.as_deref().map(crate::text::clean);
                    if let Some((p, off)) = def.date.as_deref().and_then(dates::parse_xml_date) {
                        i.registered = match off {
                            Some(o) => Some(dates::unix_at(p, o)),
                            None => pc.local_to_unix(p.0, p.1, p.2, p.3, p.4, p.5),
                        };
                    }
                    if let Some(taskxml::Action::Exec { command, args }) = def.actions.iter().find(|a| matches!(a, taskxml::Action::Exec { .. })) {
                        let raw = if args.is_empty() { command.clone() } else { format!("{command} {args}") };
                        let x = cmdline::expand(&raw, &|n| pc.env(n));
                        let c = cmdline::resolve(&x, &pc.sys_dirs(), &|p| pc.exists(p));
                        i.command = raw;
                        i.through = crate::autostart::run::through_of(pc, &c);
                        // What it runs not established: never Windows' own, folded in
                        // as `def::bind` folds an entry's gap, so `through` is the one guard.
                        if let Some(why) = c.unknown {
                            i.through.get_or_insert_with(|| why.to_string());
                        }
                        i.target = c.target;
                        i.script = c.script;
                        i.hidden = c.hidden;
                        i.unknown = c.unknown;
                    }
                    // Every action is judged: only the one Exec above is established,
                    // so a task with any other action (a second Exec, a COM handler, a kind not
                    // read) is never Windows' own, through the same one guard.
                    if let Some(why) = other_actions(&def.actions) {
                        i.through.get_or_insert_with(|| why.to_string());
                        i.unknown.get_or_insert(why);
                    }
                }
            }
            i
        })
        .collect()
}

/// Why a task's actions are not all established: only a task whose one action is an
/// Exec is judged by its program. None: exactly one Exec.
pub fn other_actions(actions: &[taskxml::Action]) -> Option<&'static str> {
    match actions {
        [taskxml::Action::Exec { .. }] => None,
        a if a.iter().any(|x| matches!(x, taskxml::Action::ComHandler { .. })) => Some("it starts a COM handler"),
        [_, _, ..] => Some("it has more than one action"),
        _ => Some("it has no action of a kind VibeScamCheck reads"),
    }
}

// ---------- programs and scripts saved ----------

/// The kinds of files that run when opened.
pub const RUNNABLE: [&str; 12] = ["exe", "msi", "msix", "bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "hta", "scr"];
/// The most entries read from one folder (top level and one level down together).
pub const MAX_ENTRIES: usize = 20_000;
/// Scripts and installers older than this are not kept (the longest look-back period).
pub const KEEP_DAYS: i64 = 90;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Folder {
    Downloads,
    Desktop,
    Temp,
}

impl Folder {
    pub const ALL: [Folder; 3] = [Folder::Downloads, Folder::Desktop, Folder::Temp];

    pub fn words(self) -> &'static str {
        match self {
            Folder::Downloads => "Downloads",
            Folder::Desktop => "Desktop",
            Folder::Temp => "Temp",
        }
    }
}

/// A runnable file in one of the folders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    pub folder: Folder,
    pub path: PathBuf,
    /// The file's name (cleaned, for showing).
    pub name: String,
    /// Lower-case extension.
    pub ext: String,
    pub created: Option<i64>,
    pub size: u64,
    pub motw: Result<Option<Mark>, String>,
}

impl Saved {
    pub fn finding_key(&self) -> String {
        format!("saved|{}", self.path.to_string_lossy().to_lowercase())
    }

    pub fn exe(&self) -> bool {
        self.ext == "exe"
    }
}

/// One folder's read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedFolder {
    pub folder: Folder,
    pub path: Option<PathBuf>,
    pub files: Vec<Saved>,
    /// Entries read (files and folders, both levels).
    pub read: usize,
    /// More entries were there than were read.
    pub partial: bool,
    /// Of `partial`: the step's wait for listings ran out while the folder still answered (a
    /// listing came back with fewer entries than asked for), not the cap.
    pub slow: bool,
    /// The folder itself could not be read.
    pub error: Option<String>,
    /// Subfolders that could not be read.
    pub sub_errors: usize,
}

/// Match the last extension before allocating a display name or path. All the
/// extensions are ASCII, so a lossy UTF-16 replacement cannot change a match.
fn runnable_ext(name: &[u16]) -> Option<&'static str> {
    let dot = name.iter().rposition(|&c| c == u16::from(b'.'))?;
    let suffix = &name[dot + 1..];
    RUNNABLE.iter().copied().find(|ext| {
        suffix.len() == ext.len()
            && suffix.iter().zip(ext.bytes()).all(|(&unit, byte)| u8::try_from(unit).is_ok_and(|c| c.eq_ignore_ascii_case(&byte)))
    })
}

/// The runnable files in Downloads, the Desktop and Temp: every .exe (a portable copy of a
/// remote tool counts at any age) and the other kinds created in the last `KEEP_DAYS` before
/// `now` (Unix seconds).
pub fn saved(m: &dyn Machine, now: i64) -> Vec<SavedFolder> {
    let f = m.folders();
    let since = now - KEEP_DAYS * 86_400;
    let mut out = Vec::new();
    for folder in Folder::ALL {
        let root = match folder {
            Folder::Downloads => f.downloads.clone(),
            Folder::Desktop => f.desktop.clone(),
            Folder::Temp => f.temp.clone(),
        };
        // Each folder one step (`sys::step`, the scanner's rule): its listings, file facts and
        // marks of the web wait at most 25 s in all per kind, however many files are held up.
        out.push(crate::autostart::sys::step(|| read_folder(m, folder, root, since)));
    }
    out
}

fn read_folder(m: &dyn Machine, folder: Folder, root: Option<PathBuf>, since: i64) -> SavedFolder {
    let mut sf = SavedFolder { folder, path: root.clone(), files: Vec::new(), read: 0, partial: false, slow: false, error: None, sub_errors: 0 };
    let Some(root) = root else {
        sf.error = Some("Windows names no such folder for this user".into());
        return sf;
    };
    let mut queue: Vec<(PathBuf, usize)> = vec![(root, 0)];
    while let Some((dir, depth)) = queue.pop() {
        let left = MAX_ENTRIES.saturating_sub(sf.read);
        if left == 0 {
            sf.partial = true;
            break;
        }
        let listing = match m.list_max(&dir, left) {
            Ok(Some(l)) => l,
            Ok(None) if depth == 0 => {
                sf.error = Some("not there".into());
                return sf;
            }
            Ok(None) => continue,
            Err(e) if depth == 0 => {
                sf.error = Some(e);
                return sf;
            }
            Err(_) => {
                sf.sub_errors += 1;
                continue;
            }
        };
        let (items, more) = listing;
        sf.read += items.len();
        sf.partial |= more;
        // More there, yet fewer than asked for: the time ran out, not the cap.
        sf.slow |= more && items.len() < left;
        use std::os::windows::ffi::OsStringExt;
        for it in items {
            let full_path = || dir.join(std::ffi::OsString::from_wide(&it.name));
            if it.dir {
                if depth == 0 && !it.link {
                    queue.push((full_path(), 1));
                }
                continue;
            }
            let Some(ext) = runnable_ext(&it.name) else { continue };
            let created = it.created.and_then(dates::unix_from_filetime);
            if ext != "exe" && created.is_none_or(|c| c < since) {
                continue;
            }
            let path = full_path();
            let motw = m.motw(&path);
            let name = crate::text::clean(&String::from_utf16_lossy(&it.name));
            sf.files.push(Saved { folder, name, path, ext: ext.to_string(), created, size: it.size, motw });
        }
    }
    sf
}

/// A file's text through `Machine`, for the hosts file and config files: None when it is not
/// there, Err why it could not be read.
pub fn read_text(m: &dyn Machine, p: &Path, max: u64) -> Result<Option<String>, String> {
    match m.read_file(p, max) {
        Ok(Some(b)) => Ok(Some(crate::machine::decode_text(&b))),
        Ok(None) => Ok(None),
        Err(ReadErr::TooLarge(n)) => Err(format!("too large ({} KB): not read", n / 1024)),
        Err(ReadErr::Other(e)) => Err(e),
    }
}
