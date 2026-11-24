//! The browsers, every profile of the signed-in user: Chrome, Edge and Brave (Chromium: `Local
//! State`, `Preferences`, `Secure Preferences`) and Firefox (`profiles.ini`, `extensions.json`,
//! `permissions.sqlite`, `prefs.js`, `user.js`). Extensions with their dates and flags, the sites
//! allowed to show notifications, the policies that force extensions, whether a browser runs,
//! and the notification cleaner with its inverse edit. The browsers' own files are read from the
//! folders `Machine::folders` names, with plain file I/O and a 50 MB cap per file.

pub mod chromium;
pub mod cleaner;
pub mod firefox;
pub mod policies;
pub mod running;

use std::path::{Path, PathBuf};

/// Files over this are not read ("too large: not read").
pub const MAX_FILE: u64 = 50 * 1024 * 1024;

/// The most profiles read per browser (IN-VibeScamCheck-4): past them, the browser is read in
/// part (`BrowserRead::cut`), never whole.
pub const MAX_PROFILES: usize = 64;

/// The most extensions listed per profile, and the most notification sites read per profile
/// (IN-VibeScamCheck-4): a planted Preferences, extensions.json or permissions.sqlite with more
/// is read in part (`ProfileRead::cut`), never whole. Each extension may cost two file reads, so
/// the first cap also bounds those.
pub const MAX_EXTENSIONS: usize = 512;
pub const MAX_SITES: usize = 4096;

/// What a cap cut, in words ("more than 512 extensions: the first 512 are listed").
pub fn cut_words(max: usize, what: &str) -> String {
    format!("more than {max} {what}: the first {max} are listed")
}

/// An extension's own file (`manifest.json`, `messages.json`) over this is not read
/// (RSC9-2): real ones are a few KB.
pub const EXT_FILE: u64 = 1024 * 1024;
/// The most bytes of extension files read and parsed in one scan, every browser and profile
/// together (RSC9-2): the count caps bound the entries, this bounds the work per entry.
pub const EXT_BUDGET: u64 = 32 * 1024 * 1024;

/// What a profile whose extension files the budget refused reads as (read in part).
pub fn budget_words() -> String {
    format!("more than {} MB of extension files in this scan: some extension names were not read", EXT_BUDGET / (1024 * 1024))
}

/// The longest name or message kept of an extension's files, and the longest message key looked
/// up (RSC10-2): real ones are a few dozen characters.
pub const EXT_TEXT: usize = 256;

/// What a scan keeps of an extension's `manifest.json` (RSC10-2): its name, sorted out once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExtName {
    /// Its own name, cleaned (`clean_max` 200; empty: it has none).
    Plain(String),
    /// A translation, `__MSG_key__`: `raw` as written (cleaned, for the note), `key` lower-case
    /// (None when longer than `EXT_TEXT`: never found), its default locale (if written).
    Msg { raw: String, key: Option<String>, locale: Option<String> },
}

impl ExtName {
    /// A manifest's name; None when it has no name as text.
    pub fn of(manifest: &serde_json::Value) -> Option<ExtName> {
        let raw = manifest.get("name")?.as_str()?.trim();
        Some(match raw.strip_prefix("__MSG_").and_then(|k| k.strip_suffix("__")) {
            Some(k) => ExtName::Msg {
                raw: crate::text::clean_max(raw, 200),
                key: (k.len() <= EXT_TEXT).then(|| k.to_ascii_lowercase()),
                locale: manifest.get("default_locale").and_then(serde_json::Value::as_str).filter(|l| l.len() <= EXT_TEXT).map(str::to_string),
            },
            None => ExtName::Plain(crate::text::clean_max(raw, 200)),
        })
    }
}

/// What a scan keeps of a `messages.json` (RSC10-2): each key (lower-case, as Chromium compares
/// them) to its message, cleaned; the first of keys that differ in case only.
pub type ExtMessages = std::collections::HashMap<String, Option<String>>;

fn messages_of(v: &serde_json::Value) -> ExtMessages {
    let mut out = ExtMessages::new();
    if let serde_json::Value::Object(m) = v {
        for (k, entry) in m.iter().filter(|(k, _)| k.len() <= EXT_TEXT) {
            out.entry(k.to_ascii_lowercase()).or_insert_with(|| entry.get("message").and_then(serde_json::Value::as_str).map(|s| crate::text::clean_max(s, 200)));
        }
    }
    out
}

/// One extension file as a scan has it: read (what it keeps of it, shared: None when it is not
/// there or not read), or refused by the budget (RSC10-3: every lookup it answers counts).
enum Got<T> {
    Read(Option<std::rc::Rc<T>>),
    Refused,
}

/// The extension files of one scan (RSC9-2, RSC10-2): each read and parsed at most once (by its
/// path, case-blind), none over `EXT_FILE`, all of them together at most `EXT_BUDGET`. Only what
/// is looked up is kept (`ExtName`, `ExtMessages`), shared, so a later lookup of the same file
/// costs the same whatever its size. A read the budget refuses is counted (`refused`) at every
/// lookup it answers, so each profile it was for reads in part, never whole.
pub struct ExtFiles {
    left: std::cell::Cell<u64>,
    refused: std::cell::Cell<usize>,
    names: std::cell::RefCell<std::collections::HashMap<String, Got<Option<ExtName>>>>,
    messages: std::cell::RefCell<std::collections::HashMap<String, Got<ExtMessages>>>,
}

impl ExtFiles {
    pub fn new(budget: u64) -> ExtFiles {
        ExtFiles { left: std::cell::Cell::new(budget), refused: std::cell::Cell::new(0), names: Default::default(), messages: Default::default() }
    }

    /// One scan's: `EXT_BUDGET` (tests: `TEST_BUDGET` when set).
    pub fn scan() -> ExtFiles {
        ExtFiles::new(EXT_BUDGET)
    }

    /// How many bytes are left.
    pub fn left(&self) -> u64 {
        self.left.get()
    }

    /// How many lookups the budget refused.
    pub fn refused(&self) -> usize {
        self.refused.get()
    }

    /// The name in an extension's `manifest.json`: None when the file is not there, cannot be
    /// read or parsed, is over `EXT_FILE`, or the budget is spent (then counted in `refused`);
    /// Some(None) when it has no name as text.
    pub fn name(&self, p: &Path) -> Option<std::rc::Rc<Option<ExtName>>> {
        self.load(&self.names, p, ExtName::of)
    }

    /// An extension's `messages.json`, as `name` reads it.
    pub fn messages(&self, p: &Path) -> Option<std::rc::Rc<ExtMessages>> {
        self.load(&self.messages, p, messages_of)
    }

    fn load<T>(&self, cache: &std::cell::RefCell<std::collections::HashMap<String, Got<T>>>, p: &Path, keep: impl FnOnce(&serde_json::Value) -> T) -> Option<std::rc::Rc<T>> {
        let key = p.to_string_lossy().to_lowercase();
        match cache.borrow().get(&key) {
            Some(Got::Read(v)) => return v.clone(),
            Some(Got::Refused) => {
                self.refused.set(self.refused.get() + 1);
                return None;
            }
            None => {}
        }
        let cap = EXT_FILE.min(self.left.get());
        let got = if cap == 0 {
            Got::Refused
        } else {
            // The command line's gate first, on this thread (the window has none): the path it
            // hands back is the one opened.
            let read = match gate(p) {
                Ok(q) => guard(p, Err(SHARE_SLOW.to_string()), move || read_upto(&q, cap)),
                Err(e) => Err(e),
            };
            match read {
                Ok(Some(b)) => {
                    self.left.set(self.left.get() - b.len() as u64);
                    Got::Read(serde_json::from_slice(&b).ok().map(|v| std::rc::Rc::new(keep(&v))))
                }
                Ok(None) => Got::Read(None),
                // Charged in full (it may have been read up to the cap). Over what is left, not
                // over `EXT_FILE` alone: the budget refused it.
                Err(e) if e == TOO_LARGE => {
                    self.left.set(self.left.get() - cap);
                    if cap < EXT_FILE { Got::Refused } else { Got::Read(None) }
                }
                Err(_) => Got::Read(None),
            }
        };
        let v = match &got {
            Got::Read(v) => v.clone(),
            Got::Refused => {
                self.refused.set(self.refused.get() + 1);
                None
            }
        };
        cache.borrow_mut().insert(key, got);
        v
    }
}

/// What a browser file on a share that did not answer in time reads as.
pub const SHARE_SLOW: &str = "on a share that did not answer within 3 s";

/// SCAMCHECK-10: the browsers' own files are read with plain file I/O, so they get the bound
/// every `Machine` read has (`machine::sys::bounded`): at most 3 s wherever the file is, local
/// or on a share, then `timeout` (a profile on a dead share, or held by another program, must
/// not hold the browsers' worker for minutes).
pub(crate) fn guard<T: Send + 'static>(p: &Path, timeout: T, f: impl FnOnce() -> T + Send + 'static) -> T {
    crate::machine::sys::bounded("browser", p, |_| timeout, f)
}

/// A full path on a drive of this PC (IN-VibeScamCheck-10, RSC9-6): `X:\` then plain names
/// only (no `.` or `..`), on a drive that is not a network drive. Never a share (UNC), a device
/// or `\\?\` path, a rooted path without a drive, or a drive-relative one.
pub fn local_path(p: &Path) -> bool {
    far(p).is_none()
}

/// Why a path is not a full path on a drive of this PC (RSC10-6), said only as far as it is
/// known.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Far {
    /// A share (`\\server\share`, `\\?\UNC\`) or a mapped network drive.
    Share,
    /// A form that names no folder of this PC for certain: a device or `\\?\` path, a rooted
    /// path with no drive, a drive-relative one, `.` or `..` left in it.
    Odd,
}

impl Far {
    /// What a profile's folder is, in words.
    pub fn words(self) -> &'static str {
        match self {
            Far::Share => "its folder is on a network share or a network drive",
            Far::Odd => "its folder is named by a path of an unusual form (a device path, or one without a full drive and folder)",
        }
    }
}

/// None for a full path on a drive of this PC (`local_path`); else which way it is not.
pub fn far(p: &Path) -> Option<Far> {
    use std::path::{Component, Prefix};
    let mut parts = p.components();
    let Some(Component::Prefix(x)) = parts.next() else { return Some(Far::Odd) };
    match x.kind() {
        Prefix::UNC(..) | Prefix::VerbatimUNC(..) => Some(Far::Share),
        Prefix::Disk(letter) if network_drive(letter) => Some(Far::Share),
        Prefix::Disk(_) if parts.next() == Some(Component::RootDir) && plain_relative(parts.as_path()) => None,
        _ => Some(Far::Odd),
    }
}

/// `p` with `.` and `..` taken out as Windows does (by the letters, as `GetFullPathName`); None
/// when a `..` would climb above its root.
pub fn lexical(p: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut out = PathBuf::new();
    let mut names = 0usize;
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                names = names.checked_sub(1)?;
                out.pop();
            }
            Component::Normal(n) => {
                names += 1;
                out.push(n);
            }
            other => out.push(other),
        }
    }
    Some(out)
}

/// Plain names only, at least one (no prefix, no root, no `.` or `..`).
pub fn plain_relative(p: &Path) -> bool {
    let mut any = false;
    for c in p.components() {
        if !matches!(c, std::path::Component::Normal(_)) {
            return false;
        }
        any = true;
    }
    any
}

/// Whether drive `letter` is a network drive (`DRIVE_REMOTE`).
fn network_drive(letter: u8) -> bool {
    let root: Vec<u16> = format!("{}:\\", letter as char).encode_utf16().chain([0]).collect();
    // SAFETY: a NUL-terminated root path.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) == 4 }
}

/// A folder is there (guarded: false when its share did not answer).
pub(crate) fn is_dir(p: &Path) -> bool {
    // The command line's folder gate first (a link: not followed, not there; then the path its
    // walk built is the one asked); the window has none.
    let Ok(q) = gate_dir(p) else { return false };
    guard(p, false, move || q.is_dir())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub enum Kind {
    Chrome,
    Edge,
    Brave,
    Firefox,
}

impl Kind {
    pub const ALL: [Kind; 4] = [Kind::Chrome, Kind::Edge, Kind::Brave, Kind::Firefox];
    pub const CHROMIUM: [Kind; 3] = [Kind::Chrome, Kind::Edge, Kind::Brave];

    pub fn name(self) -> &'static str {
        match self {
            Kind::Chrome => "Chrome",
            Kind::Edge => "Edge",
            Kind::Brave => "Brave",
            Kind::Firefox => "Firefox",
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Kind::Chrome => "chrome",
            Kind::Edge => "edge",
            Kind::Brave => "brave",
            Kind::Firefox => "firefox",
        }
    }

    /// The user data folder under %LOCALAPPDATA% (Chromium) or the profiles folder under
    /// %APPDATA% (Firefox).
    pub fn data_dir(self, local: &Path, roaming: &Path) -> PathBuf {
        match self {
            Kind::Chrome => local.join(r"Google\Chrome\User Data"),
            Kind::Edge => local.join(r"Microsoft\Edge\User Data"),
            Kind::Brave => local.join(r"BraveSoftware\Brave-Browser\User Data"),
            Kind::Firefox => roaming.join(r"Mozilla\Firefox"),
        }
    }

    /// The browser's program file name.
    pub fn exe(self) -> &'static str {
        match self {
            Kind::Chrome => "chrome.exe",
            Kind::Edge => "msedge.exe",
            Kind::Brave => "brave.exe",
            Kind::Firefox => "firefox.exe",
        }
    }

    /// The part of its install path every copy has (`...\Google\Chrome\Application\chrome.exe`).
    pub fn install_part(self) -> &'static str {
        match self {
            Kind::Chrome => r"\google\chrome\application\",
            Kind::Edge => r"\microsoft\edge\application\",
            Kind::Brave => r"\bravesoftware\brave-browser\application\",
            Kind::Firefox => r"\mozilla firefox\",
        }
    }

    /// The extensions page for one extension.
    pub fn extension_page(self, id: &str) -> String {
        match self {
            Kind::Chrome => format!("chrome://extensions/?id={id}"),
            Kind::Edge => format!("edge://extensions/?id={id}"),
            Kind::Brave => format!("brave://extensions/?id={id}"),
            Kind::Firefox => "about:addons".into(),
        }
    }

    /// The notification settings page.
    pub fn notification_page(self) -> &'static str {
        match self {
            Kind::Chrome => "chrome://settings/content/notifications",
            Kind::Edge => "edge://settings/content/notifications",
            Kind::Brave => "brave://settings/content/notifications",
            Kind::Firefox => "about:preferences#privacy",
        }
    }

    /// Its store, in words.
    pub fn store(self) -> &'static str {
        match self {
            Kind::Chrome | Kind::Brave => "the Chrome Web Store",
            Kind::Edge => "Microsoft Edge Add-ons",
            Kind::Firefox => "addons.mozilla.org",
        }
    }

    /// Who signs its program (Edge: Microsoft, `Signer::Microsoft`).
    pub fn publisher(self) -> &'static str {
        match self {
            Kind::Chrome => "Google LLC",
            Kind::Edge => "Microsoft Corporation",
            Kind::Brave => "Brave Software, Inc.",
            Kind::Firefox => "Mozilla Corporation",
        }
    }

    /// The policy key under `SOFTWARE\Policies\` (HKLM and HKCU).
    pub fn policy_key(self) -> &'static str {
        match self {
            Kind::Chrome => r"Google\Chrome",
            Kind::Edge => r"Microsoft\Edge",
            Kind::Brave => r"BraveSoftware\Brave",
            Kind::Firefox => r"Mozilla\Firefox",
        }
    }
}

/// The browser's program: its App Paths registration (the user's, then the machine's), else its
/// usual install folders; None when none of them is there. Only a program verified as the
/// browser (`verified`) is ever taken: HKCU's App Paths and %LOCALAPPDATA% are the user's to
/// write, so a file named there is started only when it is the browser (IN-VibeScamCheck-9).
pub fn exe_path(m: &dyn crate::machine::Machine, kind: Kind) -> Option<PathBuf> {
    use crate::autostart::Hive;
    let f = m.folders();
    let mut cands: Vec<PathBuf> = Vec::new();
    for hive in [Hive::User, Hive::Machine] {
        let base = if hive == Hive::User { r"Software\Microsoft\Windows\CurrentVersion\App Paths" } else { r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths" };
        if let Ok(Some((k, d))) = m.reg_value(hive, &format!(r"{base}\{}", kind.exe()), &[])
            && let Some(t) = crate::autostart::pc::reg_text(k, &d) {
                let p = PathBuf::from(t.trim().trim_matches('"'));
                if p.is_absolute() {
                    cands.push(p);
                }
            }
    }
    let tails: &[&str] = match kind {
        Kind::Chrome => &[r"Google\Chrome\Application\chrome.exe"],
        Kind::Edge => &[r"Microsoft\Edge\Application\msedge.exe"],
        Kind::Brave => &[r"BraveSoftware\Brave-Browser\Application\brave.exe"],
        Kind::Firefox => &[r"Mozilla Firefox\firefox.exe"],
    };
    cands.extend([f.program_files.clone(), f.program_files_x86.clone(), f.local_appdata.clone()].into_iter().flatten().flat_map(|b| tails.iter().map(move |t| b.join(t))));
    cands.into_iter().find(|p| m.exists(p) && verified(m, &f, kind, p))
}

/// Whether `p` is the browser's own program: its install path under Program Files (an
/// administrator-only folder: `...\Google\Chrome\Application\chrome.exe` there), or, anywhere
/// else, signed by its publisher (`Kind::publisher`; Edge by Microsoft).
pub fn verified(m: &dyn crate::machine::Machine, f: &crate::machine::Folders, kind: Kind, p: &Path) -> bool {
    use crate::autostart::Signer;
    let l = p.to_string_lossy().to_lowercase();
    let tail = format!("{}{}", kind.install_part(), kind.exe());
    let admin_only = [f.program_files.as_ref(), f.program_files_x86.as_ref()].into_iter().flatten().any(|b| {
        let b = b.to_string_lossy().to_lowercase();
        let b = b.trim_end_matches('\\');
        l.strip_prefix(b) == Some(tail.as_str())
    });
    if admin_only {
        return true;
    }
    let q = p.to_path_buf();
    match crate::autostart::sys::sign_step(|| m.sign(&q).0.signer) {
        Signer::Microsoft => kind == Kind::Edge,
        Signer::SignedBy(n) => n == kind.publisher(),
        _ => false,
    }
}

/// One extension of a profile.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Extension {
    pub id: String,
    /// Its name (resolved, cleaned); the id when no name could be read.
    pub name: String,
    pub name_note: Option<String>,
    /// Unix seconds.
    pub installed: Option<i64>,
    pub enabled: bool,
    /// From the browser's own store.
    pub from_store: bool,
    /// How it was installed, in words ("from the store", "unpacked (developer mode)").
    pub how: String,
    /// Installed by a policy.
    pub forced: bool,
    /// The browser switched it off as harmful (its words).
    pub flagged: Option<String>,
    /// Where it came from (Firefox's sourceURI; a Chromium update URL), cleaned.
    pub source: Option<String>,
}

/// A site in the notification permissions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Site {
    // offpc-ok: a URL as test data
    /// As the browser keys it ("https://news.example:443,*"; Firefox's origin).
    pub key: String,
    // offpc-ok: a URL as test data
    /// As shown ("https://news.example"), cleaned; text, never a link.
    pub shown: String,
    /// 1 allow, 2 block (Chromium and Firefox agree), anything else as read.
    pub setting: i64,
    /// Unix seconds.
    pub modified: Option<i64>,
}

/// What a profile holds.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct ProfileRead {
    pub extensions: Vec<Extension>,
    pub sites: Vec<Site>,
    /// The default for sites that ask: Some(2) block, Some(1) allow, None ask.
    pub default_notifications: Option<i64>,
    /// Something read with a caveat ("Secure Preferences is missing").
    pub notes: Vec<String>,
    /// The notification part could not be read (Firefox's database), while the rest could.
    pub sites_error: Option<String>,
    /// What a cap left out (`cut_words`): the profile is read in part.
    pub cut: Vec<String>,
}

impl ProfileRead {
    pub fn allowed(&self) -> impl Iterator<Item = &Site> {
        self.sites.iter().filter(|s| s.setting == 1)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    pub browser: Kind,
    /// Its folder's name ("Default", "Profile 1"; Firefox: the folder of its path).
    pub folder: String,
    pub dir: PathBuf,
    /// The name the browser shows, cleaned.
    pub display: String,
    pub email: Option<String>,
    pub read: Result<ProfileRead, String>,
    /// Its folder is not on a drive of this PC (`far`, RSC9-6: Firefox's `Path=`), and which way
    /// (RSC10-6): not read, never cleaned, a finding to check by hand.
    pub far: Option<Far>,
}

impl Profile {
    /// "Chrome · Ola"
    pub fn label(&self) -> String {
        format!("{} · {}", self.browser.name(), self.display)
    }

    pub fn key(&self) -> String {
        format!("{}|{}", self.browser.tag(), self.folder.to_lowercase())
    }

    /// The folder's name as it is on disk, for `--profile-directory=` (`folder` is cleaned for
    /// showing: a name with an invisible character would make Chromium open a new profile).
    pub fn launch_name(&self) -> String {
        self.dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| self.folder.clone())
    }
}

/// One browser's read: absent (no data folder), its profiles, or why it could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BrowserRead {
    pub kind: Kind,
    pub dir: PathBuf,
    pub profiles: Result<Vec<Profile>, String>,
    /// More profiles than `MAX_PROFILES` (`cut_words`): the browser is read in part.
    pub cut: Option<String>,
}

/// Every browser that has a data folder for this user.
pub fn read_all(local: Option<&Path>, roaming: Option<&Path>, now: i64, scratch: &Path) -> Vec<BrowserRead> {
    let mut out = Vec::new();
    // One budget for every Chromium profile's extension files (RSC9-2).
    let files = ExtFiles::scan();
    for k in Kind::ALL {
        let base = match k {
            Kind::Firefox => roaming,
            _ => local,
        };
        let Some(base) = base else { continue };
        let dir = k.data_dir(local.unwrap_or(base), roaming.unwrap_or(base));
        // The command line's folder gate before the data folder is entered (the window has none):
        // the path its walk built is the one looked at.
        let d = match gate_dir(&dir) {
            Ok(d) => d,
            Err(e) => {
                out.push(BrowserRead { kind: k, dir: dir.clone(), profiles: Err(e), cut: None });
                continue;
            }
        };
        match guard(&dir, Err(std::io::Error::other(SHARE_SLOW)), move || std::fs::metadata(&d).map(|_| ())) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => out.push(BrowserRead { kind: k, dir: dir.clone(), profiles: Err(crate::text::clean(&e.to_string())), cut: None }),
            Ok(_) => {
                let read = match k {
                    Kind::Firefox => firefox::profiles(&dir, scratch),
                    _ => chromium::profiles(k, &dir, &files),
                };
                let (profiles, cut) = match read {
                    Ok((p, cut)) => (Ok(p), cut),
                    Err(e) => (Err(e), None),
                };
                out.push(BrowserRead { kind: k, dir, profiles, cut });
            }
        }
    }
    let _ = now;
    out
}

/// A whole file, at most `MAX_FILE`: None when it is not there; Err in words ("too large: not
/// read", "empty").
pub fn read_capped(p: &Path) -> Result<Option<Vec<u8>>, String> {
    // The command line's gate first, on this thread (the window has none): the path it hands
    // back is the one opened.
    let q = gate(p)?;
    guard(p, Err(SHARE_SLOW.into()), move || read_upto(&q, MAX_FILE))
}

/// What a file over its cap reads as.
pub const TOO_LARGE: &str = "too large: not read";

/// A look before a browser's file or folder is opened by its name: Ok with the path to open in its
/// place (the command line's: the path its walk built from the names it found, so Windows rewrites
/// nothing between the look and the open), Err why not, in words.
pub type Gate = std::sync::Arc<dyn Fn(&Path) -> Result<PathBuf, String> + Send + Sync>;

/// The command line's two looks (`gated`): before a file is read, and before a folder is listed or
/// entered. The window sets none and reads as it always has.
#[derive(Clone)]
pub struct Gates {
    pub read: Gate,
    pub dir: Gate,
}

thread_local! {
    /// The looks this thread's reads go through (`gated`); None in the window.
    static GATES: std::cell::RefCell<Option<Gates>> = const { std::cell::RefCell::new(None) };
}

/// `f` with every browser file and folder it opens by name judged by `gates` first, on this
/// thread (the command line runs each part of its scan so; every look is made on the calling
/// thread, before a read is handed to a bounded worker). The thread's earlier gates come back
/// after.
pub fn gated<T>(gates: Option<Gates>, f: impl FnOnce() -> T) -> T {
    struct Back(Option<Gates>);
    impl Drop for Back {
        fn drop(&mut self) {
            let g = self.0.take();
            GATES.with(|s| *s.borrow_mut() = g);
        }
    }
    let _back = Back(GATES.with(|s| std::mem::replace(&mut *s.borrow_mut(), gates)));
    f()
}

/// What the read gate says of a file about to be opened by its name: the path to open (`p` itself
/// when no gate is set: the window), or why not.
pub fn gate(p: &Path) -> Result<PathBuf, String> {
    match GATES.with(|s| s.borrow().as_ref().map(|g| g.read.clone())) {
        Some(g) => g(p),
        None => ungated(p),
    }
}

/// What the folder gate says of a folder about to be listed or entered, as `gate` says it.
pub fn gate_dir(p: &Path) -> Result<PathBuf, String> {
    match GATES.with(|s| s.borrow().as_ref().map(|g| g.dir.clone())) {
        Some(g) => g(p),
        None => ungated(p),
    }
}

/// A read on a thread with no gate set: the window's (as it always read), but in the command line
/// (`machine::readonly::companion`) a refusal, never a silent ungated read (SCAM3-N-7), and a bug
/// a debug build stops at.
fn ungated(p: &Path) -> Result<PathBuf, String> {
    let companion = crate::machine::readonly::companion();
    debug_assert!(!companion, "a browser read on a thread with no gate set in the command line");
    if companion {
        return Err("not read: no gate was set for this read".into());
    }
    Ok(p.to_path_buf())
}

/// A whole file, at most `max` bytes (not guarded; the caller judged `p` with `gate`).
fn read_upto(p: &Path, max: u64) -> Result<Option<Vec<u8>>, String> {
    use std::io::Read;
    use std::os::windows::fs::OpenOptionsExt;
    let f = match std::fs::OpenOptions::new().read(true).share_mode(7).open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(crate::text::clean(&e.to_string())),
    };
    let len = f.metadata().map(|m| m.len()).unwrap_or(0);
    if len > max {
        return Err(TOO_LARGE.into());
    }
    let mut b = Vec::with_capacity(len as usize);
    f.take(max + 1).read_to_end(&mut b).map_err(|e| crate::text::clean(&e.to_string()))?;
    if b.len() as u64 > max {
        return Err(TOO_LARGE.into());
    }
    Ok(Some(b))
}

/// Chromium's time: microseconds since 1601 (a string or a number) as Unix seconds.
pub fn chrome_time(v: &serde_json::Value) -> Option<i64> {
    let n: u64 = match v {
        serde_json::Value::String(s) => s.trim().parse().ok()?,
        serde_json::Value::Number(n) => n.as_u64()?,
        _ => return None,
    };
    let secs = (n / 1_000_000) as i64 - 11_644_473_600;
    (secs > 0).then_some(secs)
}

/// Unix seconds as Chromium's time string.
pub fn chrome_time_string(unix: i64) -> String {
    (((unix + 11_644_473_600).max(0) as u64) * 1_000_000).to_string()
}

pub mod testdata;
