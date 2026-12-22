//! The admin steps, in a short-lived helper (VibeLink's pattern, VibeBoot's code). The app never
//! runs elevated (started elevated anyway, every admin step still goes through here: there is no
//! second code path). Each step is one named job:
//!
//! | job               | items (at most 64)                                          | limit |
//! |-------------------|-------------------------------------------------------------|-------|
//! | `scan-tasks`      | none: every task's path, state, last run, result and XML;   | 60 s  |
//! |                   | whether each of Windows' own hidden services is as shipped  |       |
//! | `startup-set`     | HKLM Run / Run32 value or common startup file: new bytes    | 20 s  |
//! | `task-set`        | a task's enabled flag                                       | 20 s  |
//! | `service-disable` | a non-Microsoft service: stop, then Disabled                | 60 s  |
//! | `service-restore` | a Disabled service: its start type back, started if asked   | 40 s  |
//! | `policy-remove`   | an HKLM ExtensionInstallForcelist value equal to the data   | 10 s  |
//! | `policy-restore`  | that value put back (an extension id and its update URL)    | 10 s  |
//!
//! The app creates the pipe first: `\\.\pipe\vibescamcheck-<128-bit random, lower-case hex>`,
//! duplex, overlapped, first instance only, byte mode, remote clients rejected, one instance, a
//! DACL with the current user's SID and elevated Administrators (an administrator's password
//! typed at the prompt runs the helper as that administrator). Then it relaunches its own exe from its final path
//! (`GetFinalPathNameByHandleW`, as in VibeLink) with `ShellExecuteExW` verb `runas`, the window
//! as owner: `VibeScamCheck.exe --helper <job> <pipe>`. One UAC prompt per job; declining changes
//! nothing. The pipe is listening before the launch, so a helper that connects and ends at once
//! is still seen. Both ends check each other: the client must be the PID ShellExecuteEx returned,
//! running this exe (`QueryFullProcessImageNameW` on the handle the launch gave back, compared by
//! `FILE_ID_INFO`, a zero identity never "the same"); the helper connects with
//! `SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION` and checks the server the same way, by its
//! id. A helper running as another account's administrator may not open the app's process by
//! default, so the app first lets elevated Administrators ask which exe it runs (that right
//! only); a helper that still cannot ends with its own code, and the app says in plain words what
//! happened and what to do.
//!
//! The helper refuses to run unelevated (exit 3), with a job not in the table or a malformed pipe
//! or request (exit 2), with the wrong server (exit 5), or when it cannot open the app's process
//! to check it (exit 6, `EXIT_NO_REACH`); its watchdog ends it at the job's hard
//! limit (exit 4); a broken pipe ends it at once. It reads one request, checks every item against
//! its own fresh read (`actions::apply`), does the job and sends a result per item. Wire: kind (1
//! byte), length (u32 LE, capped per kind), payload; strict on both ends, and the app treats every
//! byte from the pipe as untrusted. Every message after Hello carries the job's epoch; one for
//! another epoch breaks the stream. No job takes a free path or command.
//!
//! Undo is the helper's own memory, not the journal's (`records`): every item carries a `Seal`.
//! A forward change's seal is a fresh id the helper records the change under once it reads back
//! as done; an undo's seal names the change it undoes, and the helper refuses unless its record
//! of that change has exactly this undo. The journal lives in the app's data folder, writable
//! without admin rights, so the elevated side never restores a value from it.
//!
//! Every item is bound to the entry as the list read it (32 bytes of `autostart::def`, the one
//! binding rule): a switch-off to which entry it is, a switch-on to all of what it runs, and none
//! still bound to `switch::UNBOUND` is sent. A forward change is made by `actions::apply`, never
//! with the Windows-own task lock lifted, and a forward switch-on is refused before that
//! (`Seal::fits`). Only an item whose `Seal::Undo` passed `records::check_undo` is made as
//! the app's own Undo (`actions::undo`, `switch::undo`): the one way a task the helper switched off
//! while its signer was unknown is put back once it reads as Windows' own.

use crate::actions::{Change, ServiceFound};
use crate::autostart::pc::TaskRaw;
use crate::autostart::switch::{self, Data, Outcome, Request};
use crate::autostart::taskxml::MAX_XML;
use crate::autostart::tasks::{MAX_TASKS, MAX_UNREAD};
use crate::autostart::{Hive, Ident, Location};
use crate::browsers::Kind;
use crate::machine::Machine;
use crate::records::Id;
use std::time::Duration;

pub const PIPE_PREFIX: &str = r"\\.\pipe\vibescamcheck-";
/// How long the app waits for the helper to connect (the UAC prompt may sit there).
pub const CONNECT_WAIT: Duration = Duration::from_secs(120);
pub const MAX_ITEMS: usize = 64;
/// The longest result text.
pub const MAX_TEXT: usize = 512;

/// `Job`, `Job::ALL` and each job's `--helper` name from one list, so `ALL` can't
/// miss a job: `from_name`, `from_code` and the tests all go through it. A variant outside the
/// list does not compile (`name` has no arm for it).
macro_rules! jobs {
    ($($job:ident => $name:literal,)+) => {
        /// The jobs, and nothing else.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Job {
            $($job,)+
        }

        impl Job {
            pub const ALL: [Job; [$(stringify!($job)),+].len()] = [$(Job::$job),+];

            pub fn name(self) -> &'static str {
                match self {
                    $(Job::$job => $name,)+
                }
            }
        }
    };
}

jobs! {
    ScanTasks => "scan-tasks",
    StartupSet => "startup-set",
    TaskSet => "task-set",
    ServiceDisable => "service-disable",
    ServiceRestore => "service-restore",
    PolicyRemove => "policy-remove",
    PolicyRestore => "policy-restore",
}

impl Job {
    pub fn from_name(s: &str) -> Option<Job> {
        Job::ALL.into_iter().find(|j| j.name() == s)
    }

    fn code(self) -> u8 {
        match self {
            Job::ScanTasks => 1,
            Job::StartupSet => 2,
            Job::TaskSet => 3,
            Job::ServiceDisable => 4,
            Job::ServiceRestore => 5,
            Job::PolicyRemove => 6,
            Job::PolicyRestore => 7,
        }
    }

    fn from_code(c: u8) -> Option<Job> {
        Job::ALL.into_iter().find(|j| j.code() == c)
    }

    /// The helper's hard limit for the job.
    pub fn limit(self) -> Duration {
        Duration::from_secs(match self {
            Job::ScanTasks | Job::ServiceDisable => 60,
            Job::ServiceRestore => 40,
            Job::StartupSet | Job::TaskSet => 20,
            Job::PolicyRemove | Job::PolicyRestore => 10,
        })
    }

    /// Words for the admin bar ("switch off a startup entry").
    pub fn words(self) -> &'static str {
        match self {
            Job::ScanTasks => "read every scheduled task",
            Job::StartupSet => "switch startup entries",
            Job::TaskSet => "switch scheduled tasks",
            Job::ServiceDisable => "disable services",
            Job::ServiceRestore => "turn services back on",
            Job::PolicyRemove => "remove browser policies",
            Job::PolicyRestore => "put browser policies back",
        }
    }
}

// ---------- the wire ----------

const KIND_HELLO: u8 = 1;
const KIND_REQUEST: u8 = 2;
const KIND_TASK: u8 = 3;
const KIND_ITEM: u8 = 4;
const KIND_DONE: u8 = 5;
const KIND_UNREAD: u8 = 6;
const KIND_OWN: u8 = 7;

/// Done's codes.
pub mod done {
    pub const OK: u8 = 0;
    pub const BAD_REQUEST: u8 = 1;
    pub const FAILED: u8 = 2;
}

const MAX_PATH_BYTES: usize = 4096;
/// A request's most bytes: per item its largest form (a policy's two texts), 32 bytes of the
/// definition it is bound to (`Request::def`, a service's `def`) and its seal.
const CAP_REQUEST: usize = 8 + 1 + 2 + MAX_ITEMS * (1 + 2 + 2 * 2048 + 2 + 2 * 2048 + 26 + 32 + 17);
const CAP_TASK: usize = 8 + 1 + 4 + 8 + 4 + 2 + MAX_PATH_BYTES + 4 + MAX_XML + 8;
const CAP_ITEM: usize = 8 + 2 + 1 + 2 + MAX_TEXT + 1 + 4;
const CAP_UNREAD: usize = 8 + 2 + MAX_TEXT;
/// The most bytes one job's stream may bring (10 000 tasks of 256 KiB would be 2.5 GB): the
/// app's memory is bounded whatever the other end does. A PC's tasks take a few MB.
/// (As in VibeBoot.)
pub const MAX_STREAM: usize = 64 << 20;

/// One item's answer: the outcome; for `service-disable`, what it found; and for a done item, what
/// the helper could not do with its record, why: a change whose record it could not keep (no undo
/// as administrator), an undo whose record it could not close.
pub type ItemResult = (Outcome, Option<ServiceFound>, Option<String>);

/// An item's tie to the helper's own undo records (`records`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seal {
    /// A change: once it reads back as done, the helper records it under this fresh id.
    Record(Id),
    /// An undo of the change the helper recorded under this id: refused unless that record's
    /// undo is exactly this one.
    Undo(Id),
}

impl Seal {
    /// Whether a job takes this seal for this change: putting back (a service's start type, a
    /// policy) is only ever an undo, taking away only ever a change. A switch is a change only
    /// when it switches off (the app's one forward switch); switching on is only ever an
    /// undo, which its record binds.
    pub fn fits(self, job: Job, c: &Change) -> bool {
        match (job, self) {
            (Job::StartupSet | Job::TaskSet, Seal::Record(_)) => switches_off(c),
            (Job::StartupSet | Job::TaskSet, Seal::Undo(_)) | (Job::ServiceDisable | Job::PolicyRemove, Seal::Record(_)) | (Job::ServiceRestore | Job::PolicyRestore, Seal::Undo(_)) => true,
            _ => false,
        }
    }
}

/// A switch to off: Task Manager's disabled bytes, or a task's enabled flag cleared.
fn switches_off(c: &Change) -> bool {
    match c {
        Change::Switch(Request { new: Data::Approved(Some(b)), .. }) => crate::autostart::approved::decode(Some((crate::autostart::approved::REG_BINARY, b))).on() == Some(false),
        Change::Switch(Request { new: Data::TaskEnabled(on), .. }) => !on,
        _ => false,
    }
}

/// One item as the helper takes it.
pub type Sealed = (Change, Seal);

/// One item, on `m`. An undo only when the helper's own record has exactly it (bound to the
/// helper's own reading by its direction), done as the app's Undo (`actions::undo`: the one way
/// the Windows-own task lock lets a task be switched back on, and only here, after its record),
/// its record closed once it is done (used, else deleted, else the answer says why).
/// A change by `actions::apply` (never the lock lifted), recorded only once it is done (a
/// refused or failed change leaves no record; one that cannot be written leaves the change done
/// with no undo as administrator, and the answer says why).
pub fn item(m: &dyn Machine, c: &Change, seal: &Seal) -> ItemResult {
    let why = |e: String| if e.is_empty() { "no reason given".into() } else { e };
    match seal {
        Seal::Undo(id) => match crate::records::check_undo(m, id, c) {
            Err(why) => (Outcome::Refused(why), None, None),
            Ok(()) => {
                let (o, found) = crate::actions::undo(m, c);
                let unclosed = if o == Outcome::Done { crate::records::close(m, id).err().map(why) } else { None };
                (o, found, unclosed)
            }
        },
        Seal::Record(id) => {
            let (o, found) = crate::actions::apply(m, c);
            let unkept = if o == Outcome::Done { crate::records::record(m, id, c, found).err().map(why) } else { None };
            (o, found, unkept)
        }
    }
}

/// What the helper says, in order: Hello, then Task records and what it could not read
/// (scan-tasks) or Item results, then Done.
#[derive(Clone, Debug, PartialEq)]
pub enum Msg {
    Hello { pid: u32 },
    Task { epoch: u64, task: TaskRaw },
    /// Something the task walk could not read (scan-tasks): never dropped.
    Unread { epoch: u64, text: String },
    /// Whether `unlisted::BY_WINDOWS[index]` read exactly as shipped with administrator rights
    /// (scan-tasks, `unlisted::verdicts`): each index at most once.
    Own { epoch: u64, index: u8, own: bool },
    /// `unkept`: a done item whose record could not be kept or closed, why (sent as a done item's
    /// text).
    Item { epoch: u64, index: u16, outcome: Outcome, found: Option<ServiceFound>, unkept: Option<String> },
    Done { epoch: u64, code: u8 },
}

fn frame(kind: u8, payload: Vec<u8>) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&payload);
    out
}

/// Text cut to `max` bytes at a character boundary.
fn cut(s: &str, max: usize) -> &str {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    &s[..n]
}

pub fn encode(m: &Msg) -> Vec<u8> {
    match m {
        Msg::Hello { pid } => frame(KIND_HELLO, pid.to_le_bytes().to_vec()),
        Msg::Task { epoch, task } => {
            let mut p = epoch.to_le_bytes().to_vec();
            p.push(u8::from(task.enabled));
            p.extend_from_slice(&task.state.to_le_bytes());
            p.extend_from_slice(&task.last_run.to_bits().to_le_bytes());
            p.extend_from_slice(&task.last_result.to_le_bytes());
            let path = cut(&task.path, MAX_PATH_BYTES).as_bytes();
            p.extend_from_slice(&(path.len() as u16).to_le_bytes());
            p.extend_from_slice(path);
            // An XML over the cap goes as empty: the app's parser says so.
            let xml = if task.xml.len() > MAX_XML { "" } else { task.xml.as_str() };
            p.extend_from_slice(&(xml.len() as u32).to_le_bytes());
            p.extend_from_slice(xml.as_bytes());
            // Last and only when known: a message without it reads as before.
            if let Some(at) = task.file_created {
                p.extend_from_slice(&at.to_le_bytes());
            }
            frame(KIND_TASK, p)
        }
        Msg::Item { epoch, index, outcome, found, unkept } => {
            let mut p = epoch.to_le_bytes().to_vec();
            p.extend_from_slice(&index.to_le_bytes());
            let (code, text) = match outcome {
                Outcome::Done => (0u8, unkept.as_deref().unwrap_or("")),
                Outcome::Refused(t) => (1, t.as_str()),
                Outcome::Failed(t) => (2, t.as_str()),
            };
            p.push(code);
            let t = cut(text, MAX_TEXT).as_bytes();
            p.extend_from_slice(&(t.len() as u16).to_le_bytes());
            p.extend_from_slice(t);
            match found {
                None => p.push(0),
                Some(f) => {
                    p.push(1);
                    p.extend_from_slice(&[f.old_start as u8, u8::from(f.old_delayed), u8::from(f.ran), u8::from(f.stopped)]);
                }
            }
            frame(KIND_ITEM, p)
        }
        Msg::Done { epoch, code } => {
            let mut p = epoch.to_le_bytes().to_vec();
            p.push(*code);
            frame(KIND_DONE, p)
        }
        Msg::Unread { epoch, text } => {
            let mut p = epoch.to_le_bytes().to_vec();
            let t = cut(text, MAX_TEXT).as_bytes();
            p.extend_from_slice(&(t.len() as u16).to_le_bytes());
            p.extend_from_slice(t);
            frame(KIND_UNREAD, p)
        }
        Msg::Own { epoch, index, own } => {
            let mut p = epoch.to_le_bytes().to_vec();
            p.extend_from_slice(&[*index, u8::from(*own)]);
            frame(KIND_OWN, p)
        }
    }
}

/// A strict reader over bytes: every read checks what is left.
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err("a message ends early".into());
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap_or([0; 2])))
    }
    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap_or([0; 4])))
    }
    fn u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap_or([0; 8])))
    }
    fn flag(&mut self) -> Result<bool, String> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err("a flag that is neither".into()),
        }
    }
    fn text(&mut self, len: usize, max: usize) -> Result<String, String> {
        if len > max {
            return Err(format!("a text of {len} bytes (at most {max})"));
        }
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| "a text that is not UTF-8".to_string())
    }
    fn units(&mut self, max: usize) -> Result<Vec<u16>, String> {
        let n = self.u16()? as usize;
        if n == 0 || n > max {
            return Err(format!("a name of {n} units (1 to {max})"));
        }
        let b = self.take(n * 2)?;
        let u: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        if u.contains(&0) {
            return Err("a name with a NUL".into());
        }
        Ok(u)
    }
    fn string(&mut self, max: usize) -> Result<String, String> {
        String::from_utf16(&self.units(max)?).map_err(|_| "a name that is not text".to_string())
    }
    /// A definition digest (`autostart::def::Def`): 32 bytes.
    fn def(&mut self) -> Result<crate::autostart::def::Def, String> {
        Ok(crate::autostart::def::Def(self.take(32)?.try_into().map_err(|_| "a definition that ends early".to_string())?))
    }
    fn end(&self) -> Result<(), String> {
        if self.0.is_empty() { Ok(()) } else { Err("a message with bytes left over".into()) }
    }
}

/// Reads the helper's messages out of the byte stream. Strict: an unknown kind, a size over its
/// cap, a malformed payload, a message out of order, another epoch, too many tasks or items end
/// the stream as broken (the helper is ours, so anything else means someone else).
pub struct Decoder {
    buf: Vec<u8>,
    epoch: u64,
    hello: bool,
    done: bool,
    tasks: usize,
    /// "Could not be read" notes so far (at most MAX_UNREAD, apart from the tasks).
    unread: usize,
    /// The `BY_WINDOWS` indexes a verdict came for (`Msg::Own`), one bit each.
    own: u32,
    items: usize,
    /// Bytes taken in so far (at most MAX_STREAM).
    bytes: usize,
    max_items: usize,
    broken: bool,
}

impl Decoder {
    /// A decoder for the job with this epoch and this many request items.
    pub fn new(epoch: u64, items: usize) -> Decoder {
        Decoder { buf: Vec::new(), epoch, hello: false, done: false, tasks: 0, unread: 0, own: 0, items: 0, bytes: 0, max_items: items, broken: false }
    }

    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Msg>, String> {
        if self.broken {
            return Err("the helper's stream was already broken".into());
        }
        self.bytes += bytes.len();
        if self.bytes > MAX_STREAM {
            return self.fail(format!("more than {} MB from the helper", MAX_STREAM >> 20));
        }
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        while self.buf.len() >= 5 {
            let kind = self.buf[0];
            let len = u32::from_le_bytes(self.buf[1..5].try_into().unwrap_or([0; 4])) as usize;
            let cap = match kind {
                KIND_HELLO => 4,
                KIND_TASK => CAP_TASK,
                KIND_ITEM => CAP_ITEM,
                KIND_DONE => 9,
                KIND_UNREAD => CAP_UNREAD,
                KIND_OWN => 10,
                k => return self.fail(format!("an unknown message ({k})")),
            };
            if len > cap {
                return self.fail(format!("a message of {len} bytes (at most {cap})"));
            }
            if self.buf.len() < 5 + len {
                break;
            }
            let p: Vec<u8> = self.buf[5..5 + len].to_vec();
            self.buf.drain(..5 + len);
            let m = match self.parse(kind, &p) {
                Ok(m) => m,
                Err(e) => return self.fail(e),
            };
            match &m {
                Msg::Hello { .. } if self.hello => return self.fail("a second hello".into()),
                Msg::Hello { .. } => self.hello = true,
                _ if !self.hello => return self.fail("a message before hello".into()),
                _ if self.done => return self.fail("a message after done".into()),
                Msg::Task { epoch, .. } | Msg::Unread { epoch, .. } | Msg::Own { epoch, .. } | Msg::Item { epoch, .. } | Msg::Done { epoch, .. } if *epoch != self.epoch => return self.fail("a message for another job".into()),
                // Only scan-tasks (the job with no items) says them, each index once.
                Msg::Own { index, .. } => {
                    let bit = 1u32 << index;
                    if self.max_items != 0 || self.own & bit != 0 {
                        return self.fail(format!("a second or stray verdict for Windows' service {index}"));
                    }
                    self.own |= bit;
                }
                Msg::Task { .. } => {
                    self.tasks += 1;
                    if self.tasks > MAX_TASKS {
                        return self.fail(format!("more than {MAX_TASKS} tasks"));
                    }
                }
                // Counted apart from the tasks: a note after a full list of
                // tasks is not one task too many.
                Msg::Unread { .. } => {
                    self.unread += 1;
                    if self.unread > MAX_UNREAD {
                        return self.fail(format!("more than {MAX_UNREAD} notes of what could not be read"));
                    }
                }
                Msg::Item { index, .. } => {
                    if *index as usize != self.items || self.items >= self.max_items {
                        return self.fail(format!("a result for item {index} (expected {})", self.items));
                    }
                    self.items += 1;
                }
                Msg::Done { .. } => self.done = true,
            }
            out.push(m);
        }
        Ok(out)
    }

    fn parse(&self, kind: u8, p: &[u8]) -> Result<Msg, String> {
        let mut r = Rd(p);
        let m = match kind {
            KIND_HELLO => Msg::Hello { pid: r.u32()? },
            KIND_TASK => {
                let epoch = r.u64()?;
                let enabled = r.flag()?;
                let state = r.u32()? as i32;
                let last_run = f64::from_bits(r.u64()?);
                let last_result = r.u32()? as i32;
                let plen = r.u16()? as usize;
                let path = r.text(plen, MAX_PATH_BYTES)?;
                if !switch::valid_task_path(&path) {
                    return Err("a task path that is not one".into());
                }
                let xlen = r.u32()? as usize;
                let xml = r.text(xlen, MAX_XML)?;
                let file_created = if r.0.is_empty() { None } else { Some(r.u64()?) };
                Msg::Task { epoch, task: TaskRaw { path, enabled, state, last_run, last_result, xml, file_created } }
            }
            KIND_ITEM => {
                let epoch = r.u64()?;
                let index = r.u16()?;
                let code = r.u8()?;
                let tlen = r.u16()? as usize;
                let text = crate::text::clean_max(&r.text(tlen, MAX_TEXT)?, 300);
                let (outcome, unkept) = match code {
                    0 => (Outcome::Done, (tlen > 0).then_some(text)),
                    1 => (Outcome::Refused(text), None),
                    2 => (Outcome::Failed(text), None),
                    _ => return Err("an item result of no known kind".into()),
                };
                let found = match r.u8()? {
                    0 => None,
                    1 => {
                        let old_start = u32::from(r.u8()?);
                        if !matches!(old_start, 2 | 3) {
                            return Err("a start type the helper never reports".into());
                        }
                        Some(ServiceFound { old_start, old_delayed: r.flag()?, ran: r.flag()?, stopped: r.flag()? })
                    }
                    _ => return Err("an item result of no known form".into()),
                };
                Msg::Item { epoch, index, outcome, found, unkept }
            }
            KIND_DONE => Msg::Done { epoch: r.u64()?, code: r.u8()? },
            KIND_UNREAD => {
                let epoch = r.u64()?;
                let tlen = r.u16()? as usize;
                Msg::Unread { epoch, text: crate::text::clean_max(&r.text(tlen, MAX_TEXT)?, 300) }
            }
            KIND_OWN => {
                let epoch = r.u64()?;
                let index = r.u8()?;
                if index as usize >= crate::unlisted::BY_WINDOWS.len() {
                    return Err("a verdict for no service of Windows' own".into());
                }
                Msg::Own { epoch, index, own: r.flag()? }
            }
            _ => return Err("an unknown message".into()),
        };
        r.end()?;
        Ok(m)
    }

    fn fail(&mut self, why: String) -> Result<Vec<Msg>, String> {
        self.broken = true;
        self.buf.clear();
        Err(format!("the helper sent {why}"))
    }
}

/// The location's code in a `startup-set` item.
fn startup_code(loc: Location) -> Option<u8> {
    match loc {
        Location::RunMachine => Some(1),
        Location::RunMachine32 => Some(2),
        Location::StartupCommon => Some(3),
        _ => None,
    }
}

fn startup_loc(c: u8) -> Option<Location> {
    match c {
        1 => Some(Location::RunMachine),
        2 => Some(Location::RunMachine32),
        3 => Some(Location::StartupCommon),
        _ => None,
    }
}

fn browser_code(b: Kind) -> Option<u8> {
    match b {
        Kind::Chrome => Some(1),
        Kind::Edge => Some(2),
        Kind::Brave => Some(3),
        Kind::Firefox => None,
    }
}

fn browser_of(c: u8) -> Option<Kind> {
    match c {
        1 => Some(Kind::Chrome),
        2 => Some(Kind::Edge),
        3 => Some(Kind::Brave),
        _ => None,
    }
}

fn put_units(p: &mut Vec<u8>, u: &[u16]) {
    p.extend_from_slice(&(u.len() as u16).to_le_bytes());
    for x in u {
        p.extend_from_slice(&x.to_le_bytes());
    }
}

fn put_str(p: &mut Vec<u8>, s: &str) {
    put_units(p, &s.encode_utf16().collect::<Vec<u16>>());
}

/// A change's shape for its job, checked on both ends.
fn well_formed(job: Job, c: &Change) -> Result<(), String> {
    let bad = || Err("not a request the helper takes".to_string());
    // Never one still bound to `switch::UNBOUND` (a startup file the scan could not tell apart is
    // bound before its job, `controller::Ctx::run`; a change kept before the port reads so): no
    // reading binds it, and nothing is sent for it.
    if matches!(c, Change::Switch(Request { def, .. }) | Change::ServiceDisable { def, .. } | Change::ServiceRestore { def, .. } if *def == switch::UNBOUND) {
        return bad();
    }
    match (job, c) {
        (Job::StartupSet | Job::TaskSet, Change::Switch(r)) => {
            switch::well_formed(r)?;
            if c.job() != Some(job) {
                return bad();
            }
            Ok(())
        }
        (Job::ServiceDisable, Change::ServiceDisable { name, old_start, .. }) if switch::valid_service_name(name) && matches!(old_start, 2 | 3) => Ok(()),
        (Job::ServiceRestore, Change::ServiceRestore { name, start, delayed, .. }) if switch::valid_service_name(name) && matches!((start, delayed), (2, _) | (3, false)) => Ok(()),
        (Job::PolicyRemove, Change::PolicyRemove { browser, hive: Hive::Machine, value, data }) if browser_code(*browser).is_some() && crate::browsers::policies::valid_value_name(value) && crate::browsers::policies::valid_expected_data(data) => Ok(()),
        (Job::PolicyRestore, Change::PolicyRestore { browser, hive: Hive::Machine, value, data }) if browser_code(*browser).is_some() && crate::browsers::policies::valid_value_name(value) && crate::browsers::policies::valid_restore_data(data) => Ok(()),
        _ => bad(),
    }
}

fn put_seal(p: &mut Vec<u8>, seal: &Seal) {
    let (tag, id) = match seal {
        Seal::Record(id) => (1u8, id),
        Seal::Undo(id) => (2, id),
    };
    p.push(tag);
    p.extend_from_slice(id);
}

/// The app's request: the job, its epoch and its items. Err for anything the job does not take.
pub fn encode_request(epoch: u64, job: Job, items: &[Sealed]) -> Result<Vec<u8>, String> {
    if items.len() > MAX_ITEMS || (job == Job::ScanTasks) != items.is_empty() {
        return Err("not a request the helper takes".into());
    }
    let mut p = epoch.to_le_bytes().to_vec();
    p.push(job.code());
    p.extend_from_slice(&(items.len() as u16).to_le_bytes());
    for (c, seal) in items {
        well_formed(job, c)?;
        if !seal.fits(job, c) {
            return Err("not a request the helper takes".into());
        }
        match c {
            Change::Switch(r) => match (&r.ident, &r.old, &r.new) {
                (Ident::Value { name } | Ident::File { name, .. }, Data::Approved(old), Data::Approved(Some(new))) => {
                    p.push(startup_code(r.location).ok_or("not an all-users startup entry")?);
                    put_units(&mut p, name);
                    match old {
                        None => p.push(0),
                        Some(o) => {
                            p.push(1);
                            p.extend_from_slice(o);
                        }
                    }
                    p.extend_from_slice(new);
                    p.extend_from_slice(&r.def.0);
                }
                (Ident::Task { path }, Data::TaskEnabled(old), Data::TaskEnabled(new)) => {
                    put_str(&mut p, path);
                    p.push(u8::from(*old));
                    p.push(u8::from(*new));
                    p.extend_from_slice(&r.def.0);
                }
                _ => return Err("not a request the helper takes".into()),
            },
            Change::ServiceDisable { name, old_start, old_delayed, def, .. } => {
                put_str(&mut p, name);
                p.extend_from_slice(&[*old_start as u8, u8::from(*old_delayed)]);
                p.extend_from_slice(&def.0);
            }
            Change::ServiceRestore { name, start, delayed, start_now, def } => {
                put_str(&mut p, name);
                p.extend_from_slice(&[*start as u8, u8::from(*delayed), u8::from(*start_now)]);
                p.extend_from_slice(&def.0);
            }
            Change::PolicyRemove { browser, value, data, .. } | Change::PolicyRestore { browser, value, data, .. } => {
                p.push(browser_code(*browser).ok_or("not a browser the helper takes")?);
                put_str(&mut p, value);
                put_str(&mut p, data);
            }
            _ => return Err("not a request the helper takes".into()),
        }
        put_seal(&mut p, seal);
    }
    Ok(frame(KIND_REQUEST, p))
}

/// The helper reads the request: every parameter bound and checked here, and again (against the
/// PC) by `actions::apply`. A startup file's path is never taken from the request.
pub fn decode_request(bytes: &[u8], want: Job) -> Result<(u64, Vec<Sealed>), String> {
    if bytes.len() < 5 || bytes[0] != KIND_REQUEST {
        return Err("not a request".into());
    }
    let len = u32::from_le_bytes(bytes[1..5].try_into().unwrap_or([0; 4])) as usize;
    if len > CAP_REQUEST || bytes.len() != 5 + len {
        return Err("a request of the wrong size".into());
    }
    let mut r = Rd(&bytes[5..]);
    let epoch = r.u64()?;
    let job = Job::from_code(r.u8()?).ok_or("an unknown job")?;
    if job != want {
        return Err("a request for another job".into());
    }
    let n = r.u16()? as usize;
    if n > MAX_ITEMS || (job == Job::ScanTasks) != (n == 0) {
        return Err(format!("{n} items"));
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let c = match job {
            Job::StartupSet => {
                let loc = startup_loc(r.u8()?).ok_or("not an all-users startup location")?;
                let name = r.units(260)?;
                let old = match r.u8()? {
                    0 => None,
                    1 => Some(r.take(12)?.to_vec()),
                    _ => return Err("an old value that is neither there nor absent".into()),
                };
                let new = r.take(12)?.to_vec();
                let def = r.def()?;
                let ident = if loc == Location::StartupCommon { Ident::File { name, path: Default::default() } } else { Ident::Value { name } };
                Change::Switch(Request { location: loc, ident, def, old: Data::Approved(old), new: Data::Approved(Some(new)) })
            }
            Job::TaskSet => {
                let path = r.string(1024)?;
                let old = r.flag()?;
                let new = r.flag()?;
                let def = r.def()?;
                Change::Switch(Request { location: Location::LogonTask, ident: Ident::Task { path }, def, old: Data::TaskEnabled(old), new: Data::TaskEnabled(new) })
            }
            Job::ServiceDisable => {
                let name = r.string(256)?;
                let old_start = u32::from(r.u8()?);
                let old_delayed = r.flag()?;
                Change::ServiceDisable { name, old_start, old_delayed, ran: None, def: r.def()? }
            }
            Job::ServiceRestore => {
                let name = r.string(256)?;
                let start = u32::from(r.u8()?);
                let delayed = r.flag()?;
                let start_now = r.flag()?;
                Change::ServiceRestore { name, start, delayed, start_now, def: r.def()? }
            }
            Job::PolicyRemove | Job::PolicyRestore => {
                let browser = browser_of(r.u8()?).ok_or("not a browser the helper takes")?;
                let value = r.string(4)?;
                let data = r.string(2048)?;
                if job == Job::PolicyRemove {
                    Change::PolicyRemove { browser, hive: Hive::Machine, value, data }
                } else {
                    Change::PolicyRestore { browser, hive: Hive::Machine, value, data }
                }
            }
            Job::ScanTasks => unreachable!("no items"),
        };
        well_formed(job, &c)?;
        let tag = r.u8()?;
        let id: Id = r.take(16)?.try_into().map_err(|_| "a seal that ends early".to_string())?;
        let seal = match tag {
            1 => Seal::Record(id),
            2 => Seal::Undo(id),
            _ => return Err("a seal of no known kind".into()),
        };
        if !seal.fits(job, &c) {
            return Err("a seal the job does not take".into());
        }
        out.push((c, seal));
    }
    r.end()?;
    Ok((epoch, out))
}

/// The job's work on `m` (the real PC in the helper; a fake one in tests): each item checked
/// against the helper's records and done by `actions::apply` (`item`).
pub fn execute(m: &dyn Machine, items: &[Sealed]) -> Vec<ItemResult> {
    items.iter().map(|(c, seal)| item(m, c, seal)).collect()
}

/// The helper's command line, `--helper <job> <pipe>`: the one copy of its shape. The elevated
/// relaunch passes it (joined with spaces: no part has one) and the pe test starts the exe with
/// it, so the two can't drift apart.
pub fn args(job: Job, pipe: &str) -> [String; 3] {
    ["--helper".into(), job.name().into(), pipe.into()]
}

/// The helper's arguments: `--helper <job> <pipe>`, the pipe exactly as the app makes it.
pub fn parse_args(args: &[String]) -> Option<(Job, String)> {
    let [flag, job, pipe] = args else { return None };
    if flag != "--helper" {
        return None;
    }
    let job = Job::from_name(job)?;
    let hex = pipe.strip_prefix(PIPE_PREFIX)?;
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    Some((job, pipe.clone()))
}

/// The pipe's name: 128 random bits from the system's generator, lower-case hex.
pub fn pipe_name(random: &[u8; 16]) -> String {
    format!("{PIPE_PREFIX}{}", random.iter().map(|b| format!("{b:02x}")).collect::<String>())
}

/// A file identity: the volume serial and the 128-bit file id.
pub(crate) type FileIdent = (u64, [u8; 16]);

/// Two identities are one file: equal, and neither the serial nor the id is zero.
pub(crate) fn same_id(a: FileIdent, b: FileIdent) -> bool {
    a == b && a.0 != 0 && a.1 != [0; 16]
}

/// The identity where a file system has no `FILE_ID_INFO` (FAT, exFAT): the 32-bit serial and the
/// 64-bit index in the low 8 bytes, the high 8 bytes zero.
pub(crate) fn fallback_id(serial: u32, index_high: u32, index_low: u32) -> FileIdent {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&((u64::from(index_high) << 32) | u64::from(index_low)).to_le_bytes());
    (u64::from(serial), id)
}

/// A verbatim path's plain form: `\\?\C:\x` → `C:\x`, `\\?\UNC\srv\share\x` → `\\srv\share\x`.
pub(crate) fn strip_verbatim(p: &[u16]) -> Option<Vec<u16>> {
    let s = String::from_utf16(p).ok()?;
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        return Some(format!(r"\\{rest}").encode_utf16().collect());
    }
    let rest = s.strip_prefix(r"\\?\")?;
    let b = rest.as_bytes();
    (b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\').then(|| rest.encode_utf16().collect())
}

// ---------- running a job (the app's side) ----------

/// What a job brought back.
#[derive(Clone, Debug, PartialEq)]
pub enum Answer {
    /// One result per item, in order; None where the helper ended before it answered that item
    /// (whether it happened is unknown: the journal settles it against the live data).
    Items(Vec<Option<ItemResult>>),
    /// Every task, what could not be read on the way, and each of Windows' own hidden services
    /// as read with administrator rights (`unlisted::verdicts`: its index, as shipped).
    Tasks(Vec<TaskRaw>, Vec<String>, Vec<(u8, bool)>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ElevError {
    /// The user said no at the UAC prompt: nothing was done.
    Declined,
    /// It did not get as far as the request (no pipe, the helper did not start or connect, a
    /// stranger on the pipe): nothing was done.
    NotStarted(String),
    /// The request went out and the helper failed on the way: the items without a result are
    /// unknown.
    Broken(String),
}

impl ElevError {
    pub fn words(&self) -> String {
        match self {
            ElevError::Declined => "Not done: administrator rights were declined.".into(),
            ElevError::NotStarted(w) => format!("Not done: {w}."),
            ElevError::Broken(w) => format!("The administrator step failed: {w}."),
        }
    }
}

/// Why a job's request was not sent although its helper had connected: `connected` said no (the
/// journal's lock stayed taken, so the pending records could not go to disk first).
pub const NOT_SENT: &str = "the journal was busy, so nothing was sent to the helper; try again";

/// The helper's exit code when it could not open the app's process to check it is VibeScamCheck:
/// it runs as another account's administrator, and Windows kept it out.
pub const EXIT_NO_REACH: u32 = 6;

/// What still works when the helper runs as another account (the end of a sentence).
const OTHER_ACCOUNT: &str = "sign in to Windows as that administrator and run VibeScamCheck there, or use an account that is an administrator itself (Windows then asks only Yes or No)";

/// Why the helper ended before it took the request, from its exit code (the helper's own codes:
/// 6 it could not open the app's process, 5 the pipe or its server was wrong, 3 not elevated).
/// Another administrator's credentials at the prompt run it as that account; the app lets an
/// elevated administrator check it, so that should get through. If it still does not, signing in
/// as that administrator does.
pub fn gone_before_connect(exit: Option<u32>) -> String {
    match exit {
        Some(EXIT_NO_REACH) => format!("the helper ran as the administrator whose password was typed, and Windows did not let it check VibeScamCheck, so nothing was changed. To make this change, {OTHER_ACCOUNT}"),
        Some(5) => "the helper started but could not connect back to VibeScamCheck, so nothing was changed".into(),
        Some(3) => "Windows started the helper without administrator rights".into(),
        _ => "the helper ended before it connected".into(),
    }
}

/// The helper Windows started connected, but its exe could not be checked through the handle
/// the launch gave back.
pub fn unchecked_helper() -> String {
    format!("Windows started the helper, but VibeScamCheck could not check that it is VibeScamCheck, so it was closed and nothing was changed. If you typed another account's password, {OTHER_ACCOUNT}")
}

/// The alarm for a process on the helper's pipe that is not the one VibeScamCheck started.
pub const STRANGER: &str = "something else connected to the helper's pipe: it was closed";

/// Runs admin jobs. `connected` is called once the helper proved to be ours, right before the
/// request goes out (the journal's pending records are written there); when it answers false the
/// request is not sent (`NOT_SENT`).
pub trait Elevator: Send + Sync {
    fn run(&self, job: Job, epoch: u64, items: &[Sealed], hwnd: isize, connected: &dyn Fn() -> bool) -> Result<Answer, ElevError>;
}

/// The real one: this exe, relaunched elevated.
pub struct SystemElevator;

impl Elevator for SystemElevator {
    fn run(&self, job: Job, epoch: u64, items: &[Sealed], hwnd: isize, connected: &dyn Fn() -> bool) -> Result<Answer, ElevError> {
        sys::run_job(job, epoch, items, hwnd, connected)
    }
}

/// A scripted elevator for tests: the job runs on a fake PC (no UAC prompt, no process), and can
/// be declined or broken off after some items.
pub struct FakeElevator {
    pub m: std::sync::Arc<dyn Machine>,
    pub decline: std::sync::atomic::AtomicBool,
    /// Break off after this many items (the helper dies mid-job).
    pub break_after: std::sync::Mutex<Option<usize>>,
    /// Every job asked for, in order.
    pub asked: std::sync::Mutex<Vec<(Job, usize)>>,
    /// Tasks only an elevated read sees (restrictive security): `scan-tasks` adds them.
    pub hidden_tasks: std::sync::Mutex<Vec<TaskRaw>>,
    /// What `scan-tasks` says of Windows' own hidden services, as an elevated read would; None:
    /// measured on the fake PC (`unlisted::verdicts`).
    pub own: std::sync::Mutex<Option<Vec<(u8, bool)>>>,
}

impl FakeElevator {
    pub fn new(m: std::sync::Arc<dyn Machine>) -> FakeElevator {
        FakeElevator { m, decline: Default::default(), break_after: Default::default(), asked: Default::default(), hidden_tasks: Default::default(), own: Default::default() }
    }
}

impl Elevator for FakeElevator {
    fn run(&self, job: Job, epoch: u64, items: &[Sealed], _hwnd: isize, connected: &dyn Fn() -> bool) -> Result<Answer, ElevError> {
        self.asked.lock().unwrap().push((job, items.len()));
        if self.decline.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(ElevError::Declined);
        }
        // The real wire, both ways: what the app sends is what the helper would read.
        let req = encode_request(epoch, job, items).map_err(ElevError::NotStarted)?;
        let (_, items) = decode_request(&req, job).map_err(ElevError::NotStarted)?;
        if !connected() {
            return Err(ElevError::NotStarted(NOT_SENT.into()));
        }
        if job == Job::ScanTasks {
            let hidden = self.hidden_tasks.lock().unwrap().clone();
            let own = self.own.lock().unwrap().clone().unwrap_or_else(|| crate::unlisted::verdicts(&*self.m));
            return self.m.tasks().map(|(mut t, unread)| {
                t.extend(hidden);
                Answer::Tasks(t, unread, own)
            }).map_err(ElevError::Broken);
        }
        let stop = *self.break_after.lock().unwrap();
        let mut out = Vec::new();
        for (i, (c, seal)) in items.iter().enumerate() {
            if stop.is_some_and(|n| i >= n) {
                out.push(None);
            } else {
                out.push(Some(item(&*self.m, c, seal)));
            }
        }
        Ok(Answer::Items(out))
    }
}

#[cfg(windows)]
pub mod sys {
    use super::*;
    use std::time::Instant;
    use windows_sys::Win32::Foundation::*;
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::*;
    use windows_sys::Win32::System::Pipes::*;
    use windows_sys::Win32::System::Threading::*;

    /// This exe's path, as Windows has it (exact UTF-16 units).
    pub fn own_exe() -> Option<Vec<u16>> {
        use windows_sys::Win32::System::LibraryLoader::GetModuleFileNameW;
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetModuleFileNameW(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    /// The image path of process `pid` (None when it cannot be opened or asked).
    pub fn image_of(pid: u32) -> Option<Vec<u16>> {
        // SAFETY: a query-only open of a process by id; closed below.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let img = image_of_handle(h);
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(h) };
        img
    }

    /// The image path of a process we hold a handle to. The app asks the helper it launched this
    /// way: when the helper runs as another account's administrator, opening it again by its id
    /// is refused, while the handle Windows gave back at the launch can still be asked.
    pub(crate) fn image_of_handle(h: HANDLE) -> Option<Vec<u16>> {
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        let mut n = buf.len() as u32;
        // SAFETY: a process handle the caller holds open, a buffer and its length in units.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut n) } != 0;
        ok.then(|| buf[..n as usize].to_vec())
    }

    /// What elevated Administrators may do to this process: ask which exe it runs, nothing more
    /// (the helper opens the app's process with exactly this right, and nothing else of it).
    pub const ADMIN_RIGHTS: u32 = PROCESS_QUERY_LIMITED_INFORMATION;

    /// Adds one entry to this process's own access list: Administrators may ask which exe it
    /// runs (`ADMIN_RIGHTS`). A process's default list admits only its own account, SYSTEM and
    /// its logon session, so a helper running as another account's administrator could not check
    /// it is talking to VibeScamCheck. An unelevated administrator holds Administrators
    /// deny-only, so only an elevated one gains this, and an elevated administrator can already
    /// do far more. The entries already there stay as they are. Ok, or the Win32 code (the caller
    /// carries on: the helper then ends with its own code and the app says what to do).
    pub fn admit_admins() -> Result<(), u32> {
        use windows_sys::Win32::Security::Authorization::{EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE, SE_KERNEL_OBJECT, SetEntriesInAclW, SetSecurityInfo, TRUSTEE_IS_SID, TRUSTEE_IS_WELL_KNOWN_GROUP, TRUSTEE_W};
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: a buffer of SECURITY_MAX_SID_SIZE bytes for the well-known SID, its size given.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            // SAFETY: no arguments: this thread's last error.
            return Err(unsafe { GetLastError() });
        }
        // SAFETY: the pseudo handle of this process (all access, READ_CONTROL and WRITE_DAC with
        // it); `dacl` points into `sd`, which the system allocated and is freed once below, after
        // the last use of `dacl`; the new list is the system's too, freed once after it is set.
        unsafe {
            let me = GetCurrentProcess();
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            let e = GetSecurityInfo(me, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            if dacl.is_null() {
                // No list at all admits everyone already; a list of one entry would shut out the rest.
                LocalFree(sd as HLOCAL);
                return Ok(());
            }
            let ea = EXPLICIT_ACCESS_W {
                grfAccessPermissions: ADMIN_RIGHTS,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W { pMultipleTrustee: std::ptr::null_mut(), MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE, TrusteeForm: TRUSTEE_IS_SID, TrusteeType: TRUSTEE_IS_WELL_KNOWN_GROUP, ptstrName: admins.as_mut_ptr().cast() },
            };
            let mut new: *mut ACL = std::ptr::null_mut();
            let e = SetEntriesInAclW(1, &ea, dacl, &mut new);
            LocalFree(sd as HLOCAL);
            if e != ERROR_SUCCESS {
                return Err(e);
            }
            let e = SetSecurityInfo(me, SE_KERNEL_OBJECT, DACL_SECURITY_INFORMATION, std::ptr::null_mut(), std::ptr::null_mut(), new, std::ptr::null());
            LocalFree(new as HLOCAL);
            if e == ERROR_SUCCESS { Ok(()) } else { Err(e) }
        }
    }

    fn file_id(path: &[u16]) -> Option<FileIdent> {
        let mut p = path.to_vec();
        p.push(0);
        // SAFETY: a NUL-terminated path, attributes only, sharing everything; closed below.
        let h = unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        // SAFETY: plain structs filled by the calls, sizes given.
        let id = unsafe {
            let mut info: FILE_ID_INFO = std::mem::zeroed();
            if GetFileInformationByHandleEx(h, FileIdInfo, (&mut info as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) != 0 {
                Some((info.VolumeSerialNumber, info.FileId.Identifier))
            } else {
                let mut bh: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
                (GetFileInformationByHandle(h, &mut bh) != 0).then(|| fallback_id(bh.dwVolumeSerialNumber, bh.nFileIndexHigh, bh.nFileIndexLow))
            }
        };
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(h) };
        id
    }

    /// Two paths name the same file, compared by identity (never by name).
    pub fn same_file(a: &[u16], b: &[u16]) -> bool {
        match (file_id(a), file_id(b)) {
            (Some(x), Some(y)) => same_id(x, y),
            _ => false,
        }
    }

    /// The path the elevated helper is started from: this exe's final path (the
    /// elevated token has its own drive letters, so a subst or mapped letter is resolved away).
    pub fn launch_path() -> Option<Vec<u16>> {
        own_exe().map(|p| launch_path_of(&p))
    }

    pub(super) fn launch_path_of(p: &[u16]) -> Vec<u16> {
        final_path(p).map(plain_if_valid).unwrap_or_else(|| p.to_vec())
    }

    fn final_path(path: &[u16]) -> Option<Vec<u16>> {
        let mut p = path.to_vec();
        p.push(0);
        // SAFETY: a NUL-terminated path, attributes only, sharing everything; closed below.
        let h = unsafe { CreateFileW(p.as_ptr(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
        if h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a buffer and its length in units.
        let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(h) };
        (n > 0 && n < buf.len()).then(|| buf[..n].to_vec())
    }

    fn plain_if_valid(verbatim: Vec<u16>) -> Vec<u16> {
        let Some(plain) = super::strip_verbatim(&verbatim) else { return verbatim };
        let mut z = plain.clone();
        z.push(0);
        let mut buf = vec![0u16; 32_768];
        // SAFETY: a NUL-terminated path, a buffer and its length in units.
        let n = unsafe { GetFullPathNameW(z.as_ptr(), buf.len() as u32, buf.as_mut_ptr(), std::ptr::null_mut()) } as usize;
        if plain.len() < MAX_PATH as usize && n > 0 && n < buf.len() && buf[..n] == plain[..] { plain } else { verbatim }
    }

    pub fn random16() -> Option<[u8; 16]> {
        use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
        let mut b = [0u8; 16];
        // SAFETY: a 16-byte buffer; the system's preferred generator.
        (unsafe { BCryptGenRandom(std::ptr::null_mut(), b.as_mut_ptr(), 16, BCRYPT_USE_SYSTEM_PREFERRED_RNG) } == 0).then_some(b)
    }

    /// The process runs elevated (its token's TokenElevation).
    pub fn elevated() -> bool {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut n = 0u32;
        // SAFETY: our token handle, an out struct and its size.
        let ok = unsafe { GetTokenInformation(tok, TokenElevation, (&mut e as *mut TOKEN_ELEVATION).cast(), size_of::<TOKEN_ELEVATION>() as u32, &mut n) } != 0;
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(tok) };
        ok && e.TokenIsElevated != 0
    }

    /// The process runs as the raised half of a split token (UAC's run as administrator: its
    /// token's TokenElevationType is Full). With UAC off an administrator's every process is
    /// elevated but none is raised.
    pub fn raised() -> bool {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return false;
        }
        let mut kind: TOKEN_ELEVATION_TYPE = 0;
        let mut n = 0u32;
        // SAFETY: our token handle, an out value and its size.
        let ok = unsafe { GetTokenInformation(tok, TokenElevationType, (&mut kind as *mut TOKEN_ELEVATION_TYPE).cast(), size_of::<TOKEN_ELEVATION_TYPE>() as u32, &mut n) } != 0;
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(tok) };
        ok && kind == TokenElevationTypeFull
    }

    /// A security descriptor whose DACL allows the current user and elevated Administrators (read
    /// and write). The Administrators entry matches only an elevated token: when a standard user
    /// types an administrator's password at the Windows prompt, the helper runs as that
    /// administrator and must still reach the pipe. Who may open the pipe is not the gate: the app
    /// takes as its client only the process it launched, running this very exe (`serve`).
    struct UserAndAdmins {
        _token_user: Vec<u64>,
        _admins: Vec<u64>,
        _acl: Vec<u64>,
        sd: Box<SECURITY_DESCRIPTOR>,
    }

    fn user_and_admins() -> Option<UserAndAdmins> {
        let mut tok: HANDLE = std::ptr::null_mut();
        // SAFETY: the current process's token, query only; closed below.
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
            return None;
        }
        let mut need = 0u32;
        // SAFETY: our token handle; a size query with no buffer.
        unsafe { GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut need) };
        let mut tu = vec![0u64; (need as usize).div_ceil(8).max(8)];
        // SAFETY: our token handle, a buffer and its size in bytes.
        let ok = unsafe { GetTokenInformation(tok, TokenUser, tu.as_mut_ptr().cast(), (tu.len() * 8) as u32, &mut need) } != 0;
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(tok) };
        if !ok {
            return None;
        }
        // SAFETY: the buffer holds a TOKEN_USER written by the call above.
        let sid = unsafe { (*(tu.as_ptr() as *const TOKEN_USER)).User.Sid };
        // SAFETY: `sid` points into `tu`, a TOKEN_USER the call above filled.
        let sid_len = unsafe { GetLengthSid(sid) } as usize;
        let mut admins = vec![0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
        let mut admins_len = SECURITY_MAX_SID_SIZE;
        // SAFETY: a buffer of SECURITY_MAX_SID_SIZE bytes for the well-known SID, its size given.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut admins_len) } == 0 {
            return None;
        }
        let acl_len = size_of::<ACL>() + 2 * size_of::<ACCESS_ALLOWED_ACE>() + sid_len + admins_len as usize;
        let mut acl = vec![0u64; acl_len.div_ceil(8)];
        let pacl = acl.as_mut_ptr() as *mut ACL;
        // SAFETY: an ACL buffer of `acl_len` bytes, room for two ACEs: the user's SID and
        // Administrators', both valid SIDs in buffers that outlive the call.
        unsafe {
            if InitializeAcl(pacl, acl_len as u32, ACL_REVISION) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, sid) == 0
                || AddAccessAllowedAce(pacl, ACL_REVISION, GENERIC_READ | GENERIC_WRITE, admins.as_mut_ptr().cast()) == 0
            {
                return None;
            }
        }
        // SAFETY: all-zero is a valid SECURITY_DESCRIPTOR until InitializeSecurityDescriptor fills it.
        let mut sd: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
        let psd = (&mut *sd as *mut SECURITY_DESCRIPTOR).cast();
        // SAFETY: a descriptor in our memory, the DACL above (both outlive the pipe's creation).
        unsafe {
            if InitializeSecurityDescriptor(psd, 1 /* SECURITY_DESCRIPTOR_REVISION */) == 0 || SetSecurityDescriptorDacl(psd, 1, pacl, 0) == 0 {
                return None;
            }
        }
        Some(UserAndAdmins { _token_user: tu, _admins: admins, _acl: acl, sd })
    }

    /// The app's end of the pipe: one instance, overlapped, the user and elevated Administrators
    /// only, no remote clients.
    pub struct Server {
        pub h: HANDLE,
        pub name: String,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            // SAFETY: created in `create`, closed once.
            unsafe { CloseHandle(self.h) };
        }
    }

    // SAFETY: the handle is used by one thread at a time (the job's worker).
    unsafe impl Send for Server {}

    pub fn create() -> Result<Server, String> {
        let r = random16().ok_or("no random numbers from the system")?;
        let name = pipe_name(&r);
        let sec = user_and_admins().ok_or("the pipe's access rules could not be made")?;
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: (&*sec.sd as *const SECURITY_DESCRIPTOR) as *mut _, bInheritHandle: 0 };
        let w = crate::host::wide(&name);
        // SAFETY: a NUL-terminated name and attributes that live through the call.
        let h = unsafe {
            CreateNamedPipeW(
                w.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                64 * 1024,
                64 * 1024,
                0,
                &sa,
            )
        };
        drop(sec);
        if h == INVALID_HANDLE_VALUE {
            return Err(format!("the pipe did not open ({})", std::io::Error::last_os_error()));
        }
        Ok(Server { h, name })
    }

    /// How an overlapped wait ended.
    pub enum End {
        Done(u32),
        Deadline,
        ProcessGone,
        Error(u32),
    }

    /// Wait for an overlapped operation in 100 ms steps until done, `deadline`, or `process`
    /// ends; anything but done cancels it first.
    fn wait(h: HANDLE, ov: &mut OVERLAPPED, deadline: Instant, process: HANDLE) -> End {
        loop {
            let mut n = 0u32;
            // SAFETY: the operation started on `h` with `ov`; a 100 ms wait.
            if unsafe { GetOverlappedResultEx(h, ov, &mut n, 100, 0) } != 0 {
                return End::Done(n);
            }
            // SAFETY: no arguments: this thread's last error.
            let e = unsafe { GetLastError() };
            if e != WAIT_TIMEOUT && e != WAIT_IO_COMPLETION && e != ERROR_IO_INCOMPLETE {
                return End::Error(e);
            }
            let why = if Instant::now() >= deadline {
                Some(End::Deadline)
            // SAFETY: a process handle the caller holds, checked non-null; a wait of no time.
            } else if !process.is_null() && unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0 {
                Some(End::ProcessGone)
            } else {
                None
            };
            if let Some(w) = why {
                // SAFETY: cancel our own operation, then wait for it to finish with `ov`.
                unsafe {
                    CancelIoEx(h, ov);
                    let mut n = 0u32;
                    GetOverlappedResult(h, ov, &mut n, 1);
                }
                return w;
            }
        }
    }

    pub struct Event(pub HANDLE);
    impl Drop for Event {
        fn drop(&mut self) {
            // SAFETY: the handle this owns, closed once, on drop.
            unsafe { CloseHandle(self.0) };
        }
    }

    pub fn event() -> Event {
        // SAFETY: an unnamed manual-reset event.
        Event(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })
    }

    pub fn overlapped(ev: &Event) -> OVERLAPPED {
        // SAFETY: all-zero is a valid OVERLAPPED.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        ov.hEvent = ev.0;
        ov
    }

    /// The app's pipe, listening: the connect is under way before the helper is launched, so a
    /// helper that connects at once, and maybe ends at once, is still seen connecting.
    pub struct Listening {
        h: HANDLE,
        _ev: Event,
        ov: Box<OVERLAPPED>,
        /// The connect is still under way (cancelled when this goes).
        pending: bool,
    }

    impl Drop for Listening {
        fn drop(&mut self) {
            if self.pending {
                // SAFETY: cancel our own connect, then wait for it to finish with `ov`, which
                // lives until the fields go, after this.
                unsafe {
                    CancelIoEx(self.h, &*self.ov);
                    let mut n = 0u32;
                    GetOverlappedResult(self.h, &*self.ov, &mut n, 1);
                }
            }
        }
    }

    /// Start listening on `server` (it must outlive the result). Someone already connected is
    /// fine here: the client check after the launch tells who it is.
    pub fn listen(server: &Server) -> Result<Listening, String> {
        let ev = event();
        let mut ov = Box::new(overlapped(&ev));
        // SAFETY: an overlapped connect on our pipe; `ov` is boxed, so it stays put until the
        // connect is done or cancelled (`Listening`'s drop).
        let c = unsafe { ConnectNamedPipe(server.h, &mut *ov) };
        // SAFETY: no arguments: this thread's last error.
        let err = unsafe { GetLastError() };
        let pending = if c != 0 || err == ERROR_PIPE_CONNECTED {
            false
        } else if err == ERROR_IO_PENDING {
            true
        } else {
            return Err(format!("the pipe did not wait ({})", std::io::Error::from_raw_os_error(err as i32)));
        };
        Ok(Listening { h: server.h, _ev: ev, ov, pending })
    }

    /// The relaunch: this exe (from its final path), elevated, with the job's arguments. Blocks
    /// until the UAC prompt is answered. Ok(process handle), or Err(Win32 code): 1223 is "no".
    pub fn relaunch(job: Job, pipe: &str, hwnd: isize) -> Result<HANDLE, u32> {
        use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};
        use windows_sys::Win32::UI::Shell::{SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
        let mut file = launch_path().ok_or(2u32)?;
        file.push(0);
        let params = crate::host::wide(&super::args(job, pipe).join(" "));
        let verb = crate::host::wide("runas");
        // SAFETY: COM for the shell on this thread; the struct's strings outlive the call.
        unsafe {
            CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32);
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
            info.hwnd = hwnd as *mut _;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = params.as_ptr();
            info.nShow = 0; // SW_HIDE: the helper has no window anyway
            if ShellExecuteExW(&mut info) == 0 {
                return Err(GetLastError());
            }
            if info.hProcess.is_null() {
                return Err(ERROR_INVALID_HANDLE);
            }
            Ok(info.hProcess)
        }
    }

    struct Proc(HANDLE);
    impl Drop for Proc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: the handle this owns, closed once, on drop.
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// One job, start to end, on the calling (worker) thread.
    pub fn run_job(job: Job, epoch: u64, items: &[Sealed], hwnd: isize, connected: &dyn Fn() -> bool) -> Result<Answer, ElevError> {
        let request = encode_request(epoch, job, items).map_err(ElevError::NotStarted)?;
        let server = create().map_err(ElevError::NotStarted)?;
        let started = Instant::now();
        // The helper may run as another account's administrator (a password typed at the
        // prompt): let it check this process. If that fails, the helper says so by its exit code.
        let _ = admit_admins();
        let listening = listen(&server).map_err(ElevError::NotStarted)?;
        let process = match relaunch(job, &server.name, hwnd) {
            Ok(p) => Proc(p),
            Err(1223) => return Err(ElevError::Declined),
            Err(e) => return Err(ElevError::NotStarted(format!("the helper did not start ({})", std::io::Error::from_raw_os_error(e as i32)))),
        };
        // SAFETY: the helper's process handle, held by `process`.
        let pid = unsafe { GetProcessId(process.0) };
        serve(&server, listening, process.0, pid, started + CONNECT_WAIT, job, epoch, items.len(), &request, connected)
    }

    /// How long the app waits for a helper that broke off to end, to read why from its exit code.
    /// Only a failure waits this long; a helper ending on its own takes far less, even on a busy PC.
    const ENDED_WAIT: u32 = 5000;

    /// The exit code of `process` once it has ended, waiting at most `ENDED_WAIT` (None: still
    /// running, no handle, or not readable).
    fn ended(process: HANDLE) -> Option<u32> {
        if process.is_null() {
            return None;
        }
        // SAFETY: a process handle the caller holds open; a bounded wait.
        if unsafe { WaitForSingleObject(process, ENDED_WAIT) } != WAIT_OBJECT_0 {
            return None;
        }
        let mut code = 0u32;
        // SAFETY: the same handle and an out value.
        (unsafe { GetExitCodeProcess(process, &mut code) } != 0 && code != 259).then_some(code)
    }

    /// Wait for the helper (`pid`, started as `process`) to connect on `l` until `deadline`,
    /// check it is that process running this exe, hear its hello, then send the request and read
    /// the answer until Done.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn serve(server: &Server, mut l: Listening, process: HANDLE, pid: u32, deadline: Instant, job: Job, epoch: u64, n_items: usize, request: &[u8], connected: &dyn Fn() -> bool) -> Result<Answer, ElevError> {
        if l.pending {
            let end = wait(server.h, &mut l.ov, deadline, process);
            // Done, or cancelled and finished by `wait`.
            l.pending = false;
            match end {
                End::Done(_) => {}
                End::Deadline => return Err(ElevError::NotStarted("the helper did not connect within 2 minutes".into())),
                // The helper found no pipe it could open, or found something other than this
                // app at the other end, or could not open this app to check it: its code says.
                End::ProcessGone => return Err(ElevError::NotStarted(gone_before_connect(ended(process)))),
                End::Error(e) => return Err(ElevError::NotStarted(format!("the pipe failed ({})", std::io::Error::from_raw_os_error(e as i32)))),
            }
        }
        drop(l);
        // Who connected: the process we started (by id), running this exe, asked through the
        // handle the launch gave back (a helper running as another account's administrator
        // refuses to be opened again by its id).
        let mut client = 0u32;
        // SAFETY: our pipe handle and an out value.
        let ok = unsafe { GetNamedPipeClientProcessId(server.h, &mut client) } != 0;
        let same = match (own_exe(), image_of_handle(process)) {
            (Some(a), Some(b)) => same_file(&a, &b),
            _ => false,
        };
        if !(ok && client == pid && same) {
            if ok && client != pid {
                return Err(ElevError::NotStarted(STRANGER.into()));
            }
            // Our helper, or a client already gone: a helper that ended says why by its code.
            return Err(ElevError::NotStarted(match ended(process) {
                Some(code) => gone_before_connect(Some(code)),
                None if ok => unchecked_helper(),
                None => STRANGER.into(),
            }));
        }
        let mut dec = Decoder::new(epoch, n_items);
        let mut buf = vec![0u8; 64 * 1024];
        let hello_by = Instant::now() + Duration::from_secs(15);
        // Hello first.
        let mut pending: Vec<Msg> = Vec::new();
        while !pending.iter().any(|m| matches!(m, Msg::Hello { .. })) {
            let n = match read(server, &mut buf, hello_by, process) {
                Ok(n) => n,
                // A helper that could not check this app ends before its hello, the request never
                // sent: said in plain words.
                Err(e) => {
                    return Err(ElevError::NotStarted(match ended(process) {
                        Some(EXIT_NO_REACH) => gone_before_connect(Some(EXIT_NO_REACH)),
                        _ => format!("the helper said nothing ({e})"),
                    }));
                }
            };
            pending.extend(dec.push(&buf[..n]).map_err(ElevError::NotStarted)?);
        }
        // No pending records on disk: no request (the helper, hearing nothing, ends).
        if !connected() {
            return Err(ElevError::NotStarted(super::NOT_SENT.into()));
        }
        // The request.
        {
            let ev = event();
            let mut ov = overlapped(&ev);
            // SAFETY: an overlapped write of `request`, waited for below before it is dropped.
            let r = unsafe { WriteFile(server.h, request.as_ptr(), request.len() as u32, std::ptr::null_mut(), &mut ov) };
            // SAFETY: no arguments: this thread's last error.
            let e = unsafe { GetLastError() };
            if r == 0 && e != ERROR_IO_PENDING {
                return Err(ElevError::Broken(format!("the request did not go out ({})", std::io::Error::from_raw_os_error(e as i32))));
            }
            if r == 0 && !matches!(wait(server.h, &mut ov, Instant::now() + Duration::from_secs(10), process), End::Done(_)) {
                return Err(ElevError::Broken("the request did not go out".into()));
            }
        }
        let end = Instant::now() + job.limit() + Duration::from_secs(5);
        let mut items: Vec<Option<ItemResult>> = vec![None; n_items];
        let mut tasks: Vec<TaskRaw> = Vec::new();
        let mut unread: Vec<String> = Vec::new();
        let mut own: Vec<(u8, bool)> = Vec::new();
        loop {
            for m in pending.drain(..) {
                match m {
                    Msg::Hello { .. } => {}
                    Msg::Task { task, .. } => tasks.push(task),
                    Msg::Unread { text, .. } => unread.push(text),
                    Msg::Own { index, own: o, .. } => own.push((index, o)),
                    Msg::Item { index, outcome, found, unkept, .. } => items[index as usize] = Some((outcome, found, unkept)),
                    Msg::Done { code, .. } => {
                        return match (job, code) {
                            (Job::ScanTasks, done::OK) => Ok(Answer::Tasks(tasks, unread, own)),
                            (_, done::OK) => Ok(Answer::Items(items)),
                            (_, done::BAD_REQUEST) => Err(ElevError::Broken("the helper refused the request".into())),
                            _ => Err(ElevError::Broken("the helper could not do the job".into())),
                        };
                    }
                }
            }
            let n = match read(server, &mut buf, end, process) {
                Ok(n) => n,
                // Gone before Done: a task list is incomplete (no answer); items without a result
                // are unknown (None), settled by the journal against the live data.
                Err(e) => return if job == Job::ScanTasks { Err(ElevError::Broken(e)) } else { Ok(Answer::Items(items)) },
            };
            match dec.push(&buf[..n]) {
                Ok(msgs) => pending.extend(msgs),
                Err(e) => return if job == Job::ScanTasks { Err(ElevError::Broken(e)) } else { Ok(Answer::Items(items)) },
            }
        }
    }

    /// One overlapped read: bytes, or why none came.
    fn read(server: &Server, buf: &mut [u8], deadline: Instant, process: HANDLE) -> Result<usize, String> {
        loop {
            let ev = event();
            let mut ov = overlapped(&ev);
            // SAFETY: an overlapped read into `buf`, waited for below before `buf` is touched.
            let r = unsafe { ReadFile(server.h, buf.as_mut_ptr(), buf.len() as u32, std::ptr::null_mut(), &mut ov) };
            // SAFETY: no arguments: this thread's last error.
            let err = unsafe { GetLastError() };
            let n = if r != 0 {
                let mut n = 0u32;
                // SAFETY: the read above completed at once; this only collects its count.
                unsafe { GetOverlappedResult(server.h, &ov, &mut n, 1) };
                n
            } else if err == ERROR_IO_PENDING {
                match wait(server.h, &mut ov, deadline, process) {
                    End::Done(n) => n,
                    End::Deadline => return Err("the helper ran out of time".into()),
                    End::ProcessGone => return Err("the helper ended".into()),
                    End::Error(_) => return Err("the helper went away".into()),
                }
            } else {
                return Err("the helper went away".into());
            };
            if n > 0 {
                return Ok(n as usize);
            }
        }
    }

    // ---------- the helper's side ----------

    /// The helper's end of the pipe (synchronous: one thread reads and writes).
    pub struct Client(pub HANDLE);
    impl Drop for Client {
        fn drop(&mut self) {
            // SAFETY: the handle this owns, closed once, on drop.
            unsafe { CloseHandle(self.0) };
        }
    }

    impl Client {
        pub fn send(&self, m: &Msg) -> bool {
            let b = encode(m);
            let mut n = 0u32;
            // SAFETY: a synchronous write of `b`.
            unsafe { WriteFile(self.0, b.as_ptr(), b.len() as u32, &mut n, std::ptr::null_mut()) != 0 && n as usize == b.len() }
        }

        /// The request: one message, read whole (at most its cap).
        pub fn request(&self) -> Option<Vec<u8>> {
            let mut head = [0u8; 5];
            if !self.read_exact(&mut head) || head[0] != KIND_REQUEST {
                return None;
            }
            let len = u32::from_le_bytes(head[1..5].try_into().ok()?) as usize;
            if len > CAP_REQUEST {
                return None;
            }
            let mut body = vec![0u8; len];
            if !self.read_exact(&mut body) {
                return None;
            }
            let mut all = head.to_vec();
            all.extend_from_slice(&body);
            Some(all)
        }

        fn read_exact(&self, buf: &mut [u8]) -> bool {
            let mut got = 0usize;
            while got < buf.len() {
                let mut n = 0u32;
                // SAFETY: a synchronous read into the rest of `buf`.
                if unsafe { ReadFile(self.0, buf[got..].as_mut_ptr(), (buf.len() - got) as u32, &mut n, std::ptr::null_mut()) } == 0 || n == 0 {
                    return false;
                }
                got += n as usize;
            }
            true
        }
    }

    /// Connect to the app's pipe, identification-level only (the app cannot act as us), and
    /// check that its server is this exe. Err: the exit code, `EXIT_NO_REACH` when the app's
    /// process could not be opened to check it, else 5.
    pub fn connect(pipe: &str) -> Result<Client, u32> {
        let w = crate::host::wide(pipe);
        for _ in 0..3 {
            // SAFETY: a NUL-terminated name; the handle is ours.
            let h = unsafe { CreateFileW(w.as_ptr(), GENERIC_READ | GENERIC_WRITE, 0, std::ptr::null(), OPEN_EXISTING, SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, std::ptr::null_mut()) };
            if h == INVALID_HANDLE_VALUE {
                // SAFETY: no arguments: this thread's last error.
                if unsafe { GetLastError() } == ERROR_PIPE_BUSY {
                    // SAFETY: a NUL-terminated name; a bounded wait.
                    unsafe { WaitNamedPipeW(w.as_ptr(), 2000) };
                    continue;
                }
                return Err(5);
            }
            let c = Client(h);
            let mut server = 0u32;
            // SAFETY: our pipe handle and an out value.
            if unsafe { GetNamedPipeServerProcessId(h, &mut server) } == 0 {
                return Err(5);
            }
            let mine = own_exe().ok_or(5u32)?;
            let theirs = image_of(server).ok_or(EXIT_NO_REACH)?;
            return if same_file(&mine, &theirs) { Ok(c) } else { Err(5) };
        }
        Err(5)
    }

    /// The helper's work once connected: read the request, do it, answer, say done.
    pub fn work(client: &Client, job: Job, m: &dyn Machine) -> i32 {
        let Some(bytes) = client.request() else { return 2 };
        let (epoch, items) = match decode_request(&bytes, job) {
            Ok(x) => x,
            Err(_) => {
                // The epoch, if it can be read, so the app hears the refusal.
                let epoch = bytes.get(5..13).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes).unwrap_or(0);
                client.send(&Msg::Done { epoch, code: done::BAD_REQUEST });
                return 2;
            }
        };
        if job == Job::ScanTasks {
            let (tasks, unread) = match m.tasks() {
                Ok(x) => x,
                Err(_) => {
                    client.send(&Msg::Done { epoch, code: done::FAILED });
                    return 0;
                }
            };
            for mut t in tasks.into_iter().take(MAX_TASKS) {
                // The app may not look at a hidden task's file itself.
                t.file_created = crate::recent::task_file_created(m, &t.path);
                if !client.send(&Msg::Task { epoch, task: t }) {
                    return 5;
                }
            }
            // What the walk could not read comes over too (the app shows it): at most
            // MAX_UNREAD notes, counted apart from the tasks.
            for text in unread.into_iter().take(MAX_UNREAD) {
                if !client.send(&Msg::Unread { epoch, text }) {
                    return 5;
                }
            }
            // Windows' own hidden services, read with administrator rights: the keys this
            // account is denied by design read here (the Full scan).
            for (index, own) in crate::unlisted::verdicts(m) {
                if !client.send(&Msg::Own { epoch, index, own }) {
                    return 5;
                }
            }
        } else {
            for (i, (c, seal)) in items.iter().enumerate() {
                let (outcome, found, unkept) = item(m, c, seal);
                if !client.send(&Msg::Item { epoch, index: i as u16, outcome, found, unkept }) {
                    return 5;
                }
            }
        }
        client.send(&Msg::Done { epoch, code: done::OK });
        0
    }
}

#[cfg(windows)]
pub use sys::{elevated, own_exe, raised, same_file};

/// The helper's whole life (`VibeScamCheck.exe --helper <job> <pipe>`): the exit code.
/// 2: bad arguments or request, 3: not elevated, 4: the hard limit, 5: the pipe or its server was
/// wrong, 6 (`EXIT_NO_REACH`): the app's process could not be opened to check it (another
/// account's administrator, kept out), before anything was asked of it.
#[cfg(windows)]
pub fn run_helper(args: &[String]) -> i32 {
    let Some((job, pipe)) = parse_args(args) else { return 2 };
    if !elevated() {
        return 3;
    }
    let limit = job.limit();
    std::thread::spawn(move || {
        std::thread::sleep(limit);
        // SAFETY: ends this process; Windows closes its handles with it.
        unsafe { windows_sys::Win32::System::Threading::ExitProcess(4) };
    });
    let client = match sys::connect(&pipe) {
        Ok(c) => c,
        Err(code) => return code as i32,
    };
    if !client.send(&Msg::Hello { pid: std::process::id() }) {
        return 5;
    }
    sys::work(&client, job, &crate::machine::SystemMachine::new())
}

/// Live checks in Windows Sandbox (dev-hooks builds only): `--dev-job <what> <out file> ...` runs
/// one job through the real helper (this exe relaunched with `runas`, the user-only pipe, both
/// identity checks) and writes what came back to `<out file>`, one item per line (`{:?}` of its
/// `ItemResult`). Exit 0 when it ran; 3, with `nothing sent: <why>` in `<out file>`, when there
/// was no item to send (an entry already off has no switch-off).
///
/// - `scan-tasks <out>`
/// - `startup-set <out> <name>` (the 64-bit HKLM Run value), `task-set <out> <path>`,
///   `service-disable <out> <name>`, `policy-remove <out> <chrome|edge|brave> <value>`: a switch-off
///   or removal bound to the entry as it reads now (as the app binds it), sealed with a fresh
///   record id (written out as `record <hex>`); its Undo, as the app's journal would make it, goes
///   to `<out>.undo` (JSON).
/// - `undo <out> <hex> <undo file>`: that Undo, naming the record `<hex>`, in its own job.
#[cfg(feature = "dev-hooks")]
pub fn dev_job(args: &[String]) -> i32 {
    use crate::actions::{Read, undo_of};
    use crate::autostart::pc::Pc;
    let (Some(what), Some(out)) = (args.first(), args.get(1)) else { return 2 };
    let arg = |i: usize| args.get(i).map(String::as_str);
    let m = crate::machine::SystemMachine::new();
    let fresh = sys::random16().unwrap_or([7; 16]);
    // No item to send: said in the out file, so a step that cannot run says why.
    let none = |why: &str| {
        let _ = std::fs::write(out, format!("nothing sent: {why}"));
        3
    };
    // The job, its one item, and (a change) the reading its Undo is bound to.
    let (job, item, read): (Job, Option<Sealed>, Option<Read>) = match (what.as_str(), arg(2), arg(3)) {
        ("scan-tasks", ..) => (Job::ScanTasks, None, None),
        ("startup-set", Some(n), _) => {
            let Some(e) = crate::autostart::run::scan(&m, Location::RunMachine).ok().and_then(|v| v.into_iter().find(|e| e.name == n)) else { return none("no such Run value") };
            let Some((c, read)) = crate::actions::switch_off(&e, m.now()) else { return none("no switch-off (off already, or no switch)") };
            (Job::StartupSet, Some((c, Seal::Record(fresh))), Some(read))
        }
        ("task-set", Some(p), _) => {
            let Some(e) = m.task(p).ok().flatten().and_then(|t| crate::autostart::scan::task_entry(&m, &t)) else { return none("no such task, or it does not start with the PC") };
            let Some((c, read)) = crate::actions::switch_off(&e, m.now()) else { return none("no switch-off (off already, or no switch)") };
            (Job::TaskSet, Some((c, Seal::Record(fresh))), Some(read))
        }
        ("service-disable", Some(n), _) => {
            let Ok((s, fresh_read, ..)) = crate::actions::service_now(&m, n) else { return none("no such service, or it could not be read") };
            let (c, read) = crate::actions::service_off(n, s.start, s.delayed, &fresh_read);
            (Job::ServiceDisable, Some((c, Seal::Record(fresh))), Some(read))
        }
        ("policy-remove", Some(b), Some(v)) => {
            let Some(browser) = [Kind::Chrome, Kind::Edge, Kind::Brave].into_iter().find(|k| k.name().eq_ignore_ascii_case(b)) else { return 2 };
            let key = crate::browsers::policies::forcelist_key(browser, Hive::Machine);
            let n: Vec<u16> = v.encode_utf16().collect();
            let Some(data) = m.reg_value(Hive::Machine, &key, &n).ok().flatten().and_then(|(k, d)| crate::autostart::pc::reg_text(k, &d)) else { return none("no such policy value") };
            (Job::PolicyRemove, Some((Change::PolicyRemove { browser, hive: Hive::Machine, value: v.into(), data }, Seal::Record(fresh))), None)
        }
        ("undo", Some(h), Some(file)) => {
            let Some(id) = crate::records::parse_hex(h) else { return 2 };
            let Some(c) = std::fs::read(file).ok().and_then(|b| serde_json::from_slice::<Change>(&b).ok()) else { return 2 };
            let Some(job) = c.job() else { return 2 };
            (job, Some((c, Seal::Undo(id))), None)
        }
        _ => return 2,
    };
    let items: Vec<Sealed> = item.into_iter().collect();
    let r = SystemElevator.run(job, 7, &items, 0, &|| true);
    let mut text = match &r {
        Ok(Answer::Tasks(t, unread, own)) => format!("tasks {} unread {} own {own:?}", t.len(), unread.len()),
        // The item's own result, `(Done, None, None)` (None: the helper ended before it answered).
        Ok(Answer::Items(v)) => v.iter().map(|x| x.as_ref().map_or_else(|| "no answer".to_string(), |r| format!("{r:?}"))).collect::<Vec<_>>().join("\n"),
        Err(e) => format!("error {}", e.words()),
    };
    if let Some((c, Seal::Record(id))) = items.first() {
        text.push_str(&format!("\nrecord {}", crate::records::hex(id)));
        let found = match &r {
            Ok(Answer::Items(v)) => v.first().cloned().flatten().and_then(|x| x.1),
            _ => None,
        };
        if let Ok(u) = undo_of(&crate::records::as_made(c, found), read.as_ref()) {
            let _ = std::fs::write(format!("{out}.undo"), serde_json::to_vec(&u).unwrap_or_default());
        }
    }
    let _ = std::fs::write(out, text);
    0
}
