//! Finding the remote-access tools of the list on this PC, every way each one shows: installed
//! (an Uninstall entry), a service (start type, state, the relay host where its image path names
//! one), running (a process whose image matches by signer or name), starting with Windows (a
//! scanner entry whose target matches), a portable copy (an .exe in Downloads, the Desktop or
//! Temp, any age), and unattended access set up (a hint matched; unknown when its file or key
//! cannot be read). One hit per tool, listing every way. The signer is the main match (a renamed
//! exe keeps its signature); a name match catches unsigned and broken copies, which are worse.
//! Pure: the reads come in, the hits go out.

use super::list::{Hint, List, Tool};
use crate::autostart::pc::{Pc, Service};
use crate::autostart::{Entry, Location, SignInfo, Signer, cmdline};
use crate::machine::{Machine, Proc};
use crate::recent::{Folder, Installed, SavedFolder};
use std::path::{Path, PathBuf};

/// A service with the file it runs, and its reading (`autostart::def::service`: which service it
/// is and all of what it runs), what its Disable is bound to. None for a driver (no switch).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Svc {
    pub s: Service,
    pub target: Option<PathBuf>,
    pub read: Option<crate::autostart::def::Fresh>,
    /// Read from the registry: the service manager's list leaves it out and this account cannot
    /// open it (`unlisted`, RSC6-6). For the detection only: never a Disable, never a reading.
    pub hidden: bool,
}

/// Every service with its file (the scanner's rules: svchost's ServiceDll, drivers' paths) and
/// its reading.
pub fn services_with_targets(pc: &dyn Pc, all: Vec<Service>) -> Vec<Svc> {
    all.into_iter()
        .map(|s| {
            let t = crate::autostart::services::target(pc, &s);
            let read = (!s.driver()).then(|| crate::autostart::def::service(pc, &s, t.as_ref().is_some_and(crate::autostart::services::hosted)));
            Svc { target: t.and_then(|t| t.target), read, s, hidden: false }
        })
        .collect()
}

/// A hint as read on this PC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HintRead {
    pub tool: usize,
    pub hint: Hint,
    /// Ok(true): set up; Ok(false): not; Err: its file or key could not be read.
    pub state: Result<bool, String>,
    /// The relay hosts a service names (ScreenConnect's `h=`).
    pub relays: Vec<String>,
}

/// A query value of a service's image path (`"...ClientService.exe" "?e=Access&h=relay.x&p=443"`),
/// cleaned; percent-escapes decoded.
pub fn query_value(image: &str, key: &str) -> Option<String> {
    let q = image.split('?').nth(1)?;
    let q = q.trim_end_matches(['"', ' ']);
    for pair in q.split('&') {
        // A bare flag (`&nowait&`) is no pair: skipped, not the end of the search.
        let Some((k, v)) = pair.split_once('=') else { continue };
        if k.eq_ignore_ascii_case(key) {
            let mut out = Vec::new();
            let b = v.as_bytes();
            let mut i = 0;
            while i < b.len() {
                if b[i] == b'%'
                    && let (Some(h), Some(l)) = (b.get(i + 1).and_then(|c| (*c as char).to_digit(16)), b.get(i + 2).and_then(|c| (*c as char).to_digit(16))) {
                        out.push((h * 16 + l) as u8);
                        i += 3;
                        continue;
                    }
                out.push(b[i]);
                i += 1;
            }
            let t = crate::text::clean_max(&String::from_utf8_lossy(&out), 200);
            return (!t.is_empty()).then_some(t);
        }
    }
    None
}

/// Read every tool's unattended-access hints on this PC.
pub fn read_hints(m: &dyn Machine, list: &List, services: &[Svc]) -> Vec<HintRead> {
    let mut out = Vec::new();
    for (ti, t) in list.tools.iter().enumerate() {
        for h in &t.unattended {
            let (state, relays) = match h {
                Hint::FileContains { path, text } => {
                    let p = PathBuf::from(cmdline::expand(path, &|v| m.env(v)));
                    let st = match crate::recent::read_text(m, &p, 1 << 20) {
                        Ok(Some(body)) => Ok(body.lines().any(|l| l.trim_start().starts_with(text.as_str()) || l.contains(text.as_str()))),
                        Ok(None) => Ok(false),
                        Err(e) => Err(e),
                    };
                    (st, Vec::new())
                }
                Hint::RegValue { hive, key, value } => {
                    let n: Vec<u16> = value.encode_utf16().collect();
                    (m.reg_value(*hive, key, &n).map(|v| v.is_some()), Vec::new())
                }
                Hint::ServiceArg { service, key } => {
                    let matched: Vec<&Svc> = services.iter().filter(|s| crate::text::glob(service, &s.s.name)).collect();
                    let relays = matched.iter().filter_map(|s| query_value(&s.s.binary, key)).collect();
                    (Ok(!matched.is_empty()), relays)
                }
            };
            out.push(HintRead { tool: ti, hint: h.clone(), state, relays });
        }
    }
    out
}

/// One way a tool shows on this PC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Way {
    Installed { index: usize, name: String, version: Option<String>, place: String },
    /// `hidden`: one the service manager's list leaves out, read from the registry (RSC6-6).
    Service { name: String, display: String, start: u32, delayed: bool, state: u32, image: String, relay: Option<String>, hidden: bool },
    Running { pid: u32, start: u64, name: String, image: Option<PathBuf>, own: bool },
    /// A scanner entry (Run key, startup folder, logon task) whose target matches.
    Starts { key: String, name: String, location: Location },
    Portable { path: PathBuf, folder: Folder, host: Option<String>, mark_error: Option<String> },
    Unattended { words: String, state: Result<bool, String>, relays: Vec<String> },
}

/// A tool found, every way it shows, and its copies that have no valid signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub tool: usize,
    pub ways: Vec<Way>,
    pub bad_copies: Vec<(PathBuf, Signer)>,
}

impl Hit {
    pub fn running(&self) -> bool {
        self.ways.iter().any(|w| matches!(w, Way::Running { .. }))
    }

    pub fn unattended(&self) -> bool {
        self.ways.iter().any(|w| matches!(w, Way::Unattended { state: Ok(true), .. }))
    }

    /// It starts with Windows: an automatic service, or a scanner entry.
    pub fn starts(&self) -> bool {
        self.ways.iter().any(|w| matches!(w, Way::Starts { .. }) || matches!(w, Way::Service { start: 0..=2, .. }))
    }

    pub fn installed(&self) -> bool {
        self.ways.iter().any(|w| matches!(w, Way::Installed { .. }))
    }

    pub fn portable(&self) -> bool {
        self.ways.iter().any(|w| matches!(w, Way::Portable { .. }))
    }
}

/// What the scan read, as the matcher needs it.
pub struct Inputs<'a> {
    pub installed: &'a [Installed],
    pub services: &'a [Svc],
    pub procs: &'a [Proc],
    pub entries: &'a [Entry],
    pub saved: &'a [SavedFolder],
    pub hints: &'a [HintRead],
    /// A file's signer as checked so far (None: not checked yet, or no answer).
    pub sign: &'a dyn Fn(&Path) -> Option<SignInfo>,
}

fn file_name(p: &Path) -> String {
    p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default()
}

/// A file is the tool's: its signer is one of the tool's, or its name matches.
fn file_is(t: &Tool, p: &Path, sign: Option<&SignInfo>) -> bool {
    if let Some(SignInfo { signer: Signer::SignedBy(n), .. }) = sign
        && t.signer_matches(n) {
            return true;
        }
    t.exe_matches(&file_name(p))
}

fn bad(sign: Option<&SignInfo>) -> Option<Signer> {
    match sign.map(|s| &s.signer) {
        Some(s @ (Signer::NotSigned | Signer::Broken(_))) => Some(s.clone()),
        _ => None,
    }
}

/// Every tool of `list` found in `inp`, in the list's order.
pub fn detect(list: &List, inp: &Inputs) -> Vec<Hit> {
    let mut hits = Vec::new();
    for (ti, t) in list.tools.iter().enumerate() {
        let mut h = Hit { tool: ti, ways: Vec::new(), bad_copies: Vec::new() };
        let note_bad = |h: &mut Hit, p: &Path, s: Option<&SignInfo>| {
            if let Some(b) = bad(s)
                && !h.bad_copies.iter().any(|(x, _)| x == p) {
                    h.bad_copies.push((p.to_path_buf(), b));
                }
        };
        for (i, p) in inp.installed.iter().enumerate() {
            let by_icon = p.icon.as_deref().is_some_and(|ic| {
                let s = (inp.sign)(ic);
                matches!(&s, Some(SignInfo { signer: Signer::SignedBy(n), .. }) if t.signer_matches(n))
            });
            if t.uninstall_matches(&p.name) || by_icon {
                h.ways.push(Way::Installed { index: i, name: crate::text::clean(&p.name), version: p.version.as_deref().map(crate::text::clean), place: p.place() });
            }
        }
        for s in inp.services {
            let sign = s.target.as_deref().and_then(|p| (inp.sign)(p));
            let by_file = s.target.as_deref().is_some_and(|p| file_is(t, p, sign.as_ref()));
            if t.service_matches(&s.s.name) || by_file {
                let relay = t.unattended.iter().find_map(|hint| match hint {
                    Hint::ServiceArg { service, key } if crate::text::glob(service, &s.s.name) => query_value(&s.s.binary, key),
                    _ => None,
                });
                h.ways.push(Way::Service { name: crate::text::clean(&s.s.name), display: crate::autostart::services::shown_name(&s.s), start: s.s.start, delayed: s.s.delayed, state: s.s.state, image: crate::text::clean(&s.s.binary), relay, hidden: s.hidden });
                if let Some(p) = &s.target {
                    note_bad(&mut h, p, sign.as_ref());
                }
            }
        }
        for p in inp.procs {
            let sign = p.image.as_deref().and_then(|i| (inp.sign)(i));
            let matched = match &p.image {
                Some(img) => file_is(t, img, sign.as_ref()),
                None => t.exe_matches(&p.name),
            };
            if matched {
                h.ways.push(Way::Running { pid: p.pid, start: p.start, name: crate::text::clean(&p.name), image: p.image.clone(), own: p.own });
                if let Some(img) = &p.image {
                    note_bad(&mut h, img, sign.as_ref());
                }
            }
        }
        for e in inp.entries {
            if e.location == Location::Service || e.location == Location::Driver {
                continue; // services are their own way above
            }
            let Some(tgt) = &e.target else { continue };
            let sign = (inp.sign)(tgt);
            if file_is(t, tgt, sign.as_ref()) {
                h.ways.push(Way::Starts { key: e.key.clone(), name: e.name.clone(), location: e.location });
                note_bad(&mut h, tgt, sign.as_ref());
            }
        }
        for f in inp.saved {
            for s in f.files.iter().filter(|s| s.exe()) {
                let sign = (inp.sign)(&s.path);
                if file_is(t, &s.path, sign.as_ref()) {
                    let (host, mark_error) = match &s.motw {
                        Ok(Some(m)) => (crate::machine::motw_host(m), None),
                        Ok(None) => (None, None),
                        Err(e) => (None, Some(e.clone())),
                    };
                    h.ways.push(Way::Portable { path: s.path.clone(), folder: s.folder, host, mark_error });
                    note_bad(&mut h, &s.path, sign.as_ref());
                }
            }
        }
        // Hints: a "yes" is a way of its own; an unknown one is said only beside other ways.
        let mut hint_ways = Vec::new();
        for r in inp.hints.iter().filter(|r| r.tool == ti) {
            match &r.state {
                Ok(true) => hint_ways.push(Way::Unattended { words: r.hint.words(), state: Ok(true), relays: r.relays.clone() }),
                Ok(false) => {}
                Err(e) => hint_ways.push(Way::Unattended { words: r.hint.words(), state: Err(e.clone()), relays: Vec::new() }),
            }
        }
        let has_yes = hint_ways.iter().any(|w| matches!(w, Way::Unattended { state: Ok(true), .. }));
        if !h.ways.is_empty() || has_yes {
            h.ways.extend(hint_ways);
            hits.push(h);
        }
    }
    hits
}
