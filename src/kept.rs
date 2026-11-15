//! "Keep on this PC": findings the user marked as wanted (`kept.json`, a state file), per PC by
//! MachineGuid and finding key, so Ted's own remote tool at a customer stops being flagged on the
//! next visit. Kept entries of another PC on the same stick are ignored here. Pure.
//!
//! What is kept is the finding as it was (SCAMCHECK-1), not its key alone: its risk facts
//! (running, starts with Windows, unattended access, the sites a profile allows, …), its files by
//! identity (FILE_ID_INFO, size, signer) and its number of copies. Anything new against that
//! (`Print::changes`) brings the finding back, said as "kept, but changed since".

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// One file of a kept finding, as it was.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FilePrint {
    /// The path as shown (cleaned); compared case-blind.
    pub path: String,
    /// The volume serial and file id (FILE_ID_INFO), hex; None: not known yet when kept.
    pub id: Option<String>,
    pub size: Option<u64>,
    /// Who signed it, in words; None: not checked yet when kept.
    pub signer: Option<String>,
}

/// What a finding was when it was kept.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Print {
    // offpc-ok: a URL as test data
    /// Its risk facts in words ("running now", "unattended access", "site https://x.example").
    pub facts: BTreeSet<String>,
    /// Every file it names.
    pub files: Vec<FilePrint>,
    /// Its portable copies.
    pub copies: usize,
}

/// What a kept finding is now against its print.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Diff {
    /// What is new, in words: any brings the finding back.
    pub changed: Vec<String>,
    /// Files updated at their kept path by the same definite signer (R-SCAMCHECK-8): said, still kept.
    pub updated: Vec<String>,
}

/// A signer in words that names who signed it for certain ("signed by X", "Microsoft").
fn definite(signer: &Option<String>) -> bool {
    signer.as_deref().is_some_and(|s| s == "Microsoft" || s.starts_with("signed by "))
}

impl Print {
    /// What `now` has that this print had not, in words; empty: nothing new (still kept).
    pub fn changes(&self, now: &Print) -> Vec<String> {
        self.compare(now).changed
    }

    /// `now` against this print. A fact that went away (it stopped running) is no change; a file
    /// is the same file by its identity, or by its path while its identity is not known now. A
    /// file kept before the signer answered for it is a change once the answer is in
    /// (R-SCAMCHECK-2: such a print never counts as kept). Another file at a kept path is a change,
    /// unless the same definite signer signed both (an update, R-SCAMCHECK-8).
    pub fn compare(&self, now: &Print) -> Diff {
        let mut d = Diff { changed: now.facts.iter().filter(|f| !self.facts.contains(*f)).cloned().collect(), updated: Vec::new() };
        let out = &mut d.changed;
        if now.copies > self.copies {
            out.push(format!("{} (kept with {})", crate::text::count(now.copies, "portable copy", "portable copies"), self.copies));
        }
        let same_path = |a: &FilePrint, b: &FilePrint| a.path.eq_ignore_ascii_case(&b.path);
        for f in &now.files {
            let by_id = f.id.as_ref().and_then(|id| self.files.iter().find(|k| k.id.as_ref() == Some(id)));
            let kept = by_id.or_else(|| self.files.iter().find(|k| same_path(k, f) && (k.id.is_none() || f.id.is_none())));
            match kept {
                Some(k) => {
                    if (k.id.is_none() && f.id.is_some()) || (k.size.is_none() && f.size.is_some()) || (k.signer.is_none() && f.signer.is_some()) {
                        out.push(format!("{} was not checked yet when it was kept", f.path));
                        continue;
                    }
                    if let (Some(a), Some(b)) = (k.size, f.size)
                        && a != b
                    {
                        out.push(format!("{} changed size", f.path));
                    }
                    if let (Some(a), Some(b)) = (&k.signer, &f.signer)
                        && a != b
                    {
                        out.push(format!("{}: now {b}", f.path));
                    }
                }
                None => match self.files.iter().find(|k| same_path(k, f)) {
                    Some(k) if definite(&k.signer) && k.signer == f.signer => d.updated.push(format!("{} ({}, as when kept)", f.path, f.signer.as_deref().unwrap_or_default())),
                    Some(_) => out.push(format!("{} is another file now", f.path)),
                    None => out.push(format!("another file: {}", f.path)),
                },
            }
        }
        d
    }
}

/// How many PCs' records a stick keeps (SEC-ScamCheck-4, RSC10-4): on a stick that visits many
/// customers, the PCs it was used on longest ago go from `seen.json`, `kept.json` and the journal
/// at the next start. A hundred keeps Kept and "new since the last look" for return visits (about
/// a year of two visits a week).
pub const MAX_PCS: usize = 100;

/// The PCs past the `MAX_PCS` this stick was used on most recently (`Kept::recent`, `current`
/// first), never `current`. Clock-free (RSC10-4): no PC's clock, ahead or behind, orders them.
/// A PC the order does not name (its last use was before the order was kept) is older than every
/// PC it names, but not orderable among its kind: such PCs go together, once the order alone
/// holds `MAX_PCS`, never some of them.
pub fn stale_pcs(seen: &crate::autostart::seen::Seen, journal: &crate::actions::Journal, kept: &Kept, current: &str) -> Vec<String> {
    // Linear (RSC11-4): one set for the order, however long the lists.
    let mut named: std::collections::HashSet<&str> = std::collections::HashSet::new();
    let order: Vec<&str> = std::iter::once(current).chain(kept.recent.iter().map(String::as_str)).filter(|pc| named.insert(pc)).collect();
    let mut gone: BTreeSet<&str> = order.iter().skip(MAX_PCS).copied().collect();
    if order.len() >= MAX_PCS {
        let known = seen.pcs.keys().chain(kept.pcs.keys()).map(String::as_str).chain(journal.records.iter().map(|r| r.pc.as_str()));
        gone.extend(known.filter(|pc| !named.contains(pc)));
    }
    gone.into_iter().map(str::to_string).collect()
}

/// The most PCs `Kept::recent` holds (RSC11-4): a start keeps no more, and a `kept.json` whose
/// list is longer is broken (read as nothing; the whole-files gate then drops no PC). Past
/// `MAX_PCS` a PC is stale whether named or not, so this only bounds the work.
pub const MAX_RECENT: usize = 10 * MAX_PCS;

/// `Kept::recent` as read: an error past `MAX_RECENT` entries, before reading more.
fn capped_recent<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
        type Value = Vec<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            write!(f, "at most {MAX_RECENT} PCs")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut a: A) -> Result<Vec<String>, A::Error> {
            let mut v = Vec::new();
            while let Some(pc) = a.next_element::<String>()? {
                if v.len() == MAX_RECENT {
                    return Err(serde::de::Error::custom(format!("more than {MAX_RECENT} PCs")));
                }
                v.push(pc);
            }
            Ok(v)
        }
    }
    d.deserialize_seq(V)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Kept {
    /// MachineGuid → finding key → the finding as it was kept.
    pub pcs: BTreeMap<String, BTreeMap<String, Print>>,
    /// The PCs this stick was started on, the most recent first (RSC10-4: `stale_pcs`), at most
    /// `MAX_RECENT` (RSC11-4).
    #[serde(deserialize_with = "capped_recent")]
    pub recent: Vec<String>,
}

impl Kept {
    pub fn prints(&self, pc: &str) -> BTreeMap<String, Print> {
        self.pcs.get(pc).cloned().unwrap_or_default()
    }

    pub fn is_kept(&self, pc: &str, key: &str) -> bool {
        self.pcs.get(pc).is_some_and(|s| s.contains_key(key))
    }

    /// Keep a finding as it is now (keeping it again takes its present state).
    pub fn keep(&mut self, pc: &str, key: &str, print: Print) {
        self.pcs.entry(pc.to_string()).or_default().insert(key.to_string(), print);
    }

    /// Started on `pc`: first in `recent`.
    pub fn started(&mut self, pc: &str) {
        self.recent.retain(|p| p != pc);
        self.recent.insert(0, pc.to_string());
        self.recent.truncate(MAX_RECENT);
    }

    /// Forget these PCs (`stale_pcs`).
    pub fn forget(&mut self, pcs: &[String]) {
        let pcs: std::collections::HashSet<&str> = pcs.iter().map(String::as_str).collect();
        self.pcs.retain(|pc, _| !pcs.contains(pc.as_str()));
        self.recent.retain(|pc| !pcs.contains(pc.as_str()));
    }

    pub fn unkeep(&mut self, pc: &str, key: &str) {
        if let Some(s) = self.pcs.get_mut(pc) {
            s.remove(key);
            if s.is_empty() {
                self.pcs.remove(pc);
            }
        }
    }
}
