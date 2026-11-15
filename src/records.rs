//! The helper's own undo records: every admin change it made, as it made it, kept where only
//! administrators can write (`HKLM\SOFTWARE\VibeScamCheck` on the real PC: one REG_BINARY value
//! per change, named by its 128-bit id; `Machine::undo_record_*`). The journal in the app's
//! data folder (the user's profile, or the stick) is for showing and history; an elevated Undo
//! trusts only these records, since that folder can be written without admin rights.
//!
//! A forward admin change carries a fresh id (the app picks it and keeps it in the journal
//! record as `seal`); once the change reads back as done, the helper records it under that id,
//! create-new. An Undo carries the id of the change it undoes; the helper refuses unless its
//! record holds a change whose undo (`actions::undo_of`) is exactly the one asked for. No record,
//! or records the helper cannot read or trust: no Undo as administrator, said so.
//!
//! A record holds the change as the helper made it and the helper's own reading of the entry
//! right after it (`read_after`: which entry it is and all of what it runs, `actions::Read`), the
//! binding its Undo needs; the request's word is never taken for it. Only a change that read back
//! as done is recorded (RB9-1), and only while the entry is still the one the change was bound to
//! (RB9-5). An undo of a switch or a service is then bound to that reading by its direction
//! (`actions::undo_of`), and only such an undo may lift the Windows-own task lock
//! (`actions::undo`, `switch::undo`).
//!
//! A record is good for one undo and for 30 days (Ted's call, 2026-10-27, RU-1): once its undo is
//! done the helper closes it in the same elevated step (`close`: marked used, or deleted when that
//! fails, RSC-2), and a used or expired record is refused. Expired records are pruned (on sight,
//! and with the oldest past `KEEP` at every new record); a used one stays as the "undone already"
//! answer until it expires. A record stamped more than `SKEW` ahead of the clock (the clock set
//! back after the change) is refused in its own words (`AHEAD`) and kept, never deleted or pruned
//! for it: it is good again once the clock has caught up, and ages from its stamp (VibeBoot's
//! RB10-4 rule, its a459d36). A record made before the helper kept
//! its reading still decodes (its switch bound to `switch::UNBOUND`), is refused in words
//! (`OLD_RECORD`) and pruned like any other.
//!
//! The real key is made by the helper with its own security (owner Administrators, a protected
//! DACL of SYSTEM and Administrators, nobody else) and its owner and DACL are checked before every
//! use (`admin_only`).

use crate::actions::{Change, NoUndo, Read, ServiceFound};
use crate::autostart::def;
use crate::autostart::switch::Outcome;
use crate::machine::Machine;
use serde::{Deserialize, Serialize};

pub type Id = [u8; 16];

pub const KEY: &str = r"SOFTWARE\VibeScamCheck";
/// The most records kept on a PC (the oldest go first).
pub const KEEP: usize = 500;
/// The largest record read back (a policy's data is at most 2 048 units).
pub const MAX_BYTES: usize = 64 * 1024;
/// A record's life: 30 days from the change (RU-1).
pub const MAX_AGE: i64 = 30 * 24 * 60 * 60;
/// How far ahead of the clock a record may be stamped and still be good (a clock set back a
/// little). One further ahead is refused until the clock catches up (RSC-5; VibeBoot's RB9-5 and
/// RB10-4 rule).
pub const SKEW: i64 = 24 * 60 * 60;
/// The journal's `seal` when the helper made the change but could not keep its record (RU-3).
pub const UNKEPT: &str = "unkept";

pub const NOT_RECORDED: &str = "the helper has no record of that change on this PC (it was made on another PC, or its record is gone), so it cannot undo it as administrator";
pub const USED: &str = "the helper's record says that change was undone already, so it cannot be undone again as administrator";
pub const EXPIRED: &str = "the helper's record of that change is more than 30 days old (records last 30 days), so it cannot undo it as administrator";
pub const AHEAD: &str = "the helper's record of that change is dated more than a day after this PC's clock (the clock was set back), so it cannot undo it as administrator until the clock is right";
/// Said in the app, with no prompt, when the journal's record of an admin change is past the
/// helper's record's life (RSC-1): the helper would refuse it after the prompt.
pub const EXPIRED_IN_APP: &str = "the change is more than 30 days old, and the helper's records of its changes last 30 days, so it cannot be undone as administrator (Task Manager's Startup tab, Task Scheduler or Services can switch it back on)";
/// Said in the app, with no prompt, when the journal's record of an admin change is dated more
/// than `SKEW` after the clock: the helper would refuse it (`AHEAD`) after the prompt.
pub const AHEAD_IN_APP: &str = "the change is dated more than a day after this PC's clock (the clock was set back), so it cannot be undone as administrator until the clock is right";
pub const OLD_RECORD: &str = "the helper's record of that change was made by an earlier VibeScamCheck that did not keep which entry it was, so it cannot undo it as administrator";
/// Why the helper keeps no record of a change it made: the entry read right after it is not the
/// one the change was bound to (RB9-5).
pub const REPLACED: &str = "right after the change the entry read as another one";
pub const NOT_AS_RECORDED: &str = "that undo is not what the helper recorded (the journal was changed since?): nothing was changed";
pub const NO_RECORDS: &str = "the helper's own undo records (HKLM\\SOFTWARE\\VibeScamCheck) could not be read or trusted";
/// Said in the app when a journal record names no helper record at all (no prompt is shown).
pub const NO_SEAL: &str = "the helper kept no record of this change (it was made before VibeScamCheck kept one): no undo as administrator";
/// Said in the app when the helper made the change but could not keep its record then (no prompt).
pub const NOT_KEPT: &str = "the helper could not keep its record of this change when it was made, so it cannot undo it as administrator";

/// Said at the time, in one note for a whole batch (RSC-3), when the helper made changes but
/// could not keep their records (RU-3): `(name, why)` each. None when there are none.
pub fn unkept_note(unkept: &[(String, String)]) -> Option<String> {
    gathered(unkept, |n, why| format!("{n}: done, but the helper could not keep its record of it ({why}), so this change cannot be undone as administrator."), |n, why| format!("{n} changes: done, but the helper could not keep their records ({why}), so they cannot be undone as administrator"))
}

/// Said at the time, in one note (RSC-2), when an undo was done but the helper could neither mark
/// its record used nor delete it: `(name, why)` each.
pub fn unclosed_note(unclosed: &[(String, String)]) -> Option<String> {
    gathered(unclosed, |n, why| format!("{n}: undone, but the helper could not close its record of the change ({why}): it stays good for one more undo as administrator, while the entry is as it recorded."), |n, why| format!("{n} undos: done, but the helper could not close their records ({why}): each stays good for one more undo as administrator, while its entry is as it recorded"))
}

/// One note for every `(name, why)`: the one's own words, or the count, the reasons (each once)
/// and the names.
fn gathered(all: &[(String, String)], one: impl Fn(&str, &str) -> String, many: impl Fn(usize, &str) -> String) -> Option<String> {
    match all {
        [] => None,
        [(n, why)] => Some(one(n, why)),
        _ => {
            let mut whys: Vec<&str> = Vec::new();
            for (_, w) in all {
                if !whys.contains(&w.as_str()) {
                    whys.push(w);
                }
            }
            Some(format!("{}: {}.", many(all.len(), &whys.join("; ")), all.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>().join(", ")))
        }
    }
}

/// One change the helper made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// Unix seconds when it was recorded (the oldest go first).
    pub at: i64,
    pub change: Change,
    /// Unix seconds when its undo was done: used, never again (RU-1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub used: Option<i64>,
    /// The helper's own reading of the entry right after the change (`read_after`), which the
    /// change's Undo is bound to. None: a policy (its data is its record), or a record made before
    /// the helper kept it (`OLD_RECORD`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read: Option<Read>,
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// A record made at `at` is past its 30 days at `now`.
pub fn expired(at: i64, now: i64) -> bool {
    now.saturating_sub(at) > MAX_AGE
}

/// A record made at `at` is stamped more than `SKEW` ahead of `now`: the clock was set back after
/// the change. Refused, never deleted for it (VibeBoot's RB10-4).
pub fn ahead(at: i64, now: i64) -> bool {
    at.saturating_sub(now) > SKEW
}

/// Which records go, of (made at, name): every expired one, then the oldest past `KEEP`. One
/// stamped ahead of the clock is not expired: it counts as the newest.
pub fn to_prune<N>(mut found: Vec<(i64, N)>, now: i64) -> Vec<N> {
    found.sort_by_key(|(at, _)| *at);
    let (old, live): (Vec<_>, Vec<_>) = found.into_iter().partition(|(at, _)| expired(*at, now));
    let extra = live.len().saturating_sub(KEEP);
    old.into_iter().chain(live.into_iter().take(extra)).map(|(_, n)| n).collect()
}

pub fn encode(r: &Record) -> Vec<u8> {
    serde_json::to_vec(r).unwrap_or_default()
}

/// Anything not exactly one record is None.
pub fn decode(b: &[u8]) -> Option<Record> {
    if b.len() > MAX_BYTES {
        return None;
    }
    serde_json::from_slice(b).ok()
}

pub fn hex(id: &Id) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// An id from its 32 lower-case hex digits (as `hex` writes it); None for anything else.
pub fn parse_hex(s: &str) -> Option<Id> {
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    let mut id = [0u8; 16];
    for (i, c) in s.as_bytes().chunks(2).enumerate() {
        id[i] = u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()?;
    }
    Some(id)
}

/// The change as the helper made it: a service's record says whether it ran (what its undo
/// starts again), as the app's journal does.
pub fn as_made(c: &Change, found: Option<ServiceFound>) -> Change {
    match (c, found) {
        (Change::ServiceDisable { name, old_start, old_delayed, def, .. }, Some(f)) => Change::ServiceDisable { name: name.clone(), old_start: *old_start, old_delayed: *old_delayed, ran: Some(f.ran), def: *def },
        _ => c.clone(),
    }
}

/// What the helper reads of the entry right after a change it made (done): its own reading, which
/// the change's Undo is bound to (never the request's word). It must still be the entry the
/// change was bound to (RB9-5: one replaced in between is not recorded). None for a change of
/// another kind (a policy: its data is its record). Err: no record, and why. A forward switch is
/// always a switch-off (`helper::Seal::fits`), so it is read as one.
pub fn read_after(m: &dyn Machine, c: &Change) -> Result<Option<Read>, String> {
    let fresh = match c {
        Change::Switch(r) => match crate::autostart::sys::step(|| def::read(m, r.location, &r.ident)) {
            Ok(Some(f)) if f.binds(r.def, Some(false)) => f,
            Ok(Some(_)) => return Err(REPLACED.into()),
            Ok(None) => return Err("it was gone right after the change".into()),
            Err(e) => return Err(format!("it could not be read right after the change ({e})")),
        },
        Change::ServiceDisable { name, def, .. } => match crate::autostart::sys::step(|| crate::actions::service_now(m, name)) {
            Ok((_, f, ..)) if f.binds(*def, Some(false)) => f,
            Ok(_) => return Err(REPLACED.into()),
            Err(Outcome::Refused(e) | Outcome::Failed(e)) => return Err(format!("it could not be read right after the change ({e})")),
            Err(Outcome::Done) => return Err("it could not be read right after the change".into()),
        },
        _ => return Ok(None),
    };
    Ok(Some(Read::of(&fresh)))
}

/// Record a change the helper made and that read back as done, under `id` (create-new: an id is
/// never reused), with its own reading of the entry (`read_after`).
pub fn record(m: &dyn Machine, id: &Id, c: &Change, found: Option<ServiceFound>) -> Result<(), String> {
    let read = read_after(m, c)?;
    m.undo_record_put(&hex(id), &encode(&Record { at: now(), change: as_made(c, found), used: None, read }))
}

/// Mark the record under `id` used once its undo is done (RU-1).
pub fn mark_used(m: &dyn Machine, id: &Id) -> Result<(), String> {
    let mut r = m.undo_record_get(&hex(id))?.and_then(|b| decode(&b)).ok_or("the record is gone")?;
    r.used = Some(now());
    m.undo_record_replace(&hex(id), &encode(&r))
}

/// Close the record under `id` once its undo is done: marked used (the "undone already" answer
/// for a second try), else deleted (RSC-2: a record left good would let a rewritten journal aim
/// at it once more; with it gone the answer is `NOT_RECORDED`). Err: neither could be done, why
/// (said with the undo's result).
pub fn close(m: &dyn Machine, id: &Id) -> Result<(), String> {
    match mark_used(m, id) {
        Ok(()) => Ok(()),
        Err(mark) => m.undo_record_delete(&hex(id)).map_err(|del| format!("{mark}; {del}")),
    }
}

/// Whether `undo` is exactly the undo of the change the helper recorded under `id`, bound to the
/// helper's own reading by its direction (`actions::undo_of`); why not, in words. Unknown
/// (unreadable, untrusted, garbled) is its own answer, never a yes. A record that was used
/// already, is past its 30 days (deleted here), is stamped ahead of the clock (kept: `AHEAD`), or
/// was made before the helper kept its reading, is refused too.
pub fn check_undo(m: &dyn Machine, id: &Id, undo: &Change) -> Result<(), String> {
    match m.undo_record_get(&hex(id)) {
        Err(e) => Err(format!("{NO_RECORDS} ({e})")),
        Ok(None) => Err(NOT_RECORDED.into()),
        Ok(Some(b)) => match decode(&b) {
            None => Err(format!("{NO_RECORDS} (a record is garbled)")),
            Some(r) if r.used.is_some() => Err(USED.into()),
            Some(r) if expired(r.at, now()) => {
                let _ = m.undo_record_delete(&hex(id));
                Err(EXPIRED.into())
            }
            Some(r) if ahead(r.at, now()) => Err(AHEAD.into()),
            Some(r) => match crate::actions::undo_of(&r.change, r.read.as_ref()) {
                Ok(u) if u == *undo => Ok(()),
                Ok(_) => Err(NOT_AS_RECORDED.into()),
                Err(NoUndo::NoDefinition | NoUndo::NoCore) => Err(OLD_RECORD.into()),
                Err(e) => Err(format!("the helper's record of that change cannot be undone: {}", e.words())),
            },
        },
    }
}

/// Whose an ACE or owner is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Who {
    System,
    Admins,
    Other,
}

/// One ACE as read: its type, flags, access mask and whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ace {
    pub kind: u8,
    pub flags: u8,
    pub mask: u32,
    pub who: Who,
}

const ACCESS_DENIED: u8 = 1;
const INHERIT_ONLY: u8 = 8;
/// Every right that changes a key or its values or security: set value, create subkey, create
/// link, delete, write DAC, write owner, generic write, generic all, maximum allowed.
pub const WRITE_RIGHTS: u32 = 0x2 | 0x4 | 0x20 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x4000_0000 | 0x1000_0000 | 0x0200_0000;

/// Only SYSTEM and Administrators can change the key: owned by one of them (an owner can always
/// rewrite the DACL), a DACL (none would let everyone in), and no ACE that applies to the key
/// and is not a deny gives anyone else a write right. An ACE of a type other than allow or deny
/// is judged as an allow (callback and object ACEs are not expected here).
pub fn admin_only(owner: Who, dacl: Option<&[Ace]>) -> bool {
    if owner == Who::Other {
        return false;
    }
    let Some(aces) = dacl else { return false };
    !aces.iter().any(|a| a.kind != ACCESS_DENIED && a.flags & INHERIT_ONLY == 0 && a.mask & WRITE_RIGHTS != 0 && a.who == Who::Other)
}
