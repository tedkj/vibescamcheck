//! Every word of the findings sheet, in one table. `{0}`, `{1}` … are filled in by `sheet.rs`.
//! The app is English only (Ted, 2026-11-04). The verdict's parts (`v_…`) are written here once
//! for every surface: the window's summary and the sheet both take them
//! (`findings::verdict_parts`).

/// (key, text).
pub const TEXT: &[(&str, &str)] = &[
    // ---- the head ----
    ("title", "Scam check"),
    ("file", "Scam check"),
    ("pc", "PC"),
    ("checked_at", "Checked"),
    ("period", "Looking back"),
    ("days", "{0} days"),
    ("day", "1 day"),
    ("customer", "Customer"),
    ("tech", "Technician"),
    ("user", "Signed-in user"),
    // ---- in plain words ----
    ("plain", "In plain words"),
    ("we_checked", "What we checked"),
    ("personal_note", "Browsers, Downloads, Desktop and Temp were checked for the signed-in user only ({0}). Programs, services and tasks cover the whole PC."),
    ("not_read", "Could not be read"),
    ("we_found", "What we found"),
    ("nothing", "Nothing on our list turned up in the places we checked. That does not prove this PC is clean: VibeScamCheck is not an antivirus and does not look inside files."),
    ("more_notes", "{0} more things are noted for the technician below."),
    ("one_more_note", "1 more thing is noted for the technician below."),
    ("we_did", "What we did"),
    ("nothing_new_kept", "Nothing new on our list turned up in the places we checked: what did turn up is kept on purpose (see below). That does not prove this PC is clean: VibeScamCheck is not an antivirus and does not look inside files."),
    ("kept_changed", "(Kept on purpose before, but changed since: {0}.)"),
    // ---- the verdict's parts (the window says them in English, `findings::verdict_parts`) ----
    ("v_unread", "{0}: could not be read"),
    ("v_not_complete", "The check is not complete: {0}"),
    ("v_part_one", "{0} was read only in part"),
    ("v_part_many", "{0} were read only in part"),
    // Services the service manager's list leaves out (not Windows' own hidden ones).
    ("v_unlisted_one", "The service “{0}” is not visible to this account"),
    ("v_unlisted_many", "{0} services are not visible to this account: {1}"),
    ("v_more", "and {0} more"),
    // A sheet made before every place answered.
    ("v_scanning", "The check had not finished when this sheet was made"),
    // The quiet last part of every scan without administrator rights. Ted may reword it.
    // No "full scan" here: the to-do list's Windows Security scan (`todo_scan`)
    // is the only "full scan" on the sheet.
    // The same non-admin clause for Windows' own hidden services whose key Windows denies to this
    // account by design (`ZTHELPER`): named, neutral, never quiet. "Full scan" is left out here
    // too; the window's note says it.
    ("v_partly_one", "1 Windows service could not be fully checked without administrator rights: {0}. With administrator rights, VibeScamCheck checks it too"),
    ("v_partly_many", "{0} Windows services could not be fully checked without administrator rights: {1}. With administrator rights, VibeScamCheck checks them too"),
    ("v_tasks_as_seen","Scheduled tasks as this account sees them: with administrator rights, VibeScamCheck reads the hidden ones too"),
    ("did_nothing", "We changed nothing on this PC this time."),
    ("we_kept", "What we kept on purpose"),
    ("todo", "What to do now"),
    ("todo_passwords", "Change your passwords from another device (a phone or another PC), not from this one: your email first, then your bank and social media."),
    ("todo_bank", "Contact your bank at once if you gave away your bank login, a card number or codes, or approved anything in your bank's app."),
    ("todo_police", "If you lost money, report it to the police."),
    ("todo_never", "Microsoft, your bank and the police never call and ask you to install anything."),
    ("todo_scan", "This was not a virus scan. Run a full scan in Windows Security as well."),
    // ---- what we found: one sentence per finding ----
    ("remote_found", "The remote-access program {0} was found"),
    ("remote_installed", "The remote-access program {0} is installed"),
    ("remote_running", "it is running now"),
    ("remote_starts", "it starts with Windows"),
    ("remote_unattended", "it is set up so someone can connect without anyone at the PC accepting"),
    ("remote_bad", "a copy of it has no valid signature"),
    ("remote_portable", "a loose copy sits in Downloads, on the Desktop or in Temp"),
    ("and", "and"),
    ("qa_running", "Quick Assist is running now: someone can see and control this PC right now."),
    ("qa_installed", "Quick Assist is installed. Microsoft advises removing it where it is not used."),
    ("added_program", "The program “{0}” was installed recently"),
    ("added_service", "The service “{0}” was added recently"),
    ("added_task", "The scheduled task “{0}” was added recently"),
    ("added_startup", "“{0}” was recently set to start with Windows"),
    ("added_saved", "The file “{0}” was saved recently"),
    ("why_unsigned", "and nobody vouches for it (no valid signature)"),
    ("why_broken", "and its signature does not check out"),
    ("why_hidden", "and it runs a hidden command"),
    ("why_signed", "and is signed by its maker"),
    ("why_unknown", "and who made it could not be checked"),
    ("ext_forced", "The extension “{0}” in {1} ({2}) is forced in by a policy, so you cannot remove it yourself."),
    ("ext_flagged", "The browser switched off the extension “{0}” in {1} ({2}) as harmful or unwanted."),
    ("ext_not_store", "The extension “{0}” in {1} ({2}) did not come from the browser's own store."),
    ("ext_added", "The extension “{0}” was added to {1} ({2}) recently."),
    ("ext_ok", "The extension “{0}” in {1} ({2})."),
    ("policy", "A policy forces the extension {0} into {1}."),
    ("notif_one", "1 site can show notifications in {0} ({1})."),
    ("notif_many", "{0} sites can show notifications in {1} ({2})."),
    ("rdp", "Remote Desktop is switched on."),
    ("proxy", "Internet traffic goes through a proxy."),
    ("hosts", "The hosts file sends some web addresses elsewhere, or was changed recently."),
    ("admin_new", "A new administrator account was made: {0}."),
    ("admin_never", "The administrator account {0} has never signed in on this PC."),
    ("antivirus", "Windows says the antivirus needs attention."),
    ("startup_unread", "The entry “{0}” ({1}) is set to start with Windows, but its value is too large or locked to read, so what it starts cannot be seen."),
    ("profile_far", "The {0} profile {1} is kept on a network share or a network drive, and was not checked."),
    ("profile_odd", "The {0} profile {1} is named by a path of an unusual form, and was not checked."),
    ("redirected", "“{0}” leads somewhere else: where a program, a shortcut, a download or a profile folder should be, there is a link, a network share or a name Windows would change, so it was not opened."),
    ("redirected_more", "{0} more places lead somewhere else in the same way and were not opened."),
    // ---- what we did ----
    ("did_switch", "Stopped “{0}” from starting with Windows."),
    ("did_switch_on", "Let “{0}” start with Windows again."),
    ("did_service", "Stopped and disabled the service “{0}”."),
    ("did_service_back", "Turned the service “{0}” back on."),
    ("did_policy", "Removed the policy that forced an extension into {0}."),
    ("did_policy_back", "Put the policy in {0} back as it was."),
    ("did_clean_one", "Blocked notifications from 1 site in {0} ({1})."),
    ("did_clean_many", "Blocked notifications from {0} sites in {1} ({2})."),
    ("did_clean_default", "Other sites in {0} ({1}) may no longer ask to show notifications."),
    ("did_clean_undo", "Restored notification permissions for {0} in {1}."),
    ("did_clean_left", "Kept later changes for {0}."),
    ("did_default_back", "Restored the default notification setting for other sites in {0}."),
    ("did_default_left", "Kept the newer default notification setting for other sites in {0}."),
    ("did_uninstall", "Ran the uninstaller of “{0}”."),
    ("did_recycle", "Moved “{0}” to the Recycle Bin."),
    // ---- for the technician ----
    ("tech_head", "Details for the technician"),
    ("masked_note", "••• stands for a part of a command line left out here; the window shows it."),
    ("sev_important", "Important"),
    ("sev_look", "Look at this"),
    ("sev_info", "Information"),
    ("sev_kept", "Kept on purpose"),
    ("when", "When"),
    ("unknown", "unknown"),
    ("signed", "Signed"),
    ("why", "Why it matters"),
    ("places", "Places and counts"),
    ("hidden_tasks", "{0} scheduled tasks are hidden from this account."),
    ("tasks_full", "Every scheduled task was read with administrator rights."),
    ("tasks_full_part", "Scheduled tasks were read with administrator rights, but not all of them could be read."),
    ("tasks_partial", "Scheduled tasks as this account sees them (with administrator rights, VibeScamCheck reads the hidden ones too)."),
    ("microsoft", "{0} things from Microsoft were added in the period (updates and Windows tasks): counted, not listed."),
    ("list_date", "The list of remote-access programs was checked {0}."),
    ("list_old", "The list is older than six months: look for a newer VibeScamCheck."),
    ("made_with", "Made with VibeScamCheck {0}. Nothing on this page was sent anywhere."),
    // ---- group names ----
    ("g_remote", "Remote access"),
    ("g_browsers", "Browsers"),
    ("g_added", "Added in the last {0} days"),
    ("g_added_one", "Added in the last day"),
    ("g_system", "System"),
    ("g_kept", "Kept on this PC"),
    // ---- when a kept clean-up backup goes (Ted's rule 2026-10-29; asked about
    // at start, never deleted silently): written here once, the window takes it too ----
    ("backup_goes", "A kept backup is deleted when you delete it in the Journal on the PC it was made on, or when you choose Delete when VibeScamCheck asks, from the first start after it is 30 days old and the stick has been used on 3 other PCs since (or after the PC it was made on is no longer one of the 100 the stick was used on most recently)."),
    ("backup_goes_here", "A kept backup is deleted when you delete it in the Journal, or when you choose Delete when VibeScamCheck asks, from the first start after it is 30 days old."),
];

/// The customer sheet's sentence when a clean-up's backup of this PC is kept on the
/// stick.
pub const BACKUP_KEPT: &str = "A copy of this PC's browser data (the signed-in account and sites visited) is kept on the technician's stick as the way back, until the technician deletes it; VibeScamCheck asks for that once the copy is 30 days old and the stick has been used on 3 other PCs, or once it has been used on 100 other PCs, if that comes first.";

/// The text for `key` ("?" when nobody wrote it: a test forbids that).
pub fn t(key: &str) -> &'static str {
    match TEXT.iter().find(|(k, _)| *k == key) {
        Some((_, s)) => s,
        None => "?",
    }
}

/// The text with `{0}`, `{1}` … filled in.
pub fn f(key: &str, args: &[&str]) -> String {
    let mut s = t(key).to_string();
    for (i, a) in args.iter().enumerate() {
        s = s.replace(&format!("{{{i}}}"), a);
    }
    s
}

/// Months for the dates.
const MONTHS: [&str; 12] = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

/// A day: "22 October 2026" (local seconds).
pub fn day(local: i64) -> String {
    let (y, m, d) = crate::autostart::dates::civil_from_days(local.div_euclid(86_400));
    format!("{d} {} {y}", MONTHS[(m as usize).clamp(1, 12) - 1])
}

// offpc-ok: a time
/// A day and time: "22 October 2026, 14:02".
pub fn time(local: i64) -> String {
    let s = local.rem_euclid(86_400);
    format!("{}, {:02}:{:02}", day(local), s / 3600, (s / 60) % 60)
}

/// Names joined: "A", "A and B", "A, B and C".
pub fn join(parts: &[impl AsRef<str>]) -> String {
    let p: Vec<&str> = parts.iter().map(AsRef::as_ref).collect();
    match p.len() {
        0 => String::new(),
        1 => p[0].to_string(),
        n => format!("{} {} {}", p[..n - 1].join(", "), t("and"), p[n - 1]),
    }
}
