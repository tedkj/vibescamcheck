//! The findings sheet: one self-contained HTML page for the customer (inline CSS, no script,
//! nothing loaded from anywhere, A4 in print, readable in greyscale), in English. Every
//! outside string (program names, origins, extension names, paths) is cleaned of control, bidi
//! and invisible characters and HTML-escaped; origins are text, never links. "Copy report" is
//! the technician section as plain English text (`tech_text`).

use crate::actions::{Change, Record};
use crate::findings::{About, AddedKind, Built, Finding, Group, PlaceState, Severity};
use crate::sheet_text::{day, f, join, t, time};
use crate::text::{html, html_raw};

/// What the sheet is made from.
pub struct Input<'a> {
    pub pc_name: &'a str,
    pub user: &'a str,
    /// When the scan finished (local seconds).
    pub when: i64,
    pub days: i64,
    pub customer: Option<&'a str>,
    pub tech: Option<&'a str>,
    pub built: &'a Built,
    /// This session's records (done ones are said).
    pub did: Vec<&'a Record>,
    /// A clean-up's backup of this PC is kept on the stick (the sheet says so).
    pub kept_backup: bool,
    pub list_checked: (i32, u32, u32),
    pub list_stale: bool,
    pub hidden_tasks: Option<usize>,
    /// The command line's: what its scan did not look at, in its own neutral words (reads Windows
    /// would not allow, online-only cloud files, drives it does not open). The window has none.
    pub not_checked: Option<&'a str>,
    pub version: &'a str,
    /// Shift Unix seconds to local seconds.
    pub local: &'a dyn Fn(i64) -> i64,
}

/// The file name offered: "Scam check DESK 2026-10-22.html".
pub fn file_name(pc: &str, local: i64) -> String {
    let (y, m, d) = crate::autostart::dates::civil_from_days(local.div_euclid(86_400));
    let pc: String = crate::text::clean_max(pc, 60).chars().filter(|c| !r#"\/:*?"<>|"#.contains(*c)).collect();
    format!("{} {} {y:04}-{m:02}-{d:02}.html", t("file"), if pc.trim().is_empty() { "PC" } else { pc.trim() })
}

/// One sentence about a finding, for "what we found".
pub fn sentence(fd: &Finding) -> String {
    let q = |s: &str| crate::text::clean_max(s, 200);
    match &fd.about {
        About::Remote { tool, running, unattended, starts, installed, portable, bad_copy } => {
            let head = f(if *installed { "remote_installed" } else { "remote_found" }, &[&q(tool)]);
            let mut c: Vec<&str> = Vec::new();
            if *running {
                c.push(t("remote_running"));
            }
            if *starts {
                c.push(t("remote_starts"));
            }
            if *unattended {
                c.push(t("remote_unattended"));
            }
            if *portable {
                c.push(t("remote_portable"));
            }
            if *bad_copy {
                c.push(t("remote_bad"));
            }
            if c.is_empty() { format!("{head}.") } else { format!("{head}: {}.", join(&c)) }
        }
        About::QuickAssist { running } => t(if *running { "qa_running" } else { "qa_installed" }).to_string(),
        About::Added { kind, name, reason } => {
            let k = match kind {
                AddedKind::Program => "added_program",
                AddedKind::Service => "added_service",
                AddedKind::Task => "added_task",
                AddedKind::Startup => "added_startup",
                AddedKind::Saved => "added_saved",
            };
            let why = match reason.as_str() {
                "added-unsigned" => "why_unsigned",
                "added-broken" => "why_broken",
                "added-hidden" => "why_hidden",
                "added-signed" => "why_signed",
                _ => "why_unknown",
            };
            format!("{} {}.", f(k, &[&q(name)]), t(why))
        }
        About::Extension { browser, profile, name, forced, flagged, not_store, added } => {
            let k = if *forced {
                "ext_forced"
            } else if *flagged {
                "ext_flagged"
            } else if *not_store {
                "ext_not_store"
            } else if *added {
                "ext_added"
            } else {
                "ext_ok"
            };
            f(k, &[&q(name), browser.name(), &q(profile)])
        }
        About::Policy { browser, id } => f("policy", &[&q(id), browser.name()]),
        About::Notifications { browser, profile, count } => {
            if *count == 1 {
                f("notif_one", &[browser.name(), &q(profile)])
            } else {
                f("notif_many", &[&count.to_string(), browser.name(), &q(profile)])
            }
        }
        About::Rdp => t("rdp").to_string(),
        About::Proxy => t("proxy").to_string(),
        About::Hosts => t("hosts").to_string(),
        About::Admin { name, never } => f(if *never { "admin_never" } else { "admin_new" }, &[&q(name)]),
        About::Antivirus => t("antivirus").to_string(),
        About::Unread { name, place } => f("startup_unread", &[&q(name), place]),
        About::FarProfile { browser, profile, share } => f(if *share { "profile_far" } else { "profile_odd" }, &[browser.name(), &q(profile)]),
        About::Redirected { path } => f("redirected", &[&q(path)]),
        About::RedirectedMore { count } => f("redirected_more", &[&count.to_string()]),
    }
}

/// One sentence about a change made, for "what we did" (None: not worth a sentence).
pub fn did_sentence(r: &Record) -> Option<String> {
    if r.status != crate::actions::Status::Done {
        return None;
    }
    let n = crate::text::clean_max(&r.name, 200);
    Some(match &r.change {
        Change::Switch(req) => f(if req.new.on() == Some(true) { "did_switch_on" } else { "did_switch" }, &[&n]),
        Change::ServiceDisable { .. } => f("did_service", &[&n]),
        Change::ServiceRestore { .. } => f("did_service_back", &[&n]),
        Change::PolicyRemove { browser, .. } => f("did_policy", &[browser.name()]),
        Change::PolicyRestore { browser, .. } => f("did_policy_back", &[browser.name()]),
        Change::Clean(d) => {
            let prof = crate::text::clean_max(&r.name, 120);
            let mut s = if d.sites.len() == 1 { f("did_clean_one", &[d.browser.name(), &prof]) } else { f("did_clean_many", &[&d.sites.len().to_string(), d.browser.name(), &prof]) };
            if d.default.is_some() {
                s.push(' ');
                s.push_str(&f("did_clean_default", &[d.browser.name(), &prof]));
            }
            if d.sites.is_empty() && d.default.is_some() {
                s = f("did_clean_default", &[d.browser.name(), &prof]);
            }
            s
        }
        Change::CleanUndo { restored, left, default_restored } => {
            let mut sentences = Vec::new();
            if *restored > 0 || !left.is_empty() || default_restored.is_none() {
                sentences.push(f("did_clean_undo", &[&crate::text::count(*restored, "site", "sites"), &n]));
            }
            if !left.is_empty() {
                sentences.push(f("did_clean_left", &[&crate::text::count(left.len(), "site", "sites")]));
            }
            if let Some(back) = default_restored {
                sentences.push(f(if *back { "did_default_back" } else { "did_default_left" }, &[&n]));
            }
            sentences.join(" ")
        }
        Change::Uninstall { .. } => f("did_uninstall", &[&n]),
        Change::Recycle { path, .. } => f("did_recycle", &[&path.file_name().map(|x| crate::text::clean(&x.to_string_lossy())).unwrap_or(n)]),
    })
}

fn sev_label(fd: &Finding) -> &'static str {
    if fd.kept {
        return t("sev_kept");
    }
    match fd.severity {
        Severity::Important => t("sev_important"),
        Severity::Look => t("sev_look"),
        Severity::Info => t("sev_info"),
    }
}

fn sev_class(fd: &Finding) -> &'static str {
    if fd.kept {
        return "kept";
    }
    match fd.severity {
        Severity::Important => "imp",
        Severity::Look => "look",
        Severity::Info => "info",
    }
}

fn group_title(g: Group, days: i64) -> String {
    match g {
        Group::Remote => t("g_remote").into(),
        Group::Browsers => t("g_browsers").into(),
        Group::Added if days == 1 => t("g_added_one").into(),
        Group::Added => f("g_added", &[&days.to_string()]),
        Group::System => t("g_system").into(),
        Group::Kept => t("g_kept").into(),
    }
}

/// How the task list was read: "every" only when it was read with administrator rights and the
/// walk read all of it.
fn tasks_key(b: &Built) -> &'static str {
    if b.tasks_every() {
        "tasks_full"
    } else if b.tasks_full {
        "tasks_full_part"
    } else {
        "tasks_partial"
    }
}

const CSS: &str = "*{box-sizing:border-box}body{font-family:'Segoe UI',Arial,sans-serif;font-size:11pt;line-height:1.45;color:#111;background:#fff;margin:0 auto;max-width:190mm;padding:12mm 10mm}h1{font-size:20pt;margin:0 0 2mm}h2{font-size:14pt;margin:8mm 0 2mm;border-bottom:1.5pt solid #111;padding-bottom:1mm}h3{font-size:11.5pt;margin:5mm 0 1mm}.meta{margin:0;padding:0;list-style:none;color:#333}.meta li{display:inline-block;margin-right:6mm}ul{margin:1mm 0 2mm 5mm;padding:0}li{margin:0.6mm 0}.todo li{margin:1.2mm 0;font-weight:600}.f{border:0.75pt solid #555;padding:2mm 3mm;margin:2mm 0;break-inside:avoid}.f.imp{border:2pt solid #000}.f.info,.f.kept{border-style:dashed}.badge{display:inline-block;font-size:8.5pt;font-weight:700;text-transform:uppercase;letter-spacing:0.04em;border:0.75pt solid #111;padding:0 1.5mm;margin-right:2mm}.f.imp .badge{background:#111;color:#fff}.what{font-weight:700}table{border-collapse:collapse;width:100%;margin-top:1mm;font-size:9.5pt}td{vertical-align:top;padding:0.4mm 2mm 0.4mm 0}td.k{width:34mm;color:#444}td.v{font-family:Consolas,'Cascadia Mono',monospace;word-break:break-all}.why{margin:1mm 0;color:#222}.small{font-size:9pt;color:#444}footer{margin-top:8mm;font-size:8.5pt;color:#555;border-top:0.5pt solid #999;padding-top:2mm}@page{size:A4;margin:12mm}@media print{body{padding:0;max-width:none}h2{break-after:avoid}}";

/// How a finding's facts and signer go onto a page or the report.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Facts {
    /// The window's findings, as it shows them: what leaves the window is masked here
    /// (`out_fact`, `out_signed`).
    Window,
    /// Findings their maker already masked for handing on (VibeScamCheck-cli.exe's, built from its
    /// masked look; with `--private` by its own rule): put on as they are.
    Masked,
}

/// The findings' facts that are command lines, which the window holds in their cleaned form.
const COMMAND_FACTS: [&str; 3] = ["Command", "Expanded", "Uninstall command"];

/// A fact as it may leave the window (the sheet, Copy report): a command line as its shape
/// (`text::command_shape`); a service's line ("name (key): start, state · image path") with its
/// image path, a command line (ScreenConnect's holds its key), as its shape; any other fact as it
/// is, unless the family masker's secret-only reading finds a secret in it (a URL's password, a
/// token in a query), then as that reading shows it (`out_plain`).
fn out_fact(how: Facts, k: &str, v: &str) -> String {
    if how == Facts::Masked {
        return v.to_string();
    }
    if COMMAND_FACTS.contains(&k) {
        return crate::text::command_shape(v);
    }
    if k == "Service"
        && let Some((head, image)) = v.split_once(" · ")
    {
        return format!("{} · {}", out_plain(head), crate::text::command_shape(image));
    }
    out_plain(v)
}

/// The signer line as it may leave the window: what a Windows program is handed (the part after
/// `· runs ` up to ` through `, made by `findings::through_words`) as the masker shows an
/// argument (its shape), the rest as `out_plain`.
fn out_signed(how: Facts, s: &str) -> String {
    if how == Facts::Masked {
        return s.to_string();
    }
    if let Some(at) = s.find(" · runs ") {
        let rest = &s[at + " · runs ".len()..];
        // Cut before " through " (`clean` keeps 400 characters): the argument's last token hidden.
        let (arg, tail, cut) = match rest.rfind(" through ") {
            Some(t) => (&rest[..t], &rest[t..], false),
            None => (rest, "", true),
        };
        let shown = crate::cli_mask::mask(&format!("x {arg}"), cut).line;
        let shown = shown.strip_prefix("x ").unwrap_or(crate::cli_mask::MASK);
        return format!("{} · runs {}{tail}", out_plain(&s[..at]), crate::text::clean(shown));
    }
    out_plain(s)
}

/// A fact that is no command line: as it is when the masker's secret-only reading hides nothing in
/// it, else as that reading shows it (a text `clean` cut has its last token hidden).
fn out_plain(v: &str) -> String {
    let m = crate::cli_mask::mask_secrets(v, crate::text::cut_by_clean(v));
    if m.masked == 0 { v.to_string() } else { crate::text::clean(&m.line) }
}

/// Whether this page or report leaves out a part of some finding's text (`out_fact`,
/// `out_signed` changed it): then one line says what `•••` stands for.
fn left_out(i: &Input, how: Facts) -> bool {
    how == Facts::Window && i.built.findings.iter().any(|x| (!x.signed.is_empty() && out_signed(how, &x.signed) != x.signed) || x.facts.iter().any(|(k, v)| out_fact(how, k, v) != *v))
}

/// The whole page, from the window's findings: command lines as their shape, any other secret
/// hidden (`out_fact`).
pub fn build(i: &Input) -> String {
    page(i, Facts::Window)
}

/// The whole page from findings already masked by their maker (VibeScamCheck-cli.exe's): their
/// facts as they are.
pub fn build_masked(i: &Input) -> String {
    page(i, Facts::Masked)
}

fn page(i: &Input, how: Facts) -> String {
    let mut h = String::with_capacity(32 * 1024);
    let title = format!("{} · {} · {}", t("title"), crate::text::clean_max(i.pc_name, 60), day(i.when));
    h.push_str(&format!("<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><meta name=\"referrer\" content=\"no-referrer\"><title>{}</title><style>{CSS}</style></head><body>\n", html(&title)));
    h.push_str(&format!("<h1>{}</h1>\n<ul class=\"meta\">", html_raw(t("title"))));
    let mut meta = vec![(t("pc"), html(i.pc_name)), (t("checked_at"), html_raw(&time(i.when))), (t("period"), html_raw(&if i.days == 1 { t("day").to_string() } else { f("days", &[&i.days.to_string()]) })), (t("user"), html(i.user))];
    if let Some(c) = i.customer.filter(|c| !c.trim().is_empty()) {
        meta.push((t("customer"), html(c)));
    }
    if let Some(te) = i.tech.filter(|c| !c.trim().is_empty()) {
        meta.push((t("tech"), html(te)));
    }
    for (k, v) in meta {
        h.push_str(&format!("<li><b>{}:</b> {v}</li>", html_raw(k)));
    }
    h.push_str("</ul>\n");

    // ---- in plain words ----
    h.push_str(&format!("<h2>{}</h2>\n", html_raw(t("plain"))));
    h.push_str(&format!("<h3>{}</h3>\n<ul>", html_raw(t("we_checked"))));
    for p in &i.built.places {
        match &p.state {
            PlaceState::Read(w) => h.push_str(&format!("<li>{}: {}</li>", html(&p.name), html(w))),
            PlaceState::Partial(w, why) => h.push_str(&format!("<li>{}: {} ({})</li>", html(&p.name), html(w), html(why))),
            PlaceState::Failed(_) | PlaceState::Reading => {}
        }
    }
    h.push_str("</ul>\n");
    h.push_str(&format!("<p class=\"small\">{}</p>\n", html(&f("personal_note", &[i.user]))));
    let unread: Vec<String> = i.built.places.iter().filter_map(|p| if let PlaceState::Failed(w) = &p.state { Some(format!("{}: {w}", p.name)) } else { None }).collect();
    if !unread.is_empty() {
        h.push_str(&format!("<p><b>{}:</b></p><ul>", html_raw(t("not_read"))));
        for u in &unread {
            h.push_str(&format!("<li>{}</li>", html(u)));
        }
        h.push_str("</ul>\n");
    }
    h.push_str(&format!("<h3>{}</h3>\n", html_raw(t("we_found"))));
    let shown: Vec<&Finding> = i.built.findings.iter().filter(|x| !x.kept && x.severity != Severity::Info).collect();
    if !i.built.complete {
        // Made before every place answered: never "nothing turned up".
        h.push_str(&format!("<p><b>{}.</b></p>\n", html_raw(t("v_scanning"))));
    }
    if shown.is_empty() {
        // What turned up is kept on purpose: never "nothing turned up" beside it.
        let kept_any = i.built.findings.iter().any(|x| x.kept);
        if i.built.complete {
            h.push_str(&format!("<p>{}</p>\n", html_raw(t(if kept_any { "nothing_new_kept" } else { "nothing" }))));
        }
    } else {
        h.push_str("<ul>");
        for x in &shown {
            let changed = x.changed.as_deref().map(|w| format!(" {}", f("kept_changed", &[w]))).unwrap_or_default();
            h.push_str(&format!("<li><b>{}:</b> {}{}</li>", html_raw(sev_label(x)), html(&sentence(x)), html(&changed)));
        }
        h.push_str("</ul>\n");
    }
    // The verdict's other parts, as the window says them: a place not read whole is
    // never left out next to "what we found". The warning ones in bold, the quiet ones plain.
    for (part, warns) in crate::findings::verdict_parts(i.built) {
        if warns {
            h.push_str(&format!("<p><b>{}.</b></p>\n", html(&part)));
        } else {
            h.push_str(&format!("<p>{}.</p>\n", html(&part)));
        }
    }
    let notes = i.built.findings.iter().filter(|x| !x.kept && x.severity == Severity::Info).count();
    if notes == 1 {
        h.push_str(&format!("<p class=\"small\">{}</p>\n", html_raw(t("one_more_note"))));
    } else if notes > 1 {
        h.push_str(&format!("<p class=\"small\">{}</p>\n", html_raw(&f("more_notes", &[&notes.to_string()]))));
    }
    h.push_str(&format!("<h3>{}</h3>\n", html_raw(t("we_did"))));
    let did: Vec<String> = i.did.iter().filter_map(|r| did_sentence(r)).collect();
    if did.is_empty() {
        h.push_str(&format!("<p>{}</p>\n", html_raw(t("did_nothing"))));
    } else {
        h.push_str("<ul>");
        for d in &did {
            h.push_str(&format!("<li>{}</li>", html(d)));
        }
        h.push_str("</ul>\n");
    }
    // A copy of the customer's browser data left on the technician's stick is said,
    // and when it goes.
    if i.kept_backup {
        h.push_str(&format!("<p>{}</p>\n", html_raw(crate::sheet_text::BACKUP_KEPT)));
    }
    let kept: Vec<&Finding> = i.built.findings.iter().filter(|x| x.kept).collect();
    if !kept.is_empty() {
        h.push_str(&format!("<h3>{}</h3>\n<ul>", html_raw(t("we_kept"))));
        for k in kept {
            h.push_str(&format!("<li>{}</li>", html(&sentence(k))));
        }
        h.push_str("</ul>\n");
    }
    h.push_str(&format!("<h3>{}</h3>\n<ol class=\"todo\">", html_raw(t("todo"))));
    for k in ["todo_passwords", "todo_bank", "todo_police", "todo_never", "todo_scan"] {
        h.push_str(&format!("<li>{}</li>", html_raw(t(k))));
    }
    h.push_str("</ol>\n");

    // ---- for the technician ----
    h.push_str(&format!("<h2>{}</h2>\n", html_raw(t("tech_head"))));
    if left_out(i, how) {
        h.push_str(&format!("<p class=\"small\">{}</p>\n", html_raw(t("masked_note"))));
    }
    let mut last: Option<(Group, String)> = None;
    for x in &i.built.findings {
        let g = (x.group, x.sub.clone());
        if last.as_ref().map(|(a, _)| *a) != Some(x.group) {
            h.push_str(&format!("<h3>{}</h3>\n", html(&group_title(x.group, i.days))));
        }
        if !x.sub.is_empty() && last.as_ref().map(|(_, s)| s.as_str()) != Some(x.sub.as_str()) {
            h.push_str(&format!("<p class=\"small\"><b>{}</b></p>\n", html(&x.sub)));
        }
        last = Some(g);
        h.push_str(&format!("<div class=\"f {}\"><span class=\"badge\">{}</span><span class=\"what\">{}</span>", sev_class(x), html_raw(sev_label(x)), html(&x.what)));
        h.push_str("<table>");
        let when = x.when.as_ref().map(|w| format!("{} ({})", day((i.local)(w.at)), w.source)).unwrap_or_else(|| t("unknown").to_string());
        h.push_str(&format!("<tr><td class=\"k\">{}</td><td class=\"v\">{}</td></tr>", html_raw(t("when")), html(&when)));
        if !x.signed.is_empty() {
            h.push_str(&format!("<tr><td class=\"k\">{}</td><td class=\"v\">{}</td></tr>", html_raw(t("signed")), html(&out_signed(how, &x.signed))));
        }
        // Command lines leave the window as their shape, other facts with any secret hidden
        // (`out_fact`).
        for (k, v) in &x.facts {
            h.push_str(&format!("<tr><td class=\"k\">{}</td><td class=\"v\">{}</td></tr>", html(k), html(&out_fact(how, k, v))));
        }
        h.push_str("</table>");
        if !x.why.is_empty() {
            h.push_str(&format!("<p class=\"why\">{}</p>", html(&x.why)));
        }
        h.push_str("</div>\n");
    }
    h.push_str(&format!("<h3>{}</h3>\n<ul>", html_raw(t("places"))));
    for p in &i.built.places {
        let s = match &p.state {
            PlaceState::Read(w) => w.clone(),
            PlaceState::Partial(w, why) => format!("{w} ({why})"),
            PlaceState::Failed(why) => format!("{}: {why}", t("not_read")),
            PlaceState::Reading => continue,
        };
        h.push_str(&format!("<li>{}: {}</li>", html(&p.name), html(&s)));
    }
    h.push_str(&format!("<li>{}</li>", html_raw(t(tasks_key(i.built)))));
    if let Some(n) = i.hidden_tasks.filter(|n| *n > 0) {
        h.push_str(&format!("<li>{}</li>", html_raw(&f("hidden_tasks", &[&n.to_string()]))));
    }
    if let Some(w) = i.not_checked.filter(|w| !w.is_empty()) {
        h.push_str(&format!("<li>{}</li>", html(w)));
    }
    if i.built.microsoft > 0 {
        h.push_str(&format!("<li>{}</li>", html_raw(&f("microsoft", &[&i.built.microsoft.to_string()]))));
    }
    let checked = crate::autostart::dates::days_from_civil(i.list_checked.0, i.list_checked.1, i.list_checked.2) * 86_400;
    h.push_str(&format!("<li>{}</li>", html_raw(&f("list_date", &[&day(checked)]))));
    if i.list_stale {
        h.push_str(&format!("<li><b>{}</b></li>", html_raw(t("list_old"))));
    }
    h.push_str("</ul>\n");
    h.push_str(&format!("<footer>{}</footer>\n</body></html>\n", html_raw(&f("made_with", &[i.version]))));
    h
}

/// "Copy report": the technician section as plain English text, from the window's findings
/// (masked as `build` masks them).
pub fn tech_text(i: &Input) -> String {
    report(i, Facts::Window)
}

/// `tech_text` from findings already masked by their maker (VibeScamCheck-cli.exe's).
pub fn tech_text_masked(i: &Input) -> String {
    report(i, Facts::Masked)
}

fn report(i: &Input, how: Facts) -> String {
    let mut s = String::new();
    s.push_str(&format!("VibeScamCheck {} · {} · {}\n", i.version, crate::text::clean(i.pc_name), time(i.when)));
    s.push_str(&format!("Looking back {} day{} · signed-in user {}\n", i.days, if i.days == 1 { "" } else { "s" }, crate::text::clean(i.user)));
    s.push_str(&format!("{}\n", crate::findings::summary(i.built)));
    if left_out(i, how) {
        s.push_str(&format!("{}\n", t("masked_note")));
    }
    let mut last: Option<Group> = None;
    for x in &i.built.findings {
        if last != Some(x.group) {
            s.push_str(&format!("\n== {} ==\n", group_title(x.group, i.days)));
            last = Some(x.group);
        }
        s.push_str(&format!("\n[{}] {}{}\n", sev_label(x), crate::text::clean(&x.what), if x.sub.is_empty() { String::new() } else { format!(" · {}", x.sub) }));
        s.push_str(&format!("  When: {}\n", x.when.as_ref().map(|w| format!("{} ({})", day((i.local)(w.at)), w.source)).unwrap_or_else(|| "unknown".into())));
        if !x.signed.is_empty() {
            s.push_str(&format!("  Signed: {}\n", out_signed(how, &x.signed)));
        }
        for (k, v) in &x.facts {
            s.push_str(&format!("  {k}: {}\n", out_fact(how, k, &crate::text::clean_max(v, 2000))));
        }
        if !x.why.is_empty() {
            s.push_str(&format!("  Why: {}\n", x.why));
        }
    }
    s.push_str("\n== Places and counts ==\n");
    for p in &i.built.places {
        let st = match &p.state {
            PlaceState::Read(w) => w.clone(),
            PlaceState::Partial(w, why) => format!("{w} (partial: {why})"),
            PlaceState::Failed(why) => format!("could not be read: {why}"),
            PlaceState::Reading => "still being read".into(),
        };
        s.push_str(&format!("{}: {st}\n", p.name));
    }
    s.push_str(&format!("{}\n", t(tasks_key(i.built))));
    if let Some(n) = i.hidden_tasks.filter(|n| *n > 0) {
        s.push_str(&format!("{}\n", f("hidden_tasks", &[&n.to_string()])));
    }
    if let Some(w) = i.not_checked.filter(|w| !w.is_empty()) {
        s.push_str(&format!("{w}\n"));
    }
    if i.built.microsoft > 0 {
        s.push_str(&format!("{}\n", f("microsoft", &[&i.built.microsoft.to_string()])));
    }
    let checked = crate::autostart::dates::days_from_civil(i.list_checked.0, i.list_checked.1, i.list_checked.2) * 86_400;
    s.push_str(&format!("{}\n", f("list_date", &[&day(checked)])));
    if i.list_stale {
        s.push_str(&format!("{}\n", t("list_old")));
    }
    s
}
