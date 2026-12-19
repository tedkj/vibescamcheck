//! VibeScamCheck: a first look after a scam call or scary pop-ups: remote-access tools, what was
//! added lately, browser extensions and notification permissions, a notification cleaner, and a
//! printable sheet. Not an antivirus, and it says so. A VibeWare app: Rust and Slint on the
//! software renderer, one small exe, no runtime beside it.
//!
//! `autostart` is the scanner (shared word for word with VibeBoot); `machine` the rest of the PC;
//! `scan`, `recent`, `remote`, `browsers` and `system` read; `findings` judges; `actions` changes
//! and journals; `helper` runs the admin steps in a short-lived elevated copy of this exe; `sheet`
//! writes the customer's page; `controller` ties it to the window, which only lays out and draws.
//! `cli` is VibeScamCheck-cli.exe's (src/bin/vibescamcheck-cli.rs): the same scan for scripts and
//! AI agents, and the window's own changes through plan, apply and undo, with the family's shared
//! command-line plumbing (`cli_core`, `cli_guard` and `cli_runs`, the vibeware-cli library) and
//! shared masker (`cli_mask`). `store_lock` is the journal's lock across processes, shared byte
//! for byte with the other apps whose window and companion share a journal.

pub mod actions;
pub mod autostart;
pub mod browsers;
pub mod check;
pub mod cli;
// The command line's shared plumbing is the vibeware-cli library, the same for every
// VibeWare app; the module names are the ones these files had here.
pub use vibeware_cli::{cli_core, cli_guard, cli_runs};
pub mod cli_mask;
pub mod controller;
pub mod fake;
pub mod findings;
pub mod findings_text;
pub mod helper;
pub mod host;
pub mod kept;
pub mod launch;
pub mod look;
pub mod machine;
pub mod portable;
pub mod records;
pub mod prefs;
pub mod recent;
pub mod remote;
pub mod scan;
pub mod scenario;
pub mod sheet;
pub mod sheet_text;
pub mod store_lock;
pub mod system;
pub mod text;
pub mod trust;
pub mod unlisted;

use serde::{Deserialize, Serialize};
use slint::ComponentHandle;

slint::include_modules!();

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The look-back periods the dropdown offers, in days.
pub const PERIODS: [i64; 5] = [1, 7, 14, 30, 90];

/// What the window remembers between runs (prefs.json in %APPDATA%\com.tedkj.vibescamcheck, or
/// in the portable data folder).
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Prefs {
    /// "dark" or "light" once the user has picked one; until then the system's choice.
    pub theme: Option<String>,
    /// The look-back period in days (one of `PERIODS`; 14 until picked).
    pub days: Option<i64>,
    /// The technician line on the sheet ("Pinpoint · Ted · 900 00 000").
    pub tech: Option<String>,
}

impl Prefs {
    pub fn dark(&self) -> bool {
        match self.theme.as_deref() {
            Some("dark") => true,
            Some("light") => false,
            _ => host::system_dark(),
        }
    }

    pub fn days(&self) -> i64 {
        self.days.filter(|d| PERIODS.contains(d)).unwrap_or(14)
    }

    /// Only the values the window offers survive a hand-edited file; the rest fall back.
    pub fn sanitized(mut self) -> Prefs {
        if !matches!(self.theme.as_deref(), None | Some("dark") | Some("light")) {
            self.theme = None;
        }
        if self.days.is_some_and(|d| !PERIODS.contains(&d)) {
            self.days = None;
        }
        if let Some(t) = &self.tech {
            let c = text::clean_max(t, 200);
            self.tech = (!c.is_empty()).then_some(c);
        }
        self
    }
}

/// The window with its basics wired: theme, version, copying. The controller adds the rest (the
/// theme switch too: it saves on the prefs thread).
pub fn window(prefs: prefs::Store<Prefs>) -> Result<AppWindow, slint::PlatformError> {
    let ui = AppWindow::new()?;
    let p = prefs.load().sanitized();
    ui.global::<Theme>().set_dark(p.dark());
    ui.set_version(VERSION.into());
    ui.on_copy_text(|t| host::copy_text(&t).is_ok());
    Ok(ui)
}
