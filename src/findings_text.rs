//! "Why it matters": one or two plain sentences per kind of finding (the sheet's own words are
//! in `sheet_text.rs`). Keyed, so the remote list's
//! `why` lines name them; a test proves every key the list uses has a text.

/// The text for a key, None for a key nobody wrote.
pub fn why(key: &str) -> Option<&'static str> {
    Some(match key {
        "remote-tool" => "A remote-access program lets someone else see and control this PC over the internet. Scammers talk people into installing one (\"Microsoft\", \"your bank\") and then empty accounts or leave more programs behind. Keep it only if you know who uses it.",
        "remote-rmm" => "A remote-management agent lets an IT company control this PC at any time, without asking. Businesses use these; on a home PC it belongs only if you know which company put it there.",
        "remote-vnc" => "VNC lets someone see and control this PC over the network. Keep it only if you set it up yourself or know who did.",
        "quick-assist" => "Quick Assist is Windows' own remote help: anyone you give its code to can see and control this PC. Scammers use it in fake \"Microsoft support\" calls, and Microsoft advises removing it when nobody in the house uses it.",
        "quick-assist-running" => "Quick Assist is running right now: someone may be watching or controlling this PC at this moment. Close it unless you started it with someone you trust.",
        "added-unsigned" => "It was added recently and nobody vouches for it: it has no valid signature. Find out what it is before you keep it.",
        "added-broken" => "It was added recently and its signature does not check out: the file was changed after it was signed, or Windows does not trust the certificate. Treat it as dangerous until you know better.",
        "added-hidden" => "It runs a hidden or encoded command, a common way to hide what a program really does.",
        "added-signed" => "It was added recently and is signed by its maker. Probably fine: it is listed so you can see what changed.",
        "added-unknown" => "It was added recently, and who made it could not be checked. Look at it if nobody remembers installing it.",
        "ext-forced" => "A policy installs this extension and the browser will not let you remove it. On a home PC, \"Managed by your organisation\" is a classic adware trick.",
        "ext-malware" => "The browser itself switched this extension off as harmful. Remove it.",
        "ext-not-store" => "This extension did not come from the browser's own store. Extensions can read and change the pages you visit, bank pages included.",
        "ext-added" => "This extension was added recently. Extensions can read and change the pages you visit, bank pages included.",
        "ext-ok" => "An extension from the browser's store, not added recently. Listed so you see every extension in this profile.",
        "notifications" => "These sites can pop up notifications, even when the browser is closed. Fake virus warnings and \"your PC is infected\" pop-ups come this way: it is the \"virus\" most people see.",
        "rdp" => "Remote Desktop is on: anyone with a password for this PC can connect to it over the network. Home PCs rarely need it.",
        "proxy" => "Your internet traffic goes through a proxy. Scammers set one to watch or change what you see. Turn it off unless you know why it is there.",
        "profile-far" => "This browser profile is kept on a network share or a network drive, so whoever runs the computer that shares it can see and change it. VibeScamCheck does not reach other computers: check it by hand.",
        "profile-odd" => "The browser's list of profiles names this one by a path of an unusual form (a device path, or one without a full drive and folder). VibeScamCheck reads only full paths on this PC's own drives: check it by hand.",
        "hosts" => "The hosts file sends some web addresses somewhere else. Malware uses it to block security sites or to fake real ones.",
        "admin-new" => "A new administrator account: whoever has it can do anything on this PC. Scammers add one to come back later.",
        "admin-never" => "An administrator account that has never signed in on this PC. Make sure you know whose it is.",
        "antivirus" => "Windows says the antivirus needs attention: it may be switched off, snoozed or out of date.",
        "startup-unread" => "Something is set to start with Windows, but its value is too large or locked to read, so what it runs cannot be told. Hiding a command that way is a known trick.",
        _ => return None,
    })
}

/// Said with a remote tool when unattended access is set up.
pub const UNATTENDED: &str = "Unattended access is set up: someone can connect without anyone at the PC accepting.";
/// Said with a remote tool whose copy has no valid signature.
pub const BAD_COPY: &str = "A copy of it has no valid signature: a renamed or tampered copy is worse than the real thing.";
