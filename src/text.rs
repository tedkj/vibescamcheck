//! Text from outside as it may be shown (the scanner's cleaning: control, bidi and invisible
//! characters gone, cut by character), HTML escaping for the sheet, and small word helpers.

pub use crate::autostart::text::{clean, clean_max, invisible, units};

/// UTF-16 from Windows as shown text: a lone surrogate becomes U+FFFD, then cleaned (the
/// template's, for the install check's signer name).
pub fn clean_wide(w: &[u16], max: usize) -> String {
    clean_max(&String::from_utf16_lossy(w), max)
}

/// A text of the scanner's (copied word for word from VibeBoot, so a few of its refusals name
/// that app) as this app shows it.
pub fn app_words(s: &str) -> String {
    s.replace("VibeBoot", "VibeScamCheck")
}

/// The names whose values are secrets in a command line, a query or a switch (SEC-ScamCheck-3):
/// compared case-blind on the name without its `-`, `--` or `/`. `k` is ScreenConnect's key in a
/// client service's ImagePath (`&k=`).
const SECRET_NAMES: [&str; 27] = [
    "password", "passwd", "pwd", "pass", "pw", "passphrase", "token", "accesstoken", "access_token", "refreshtoken", "refresh_token", "auth", "authtoken", "auth_token", "authorization", "apikey",
    "api_key", "api-key", "key", "secret", "clientsecret", "client_secret", "sig", "signature", "credential", "credentials", "k",
];

/// What a masked secret reads as.
pub const MASK: &str = "•••";

fn secret_name(n: &str) -> bool {
    SECRET_NAMES.iter().any(|s| s.eq_ignore_ascii_case(n))
}

/// A command line, path or URL as it may leave the window (the customer sheet, Copy report):
/// the values of credential-shaped parts masked (SEC-ScamCheck-3). The window shows them as
/// they are. Masked: `key=value` in a query or an argument (`?e=Access&k=...`, `token=...`)
/// for a secret name; a switch's value (`--password=x`, `/p:x`, `-pw x`, `--token x`); and the
/// password in a URL's user info (`https://user:pass@host`). Everything else as given.
pub fn redact(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut mask_next = false;
    let mut rest = s;
    while !rest.is_empty() {
        let ws = rest.find(|c: char| !c.is_whitespace()).unwrap_or(rest.len());
        out.push_str(&rest[..ws]);
        rest = &rest[ws..];
        if rest.is_empty() {
            break;
        }
        // A token runs to whitespace outside quotes (an unbalanced quote: to the end).
        let mut quoted = false;
        let end = rest
            .char_indices()
            .find(|&(_, c)| {
                if c == '"' {
                    quoted = !quoted;
                }
                c.is_whitespace() && !quoted
            })
            .map_or(rest.len(), |(i, _)| i);
        let tok = &rest[..end];
        rest = &rest[end..];
        if mask_next && !tok.trim_start_matches('"').starts_with(['-', '/']) {
            mask_next = false;
            out.push_str(&mask_keep_quotes(tok));
            continue;
        }
        let (t, next) = redact_token(tok);
        mask_next = next;
        out.push_str(&t);
    }
    out
}

/// A value masked, its surrounding quotes kept.
fn mask_keep_quotes(v: &str) -> String {
    let lead = v.len() - v.trim_start_matches('"').len();
    let trail = if v.len() > lead && v.ends_with('"') { 1 } else { 0 };
    format!("{}{MASK}{}", &v[..lead], &v[v.len() - trail..])
}

/// One token masked; true when it is a switch whose value is the next token (`-pw secret`).
fn redact_token(tok: &str) -> (String, bool) {
    let bare = tok.trim_matches('"');
    // A switch: its name, then `=`/`:` and its value, or the value as the next token.
    if let Some(name_val) = bare.strip_prefix("--").or_else(|| bare.strip_prefix('-')).or_else(|| bare.strip_prefix('/')) {
        let cut = name_val.find(['=', ':']);
        match cut {
            Some(i) if secret_name(&name_val[..i]) || name_val[..i].eq_ignore_ascii_case("p") => {
                let at = tok.len() - tok.trim_start_matches('"').len() + (bare.len() - name_val.len()) + i + 1;
                return (format!("{}{}", &tok[..at], mask_keep_quotes(&tok[at..])), false);
            }
            None if name_val.len() >= 2 && secret_name(name_val) && name_val != "k" => return (tok.to_string(), true),
            _ => {}
        }
    }
    let mut t = tok.to_string();
    // A URL's user info: the password goes.
    if let Some(i) = t.find("://") {
        let after = i + 3;
        let host_end = t[after..].find(['/', '?', '#', '"']).map(|x| after + x).unwrap_or(t.len());
        if let Some(at) = t[after..host_end].rfind('@').map(|x| after + x)
            && let Some(colon) = t[after..at].find(':').map(|x| after + x)
        {
            t.replace_range(colon + 1..at, MASK);
        }
    }
    // `name=value` parts of a query or an argument (split on `?`, `&` and `;`).
    let mut out = String::with_capacity(t.len());
    let mut part_start = 0;
    let b: Vec<(usize, char)> = t.char_indices().collect();
    let mut i = 0;
    while i <= b.len() {
        let at_end = i == b.len();
        let sep = !at_end && matches!(b[i].1, '?' | '&' | ';');
        if at_end || sep {
            let end = if at_end { t.len() } else { b[i].0 };
            let part = &t[part_start..end];
            out.push_str(&mask_pair(part));
            if sep {
                out.push(b[i].1);
                part_start = end + b[i].1.len_utf8();
            }
        }
        i += 1;
    }
    (out, false)
}

/// `name=value` with a secret name: the value masked (a trailing quote kept). Anything else as is.
fn mask_pair(part: &str) -> String {
    let Some(eq) = part.find('=') else { return part.to_string() };
    let name = part[..eq].trim_start_matches(['"', '-', '/']);
    if secret_name(name) {
        format!("{}{}", &part[..=eq], mask_keep_quotes(&part[eq + 1..]))
    } else {
        part.to_string()
    }
}

/// Outside text for the HTML sheet: cleaned, then `& < > " '` escaped. Never a link.
pub fn html(s: &str) -> String {
    html_raw(&clean_max(s, 2000))
}

/// Our own text for the HTML sheet: escaped only.
pub fn html_raw(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// "1 site", "4 sites".
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A path as text to show (lossy, cleaned).
pub fn path(p: &std::path::Path) -> String {
    clean(&p.to_string_lossy())
}

/// Case-blind glob over a lower-case name: `*` any run, `?` one character.
pub fn glob(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0usize, 0usize);
    let (mut star, mut mark) = (None::<usize>, 0usize);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ni;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}
