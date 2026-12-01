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

/// A command line as it may be printed, copied or handed on (the customer sheet, Copy report),
/// when the window holds only its cleaned form (`clean`): its SHAPE
/// by the family's default-deny masker (`cli_mask::mask`: the program, option names and plain
/// local paths kept, every other value one mark), never a secret-only reading, which needs the
/// text exactly as Windows holds it (an odd space `clean` made plain could split a secret and
/// show its second half). A text `clean` cut (`cut_by_clean`) has its last token hidden. Only the
/// masker's output is cleaned (the marks are plain text). What the window draws on the person's
/// own screen (the detail panel, the Uninstall confirm, the Journal list, a toast) shows the line
/// as it is.
pub fn command_shape(cleaned: &str) -> String {
    clean(&crate::cli_mask::mask(cleaned, cut_by_clean(cleaned)).line)
}

/// Whether `clean` may have cut this text: it ends in `…` at `clean`'s length (400 characters,
/// the companion's own test; a word of ours such as "checking…" is not cut).
pub fn cut_by_clean(s: &str) -> bool {
    s.ends_with('…') && s.chars().count() >= 399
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
