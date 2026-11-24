//! A PE file's own version resource, read through bytes the caller hands over (RSC9-7): so the
//! `OriginalFilename` can come from the same open handle as everything else known of the file,
//! never from a second open by path (`GetFileVersionInfoExW` takes a path only).
//!
//! It reads what `GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL)` and `VerQueryValueW` read: the
//! file's own `RT_VERSION` resource named 1 (`VS_VERSION_INFO`), its first language, never a
//! `.mui`; `\VarFileInfo\Translation`, then `\StringFileInfo\<lang><cp>\OriginalFilename` for
//! each listed language in order, the first that has one. Every offset and length is checked: a
//! malformed file is None, never a read outside what was handed over and never a panic.

/// At most this much of one read: a version resource's length is a `u16` (64 KiB), and a
/// resource directory with every entry a `u16` count allows is 512 KiB.
const MAX_READ: usize = 1024 * 1024;

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    let s = b.get(o..o.checked_add(2)?)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    let s = b.get(o..o.checked_add(4)?)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// `OriginalFilename`, through `at(offset, len)`: exactly `len` bytes of the file from `offset`,
/// or None (past its end, a read error).
pub fn original_name(at: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>) -> Option<String> {
    let mut read = |o: u64, n: usize| if n > MAX_READ { None } else { at(o, n).filter(|b| b.len() == n) };
    let rsrc = resource(&mut read)?;
    string(&rsrc, "OriginalFilename")
}

/// `CompanyName`, through `at` as `original_name` reads (the file's own resource through the
/// handle the caller holds: never `GetFileVersionInfoW` by path, which may load strings from a
/// `.mui` in a folder beside the file that nobody judged). As the signer's own lookup takes it
/// (`signer::sys::company`): each language `\VarFileInfo\Translation` lists, then US English in
/// Unicode and in Western, then neutral; the first whose value, cleaned and cut to 120
/// characters, is not empty.
pub fn company_name(at: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>) -> Option<String> {
    let mut read = |o: u64, n: usize| if n > MAX_READ { None } else { at(o, n).filter(|b| b.len() == n) };
    let rsrc = resource(&mut read)?;
    string_with(&rsrc, "CompanyName", &[(0x0409, 0x04B0), (0x0409, 0x04E4), (0, 0x04B0)], &|s| {
        let t = crate::text::clean_max(&s, 120);
        (!t.is_empty()).then_some(t)
    })
}

/// Exactly `n` bytes of an open file from `at`, through its handle, or None (past its end, a read
/// error): the reader `original_name` and `company_name` take.
pub fn reader(f: &std::fs::File) -> impl FnMut(u64, usize) -> Option<Vec<u8>> + '_ {
    move |at, n| {
        use std::os::windows::fs::FileExt;
        let mut b = vec![0u8; n];
        let mut got = 0;
        while got < n {
            match f.seek_read(&mut b[got..], at + got as u64) {
                Ok(0) => return None,
                Ok(k) => got += k,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return None,
            }
        }
        Some(b)
    }
}

/// The bytes of the version resource (`RT_VERSION`, name 1, its first language).
fn resource(at: &mut dyn FnMut(u64, usize) -> Option<Vec<u8>>) -> Option<Vec<u8>> {
    let dos = at(0, 64)?;
    if dos.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u64::from(u32_at(&dos, 0x3C)?);
    let head = at(pe, 24)?;
    if head.get(..4)? != b"PE\0\0" {
        return None;
    }
    let sections = usize::from(u16_at(&head, 6)?);
    let opt_len = usize::from(u16_at(&head, 20)?);
    let opt = at(pe + 24, opt_len)?;
    let (count_at, dirs_at) = match u16_at(&opt, 0)? {
        0x10B => (92, 96),
        0x20B => (108, 112),
        _ => return None,
    };
    if u32_at(&opt, count_at)? < 3 {
        return None;
    }
    // Data directory 2: the resources.
    let rva = u32_at(&opt, dirs_at + 16)?;
    if rva == 0 {
        return None;
    }
    let table = at(pe + 24 + opt_len as u64, sections * 40)?;
    // An address in the image as an offset in the file: inside one section's raw data, whole.
    let file_at = |rva: u32, len: usize| -> Option<u64> {
        table.as_chunks::<40>().0.iter().find_map(|s| {
            let (va, raw, ptr) = (u32_at(s, 12)?, u32_at(s, 16)?, u32_at(s, 20)?);
            let off = rva.checked_sub(va)?;
            (u64::from(off) + len as u64 <= u64::from(raw)).then(|| u64::from(ptr) + u64::from(off))
        })
    };
    let base = file_at(rva, 16)?;
    // One directory's entries (name or id, offset), named ones first as stored.
    let mut dir = |off: u32| -> Option<Vec<(u32, u32)>> {
        let h = at(base + u64::from(off), 16)?;
        let n = usize::from(u16_at(&h, 12)?) + usize::from(u16_at(&h, 14)?);
        let e = at(base + u64::from(off) + 16, n * 8)?;
        e.as_chunks::<8>().0.iter().map(|c| Some((u32_at(c, 0)?, u32_at(c, 4)?))).collect()
    };
    const SUB: u32 = 0x8000_0000;
    // Type 16 (RT_VERSION), name 1 (VS_VERSION_INFO), as `GetFileVersionInfoExW` looks it up;
    // then its first language.
    let by_id = |entries: Vec<(u32, u32)>, id: u32| entries.into_iter().find(|&(n, o)| n == id && o & SUB != 0).map(|(_, o)| o & !SUB);
    let types = dir(0)?;
    let names = dir(by_id(types, 16)?)?;
    let langs = dir(by_id(names, 1)?)?;
    let (_, leaf) = *langs.first()?;
    if leaf & SUB != 0 {
        return None;
    }
    let entry = at(base + u64::from(leaf), 16)?;
    let (data, size) = (u32_at(&entry, 0)?, usize::try_from(u32_at(&entry, 4)?).ok()?);
    let size = size.min(usize::from(u16::MAX));
    at(file_at(data, size)?, size)
}

/// One node of a version resource: its key, its value's bytes and its children's bytes, each cut
/// to the node's own length; and the length the node takes with its padding.
struct Node<'a> {
    key: String,
    value: &'a [u8],
    children: &'a [u8],
    next: usize,
}

fn node(b: &[u8]) -> Option<Node<'_>> {
    let len = usize::from(u16_at(b, 0)?);
    let value_len = usize::from(u16_at(b, 2)?);
    let text = u16_at(b, 4)? == 1;
    let b = b.get(..len)?;
    let mut i = 6;
    let mut key = Vec::new();
    loop {
        let u = u16_at(b, i)?;
        i += 2;
        if u == 0 {
            break;
        }
        key.push(u);
    }
    let align = |x: usize| (x + 3) & !3;
    let start = align(i).min(len);
    // A text value's length counts UTF-16 units, a binary one's bytes.
    let end = (start + if text { value_len * 2 } else { value_len }).min(len);
    Some(Node { key: String::from_utf16_lossy(&key), value: &b[start..end], children: &b[align(end).min(len)..], next: align(len).max(4) })
}

fn children(b: &[u8]) -> impl Iterator<Item = Node<'_>> {
    let mut at = 0usize;
    std::iter::from_fn(move || {
        let n = node(b.get(at..)?)?;
        at += n.next;
        Some(n)
    })
}

fn child<'a>(b: &'a [u8], key: &str) -> Option<Node<'a>> {
    children(b).find(|n| n.key.eq_ignore_ascii_case(key))
}

/// `\StringFileInfo\<lang><cp>\<name>`, for each language `\VarFileInfo\Translation` lists, the
/// first that has it (a value of no length is none), up to its first NUL.
fn string(rsrc: &[u8], name: &str) -> Option<String> {
    string_with(rsrc, name, &[], &Some)
}

/// `string`, the languages listed followed by `extra`, and a value taken only when `keep` keeps
/// it (else the next language is tried).
fn string_with(rsrc: &[u8], name: &str, extra: &[(u16, u16)], keep: &dyn Fn(String) -> Option<String>) -> Option<String> {
    let root = node(rsrc)?;
    if !root.key.eq_ignore_ascii_case("VS_VERSION_INFO") {
        return None;
    }
    let langs: Vec<(u16, u16)> = match child(root.children, "VarFileInfo").and_then(|v| child(v.children, "Translation")) {
        Some(t) => t.value.as_chunks::<4>().0.iter().map(|c| (u16::from_le_bytes([c[0], c[1]]), u16::from_le_bytes([c[2], c[3]]))).collect(),
        None => Vec::new(),
    };
    let tables = child(root.children, "StringFileInfo")?;
    for (lang, cp) in langs.into_iter().chain(extra.iter().copied()) {
        let want = format!("{lang:04x}{cp:04x}");
        let Some(s) = children(tables.children).find(|t| t.key.eq_ignore_ascii_case(&want)).and_then(|t| child(t.children, name)) else { continue };
        if s.value.is_empty() {
            continue;
        }
        let units: Vec<u16> = s.value.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).take_while(|&u| u != 0).collect();
        if let Some(v) = keep(String::from_utf16_lossy(&units)) {
            return Some(v);
        }
    }
    None
}
