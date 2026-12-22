//! The real PC (`SystemMachine`): the scanner's `SystemPc` for everything it reads, and the rest
//! of `Machine` here. Reads only, except the changes the user's own actions make (a registry
//! value, a process ended, a file to the Recycle Bin, an uninstaller started, a service stopped,
//! started or its start type set: the last three only ever in the elevated helper).

use super::{Admin, FileItem, Folders, Machine, Mark, Proc, ReadErr, Stat};
use crate::autostart::pc::{Account, DirItem, FileFacts, Lnk, Pc, RegKey, Service, TaskRaw};
use crate::autostart::sys::SystemPc;
use crate::autostart::{Hive, SignInfo, Signer, text};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS, FILETIME, HANDLE};
use windows_sys::Win32::System::Registry::*;
use windows_sys::core::{GUID, HRESULT};

#[derive(Default)]
pub struct SystemMachine {
    pc: SystemPc,
}

impl SystemMachine {
    pub fn new() -> SystemMachine {
        SystemMachine::default()
    }
}

fn root(h: Hive) -> HKEY {
    match h {
        Hive::User => HKEY_CURRENT_USER,
        Hive::Machine => HKEY_LOCAL_MACHINE,
        Hive::Users => HKEY_USERS,
    }
}

struct Key(HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: opened below, closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

fn open(hive: Hive, path: &str, access: u32) -> Result<Option<Key>, String> {
    let w = text_wide(path);
    let mut k: HKEY = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path; the handle is ours.
    let r = unsafe { RegOpenKeyExW(root(hive), w.as_ptr(), 0, access | KEY_WOW64_64KEY, &mut k) };
    match r {
        ERROR_SUCCESS => Ok(Some(Key(k))),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
        e => Err(text::os_words(e)),
    }
}

fn text_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn nul(u: &[u16]) -> Vec<u16> {
    u.iter().copied().chain(std::iter::once(0)).collect()
}

fn ft(f: FILETIME) -> u64 {
    (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime)
}

/// One read of kind `what` of `p` by the app itself, outside the scanner's `Pc` (a folder
/// listing, a file's facts or bytes, its Mark of the Web, a browser's file): on a thread of its
/// own, at most `sys::FILE_WAIT` wherever the file is (a local file another program holds with
/// an oplock waits as long as one on a share that hangs), and at most what is left of this
/// thread's step for that kind (`autostart::sys::within`, `sys::Step`); `late(why)` when it did
/// not answer. A path with a read of its kind still out is late at once, so a file held for good
/// costs one thread, never one per scan (the scanner's rule, from VibeBoot).
pub(crate) fn bounded<T: Send + 'static>(what: &'static str, p: &Path, late: impl FnOnce(String) -> T, f: impl FnOnce() -> T + Send + 'static) -> T {
    crate::autostart::sys::within(what, p, crate::autostart::sys::FILE_WAIT, f).unwrap_or_else(|l| late(l.words("it did not answer within 3 s")))
}

/// How many entries one bounded read of a folder listing takes (`listing`).
pub(crate) const LIST_BATCH: usize = 256;

/// A path that may sit on a share: UNC, or a drive letter Windows calls remote (or has none).
/// A `\\?\` or `\\.\` path is a share after `UNC\`, and judged by its drive letter after one
/// (`\\?\Z:\` on a mapped drive).
pub(crate) fn remote(p: &Path) -> bool {
    let whole = p.as_os_str().to_string_lossy();
    let s: &str = match whole.strip_prefix(r"\\?\").or_else(|| whole.strip_prefix(r"\\.\")) {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => rest,
        Some(rest) => return rest.get(..4).is_some_and(|u| u.eq_ignore_ascii_case(r"UNC\")),
        None => &whole,
    };
    if s.starts_with(r"\\") {
        return true;
    }
    let b = s.as_bytes();
    if b.len() >= 2 && b[1] == b':' {
        let rootw = text_wide(&format!("{}:\\", b[0] as char));
        // SAFETY: a NUL-terminated root path.
        let t = unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(rootw.as_ptr()) };
        return t == 4 || t == 1;
    }
    false
}

/// A folder listing of at most `max` entries (and whether there were more), read `LIST_BATCH`
/// entries at a time, each batch one `bounded` read of kind `what` in this thread's step
/// (`open` the first): a batch that answers costs the step only what it took past `GRACE`, one
/// given up on all of its wait (the scanner's rule). So a large folder on a slow local
/// disk is read whole as long as it answers, and only a batch that stops answering for
/// `FILE_WAIT` makes the listing late; when the step's wait for listings runs out first, what was
/// read comes back as partial (more entries than were read); spent before any entry was read, it
/// is late. On a share (`remote(dir)`) the whole listing still has `FILE_WAIT` in all and is late
/// past it, as one read was, never partial. An entry that cannot be read makes the listing an
/// error. None: no folder.
pub(crate) fn listing<L, I, N>(what: &'static str, dir: &Path, max: usize, open: impl FnOnce() -> Result<Option<L>, String> + Send + 'static, next: N) -> Result<Option<(Vec<I>, bool)>, String>
where
    L: Send + 'static,
    I: Send + 'static,
    N: Fn(&mut L) -> Option<Result<I, String>> + Clone + Send + 'static,
{
    use crate::autostart::sys::{FILE_WAIT, Late, within};
    let share = remote(dir);
    let t0 = Instant::now();
    let limit = || if share { FILE_WAIT.saturating_sub(t0.elapsed()) } else { FILE_WAIT };
    let late = |l: Late| format!("the folder: {}", l.words("it did not answer within 3 s"));
    let mut l = match within(what, dir, limit(), open) {
        Ok(Ok(Some(l))) => l,
        Ok(Ok(None)) => return Ok(None),
        Ok(Err(e)) => return Err(e),
        Err(x) => return Err(late(x)),
    };
    let mut out = Vec::new();
    loop {
        let wait = limit();
        if wait.is_zero() {
            return Err(late(Late::Slow));
        }
        // One more than `max` in all, to tell whether there were more.
        let want = LIST_BATCH.min(max + 1 - out.len());
        let next = next.clone();
        let batch = within(what, dir, wait, move || {
            let mut got = Vec::new();
            while got.len() < want {
                match next(&mut l) {
                    None => return (l, Ok((got, true))),
                    Some(Ok(i)) => got.push(i),
                    Some(Err(e)) => return (l, Err(e)),
                }
            }
            (l, Ok((got, false)))
        });
        match batch {
            Ok((back, Ok((got, end)))) => {
                l = back;
                out.extend(got);
                if out.len() > max {
                    out.truncate(max);
                    return Ok(Some((out, true)));
                }
                if end {
                    return Ok(Some((out, false)));
                }
            }
            Ok((_, Err(e))) => return Err(e),
            Err(Late::Spent) if !share && !out.is_empty() => return Ok(Some((out, true))),
            Err(x) => return Err(late(x)),
        }
    }
}

fn io_words(e: &std::io::Error) -> String {
    text::clean(&e.to_string())
}

/// This process's user SID (its token's), as bytes.
fn own_sid() -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: the current process's token, query only; closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return None;
    }
    let out = token_sid(tok);
    // SAFETY: the handle opened above, closed once.
    unsafe { CloseHandle(tok) };
    out
}

/// A token's user SID as bytes.
fn token_sid(tok: HANDLE) -> Option<Vec<u8>> {
    use windows_sys::Win32::Security::{GetLengthSid, GetTokenInformation, TOKEN_USER, TokenUser};
    let mut need = 0u32;
    // SAFETY: a size query, then a u64-aligned buffer of that size.
    unsafe { GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut need) };
    let mut tu = vec![0u64; (need as usize).div_ceil(8).max(8)];
    // SAFETY: our token handle, a buffer and its size in bytes.
    if unsafe { GetTokenInformation(tok, TokenUser, tu.as_mut_ptr().cast(), (tu.len() * 8) as u32, &mut need) } == 0 {
        return None;
    }
    // SAFETY: the buffer holds a TOKEN_USER; its SID points into the same buffer.
    unsafe {
        let sid = (*(tu.as_ptr() as *const TOKEN_USER)).User.Sid;
        let n = GetLengthSid(sid) as usize;
        Some(std::slice::from_raw_parts(sid as *const u8, n).to_vec())
    }
}

/// An open process handle, closed once.
struct Ph(HANDLE);
impl Drop for Ph {
    fn drop(&mut self) {
        // SAFETY: opened by OpenProcess, closed once.
        unsafe { CloseHandle(self.0) };
    }
}

fn open_process(pid: u32, access: u32) -> Option<Ph> {
    use windows_sys::Win32::System::Threading::OpenProcess;
    // SAFETY: an open by id; null on failure.
    let h = unsafe { OpenProcess(access, 0, pid) };
    // `then`, not `then_some`: a `Ph` built for a null handle would be dropped at once and run
    // CloseHandle(NULL), which overwrites OpenProcess's own error.
    (!h.is_null()).then(|| Ph(h))
}

fn created(h: &Ph) -> Option<u64> {
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    // SAFETY: four out structs for an open handle.
    (unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u) } != 0).then(|| ft(c))
}

fn image(h: &Ph) -> Option<PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;
    let mut buf = vec![0u16; 32_768];
    let mut n = buf.len() as u32;
    // SAFETY: a buffer and its length in units.
    (unsafe { QueryFullProcessImageNameW(h.0, 0, buf.as_mut_ptr(), &mut n) } != 0).then(|| PathBuf::from(std::ffi::OsString::from_wide(&buf[..n as usize])))
}

fn is_own(h: &Ph, mine: &Option<Vec<u8>>) -> bool {
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::OpenProcessToken;
    let Some(mine) = mine else { return false };
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: the process's token, query only; closed below.
    if unsafe { OpenProcessToken(h.0, TOKEN_QUERY, &mut tok) } == 0 {
        return false;
    }
    let sid = token_sid(tok);
    // SAFETY: the handle opened above, closed once.
    unsafe { CloseHandle(tok) };
    sid.as_deref() == Some(mine.as_slice())
}

fn exited(h: &Ph) -> bool {
    use windows_sys::Win32::System::Threading::GetExitCodeProcess;
    let mut code = 0u32;
    // SAFETY: an out u32 for an open handle.
    unsafe { GetExitCodeProcess(h.0, &mut code) != 0 && code != 259 }
}

use crate::host::known_folder;

/// `read` (the signer and the name of one file, `sign_named_with`) within `limit` and what is left
/// of this thread's step for signer checks, as the scanner's own (`autostart::sys::sign_within`):
/// a System32 name linked to a share that hangs costs the limit, never the scan. Late is
/// Unknown with no name, which is not as shipped.
fn sign_named_within(path: &Path, limit: Duration, read: impl FnOnce(&Path) -> (Signer, Option<String>) + Send + 'static) -> (Signer, Option<String>) {
    let p = path.to_path_buf();
    crate::autostart::sys::within("signature", path, limit, move || read(&p)).unwrap_or_else(|l| (Signer::Unknown(l.words(&format!("its signature was not checked within {} s", limit.as_secs()))), None))
}

/// The signer and the version resource's `OriginalFilename` of one file. The file is
/// held open (`held`: sharing read and delete, never write) while the signer check opens it
/// (`check`), and the answer counts only when that check's handle is the same file, unchanged
/// (its identity, size and last write, `FileKey`). The name is read through the held handle
/// (`version`), never by path. So both describe one file, its bytes as they were checked; a file
/// replaced or changed in between, or whose identity cannot be read, is Unknown with no name.
fn sign_named_with(path: &Path, check: impl FnOnce(&Path) -> (SignInfo, Option<crate::autostart::FileKey>)) -> (Signer, Option<String>) {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};
    let held = match std::fs::OpenOptions::new().read(true).share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE).open(path) {
        Ok(f) => f,
        Err(e) => return (Signer::Unknown(format!("it could not be opened ({})", text::clean(&e.to_string()))), None),
    };
    let Some(mine) = crate::autostart::sys::file_key(&held) else { return (Signer::Unknown("its identity could not be read".into()), None) };
    let (info, key) = check(path);
    if key != Some(mine) {
        return (Signer::Unknown("the file checked was not the one held open (replaced or changed meanwhile)".into()), None);
    }
    (info.signer, super::version::original_name(&mut |at, n| read_at(&held, at, n)))
}

/// Exactly `n` bytes of an open file from `at`, through its handle (no shared seek position);
/// None past its end or on a read error.
fn read_at(f: &std::fs::File, at: u64, n: usize) -> Option<Vec<u8>> {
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

/// Whether a folder entry is a name-surrogate reparse point (a junction or symlink: never walked
/// into). OneDrive's folders are reparse points too, of another kind.
fn name_surrogate(p: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_TAG_INFO, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FileAttributeTagInfo, GetFileInformationByHandleEx};
    let Ok(f) = std::fs::OpenOptions::new().access_mode(0x80).share_mode(7).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT).open(p) else { return true };
    // SAFETY: all-zero is a valid value of this plain C struct.
    let mut info: FILE_ATTRIBUTE_TAG_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: a plain struct filled for an open handle.
    let ok = unsafe { GetFileInformationByHandleEx(f.as_raw_handle(), FileAttributeTagInfo, (&mut info as *mut FILE_ATTRIBUTE_TAG_INFO).cast(), size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32) } != 0;
    // Unknown: treated as a link (not walked into).
    !ok || info.ReparseTag & 0x2000_0000 != 0
}

// ---------- the shell: the Recycle Bin (VibeSpace's IFileOperation, hand-written vtables) ----------

type Fn0 = usize;

#[repr(C)]
struct UnknownVtbl {
    query_interface: Fn0,
    add_ref: Fn0,
    release: unsafe extern "system" fn(*mut c_void) -> u32,
}

#[repr(C)]
struct FileOperationVtbl {
    base: UnknownVtbl,
    advise: Fn0,
    unadvise: Fn0,
    set_operation_flags: unsafe extern "system" fn(*mut c_void, u32) -> HRESULT,
    set_progress_message: Fn0,
    set_progress_dialog: Fn0,
    set_properties: Fn0,
    set_owner_window: unsafe extern "system" fn(*mut c_void, isize) -> HRESULT,
    apply_properties_to_item: Fn0,
    apply_properties_to_items: Fn0,
    rename_item: Fn0,
    rename_items: Fn0,
    move_item: Fn0,
    move_items: Fn0,
    copy_item: Fn0,
    copy_items: Fn0,
    delete_item: unsafe extern "system" fn(*mut c_void, *mut c_void, *mut c_void) -> HRESULT,
    delete_items: Fn0,
    new_item: Fn0,
    perform_operations: unsafe extern "system" fn(*mut c_void) -> HRESULT,
    get_any_operations_aborted: unsafe extern "system" fn(*mut c_void, *mut i32) -> HRESULT,
}

const IID_ISHELLITEM: GUID = GUID::from_u128(0x43826d1e_e718_42ee_bc55_a1e261c37bfe);
const IID_IFILEOPERATION: GUID = GUID::from_u128(0x947aab5f_0a5c_4c13_b4d6_4bf7836fc9f8);

struct Com(*mut c_void);

impl Com {
    /// The object's vtable, read as `T`.
    ///
    /// # Safety
    /// `T` must lay out the slots of the interface this object was asked for, in Windows' order.
    unsafe fn vtbl<T>(&self) -> &T {
        // SAFETY: `self.0` is a live interface pointer this `Com` owns (released on drop); a COM
        // object's first field is its vtable pointer, and the borrow ends before the release.
        unsafe { &**(self.0 as *const *const T) }
    }
}

impl Drop for Com {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: a COM pointer we own one reference of.
            unsafe { (self.vtbl::<UnknownVtbl>().release)(self.0) };
        }
    }
}

fn hr(h: HRESULT, what: &str) -> Result<(), String> {
    if h >= 0 {
        return Ok(());
    }
    let u = h as u32;
    let words = if (u >> 16) & 0x1FFF == 7 { text::os_words(u & 0xFFFF) } else { format!("0x{u:08X}") };
    Err(format!("{what} failed ({words})"))
}

struct Apartment(bool);
impl Apartment {
    fn enter() -> Apartment {
        use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoInitializeEx};
        // SAFETY: COM for this thread, undone in Drop when it was done here.
        Apartment(unsafe { CoInitializeEx(std::ptr::null(), (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32) } >= 0)
    }
}
impl Drop for Apartment {
    fn drop(&mut self) {
        if self.0 {
            // SAFETY: pairs the CoInitializeEx that succeeded on this thread when this was made.
            unsafe { windows_sys::Win32::System::Com::CoUninitialize() };
        }
    }
}

/// Whether the drive under `path` has a Recycle Bin the shell would use: fixed drives only
/// (removable and network drives have none: the shell would delete for good).
fn can_recycle(path: &Path) -> Result<(), String> {
    use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetVolumePathNameW};
    let p = crate::host::wide_path(path);
    let mut rootb = vec![0u16; 1024];
    // SAFETY: a NUL-terminated path, a buffer and its length.
    if unsafe { GetVolumePathNameW(p.as_ptr(), rootb.as_mut_ptr(), rootb.len() as u32) } == 0 {
        return Err("cannot tell which drive it is on, so it is left where it is".into());
    }
    // SAFETY: the NUL-terminated root GetVolumePathNameW wrote into the buffer above.
    match unsafe { GetDriveTypeW(rootb.as_ptr()) } {
        3 => Ok(()),
        _ => Err("its drive has no Recycle Bin, and VibeScamCheck never deletes for good".into()),
    }
}

/// An uninstaller the command line may start: an `.exe` or `.com` whose first bytes are a
/// program's (`MZ`, and `PE\0\0` at the offset at 0x3C), read through the handle it hands back,
/// opened without write or delete sharing so the file cannot be changed or replaced until it is
/// dropped. Err: `NOT_A_PROGRAM`, or why it could not be read.
pub fn program_file(program: &Path) -> Result<std::fs::File, String> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::windows::fs::OpenOptionsExt;
    let ext = program.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    if !matches!(ext.as_deref(), Some("exe" | "com")) {
        return Err(super::NOT_A_PROGRAM.into());
    }
    // Reached through no junction or link at any step (the guard's walk, junctions not followed),
    // and opened by the walked names without following a link at its own name.
    let c = crate::cli_guard::check_path(program, Path::new(""), &crate::cli_guard::NoPlaces).map_err(|_| super::LINK_LED.to_string())?;
    let walked = match crate::cli_guard::walk(&c, crate::cli_guard::WalkRules::default()) {
        Ok(w) if !w.is_folder() && w.steps_unseen() == 0 => w,
        _ => return Err(super::LINK_LED.into()),
    };
    let mut f = std::fs::OpenOptions::new().read(true).share_mode(1).custom_flags(0x0020_0000).open(walked.as_path()).map_err(|e| io_words(&e))?;
    if f.metadata().map(|m| std::os::windows::fs::MetadataExt::file_attributes(&m) & 0x410 != 0).unwrap_or(true) {
        return Err(super::LINK_LED.into());
    }
    let mut head = [0u8; 64];
    let pe = f.read_exact(&mut head).is_ok() && &head[..2] == b"MZ" && {
        let at = u32::from_le_bytes([head[60], head[61], head[62], head[63]]);
        let mut sig = [0u8; 4];
        at < (1 << 20) && f.seek(SeekFrom::Start(u64::from(at))).is_ok() && f.read_exact(&mut sig).is_ok() && &sig == b"PE\0\0"
    };
    if !pe {
        return Err(super::NOT_A_PROGRAM.into());
    }
    Ok(f)
}

/// The final path of an open file (`GetFinalPathNameByHandleW`, `\\?\` form), NUL-ended.
fn held_final_path(f: &std::fs::File) -> Option<Vec<u16>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFinalPathNameByHandleW;
    let mut buf = vec![0u16; 32_768];
    // SAFETY: an open handle and a buffer of the length given.
    let n = unsafe { GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0) } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    buf.truncate(n);
    // `\\?\C:\...` handed to the child as its own name breaks programs that read it back (the .NET
    // Framework among them): a drive path that fits MAX_PATH goes without the prefix (it names
    // the same file: the held handle keeps it and every folder above it from being renamed).
    let pre: Vec<u16> = r"\\?\".encode_utf16().collect();
    let drive = buf.len() >= 7 && buf[..4] == pre[..] && buf[5] == u16::from(b':') && buf[4] < 128 && (buf[4] as u8).is_ascii_alphabetic();
    if drive && buf.len() - 4 < 260 {
        buf.drain(..4);
    }
    buf.push(0);
    Some(buf)
}

/// This process's environment as a CreateProcessW block (UTF-16, `name=value` each ended, one more
/// end), without VibeScamCheck's own `VIBESCAMCHECK_*` variables.
fn child_environment() -> Vec<u16> {
    let mut vars: Vec<(std::ffi::OsString, std::ffi::OsString)> = std::env::vars_os().filter(|(k, _)| !k.to_string_lossy().to_ascii_uppercase().starts_with("VIBESCAMCHECK_")).collect();
    vars.sort_by_key(|(k, _)| k.to_string_lossy().to_ascii_uppercase());
    use std::os::windows::ffi::OsStrExt;
    let mut out = Vec::new();
    for (k, v) in vars {
        out.extend(k.encode_wide());
        out.push(u16::from(b'='));
        out.extend(v.encode_wide());
        out.push(0);
    }
    if out.is_empty() {
        out.push(0);
    }
    out.push(0);
    out
}

fn recycle_one(path: &Path, owner: isize) -> Result<(), String> {
    use windows_sys::Win32::System::Com::{CLSCTX_INPROC_SERVER, CoCreateInstance};
    use windows_sys::Win32::UI::Shell::{FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOCONFIRMMKDIR, FOF_NOERRORUI, FOF_SILENT, FOF_WANTNUKEWARNING, FOFX_RECYCLEONDELETE, FileOperation, SHCreateItemFromParsingName};
    can_recycle(path)?;
    let _com = Apartment::enter();
    let mut out: *mut c_void = std::ptr::null_mut();
    // SAFETY: an in-process shell object; the pointer is owned by `op`.
    hr(unsafe { CoCreateInstance(&FileOperation, std::ptr::null_mut(), CLSCTX_INPROC_SERVER, &IID_IFILEOPERATION, &mut out) }, "Starting the shell")?;
    let op = Com(out);
    let p = crate::host::wide_path(path);
    let mut it: *mut c_void = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path; the item is owned by `item`.
    hr(unsafe { SHCreateItemFromParsingName(p.as_ptr(), std::ptr::null_mut(), &IID_ISHELLITEM, &mut it) }, "Finding the file")?;
    let item = Com(it);
    // SAFETY: calls on live COM objects through their vtables.
    unsafe {
        let v = op.vtbl::<FileOperationVtbl>();
        hr((v.set_operation_flags)(op.0, FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE | FOF_WANTNUKEWARNING | FOF_NOCONFIRMATION | FOF_NOCONFIRMMKDIR | FOF_NOERRORUI | FOF_SILENT), "Setting up the Recycle Bin")?;
        if owner != 0 {
            (v.set_owner_window)(op.0, owner);
        }
        hr((v.delete_item)(op.0, item.0, std::ptr::null_mut()), "Queuing the file")?;
        let done = (v.perform_operations)(op.0);
        let mut aborted = 0i32;
        (v.get_any_operations_aborted)(op.0, &mut aborted);
        if aborted != 0 {
            return Err("stopped before it was moved".into());
        }
        hr(done, "The Recycle Bin")?;
    }
    Ok(())
}

// ---------- services (the helper's steps) ----------

mod svc {
    use super::*;
    use windows_sys::Win32::System::Services::*;

    pub struct Sc(pub SC_HANDLE);
    impl Drop for Sc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: opened below, closed once.
                unsafe { CloseServiceHandle(self.0) };
            }
        }
    }

    fn last() -> String {
        // SAFETY: no arguments.
        text::os_words(unsafe { windows_sys::Win32::Foundation::GetLastError() })
    }

    pub fn open(name: &str, access: u32) -> Result<(Sc, Sc), String> {
        // SAFETY: the local service manager; closed by Sc.
        let scm = Sc(unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT) });
        if scm.0.is_null() {
            return Err(last());
        }
        let w = text_wide(name);
        // SAFETY: a NUL-terminated name.
        let h = Sc(unsafe { OpenServiceW(scm.0, w.as_ptr(), access) });
        if h.0.is_null() {
            return Err(last());
        }
        Ok((scm, h))
    }

    pub fn state(h: &Sc) -> Result<u32, String> {
        // SAFETY: all-zero is a valid value of this plain C struct.
        let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: a status struct for an open handle.
        if unsafe { QueryServiceStatus(h.0, &mut st) } == 0 {
            return Err(last());
        }
        Ok(st.dwCurrentState)
    }

    pub fn stop(name: &str, wait: Duration) -> Result<bool, String> {
        let (_scm, h) = open(name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
        if state(&h)? == SERVICE_STOPPED {
            return Ok(false);
        }
        // SAFETY: all-zero is a valid value of this plain C struct.
        let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        // SAFETY: a stop request for an open handle.
        if unsafe { ControlService(h.0, SERVICE_CONTROL_STOP, &mut st) } == 0 {
            // SAFETY: no arguments: this thread's last error.
            let e = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            // Already stopping or stopped: wait below.
            if e != 1062 && e != 1061 {
                return Err(text::os_words(e));
            }
        }
        let end = Instant::now() + wait;
        while Instant::now() < end {
            if state(&h)? == SERVICE_STOPPED {
                return Ok(true);
            }
            std::thread::sleep(Duration::from_millis(250));
        }
        Err(format!("it did not stop within {} s", wait.as_secs()))
    }

    pub fn start(name: &str) -> Result<(), String> {
        let (_scm, h) = open(name, SERVICE_START | SERVICE_QUERY_STATUS)?;
        // SAFETY: a start without arguments.
        if unsafe { StartServiceW(h.0, 0, std::ptr::null()) } == 0 {
            // SAFETY: no arguments: this thread's last error.
            let e = unsafe { windows_sys::Win32::Foundation::GetLastError() };
            if e != 1056 {
                return Err(text::os_words(e));
            }
        }
        Ok(())
    }
}

impl Pc for SystemMachine {
    fn reg_key(&self, hive: Hive, path: &str) -> Result<Option<RegKey>, String> {
        self.pc.reg_key(hive, path)
    }
    fn reg_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<Option<(u32, Vec<u8>)>, String> {
        self.pc.reg_value(hive, path, name)
    }
    fn reg_last_write(&self, hive: Hive, path: &str) -> Result<Option<u64>, String> {
        self.pc.reg_last_write(hive, path)
    }
    fn reg_set_binary(&self, hive: Hive, path: &str, name: &[u16], data: &[u8]) -> Result<(), String> {
        self.pc.reg_set_binary(hive, path, name, data)
    }
    fn startup_folder(&self, common: bool) -> Option<PathBuf> {
        self.pc.startup_folder(common)
    }
    fn list_dir(&self, dir: &Path) -> Result<Option<Vec<DirItem>>, String> {
        self.pc.list_dir(dir)
    }
    fn lnk(&self, path: &Path) -> Result<Lnk, String> {
        self.pc.lnk(path)
    }
    fn file(&self, path: &Path) -> FileFacts {
        self.pc.file(path)
    }
    fn file_bytes(&self, path: &Path) -> Result<Option<crate::autostart::pc::FileBytes>, String> {
        self.pc.file_bytes(path)
    }
    fn exists(&self, path: &Path) -> bool {
        self.pc.exists(path)
    }
    fn services(&self) -> Result<crate::autostart::pc::ServiceList, String> {
        self.pc.services()
    }
    fn service(&self, name: &str) -> Result<Option<Service>, String> {
        self.pc.service(name)
    }
    fn set_service_start(&self, name: &str, start: u32, delayed: bool) -> Result<(), String> {
        self.pc.set_service_start(name, start, delayed)
    }
    fn tasks(&self) -> Result<(Vec<TaskRaw>, Vec<String>), String> {
        self.pc.tasks()
    }
    fn task(&self, path: &str) -> Result<Option<TaskRaw>, String> {
        self.pc.task(path)
    }
    fn set_task_enabled(&self, path: &str, on: bool) -> Result<(), String> {
        self.pc.set_task_enabled(path, on)
    }
    fn sign(&self, path: &Path) -> (SignInfo, Option<crate::autostart::FileKey>) {
        self.pc.sign(path)
    }
    fn env(&self, name: &str) -> Option<String> {
        self.pc.env(name)
    }
    fn sys_dirs(&self) -> Vec<PathBuf> {
        self.pc.sys_dirs()
    }
    fn machine_guid(&self) -> Option<String> {
        self.pc.machine_guid()
    }
    fn account(&self) -> Account {
        self.pc.account()
    }
    fn now(&self) -> u64 {
        self.pc.now()
    }
    fn local_to_unix(&self, y: i32, mo: u32, d: u32, h: u32, mi: u32, s: u32) -> Option<i64> {
        self.pc.local_to_unix(y, mo, d, h, mi, s)
    }
}

/// What an uninstaller that ended says of itself. Windows Installer's exit code tells whether it
/// was done (0, or done with a restart: 1641, 3010), cancelled (1602) or failed; any other
/// uninstaller's code is not reliable, so its end counts as done.
fn installer_said(program: &Path, h: &Ph) -> Result<(), String> {
    if !program.file_name().is_some_and(|n| n.eq_ignore_ascii_case("msiexec.exe")) {
        return Ok(());
    }
    let mut code = 0u32;
    // SAFETY: an open process handle and an out value.
    if unsafe { windows_sys::Win32::System::Threading::GetExitCodeProcess(h.0, &mut code) } == 0 {
        return Ok(());
    }
    match code {
        0 | 1641 | 3010 => Ok(()),
        1602 => Err("it was cancelled".into()),
        c => Err(format!("Windows Installer did not remove it: {} (code {c})", text::os_words(c))),
    }
}

impl Machine for SystemMachine {
    fn reg_subkeys(&self, hive: Hive, path: &str) -> Result<Option<Vec<String>>, String> {
        let Some(k) = open(hive, path, KEY_ENUMERATE_SUB_KEYS)? else { return Ok(None) };
        let mut name = vec![0u16; 512];
        crate::machine::subkeys_from(|i| {
            let mut n = name.len() as u32;
            // SAFETY: a buffer and its length in units.
            let r = unsafe { RegEnumKeyExW(k.0, i, name.as_mut_ptr(), &mut n, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
            match r {
                ERROR_SUCCESS => crate::machine::SubKey::Name(String::from_utf16_lossy(&name[..n as usize])),
                ERROR_NO_MORE_ITEMS => crate::machine::SubKey::Done,
                ERROR_MORE_DATA => crate::machine::SubKey::TooLong,
                e => crate::machine::SubKey::Fail(text::os_words(e)),
            }
        })
        .map(Some)
    }

    fn reg_set_sz(&self, hive: Hive, path: &str, name: &[u16], value: &str) -> Result<(), String> {
        let w = text_wide(path);
        let mut k: HKEY = std::ptr::null_mut();
        // SAFETY: a NUL-terminated path; the handle is ours.
        let r = unsafe { RegCreateKeyExW(root(hive), w.as_ptr(), 0, std::ptr::null(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, std::ptr::null(), &mut k, std::ptr::null_mut()) };
        if r != ERROR_SUCCESS {
            return Err(text::os_words(r));
        }
        let k = Key(k);
        let n = nul(name);
        let data: Vec<u8> = value.encode_utf16().chain(std::iter::once(0)).flat_map(|u| u.to_le_bytes()).collect();
        // SAFETY: a NUL-terminated name and the bytes with their length.
        let r = unsafe { RegSetValueExW(k.0, n.as_ptr(), 0, REG_SZ, data.as_ptr(), data.len() as u32) };
        if r == ERROR_SUCCESS { Ok(()) } else { Err(text::os_words(r)) }
    }

    fn reg_delete_value(&self, hive: Hive, path: &str, name: &[u16]) -> Result<(), String> {
        let Some(k) = open(hive, path, KEY_SET_VALUE)? else { return Ok(()) };
        let n = nul(name);
        // SAFETY: a NUL-terminated name on an open key.
        match unsafe { RegDeleteValueW(k.0, n.as_ptr()) } {
            ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
            e => Err(text::os_words(e)),
        }
    }

    fn processes(&self) -> Result<Vec<Proc>, String> {
        use windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE;
        use windows_sys::Win32::System::Diagnostics::ToolHelp::{CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS};
        use windows_sys::Win32::System::Threading::PROCESS_QUERY_LIMITED_INFORMATION;
        // SAFETY: a process snapshot, closed below.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return Err(format!("the process list could not be read ({})", std::io::Error::last_os_error()));
        }
        let mine = own_sid();
        let mut out = Vec::new();
        // SAFETY: all-zero is a valid value of this plain C struct.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: the snapshot and an entry struct with its size set.
        let mut ok = unsafe { Process32FirstW(snap, &mut e) } != 0;
        while ok {
            if e.th32ProcessID != 0 {
                let len = e.szExeFile.iter().position(|&c| c == 0).unwrap_or(e.szExeFile.len());
                let mut p = Proc { pid: e.th32ProcessID, name: String::from_utf16_lossy(&e.szExeFile[..len]), ..Proc::default() };
                if let Some(h) = open_process(p.pid, PROCESS_QUERY_LIMITED_INFORMATION) {
                    p.start = created(&h).unwrap_or(0);
                    p.image = image(&h);
                    p.own = is_own(&h, &mine);
                }
                out.push(p);
            }
            // SAFETY: our snapshot handle and the entry, its dwSize set before the first call.
            ok = unsafe { Process32NextW(snap, &mut e) } != 0;
            if out.len() > 20_000 {
                break;
            }
        }
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(snap) };
        Ok(out)
    }

    fn end_process(&self, pid: u32, start: u64) -> Result<(), String> {
        use windows_sys::Win32::System::Threading::{PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, TerminateProcess, WaitForSingleObject};
        let Some(h) = open_process(pid, PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE) else {
            return match open_process(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
                Some(q) if created(&q) == Some(start) && !exited(&q) => Err("Windows did not let VibeScamCheck end it".into()),
                _ => Ok(()), // gone already
            };
        };
        if created(&h) != Some(start) || exited(&h) {
            return Ok(()); // the one we saw is gone; a new process has its number
        }
        if !is_own(&h, &own_sid()) {
            return Err("it runs as another account: VibeScamCheck ends only your own programs".into());
        }
        // SAFETY: an open handle with terminate rights; then a bounded wait.
        if unsafe { TerminateProcess(h.0, 1) } == 0 {
            return Err(format!("Windows did not let VibeScamCheck end it ({})", io_words(&std::io::Error::last_os_error())));
        }
        // SAFETY: the process handle opened above, still held; a bounded wait.
        unsafe { WaitForSingleObject(h.0, 5000) };
        Ok(())
    }

    fn list_max(&self, dir: &Path, max: usize) -> Result<Option<(Vec<FileItem>, bool)>, String> {
        let d = dir.to_path_buf();
        let open = move || match std::fs::read_dir(&d) {
            Ok(r) => Ok(Some(r)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_words(&e)),
        };
        let next = |rd: &mut std::fs::ReadDir| {
            use std::os::windows::ffi::OsStrExt;
            use std::os::windows::fs::MetadataExt;
            rd.next().map(|e| {
                let e = e.map_err(|e| io_words(&e))?;
                let m = e.metadata().ok();
                let attrs = m.as_ref().map(|m| m.file_attributes()).unwrap_or(0);
                let dir = attrs & 0x10 != 0;
                let link = attrs & 0x400 != 0 && dir && name_surrogate(&e.path());
                Ok(FileItem {
                    name: e.file_name().encode_wide().collect(),
                    dir,
                    link,
                    size: m.as_ref().map(|m| m.file_size()).unwrap_or(0),
                    created: m.as_ref().map(|m| m.creation_time()).filter(|&c| c != 0),
                    written: m.as_ref().map(|m| m.last_write_time()).filter(|&c| c != 0),
                })
            })
        };
        listing("folder", dir, max, open, next)
    }

    fn stat(&self, path: &Path) -> Result<Option<Stat>, String> {
        let p = path.to_path_buf();
        bounded("identity", path, Err, move || {
            use std::os::windows::fs::MetadataExt;
            match std::fs::metadata(&p) {
                Ok(m) => Ok(Some(Stat { dir: m.is_dir(), size: m.file_size(), created: (m.creation_time() != 0).then(|| m.creation_time()), written: (m.last_write_time() != 0).then(|| m.last_write_time()) })),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(io_words(&e)),
            }
        })
    }

    fn read_file(&self, path: &Path, max: u64) -> Result<Option<Vec<u8>>, ReadErr> {
        let p = path.to_path_buf();
        bounded("bytes", path, |w| Err(ReadErr::Other(w)), move || {
            use std::io::Read;
            use std::os::windows::fs::OpenOptionsExt;
            let f = match std::fs::OpenOptions::new().read(true).share_mode(7).open(&p) {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(ReadErr::Other(io_words(&e))),
            };
            let size = f.metadata().map(|m| m.len()).unwrap_or(0);
            if size > max {
                return Err(ReadErr::TooLarge(size));
            }
            let mut b = Vec::with_capacity(size as usize);
            f.take(max + 1).read_to_end(&mut b).map_err(|e| ReadErr::Other(io_words(&e)))?;
            if b.len() as u64 > max {
                return Err(ReadErr::TooLarge(b.len() as u64));
            }
            Ok(Some(b))
        })
    }

    fn motw(&self, path: &Path) -> Result<Option<Mark>, String> {
        let mut s = path.as_os_str().to_os_string();
        s.push(":Zone.Identifier");
        let p = PathBuf::from(s);
        bounded("stream", path, Err, move || {
            use std::io::Read;
            let f = match std::fs::File::open(&p) {
                Ok(f) => f,
                // No stream, or a volume that holds none (FAT: "the name is not valid").
                Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(123) || e.raw_os_error() == Some(3) => return Ok(None),
                Err(e) => return Err(io_words(&e)),
            };
            let mut b = Vec::new();
            f.take(64 * 1024).read_to_end(&mut b).map_err(|e| io_words(&e))?;
            Ok(super::parse_motw(&b))
        })
    }

    fn folders(&self) -> Folders {
        use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Downloads, FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_ProgramFiles, FOLDERID_ProgramFilesX86, FOLDERID_RoamingAppData, FOLDERID_Windows};
        Folders {
            downloads: known_folder(&FOLDERID_Downloads),
            desktop: known_folder(&FOLDERID_Desktop),
            temp: Some(std::env::temp_dir()),
            local_appdata: known_folder(&FOLDERID_LocalAppData),
            appdata: known_folder(&FOLDERID_RoamingAppData),
            program_data: known_folder(&FOLDERID_ProgramData),
            program_files: known_folder(&FOLDERID_ProgramFiles),
            program_files_x86: known_folder(&FOLDERID_ProgramFilesX86),
            windows: known_folder(&FOLDERID_Windows),
        }
    }

    fn windows_dir(&self) -> Option<PathBuf> {
        crate::host::windows_dir(false)
    }

    fn sign_named(&self, path: &Path) -> (Signer, Option<String>) {
        // The command line's check reads the company through the open handle (`signer::checker`).
        let check = crate::autostart::signer::checker();
        sign_named_within(path, crate::autostart::sys::SIGN_WAIT, move |p| sign_named_with(p, check))
    }

    fn elevated(&self) -> bool {
        crate::helper::elevated()
    }

    fn raised(&self) -> bool {
        crate::helper::raised()
    }

    fn recycle(&self, path: &Path, hwnd: isize) -> Result<(), String> {
        recycle_one(path, hwnd)
    }

    fn run_and_wait(&self, program: &Path, args: &str, hwnd: isize, limit: Duration) -> Result<(), String> {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        use windows_sys::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
        let _com = Apartment::enter();
        let file = crate::host::wide_path(program);
        let params = text_wide(args);
        let verb = text_wide("open");
        // SAFETY: the struct's strings outlive the call; the process handle is closed below.
        unsafe {
            let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
            info.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
            info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
            info.hwnd = hwnd as *mut _;
            info.lpVerb = verb.as_ptr();
            info.lpFile = file.as_ptr();
            info.lpParameters = if args.is_empty() { std::ptr::null() } else { params.as_ptr() };
            info.nShow = 1;
            if ShellExecuteExW(&mut info) == 0 {
                let e = windows_sys::Win32::Foundation::GetLastError();
                return Err(if e == 1223 { "it was cancelled (administrator rights declined)".into() } else { text::os_words(e) });
            }
            if info.hProcess.is_null() {
                return Ok(()); // handed to a running program: nothing to wait for
            }
            let h = Ph(info.hProcess);
            if WaitForSingleObject(h.0, limit.as_millis().min(u32::MAX as u128 - 1) as u32) != 0 {
                return Err(format!("it is still running after {} minutes", limit.as_secs() / 60));
            }
            installer_said(program, &h)
        }
    }

    /// The command line's uninstall route: the program and arguments the window would hand
    /// `ShellExecuteExW` "open", started by `CreateProcessW` with this process's own token (so
    /// Windows answers ERROR_ELEVATION_REQUIRED for a program that needs administrator rights
    /// instead of the elevation prompt the shell would show). Only a real program file is started
    /// (`program_file`: `.exe` or `.com` with a program's header, read through the handle held,
    /// without write or delete sharing, until the process is made): the shell would open any other
    /// file with its file type's program. `lpApplicationName` is that very file, so Windows never
    /// searches for one. The child gets a console of its own (a console uninstaller never writes
    /// into the caller's), the program's own folder as its working folder, this environment
    /// without VibeScamCheck's own `VIBESCAMCHECK_*` variables, no handles; it is shown normally
    /// and waited for as the window waits.
    fn start_and_wait(&self, program: &Path, args: &str, limit: Duration) -> Result<(), String> {
        use windows_sys::Win32::Foundation::{WAIT_OBJECT_0, WAIT_TIMEOUT};
        use windows_sys::Win32::System::Threading::{CREATE_NEW_CONSOLE, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, PROCESS_INFORMATION, STARTF_USESHOWWINDOW, STARTUPINFOW, WaitForSingleObject};
        let held = program_file(program)?;
        // The file checked and held, by its final path from that very handle: a step retargeted
        // after the check cannot make Windows start another file.
        let app = held_final_path(&held).ok_or_else(|| super::LINK_LED.to_string())?;
        let shown = program.to_string_lossy();
        let shown = shown.strip_prefix(r"\\?\").unwrap_or(&shown);
        let line = if args.is_empty() { format!("\"{shown}\"") } else { format!("\"{shown}\" {args}") };
        let mut line = text_wide(&line);
        let dir = program.parent().map(crate::host::wide_path);
        let env = child_environment();
        // SAFETY: zeroed plain structs with their size set; the strings and the environment block
        // outlive the call; the handles it gives are closed below.
        let (r, said) = unsafe {
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = size_of::<STARTUPINFOW>() as u32;
            si.dwFlags = STARTF_USESHOWWINDOW;
            si.wShowWindow = 1;
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let made = CreateProcessW(app.as_ptr(), line.as_mut_ptr(), std::ptr::null(), std::ptr::null(), 0, CREATE_NEW_CONSOLE | CREATE_UNICODE_ENVIRONMENT, env.as_ptr().cast(), dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()), &si, &mut pi);
            drop(held);
            if made == 0 {
                let e = windows_sys::Win32::Foundation::GetLastError();
                return Err(if e == 740 { super::ELEVATION_REQUIRED.into() } else { text::os_words(e) });
            }
            CloseHandle(pi.hThread);
            let h = Ph(pi.hProcess);
            let r = WaitForSingleObject(h.0, limit.as_millis().min(u32::MAX as u128 - 1) as u32);
            (r, installer_said(program, &h))
        };
        match r {
            WAIT_OBJECT_0 => said,
            WAIT_TIMEOUT => Err(format!("it is still running after {} minutes", limit.as_secs() / 60)),
            _ => Err(format!("it was started, but waiting for it failed ({})", io_words(&std::io::Error::last_os_error()))),
        }
    }

    fn may_write_profile(&self, _dir: &Path) -> Result<(), String> {
        Ok(())
    }

    fn service_stop(&self, name: &str, wait: Duration) -> Result<bool, String> {
        svc::stop(name, wait)
    }

    fn service_start(&self, name: &str) -> Result<(), String> {
        svc::start(name)
    }

    fn antivirus_health(&self) -> Result<u32, String> {
        use windows_sys::Win32::System::SecurityCenter::{WSC_SECURITY_PROVIDER_ANTIVIRUS, WscGetSecurityProviderHealth};
        let mut h = 0i32;
        // SAFETY: an out value.
        let r = unsafe { WscGetSecurityProviderHealth(WSC_SECURITY_PROVIDER_ANTIVIRUS as u32, &mut h) };
        if r < 0 { Err(format!("Windows Security Center did not answer (0x{:08X})", r as u32)) } else { Ok(h as u32) }
    }

    fn admins(&self) -> Result<Vec<Admin>, String> {
        admins()
    }

    fn computer_name(&self) -> String {
        // The environment only for the name shown when Windows gives none; nothing is judged by it.
        pc_name().unwrap_or_else(|| std::env::var("COMPUTERNAME").unwrap_or_default())
    }

    fn shell_open(&self, target: &str) -> Result<(), String> {
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        let _com = Apartment::enter();
        let t = text_wide(target);
        let verb = text_wide("open");
        // SAFETY: NUL-terminated strings that outlive the call.
        let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), t.as_ptr(), std::ptr::null(), std::ptr::null(), 1) } as isize;
        if r > 32 { Ok(()) } else { Err(format!("Windows could not open it ({r})")) }
    }

    fn start(&self, program: &Path, args: &[String]) -> Result<(), String> {
        std::process::Command::new(program).args(args).spawn().map(|_| ()).map_err(|e| io_words(&e))
    }

    fn undo_record_put(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        undo_store::put(id, bytes)
    }

    fn undo_record_get(&self, id: &str) -> Result<Option<Vec<u8>>, String> {
        undo_store::get(id)
    }

    fn undo_record_replace(&self, id: &str, bytes: &[u8]) -> Result<(), String> {
        undo_store::replace(id, bytes)
    }

    fn undo_record_delete(&self, id: &str) -> Result<(), String> {
        undo_store::delete(id)
    }
}

/// The helper's undo records in `HKLM\SOFTWARE\VibeScamCheck` (`records`): the key made with its
/// own security, owner and DACL checked before every use, one REG_BINARY value per record.
mod undo_store {
    use super::{Key, text, text_wide};
    use crate::records::{self, Ace, KEY, Who};
    use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, LocalFree};
    use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::System::Registry::*;

    fn words(code: u32) -> String {
        format!("HKLM\\{KEY}: {}", text::os_words(code))
    }

    /// The key, made with its own security when it is not there yet.
    fn create() -> Result<Key, String> {
        create_at(HKEY_LOCAL_MACHINE, KEY)
    }

    /// The key to read: None when it is not there.
    fn open() -> Result<Option<Key>, String> {
        open_at(HKEY_LOCAL_MACHINE, KEY)
    }

    /// `create` under any root (the tests use a throwaway key of HKCU's, never HKLM).
    fn create_at(root: HKEY, sub: &str) -> Result<Key, String> {
        let sddl = text_wide("O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)");
        let mut psd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        // SAFETY: a NUL-terminated SDDL string; the descriptor is freed below.
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut psd, std::ptr::null_mut()) } == 0 {
            return Err(format!("HKLM\\{KEY}: its access rules could not be made"));
        }
        let sa = SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: psd, bInheritHandle: 0 };
        let name = text_wide(sub);
        let mut hk: HKEY = std::ptr::null_mut();
        // SAFETY: a NUL-terminated name, attributes that live through the call.
        let r = unsafe { RegCreateKeyExW(root, name.as_ptr(), 0, std::ptr::null(), REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE | KEY_WOW64_64KEY, &sa, &mut hk, std::ptr::null_mut()) };
        // SAFETY: made by the conversion above.
        unsafe { LocalFree(psd) };
        if r != 0 {
            return Err(words(r));
        }
        let k = Key(hk);
        trusted(&k)?;
        Ok(k)
    }

    /// `open` under any root (as `create_at`).
    fn open_at(root: HKEY, sub: &str) -> Result<Option<Key>, String> {
        let name = text_wide(sub);
        let mut hk: HKEY = std::ptr::null_mut();
        // SAFETY: a NUL-terminated name.
        let r = unsafe { RegOpenKeyExW(root, name.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hk) };
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if r != 0 {
            return Err(words(r));
        }
        let k = Key(hk);
        trusted(&k)?;
        Ok(Some(k))
    }

    fn who(sid: PSID) -> Who {
        // SAFETY: a SID inside a descriptor we hold.
        unsafe {
            if IsWellKnownSid(sid, WinLocalSystemSid) != 0 {
                Who::System
            } else if IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0 {
                Who::Admins
            } else {
                Who::Other
            }
        }
    }

    /// The key's owner and DACL as Windows hands them over (`RegGetKeySecurity`), judged by
    /// `judge`.
    fn trusted(k: &Key) -> Result<(), String> {
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut need = 0u32;
        // SAFETY: a size query.
        let r = unsafe { RegGetKeySecurity(k.0, info, std::ptr::null_mut(), &mut need) };
        if r != ERROR_INSUFFICIENT_BUFFER || need == 0 {
            return Err(words(r));
        }
        let mut buf = vec![0u64; (need as usize).div_ceil(8)];
        let psd: PSECURITY_DESCRIPTOR = buf.as_mut_ptr().cast();
        // SAFETY: a buffer of `need` bytes.
        let r = unsafe { RegGetKeySecurity(k.0, info, psd, &mut need) };
        if r != 0 {
            return Err(words(r));
        }
        judge(psd)
    }

    /// A security descriptor's owner and DACL, walked ACE by ACE and judged by
    /// `records::admin_only` (apart from the registry read, so a unit test can hand it
    /// descriptors made from SDDL, elevated or not).
    fn judge(psd: PSECURITY_DESCRIPTOR) -> Result<(), String> {
        let mut owner: PSID = std::ptr::null_mut();
        let mut dflt = 0;
        let mut present = 0;
        let mut acl: *mut ACL = std::ptr::null_mut();
        // SAFETY: the descriptor read above; the pointers point into it.
        let ok = unsafe { GetSecurityDescriptorOwner(psd, &mut owner, &mut dflt) != 0 && GetSecurityDescriptorDacl(psd, &mut present, &mut acl, &mut dflt) != 0 };
        if !ok || owner.is_null() {
            return Err(format!("HKLM\\{KEY}: its owner could not be read"));
        }
        let owner = who(owner);
        let dacl = if present == 0 || acl.is_null() {
            None
        } else {
            let mut aces = Vec::new();
            // SAFETY: a DACL inside the descriptor; each ACE read through GetAce.
            unsafe {
                for i in 0..u32::from((*acl).AceCount) {
                    let mut p: *mut core::ffi::c_void = std::ptr::null_mut();
                    if GetAce(acl, i, &mut p) == 0 || p.is_null() {
                        return Err(format!("HKLM\\{KEY}: its access rules could not be read"));
                    }
                    let h = &*(p as *const ACE_HEADER);
                    // Allow and deny ACEs have the mask at 4 and the SID at 8; anything else is
                    // judged as someone else's.
                    let mask = std::ptr::read_unaligned((p as *const u8).add(4).cast::<u32>());
                    let who = if matches!(h.AceType, 0 | 1) { who((p as *mut u8).add(8).cast()) } else { Who::Other };
                    aces.push(Ace { kind: h.AceType, flags: h.AceFlags, mask, who });
                }
            }
            Some(aces)
        };
        if records::admin_only(owner, dacl.as_deref()) { Ok(()) } else { Err(format!("HKLM\\{KEY} can be changed by more than administrators")) }
    }

    /// A value's bytes (None: not there).
    fn read_value(k: &Key, name: &[u16]) -> Result<Option<Vec<u8>>, String> {
        let mut ty = 0u32;
        let mut n = 0u32;
        // SAFETY: a size query of a NUL-terminated name.
        let r = unsafe { RegQueryValueExW(k.0, name.as_ptr(), std::ptr::null(), &mut ty, std::ptr::null_mut(), &mut n) };
        if r == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        if r != 0 {
            return Err(words(r));
        }
        if ty != REG_BINARY || n as usize > records::MAX_BYTES {
            return Err(format!("HKLM\\{KEY}: a record that is not one"));
        }
        let mut b = vec![0u8; n as usize];
        // SAFETY: a buffer of `n` bytes.
        let r = unsafe { RegQueryValueExW(k.0, name.as_ptr(), std::ptr::null(), &mut ty, b.as_mut_ptr(), &mut n) };
        if r != 0 {
            return Err(words(r));
        }
        b.truncate(n as usize);
        Ok(Some(b))
    }

    /// Expired records and the oldest past `KEEP` go (`records::to_prune`; only values that are
    /// records: anything else stays).
    fn prune(k: &Key) {
        let (mut count, mut max_name, mut max_data) = (0u32, 0u32, 0u32);
        // SAFETY: counts and sizes only.
        let r = unsafe { RegQueryInfoKeyW(k.0, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut count, &mut max_name, &mut max_data, std::ptr::null_mut(), std::ptr::null_mut()) };
        if r != 0 || count == 0 {
            return;
        }
        let mut found: Vec<(i64, Vec<u16>)> = Vec::new();
        let mut name = vec![0u16; max_name as usize + 1];
        let mut data = vec![0u8; max_data as usize];
        for i in 0..count {
            let mut nl = name.len() as u32;
            let mut dl = data.len() as u32;
            let mut ty = 0u32;
            // SAFETY: buffers of the sizes the key reported.
            let r = unsafe { RegEnumValueW(k.0, i, name.as_mut_ptr(), &mut nl, std::ptr::null(), &mut ty, data.as_mut_ptr(), &mut dl) };
            if r != 0 {
                break;
            }
            let n = name[..nl as usize].to_vec();
            if ty == REG_BINARY
                && records::parse_hex(&String::from_utf16_lossy(&n)).is_some()
                && let Some(rec) = records::decode(&data[..dl as usize])
            {
                found.push((rec.at, n));
            }
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
        for n in records::to_prune(found, now) {
            let z: Vec<u16> = n.into_iter().chain(std::iter::once(0)).collect();
            // SAFETY: a NUL-terminated name.
            unsafe { RegDeleteValueW(k.0, z.as_ptr()) };
        }
    }

    pub fn put(id: &str, bytes: &[u8]) -> Result<(), String> {
        let k = create()?;
        let name = text_wide(id);
        if read_value(&k, &name)?.is_some() {
            return Err(format!("HKLM\\{KEY}: the record {id} is there already"));
        }
        // SAFETY: a NUL-terminated name and `bytes`.
        let r = unsafe { RegSetValueExW(k.0, name.as_ptr(), 0, REG_BINARY, bytes.as_ptr(), bytes.len() as u32) };
        if r != 0 {
            return Err(words(r));
        }
        prune(&k);
        Ok(())
    }

    pub fn get(id: &str) -> Result<Option<Vec<u8>>, String> {
        let Some(k) = open()? else { return Ok(None) };
        read_value(&k, &text_wide(id))
    }

    pub fn replace(id: &str, bytes: &[u8]) -> Result<(), String> {
        let k = create()?;
        let name = text_wide(id);
        if read_value(&k, &name)?.is_none() {
            return Err(format!("HKLM\\{KEY}: the record {id} is not there"));
        }
        // SAFETY: a NUL-terminated name and `bytes`.
        let r = unsafe { RegSetValueExW(k.0, name.as_ptr(), 0, REG_BINARY, bytes.as_ptr(), bytes.len() as u32) };
        if r != 0 { Err(words(r)) } else { Ok(()) }
    }

    pub fn delete(id: &str) -> Result<(), String> {
        let k = create()?;
        // SAFETY: a NUL-terminated name.
        let r = unsafe { RegDeleteValueW(k.0, text_wide(id).as_ptr()) };
        if r != 0 && r != ERROR_FILE_NOT_FOUND { Err(words(r)) } else { Ok(()) }
    }

}

/// The PC's name as Windows has it (`GetComputerNameExW`, the physical NetBIOS name), never the
/// COMPUTERNAME variable: whoever starts the app sets its environment.
fn pc_name() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::{ComputerNamePhysicalNetBIOS, GetComputerNameExW};
    let mut buf = vec![0u16; 256];
    let mut n = buf.len() as u32;
    // SAFETY: a buffer and its length in units.
    if unsafe { GetComputerNameExW(ComputerNamePhysicalNetBIOS, buf.as_mut_ptr(), &mut n) } == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..n as usize])).filter(|s| !s.is_empty())
}

/// The local Administrators group's members (the group named by its well-known SID: its name is
/// in the PC's language). Which of them are this PC's own accounts is told by the PC's name as
/// Windows has it (`pc_name`); when that cannot be read the group counts as not read, never as
/// holding no local account.
fn admins() -> Result<Vec<Admin>, String> {
    use windows_sys::Win32::NetworkManagement::NetManagement::{LOCALGROUP_MEMBERS_INFO_2, NetApiBufferFree, NetLocalGroupGetMembers, NetUserGetInfo, USER_INFO_1};
    use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
    use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
    let mut sid: PSID = std::ptr::null_mut();
    let s = text_wide("S-1-5-32-544");
    // SAFETY: a NUL-terminated SID string; the SID is LocalFree'd below.
    if unsafe { ConvertStringSidToSidW(s.as_ptr(), &mut sid) } == 0 {
        return Err("the Administrators group could not be named".into());
    }
    let (mut name, mut dom) = (vec![0u16; 256], vec![0u16; 256]);
    let (mut nn, mut dn) = (256u32, 256u32);
    let mut use_: SID_NAME_USE = 0;
    // SAFETY: buffers and their sizes in units.
    let ok = unsafe { LookupAccountSidW(std::ptr::null(), sid, name.as_mut_ptr(), &mut nn, dom.as_mut_ptr(), &mut dn, &mut use_) } != 0;
    unsafe { windows_sys::Win32::Foundation::LocalFree(sid as _) };
    if !ok {
        return Err("the Administrators group could not be named".into());
    }
    let group = nul(&name[..nn as usize]);
    let mut buf: *mut u8 = std::ptr::null_mut();
    let (mut read, mut total) = (0u32, 0u32);
    // SAFETY: the group's NUL-terminated name; the buffer is freed with NetApiBufferFree.
    let r = unsafe { NetLocalGroupGetMembers(std::ptr::null(), group.as_ptr(), 2, &mut buf, u32::MAX, &mut read, &mut total, std::ptr::null_mut()) };
    if r != 0 {
        return Err(format!("the Administrators group could not be read ({})", text::os_words(r)));
    }
    let Some(pc_name) = pc_name() else {
        // SAFETY: the buffer NetLocalGroupGetMembers allocated, freed once.
        unsafe { NetApiBufferFree(buf as *const _) };
        return Err("the Administrators group could not be read (this PC's name is not known)".into());
    };
    let mut out = Vec::new();
    // SAFETY: `read` LOCALGROUP_MEMBERS_INFO_2 records in the buffer.
    unsafe {
        let recs = std::slice::from_raw_parts(buf as *const LOCALGROUP_MEMBERS_INFO_2, read as usize);
        for m in recs {
            let dn_len = (0..).take_while(|&i| *m.lgrmi2_domainandname.add(i) != 0).count();
            let full = String::from_utf16_lossy(std::slice::from_raw_parts(m.lgrmi2_domainandname, dn_len));
            let mut ss: windows_sys::core::PWSTR = std::ptr::null_mut();
            let sid_s = if ConvertSidToStringSidW(m.lgrmi2_sid, &mut ss) != 0 && !ss.is_null() {
                let l = (0..).take_while(|&i| *ss.add(i) != 0).count();
                let t = String::from_utf16_lossy(std::slice::from_raw_parts(ss, l));
                windows_sys::Win32::Foundation::LocalFree(ss as _);
                t
            } else {
                String::new()
            };
            let (domain, user) = full.split_once('\\').unwrap_or(("", full.as_str()));
            let local_user = m.lgrmi2_sidusage == 1 && domain.eq_ignore_ascii_case(&pc_name);
            let mut disabled = false;
            let mut password_age = None;
            if local_user {
                let un = text_wide(user);
                let mut ub: *mut u8 = std::ptr::null_mut();
                if NetUserGetInfo(std::ptr::null(), un.as_ptr(), 1, &mut ub) == 0 && !ub.is_null() {
                    disabled = (*(ub as *const USER_INFO_1)).usri1_flags & 0x2 != 0;
                    password_age = Some(u64::from((*(ub as *const USER_INFO_1)).usri1_password_age));
                    NetApiBufferFree(ub as *const _);
                }
            }
            out.push(Admin { name: full.clone(), sid: sid_s, local_user, disabled, password_age });
        }
        NetApiBufferFree(buf as *const _);
    }
    Ok(out)
}
