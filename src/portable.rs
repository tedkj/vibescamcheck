//! Portable mode (the field-kit stick). At start, before any prefs read, the app is portable when
//! a file named `portable` (exactly, any case, no extension; a folder does not count) sits next to
//! the exe, or the exe's volume is removable: `GetDriveTypeW` says `DRIVE_REMOVABLE`, or the
//! volume's disk reports `BusTypeUsb`, `BusTypeSd` or `BusTypeMmc` (`IOCTL_STORAGE_QUERY_PROPERTY`
//! on the volume opened with no access). A USB SSD is "fixed" to Windows but USB on its bus.
//! The PC's own drive is never a stick: the volume that holds the Windows folder, or this user's
//! Local AppData folder, is not removable whatever its drive type or bus says (a laptop's built-in
//! eMMC storage, Windows started from a USB drive), so a copy there is portable only with the
//! `portable` file. The window and the command line ask the same function (`setup`).
//!
//! Portable: settings in `<exe folder>\VibeScamCheck-data\config\`, local state (`seen.json`,
//! `journal.json`, `kept.json`, `backups\`, the Firefox read copies) in
//! `<exe folder>\VibeScamCheck-data\local\`, created on the first write. Nothing is written to the
//! PC's profile or registry by the app except the changes the user makes. State is per PC
//! (MachineGuid), so Undo and Kept work on the next visit, for the `kept::MAX_PCS` PCs a stick
//! was used on most recently; a clean-up's backup and the Firefox read copies go as
//! soon as their job or scan is done. (VibeBoot's module.)

use crate::host::Paths;
use std::path::{Path, PathBuf};

pub const DATA: &str = "VibeScamCheck-data";

/// Why the app runs portable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A file named `portable` next to the exe.
    Marker,
    /// The exe's drive is removable (or on a USB, SD or MMC bus).
    Removable,
}

/// Where the app keeps its things, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setup {
    pub paths: Paths,
    /// Portable: the data folder and why.
    pub portable: Option<(PathBuf, Why)>,
}

const DRIVE_REMOVABLE: u32 = 2;
const BUS_USB: u32 = 7;
const BUS_SD: u32 = 0xC;
const BUS_MMC: u32 = 0xD;

/// The rule, pure: the marker file; else never the PC's own volume (`is_pc_volume`), which is
/// asked before the drive type and the bus; else a removable drive, or a USB/SD/MMC bus.
pub fn decide(marker: bool, pc_volume: bool, drive_type: u32, bus: Option<u32>) -> Option<Why> {
    if marker {
        Some(Why::Marker)
    } else if pc_volume {
        None
    } else if drive_type == DRIVE_REMOVABLE || bus.is_some_and(|b| matches!(b, BUS_USB | BUS_SD | BUS_MMC)) {
        Some(Why::Removable)
    } else {
        None
    }
}

/// A file (not a folder) named `portable`, any case, no extension, in `dir`.
pub fn has_marker(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else { return false };
    rd.take(10_000).flatten().any(|e| e.file_name().to_str().is_some_and(|n| n.eq_ignore_ascii_case("portable")) && e.file_type().is_ok_and(|t| t.is_file()))
}

/// The portable folders beside the exe.
pub fn portable_paths(exe_dir: &Path) -> Paths {
    let data = exe_dir.join(DATA);
    Paths { config: data.join("config"), local_data: data.join("local") }
}

/// The volume root (`C:\`, or a folder a volume is mounted in) a path is on, NUL-terminated.
fn volume_root(path: &Path) -> Option<Vec<u16>> {
    let p = crate::host::wide_path(path);
    let mut root = vec![0u16; 1024];
    // SAFETY: a NUL-terminated path, a buffer and its length.
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW(p.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return None;
    }
    Some(root)
}

/// The volume's own name (`\\?\Volume{...}\`, without the NUL) for a root from `volume_root`:
/// the same volume has the same name by whatever letter or folder it is reached.
fn volume_name(root: &[u16]) -> Option<Vec<u16>> {
    let mut name = vec![0u16; 64];
    // SAFETY: the NUL-terminated root, a buffer of 64 units (a volume GUID path is 49).
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
        return None;
    }
    let n = name.iter().position(|&c| c == 0)?;
    name.truncate(n);
    (n > 0).then_some(name)
}

/// The names of the PC's own volumes: the one with the Windows folder and the one with this
/// user's Local AppData folder, read once. A name that cannot be read is None. A Local AppData
/// kept on a server (a share, or a mapped network drive) is not asked about: nothing here
/// contacts a server.
fn pc_volumes() -> &'static [Option<Vec<u16>>] {
    static OWN: std::sync::OnceLock<Vec<Option<Vec<u16>>>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| {
        let local = crate::host::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData).filter(|p| on_a_local_letter(p));
        [crate::host::windows_dir(false), local].iter().map(|p| p.as_deref().and_then(volume_root).and_then(|r| volume_name(&r))).collect()
    })
}

/// A path that starts with a drive letter Windows does not call a network drive.
fn on_a_local_letter(p: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let u: Vec<u16> = p.as_os_str().encode_wide().take(3).collect();
    if u.len() < 3 || !(u[0] < 128 && (u[0] as u8).is_ascii_alphabetic()) || u[1] != b':' as u16 || u[2] != b'\\' as u16 {
        return false;
    }
    let root = [u[0], u[1], u[2], 0];
    // SAFETY: a NUL-terminated drive root. DRIVE_REMOTE is told from this PC's own table.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) != 4 }
}

/// Whether a volume is one of the PC's own, by name. The PC's own drive is never a stick, whatever
/// its drive type or bus says: a laptop's built-in eMMC storage reports the bus of a card, and
/// Windows started from a USB drive reports USB. A name that could not be read matches nothing.
pub fn is_pc_volume(volume: Option<&[u16]>, pc: &[Option<Vec<u16>>]) -> bool {
    let same = |a: &[u16], b: &[u16]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y || (*x < 128 && *y < 128 && (*x as u8).eq_ignore_ascii_case(&(*y as u8))));
    volume.is_some_and(|v| !v.is_empty() && pc.iter().flatten().any(|own| same(v, own)))
}

/// The exe's volume: whether it is one of the PC's own (`is_pc_volume`), its drive type and its
/// disk's bus type (None when it cannot be asked; not asked for one of the PC's own).
#[cfg(windows)]
fn volume_of(exe: &Path) -> (bool, u32, Option<u32>) {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDriveTypeW, OPEN_EXISTING};
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty};
    let Some(root) = volume_root(exe) else { return (false, 0, None) };
    // SAFETY: the NUL-terminated root from above.
    let drive = unsafe { GetDriveTypeW(root.as_ptr()) };
    let name = volume_name(&root);
    if is_pc_volume(name.as_deref(), pc_volumes()) {
        return (true, drive, None);
    }
    let Some(name) = name else { return (false, drive, None) };
    // `\\?\Volume{...}\` without its last backslash opens the volume itself.
    let mut dev: Vec<u16> = name;
    if dev.last() == Some(&u16::from(b'\\')) {
        dev.pop();
    }
    dev.push(0);
    // SAFETY: the volume device, opened with no access (enough for this query).
    let h = unsafe { CreateFileW(dev.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return (false, drive, None);
    }
    let q = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
    let mut out = vec![0u64; 128];
    let mut got = 0u32;
    // SAFETY: the query struct in, a u64-aligned buffer of 1 KB out.
    let ok = unsafe { DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, (&q as *const STORAGE_PROPERTY_QUERY).cast(), size_of::<STORAGE_PROPERTY_QUERY>() as u32, out.as_mut_ptr().cast(), (out.len() * 8) as u32, &mut got, std::ptr::null_mut()) } != 0;
    unsafe { CloseHandle(h) };
    if !ok || (got as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return (false, drive, None);
    }
    // SAFETY: the buffer holds a STORAGE_DEVICE_DESCRIPTOR of `got` bytes.
    let d = unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    (false, drive, Some(d.BusType as u32))
}

/// The exe's final path: a junction, symbolic link or subst drive on the way resolved (the
/// `\\?\` prefix dropped again), so the marker and the data folder are where the exe really is.
/// The path as given when it cannot be resolved.
pub fn final_path(exe: &Path) -> PathBuf {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_NAME_NORMALIZED, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, OPEN_EXISTING, VOLUME_NAME_DOS};
    let w = crate::host::wide_path(exe);
    // SAFETY: a NUL-terminated path; no access rights asked; closed below.
    let h = unsafe { CreateFileW(w.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, std::ptr::null(), OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return exe.to_path_buf();
    }
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: a buffer of the length given; the handle is open.
    let n = unsafe { GetFinalPathNameByHandleW(h, buf.as_mut_ptr(), buf.len() as u32, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) } as usize;
    // SAFETY: opened above, closed once.
    unsafe { CloseHandle(h) };
    if n == 0 || n >= buf.len() {
        return exe.to_path_buf();
    }
    strip_verbatim(&buf[..n])
}

/// `\\?\C:\x` as `C:\x`, `\\?\UNC\s\x` as `\\s\x`; other forms as they are.
pub fn strip_verbatim(units: &[u16]) -> PathBuf {
    let pre = |p: &str| p.encode_utf16().collect::<Vec<u16>>();
    if units.starts_with(&pre("\\\\?\\UNC\\")) {
        let mut v = pre("\\\\");
        v.extend_from_slice(&units[8..]);
        crate::host::path_from_wide(&v)
    } else if units.starts_with(&pre("\\\\?\\")) && units.get(5) == Some(&(b':' as u16)) {
        crate::host::path_from_wide(&units[4..])
    } else {
        crate::host::path_from_wide(units)
    }
}

/// Where the app keeps its things, decided at start from the exe's final path (`final_path`).
/// `dev_home` (dev-hooks builds only) wins over both modes.
pub fn setup(exe: Option<&Path>, installed: Paths, dev_home: Option<PathBuf>) -> Setup {
    if let Some(home) = dev_home {
        return Setup { paths: Paths { config: home.join("config"), local_data: home.join("local") }, portable: None };
    }
    let Some(exe) = exe else { return Setup { paths: installed, portable: None } };
    let Some(dir) = exe.parent() else { return Setup { paths: installed, portable: None } };
    let marker = has_marker(dir);
    let (own, drive, bus) = if marker { (false, 0, None) } else { volume_of(exe) };
    match decide(marker, own, drive, bus) {
        Some(why) => Setup { paths: portable_paths(dir), portable: Some((dir.join(DATA), why)) },
        None => Setup { paths: installed, portable: None },
    }
}

/// Whether the data folder (`<exe folder>\VibeScamCheck-data`), or the `config` or `local` folder
/// right under it, is a link (a junction or a symbolic link). The shared library takes no link
/// from the data folders down, but `VibeScamCheck-data` sits above them, where the library goes
/// through a junction to a local disk (a profile moved by one works), and the window writes its
/// settings, its seen list, a clean-up's backup and its Firefox read copies by path into `config`
/// and `local`: so the window and the command line refuse a link at any of the three themselves,
/// or anyone holding the stick could send their reads and writes into another folder. Asked at
/// start, of a portable copy only.
pub fn data_root_is_link(data: &Path) -> bool {
    data_link(data).is_some()
}

/// Which of the three is the link, when one is (`data_root_is_link`): `VibeScamCheck-data` itself
/// first, then `config`, then `local`.
pub fn data_link(data: &Path) -> Option<PathBuf> {
    [data.to_path_buf(), data.join("config"), data.join("local")].into_iter().find(|p| is_link(p))
}

/// Whether `path` itself is a link (a reparse point: a junction or a symbolic link), asked of
/// the name without following it. One that is not there is no link.
pub fn is_link(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
}

/// A place where no folder can be made and no file is found: below the exe file itself. A
/// read-only portable copy's scan puts its read copies "there", so it makes nothing on the stick.
pub fn nowhere(exe: &Path) -> PathBuf {
    portable_paths(exe).local_data
}

/// Makes the data folder (`<exe folder>\VibeScamCheck-data`) right before the command line's
/// first write: the shared library makes the folders below it, but not a missing folder above
/// them. Only that one folder, never the exe's folder; one already there is fine
/// (`data_root_is_link` then says whether it may be used).
pub fn make_data_root(data: &Path) -> std::io::Result<()> {
    match std::fs::create_dir(data) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}

/// The window's folders. A portable copy whose data folder is a link, or has a link as its
/// `config` or `local` (`data_root_is_link`), runs as on a write-protected stick: its folders are put below the exe file itself, where no folder can be made and no file
/// is found, so nothing is read or written through the link, and `writable` says read-only, which
/// the window tells. The command line keeps the folders as they are (its protected list names the
/// link's place) and refuses to write there (`link`).
pub fn for_window(setup: Setup, exe: Option<&Path>) -> Setup {
    match (&setup.portable, exe) {
        (Some((data, _)), Some(exe)) if data_root_is_link(data) => Setup { paths: portable_paths(exe), ..setup },
        _ => setup,
    }
}

/// Whether the portable data folder can be written (a read-only stick cannot, nor a data folder
/// that is a link: no probe goes through it): a probe file made create-new and removed again, in
/// the data folder when it is there, else beside the exe. Never on the window's thread (the stick
/// may be slow).
pub fn writable(data: &Path) -> bool {
    if data_root_is_link(data) {
        return false;
    }
    let dir = if data.is_dir() { data.to_path_buf() } else { data.parent().map(Path::to_path_buf).unwrap_or_default() };
    let probe = dir.join(format!(".vibescamcheck-probe-{}.tmp", std::process::id()));
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}
