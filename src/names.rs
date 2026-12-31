//! 8.3 names. A process keeps the ones it was started with, but Windows gives
//! them to another file or folder once the first one is renamed or moved. What
//! such a name stands for now therefore proves nothing about a process, unless
//! the disk shows that the name has not changed hands since it started.

use crate::{process::Handle, wfp::lower};
use std::{collections::HashMap, sync::OnceLock};
use windows::{
    Wdk::System::Threading::{NtQueryInformationProcess, PROCESSINFOCLASS},
    Win32::{Foundation::*, Storage::FileSystem::*, System::Threading::*},
    core::HSTRING,
};

/// Process times are precise, file times can be one tick (15.6 ms) behind.
const TICK: u64 = 200_000;

#[derive(Clone, Debug)]
pub(crate) struct Found {
    pub name: String,
    /// The folder has given or taken away no name at least since this time.
    pub folder: u64,
    /// This file or folder itself has got or lost no name since this time. The
    /// times of a copy can be those of the original.
    pub own: u64,
}

/// Whether a path leads to the very file a process runs from.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Image {
    Same,
    Other,
    Unknown,
}

/// A path without its volume. `root` is the volume with a final `\`.
pub(crate) type Find<'a> = &'a dyn Fn(&str, &[&str]) -> Option<Found>;

/// Looks up every name once, at the same time for all processes.
pub(crate) struct Names<'a> {
    find: Find<'a>,
    taken: u64,
    seen: HashMap<String, Option<Found>>,
}

impl<'a> Names<'a> {
    pub fn new(find: Find<'a>) -> Self {
        Self {
            find,
            taken: crate::process::now(),
            seen: HashMap::new(),
        }
    }

    pub fn get(&mut self, root: &str, parts: &[&str]) -> Option<&Found> {
        self.seen
            .entry(format!("{root}{}", parts.join("\\")))
            .or_insert_with(|| (self.find)(root, parts))
            .as_ref()
    }

    /// The present long name of every part, and whether it is also the one a
    /// process of this age was started with. `image` tells whether a path leads
    /// to the file of the process.
    ///
    /// From the volume down, a name is certain as long as no folder has given
    /// or taken away a name since. The times of the parts themselves only count
    /// if the path still leads to the file of the process: Then that is no copy
    /// with old times. If it has not been moved, neither has its folder been
    /// exchanged, and so on upwards.
    pub fn resolve(
        &self,
        root: &str,
        parts: &[&str],
        created: Option<u64>,
        image: impl Fn(&str) -> Image,
    ) -> Vec<Option<(String, bool)>> {
        let older = |time: u64| {
            created.is_some_and(|start| time.saturating_add(TICK) <= start && start <= self.taken)
        };
        let look = || -> Vec<_> {
            (1..=parts.len())
                .map(|n| (self.find)(root, &parts[..n]))
                .collect()
        };
        let path = format!("{root}{}", parts.join("\\"));
        // Something can be exchanged while the parts are read one by one. The
        // names count only if everything is still as old afterwards.
        let before = image(&path);
        let first = look();
        let second = look();
        let after = image(&path);
        let same = before == Image::Same && after == Image::Same;
        let other = before == Image::Other || after == Image::Other;

        let folder = |found: &Option<Found>| found.as_ref().is_some_and(|f| older(f.folder));
        let own = |found: &Option<Found>| found.as_ref().is_some_and(|f| older(f.own));
        let down = second.iter().take_while(|found| folder(found)).count();
        let up = second.iter().rev();
        let up = up.take_while(|found| same && (folder(found) || own(found)));
        let up = parts.len() - up.count();
        first
            .into_iter()
            .zip(second)
            .enumerate()
            .map(|(i, (first, second))| {
                if i >= up {
                    return second.map(|found| (found.name, true));
                }
                let moved = other && i + 1 == parts.len();
                first.map(|found| (found.name, i < down && !moved))
            })
            .collect()
    }
}

/// Compares with the file that Windows keeps open for the process, wherever it
/// is now. The call is not documented, so anything but the two known answers
/// counts as unknown, and so does everything if it fails for our own files.
pub(crate) fn image(pid: u32, created: u64, path: &str) -> Image {
    static WORKS: OnceLock<bool> = OnceLock::new();
    let works = WORKS.get_or_init(|| {
        let own = std::env::current_exe().ok();
        let own = own.as_deref().and_then(std::path::Path::to_str);
        let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        let process = unsafe { GetCurrentProcess() };
        own.is_some_and(|own| compare(process, own) == Image::Same)
            && compare(process, &format!(r"{system}\System32\ntdll.dll")) == Image::Other
    });
    if !works {
        return Image::Unknown;
    }
    let Ok(process) = (unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid) }) else {
        return Image::Unknown;
    };
    let process = Handle(process);
    if !crate::process::created(process.0).is_ok_and(|time| time == created) {
        return Image::Unknown;
    }
    compare(process.0, path)
}

fn compare(process: HANDLE, path: &str) -> Image {
    const PROCESS_IMAGE_FILE_MAPPING: PROCESSINFOCLASS = PROCESSINFOCLASS(44);
    let access = FILE_EXECUTE | SYNCHRONIZE;
    let Some(mut file) = open(path, access, FILE_FLAG_OPEN_REPARSE_POINT) else {
        return Image::Unknown;
    };
    let status = unsafe {
        NtQueryInformationProcess(
            process,
            PROCESS_IMAGE_FILE_MAPPING,
            (&raw mut file.0).cast(),
            size_of::<HANDLE>() as u32,
            std::ptr::null_mut(),
        )
    };
    match status {
        STATUS_SUCCESS => Image::Same,
        STATUS_UNSUCCESSFUL => Image::Other,
        _ => Image::Unknown,
    }
}

fn open(
    path: &str,
    access: FILE_ACCESS_RIGHTS,
    flags: FILE_FLAGS_AND_ATTRIBUTES,
) -> Option<Handle> {
    let file = unsafe {
        CreateFileW(
            &HSTRING::from(path),
            access.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            flags,
            None,
        )
    };
    file.ok().map(Handle)
}

fn look_at(path: &str) -> Option<Handle> {
    let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
    open(path, FILE_READ_ATTRIBUTES, flags)
}

/// A link is never the folder a process started from, because Windows records
/// the target.
fn info(file: &Handle) -> Option<FILE_BASIC_INFO> {
    let mut info = FILE_BASIC_INFO::default();
    let size = size_of_val(&info) as u32;
    unsafe { GetFileInformationByHandleEx(file.0, FileBasicInfo, (&raw mut info).cast(), size) }
        .ok()?;
    let link = info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0;
    (!link && info.ChangeTime > 0 && info.CreationTime > 0).then_some(info)
}

/// Only NTFS is known to record every change of a name in this way.
fn ntfs(file: &Handle) -> bool {
    let mut name = [0u16; 16];
    unsafe { GetVolumeInformationByHandleW(file.0, None, None, None, None, Some(&mut name)) }
        .is_ok()
        && String::from_utf16_lossy(&name).trim_end_matches('\0') == "NTFS"
}

/// NTFS changes the time of a file or folder, and that of the folder it is in,
/// whenever it gets or loses a name, long or short.
pub(crate) fn find(root: &str, parts: &[&str]) -> Option<Found> {
    let path = format!("{root}{}", parts.join("\\"));
    let mut data = WIN32_FIND_DATAW::default();
    // The name comes first, so a change in the meantime shows in the times.
    unsafe {
        let find = FindFirstFileW(&HSTRING::from(path.as_str()), &mut data).ok()?;
        let _ = FindClose(find);
    }
    let end = data.cFileName.iter().position(|&c| c == 0)?;
    let name = String::from_utf16(&data.cFileName[..end]).ok()?;
    let above = format!("{root}{}", parts[..parts.len() - 1].join("\\"));
    let times = look_at(&path)
        .filter(|file| !lower(root).contains(r"\device\mup\") && ntfs(file))
        .and_then(|file| info(&file))
        .map(|file| {
            let above = look_at(&above).and_then(|folder| info(&folder));
            let above = above.map_or(u64::MAX, |folder| folder.ChangeTime as u64);
            // Whatever is younger than the process is not what it started from.
            let created = file.CreationTime as u64;
            (above.max(created), (file.ChangeTime as u64).max(created))
        });
    let (folder, own) = times.unwrap_or((u64::MAX, u64::MAX));
    Some(Found { name, folder, own })
}

/// Whether Windows could have made up this alias for `long`, both lowercase.
/// It takes the first letters without spaces and dots, after a few files with
/// the same letters only two of them and a checksum, then `~` and a number.
/// `open` means that `long` is only the start of the name. Other alphabets are
/// kept, left out or replaced depending on the language of Windows, so they
/// always count as possible.
pub(crate) fn alias_of(alias: &str, long: &str, open: bool) -> bool {
    fn split(name: &str) -> (&str, &str) {
        name.rsplit_once('.').unwrap_or((name, ""))
    }
    fn plain(text: &str) -> String {
        text.chars()
            .filter(|c| !matches!(c, ' ' | '.'))
            .map(|c| if "+,;=[]".contains(c) { '_' } else { c })
            .collect()
    }
    let (base, extension) = split(alias);
    let Some((stem, number)) = base.rsplit_once('~') else {
        return false;
    };
    if number.is_empty() || !number.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    if !alias.is_ascii() || !long.is_ascii() {
        return true;
    }
    let long = long.trim_start_matches(['.', ' ']);
    let (name, end) = if open { (long, "") } else { split(long) };
    let name = plain(name);
    if !open && !plain(end).chars().take(3).eq(extension.chars()) {
        return false;
    }
    let fits = |stem: &str| name.starts_with(stem) || open && stem.starts_with(&name);
    let checksum = stem
        .split_at_checked(stem.len().saturating_sub(4))
        .filter(|(_, sum)| sum.len() == 4 && sum.bytes().all(|c| c.is_ascii_hexdigit()));
    fits(stem)
        || checksum.is_some_and(|(start, _)| start.is_empty() == name.is_empty() && fits(start))
}

/// Whether a path with unresolved 8.3 names could be the wanted one, or lie
/// below it for a folder. Both are lowercase.
pub(crate) fn possible(wanted: &str, tree: bool, path: &str) -> bool {
    let wanted: Vec<_> = wanted.split('\\').collect();
    let path: Vec<_> = path.split('\\').collect();
    let last = wanted.len() - 1;
    (path.len() == wanted.len() || tree && path.len() > wanted.len())
        && wanted.iter().zip(&path).enumerate().all(|(i, (w, p))| {
            let open = tree && i == last;
            w == p || open && p.starts_with(w) || alias_of(p, w, open)
        })
}

/// `C:\PROGRA~1\a.exe` with the long names it had when the process started.
/// Names that may have changed hands since stay as they are.
pub(crate) fn long_path(path: &str, pid: u32, created: u64) -> String {
    let Some((drive, rest)) = path.split_once('\\') else {
        return path.to_owned();
    };
    let parts: Vec<_> = rest.split('\\').collect();
    let root = format!(r"\\?\{drive}\");
    let image = |path: &str| image(pid, created, path);
    let found = Names::new(&find).resolve(&root, &parts, Some(created), image);
    let long: Vec<_> = parts
        .iter()
        .zip(&found)
        .map(|(part, found)| match found {
            Some((name, true)) => name,
            _ => *part,
        })
        .collect();
    format!("{drive}\\{}", long.join("\\"))
}

#[test]
fn every_alias_of_windows_is_possible_for_its_long_name() {
    use windows::Win32::Storage::FileSystem::GetShortPathNameW;
    let dir = std::env::temp_dir().join(format!("tl-alias-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut names: Vec<_> = (0..12)
        .flat_map(|i| [format!("Long Program Name {i}.exe"), format!("z {i}.exe")])
        .collect();
    names.extend(
        [
            "a b.exe",
            "x.y.z.exe",
            ".hidden file",
            ".gitignore.txt",
            "a+b.exe",
            "[x];=,.exe",
            "program.html",
            "program.exe.old",
            "no extension here",
            "日本語プログラム.exe",
            "医院设备程序.exe",
            "医院 Viewer 5.exe",
            "Müller Gerät.exe",
            "Viewer 5.6.2",
            "already~1.exe x",
            "~temp file.exe",
            "trailing dots..x.exe",
            "q.e+e",
            "ß strasse long.exe",
            "it's a (test)!.exe",
            "100% sure &.exe",
            "_ _.exe",
        ]
        .map(str::to_owned),
    );
    let mut first = true;
    for name in names {
        let path = dir.join(&name);
        std::fs::write(&path, "").unwrap();
        let mut buf = [0u16; 1024];
        let n = unsafe { GetShortPathNameW(&HSTRING::from(path.as_path()), Some(&mut buf)) };
        let text = lower(&String::from_utf16_lossy(&buf[..n as usize]));
        let (alias, long) = (text.rsplit('\\').next().unwrap(), lower(&name));
        if first && alias != "longpr~1.exe" {
            // A disk can be set up without such names. CI has to have them.
            assert!(std::env::var_os("CI").is_none(), "no short names: {alias}");
            break;
        }
        first = false;
        assert!(alias_of(alias, &long, false), "{alias} {name}");
        for (end, _) in long.char_indices() {
            assert!(alias_of(alias, &long[..end], true), "{alias} {name} {end}");
        }
        assert!(
            !alias_of(alias, "other.exe", false) || !alias.is_ascii(),
            "{alias}"
        );
    }
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn unrelated_names_are_not_possible() {
    for (alias, long) in [
        ("other~1.exe", "long program.exe"),
        ("longpr~1.old", "long program.exe"),
        ("longpr~1", "long program.exe"),
        ("longer~1.exe", "long program.exe"),
        ("long pr.exe", "long program.exe"),
        ("longpr~x.exe", "long program.exe"),
        ("foo~1bar.exe", "foo long.exe"),
    ] {
        assert!(!alias_of(alias, long, false), "{alias}");
    }
    let wanted = r"c:\long folder name\long program.exe";
    for (path, exact, below) in [
        (r"c:\longfo~1\longpr~1.exe", true, true),
        (r"c:\lo12ab~1\long program.exe", true, true),
        (r"c:\longfo~1\bin\a.exe", false, true),
        (r"c:\longfo~1", false, false),
        (r"c:\other~1\longpr~1.exe", false, false),
        (r"d:\longfo~1\longpr~1.exe", false, false),
    ] {
        assert_eq!(possible(wanted, false, path), exact, "{path}");
        assert_eq!(
            possible(r"c:\long folder name\", true, path),
            below,
            "{path}"
        );
    }
    // The start of a name can also be that of a program in the same folder.
    assert!(possible(r"c:\long folder ", true, r"c:\longfo~1.exe"));
}

#[test]
fn a_name_is_only_certain_with_proof() {
    use Image::*;
    let created = crate::process::now() - 10_000_000;
    // Every part as (its folder has not changed, it has not changed itself).
    let check = |times: &[(bool, bool)], image: Image| {
        let time = |old: bool| if old { 0 } else { u64::MAX };
        let find = |_: &str, parts: &[&str]| {
            let (folder, own) = times[parts.len() - 1];
            let (folder, own) = (time(folder), time(own));
            let name = parts.last()?.to_uppercase();
            Some(Found { name, folder, own })
        };
        let parts: Vec<_> = ["a~1", "b", "c~1", "d~1"][4 - times.len()..].to_vec();
        let found = Names::new(&find).resolve("", &parts, Some(created), |_| image);
        let text = found.into_iter().flatten();
        text.map(|(_, same)| if same { '+' } else { '-' })
            .collect::<String>()
    };
    let (kept, busy, new) = ((true, true), (false, true), (false, false));
    let quiet = (true, false);
    assert_eq!(check(&[kept; 4], Unknown), "++++");
    // Its folder can have been given an old time as well.
    assert_eq!(check(&[kept; 4], Other), "+++-");
    // The times of a copy say nothing about the name.
    for image in [Unknown, Other] {
        assert_eq!(check(&[kept, kept, kept, busy], image), "+++-");
        assert_eq!(check(&[kept, busy, kept, kept], image), "+---");
    }
    assert_eq!(check(&[kept, kept, kept, busy], Same), "++++");
    assert_eq!(check(&[kept, busy, busy, busy], Same), "++++");
    // Other programs write into the folder `b` and into the one above.
    assert_eq!(check(&[quiet, new, busy, busy], Same), "+-++");
    assert_eq!(check(&[busy, new, busy, busy], Same), "--++");
    // The file was renamed, but has kept its 8.3 name.
    assert_eq!(check(&[kept, kept, kept, new], Same), "+++-");
    assert_eq!(check(&[kept, kept, new, busy], Same), "++-+");
}

#[test]
fn a_folder_that_is_exchanged_meanwhile_proves_nothing() {
    let created = crate::process::now() - 10_000_000;
    // The folder changes hands after it was read for the first time.
    let calls = std::cell::Cell::new(0);
    let find = |_: &str, parts: &[&str]| {
        calls.set(calls.get() + 1);
        let new = calls.get() > 1 && parts.len() == 1;
        let folder = if new { u64::MAX } else { 0 };
        let name = parts.last()?.to_uppercase();
        let own = u64::MAX;
        Some(Found { name, folder, own })
    };
    let resolve = |image: &dyn Fn(&str) -> Image| {
        let found = Names::new(&find).resolve("", &["a~1", "b~1"], Some(created), image);
        found
            .into_iter()
            .flatten()
            .map(|(_, same)| same)
            .collect::<Vec<_>>()
    };
    assert_eq!(resolve(&|_| Image::Unknown), [false, false]);
    calls.set(i32::MIN);
    assert_eq!(resolve(&|_| Image::Unknown), [true, true]);
    // So does the file.
    let asked = std::cell::Cell::new(0);
    let moved = |_: &str| {
        asked.set(asked.get() + 1);
        if asked.get() == 1 {
            Image::Same
        } else {
            Image::Other
        }
    };
    assert_eq!(resolve(&moved), [true, false]);
}

#[test]
fn a_copy_is_not_the_file_of_the_process() {
    let dir = std::env::temp_dir().join(format!("tl-image-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let own = std::env::current_exe().unwrap();
    let copy = dir.join("copy.exe");
    std::fs::copy(&own, &copy).unwrap();
    let created = crate::process::created(unsafe { GetCurrentProcess() }).unwrap();
    let check = |created: u64, path: &std::path::Path| {
        let found = image(std::process::id(), created, path.to_str().unwrap());
        // Wine does not know the call.
        let known = std::env::var_os("CI").is_some() || found != Image::Unknown;
        known.then_some(found)
    };
    let found = [check(created, &own), check(created, &copy)];
    let missing = image(
        std::process::id(),
        created,
        dir.join("no.exe").to_str().unwrap(),
    );
    let reused = check(created + 1, &own);
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(missing, Image::Unknown);
    if found != [None, None] {
        assert_eq!(found, [Some(Image::Same), Some(Image::Other)]);
        assert_ne!(reused, Some(Image::Same));
    }
}

/// Copying or moving a file here must never make it look as if it had always
/// been here, no matter which times it brings along.
#[test]
fn a_file_that_takes_a_name_is_never_older_than_that() {
    let dir = std::env::temp_dir().join(format!("tl-times-{}", std::process::id()));
    let (source, target) = (dir.join("source"), dir.join("target"));
    std::fs::create_dir_all(source.join("sub")).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    for name in ["copy.exe", "move.exe", "script.exe", r"sub\inner.exe"] {
        std::fs::write(source.join(name), "x").unwrap();
    }
    std::thread::sleep(std::time::Duration::from_millis(100));
    // Files can get the time of the last tick.
    let before = crate::process::now() - TICK;
    let look = |path: &str| {
        let full = std::fs::canonicalize(target.join(path)).unwrap();
        let full = full.to_str().unwrap().to_owned();
        let (root, rest) = full.split_at(7);
        find(root, &rest.split('\\').collect::<Vec<_>>()).unwrap()
    };
    std::fs::copy(source.join("copy.exe"), target.join("copy.exe")).unwrap();
    std::fs::rename(source.join("move.exe"), target.join("move.exe")).unwrap();
    std::fs::rename(source.join("sub"), target.join("sub")).unwrap();
    for path in ["copy.exe", "move.exe", "sub"] {
        assert!(look(path).folder >= before, "{path}");
    }
    // Keeps every time of the file.
    if std::env::var_os("CI").is_some() {
        let status = std::process::Command::new("robocopy")
            .args([&source, &target])
            .args(["script.exe", "/COPY:DAT"])
            .output()
            .unwrap();
        assert_eq!(status.status.code(), Some(1), "{status:?}");
        let found = look("script.exe");
        assert!(found.own < before && found.folder >= before, "{found:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
