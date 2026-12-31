//! 8.3 names. A process keeps the ones it was started with, but Windows gives
//! them to another file or folder once the first one is renamed or moved. What
//! such a name stands for now therefore proves nothing about a process, unless
//! the disk shows that the name has not changed hands since it started.

use crate::{process::Handle, wfp::lower};
use std::collections::HashMap;
use windows::{Win32::Storage::FileSystem::*, core::HSTRING};

/// Process times are precise, file times can be one tick (15.6 ms) behind.
const TICK: u64 = 200_000;

#[derive(Clone, Debug)]
pub(crate) struct Found {
    pub name: String,
    /// The name has meant the same file or folder at least since this time.
    pub since: u64,
    /// The same, provided that it is the file the process was started from.
    pub own: u64,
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
    /// process of this age was started with. Below a folder that may have been
    /// exchanged, nothing is known. `tracked` tells whether Windows still
    /// reports the last name for the file of the process.
    pub fn resolve(
        &mut self,
        root: &str,
        parts: &[&str],
        created: Option<u64>,
        tracked: impl FnOnce() -> bool,
    ) -> Vec<Option<(String, bool)>> {
        let taken = self.taken;
        let older = |time: u64| {
            created.is_some_and(|start| time.saturating_add(TICK) <= start && start <= taken)
        };
        let mut same = true;
        let mut names: Vec<_> = (1..=parts.len())
            .map(|n| {
                let found = self.get(root, &parts[..n]);
                same &= found.is_some_and(|f| older(f.since) || n == parts.len() && older(f.own));
                found.map(|f| (f.name.clone(), same))
            })
            .collect();
        // Something could have been exchanged after its own name was read and
        // before those below it. Then it is no longer as old by now. The file
        // of the process has to be asked for last.
        let certain = names.iter().flatten().filter(|(_, same)| *same).count();
        let mut moved = false;
        for n in 1..=certain {
            let found = (self.find)(root, &parts[..n]);
            if !found.as_ref().is_some_and(|f| older(f.since)) {
                moved = n == parts.len() && found.is_some_and(|f| older(f.own));
                if !moved {
                    names
                        .iter_mut()
                        .flatten()
                        .for_each(|(_, same)| *same = false);
                }
                break;
            }
        }
        if moved && !tracked() {
            names[parts.len() - 1] = names[parts.len() - 1].take().map(|(name, _)| (name, false));
        }
        names
    }
}

fn open(path: &str) -> Option<Handle> {
    let file = unsafe {
        CreateFileW(
            &HSTRING::from(path),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    };
    file.ok().map(Handle)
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

/// NTFS changes the time of a folder whenever something in it gets or loses a
/// name, long or short. It also changes the time of the renamed file or folder,
/// but Windows gives the copy of a file the time of the original. A file is
/// therefore judged by its folder. A folder can speak for itself as well, so a
/// program that writes files next to itself is no problem.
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
    let times = open(&path)
        .filter(|file| !lower(root).contains(r"\device\mup\") && ntfs(file))
        .and_then(|file| info(&file))
        .map(|file| {
            let own = file.ChangeTime as u64;
            let above = open(&above).and_then(|folder| info(&folder));
            let above = above.map_or(u64::MAX, |folder| folder.ChangeTime as u64);
            let folder = file.FileAttributes & FILE_ATTRIBUTE_DIRECTORY.0 != 0;
            let since = if folder { above.min(own) } else { above };
            // Whatever is younger than the process is not what it started from.
            let created = file.CreationTime as u64;
            (since.max(created), own.max(created))
        });
    let (since, own) = times.unwrap_or((u64::MAX, u64::MAX));
    Some(Found { name, since, own })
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
/// `now` asks Windows for the path once more.
pub(crate) fn long_path(path: &str, created: u64, now: impl Fn() -> Option<String>) -> String {
    let Some((drive, rest)) = path.split_once('\\') else {
        return path.to_owned();
    };
    let parts: Vec<_> = rest.split('\\').collect();
    let root = format!(r"\\?\{drive}\");
    let tracked = || now().is_some_and(|now| now == path);
    let found = Names::new(&find).resolve(&root, &parts, Some(created), tracked);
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
fn a_folder_that_is_exchanged_meanwhile_proves_nothing() {
    let calls = std::cell::Cell::new(0);
    let created = crate::process::now() - 10_000_000;
    let find = |_: &str, parts: &[&str]| {
        calls.set(calls.get() + 1);
        // The folder changes hands after it was read for the first time.
        let since = if calls.get() > 1 && parts.len() == 1 {
            u64::MAX
        } else {
            0
        };
        let name = parts.last()?.to_uppercase();
        let own = u64::MAX;
        Some(Found { name, since, own })
    };
    let resolve = || Names::new(&find).resolve("", &["a~1", "b~1"], Some(created), || false);
    let names = resolve().into_iter().flatten().collect::<Vec<_>>();
    assert_eq!(names, [("A~1".into(), false), ("B~1".into(), false)]);
    calls.set(i32::MIN);
    assert!(resolve().iter().flatten().all(|(_, same)| *same));
}

#[test]
fn a_file_only_speaks_for_itself_while_it_is_that_of_the_process() {
    let created = crate::process::now() - 10_000_000;
    let check = |since: u64, own: u64, tracked: bool| {
        let find = |_: &str, parts: &[&str]| {
            let name = parts.last()?.to_uppercase();
            let since = if parts.len() == 1 { 0 } else { since };
            Some(Found { name, since, own })
        };
        let found = Names::new(&find).resolve("", &["a~1", "b~1"], Some(created), || tracked);
        let same: Vec<_> = found.into_iter().flatten().map(|(_, same)| same).collect();
        assert!(same[0]);
        same[1]
    };
    assert!(check(0, u64::MAX, false) && check(u64::MAX, 0, true));
    // A copy has the times of the original.
    assert!(!check(u64::MAX, 0, false));
    assert!(!check(u64::MAX, u64::MAX, true));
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
        assert!(look(path).since >= before, "{path}");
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
        assert!(found.own < before && found.since >= before, "{found:?}");
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
