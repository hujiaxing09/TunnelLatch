//! A rule can follow an application's updates by covering its install folder.
//!
//! A scope is the leading text of a path, `C:\Apps\Editor\` for a folder or
//! `C:\Program Files\Viewer ` for all of `Viewer 5.6`, `Viewer 5.8`. WFP compares
//! the leading bytes of the App ID itself, so a version that did not exist when
//! the rule was made is already covered on its first packet. Nothing watches
//! the folder.
use crate::wfp::lower;
use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::DirEntry,
    path::{Path, PathBuf},
};
use windows::{Win32::Storage::FileSystem::QueryDosDeviceW, core::HSTRING};

pub fn contains(scope: &str, path: &str) -> bool {
    lower(path).starts_with(&lower(scope))
}

/// Split `path` after the part that `scope` covers. Folding keeps the number
/// of UTF-16 units, but not of the UTF-8 bytes that index a string.
pub(crate) fn split<'a>(scope: &str, path: &'a str) -> Option<(&'a str, &'a str)> {
    let units = scope.encode_utf16().count();
    let mut n = 0;
    let (at, _) = path.char_indices().find(|(_, c)| {
        let here = n;
        n += c.len_utf16();
        here == units
    })?;
    contains(scope, path).then(|| path.split_at(at))
}

/// `C:\Apps\Editor\*`, as shown to the user.
pub fn label(scope: &str) -> String {
    format!("{scope}*")
}

fn device_text(s: &str) -> Vec<u8> {
    crate::wfp::fold(s.encode_utf16())
}

/// Cut the App ID of `path` down to the part that `scope` covers.
pub(crate) fn tree(id: &[u8], path: &str, scope: &str) -> Result<Vec<u8>> {
    let (_, rest) = split(scope, path).context("程序不在所选目录中")?;
    let mut tail = device_text(rest);
    tail.extend([0, 0]);
    let tree = id
        .strip_suffix(tail.as_slice())
        .context("目录与程序身份不一致")?;
    // The drive letter became a device name, the rest must be unchanged.
    ensure!(
        tree.ends_with(&device_text(&scope[2..])),
        "目录与程序身份不一致"
    );
    Ok(tree.to_vec())
}

/// The same bytes from the volume that is mounted now. Needs no image, so it
/// also works after an update has removed the one that was registered.
pub(crate) fn current(scope: &str) -> Result<Vec<u8>> {
    let folder = scope.rsplit_once('\\').context("目录无效")?.0;
    // Keep the separator, `C:` alone is not the root folder.
    let folder = format!("{folder}\\");
    let real = std::fs::canonicalize(&folder).with_context(|| format!("无法读取 {folder}"))?;
    let real = real.to_str().context("目录名不是有效的 Unicode")?;
    let real = real.strip_prefix(r"\\?\").unwrap_or(real);
    let real = format!("{}\\", real.trim_end_matches('\\'));
    ensure!(lower(&real) == lower(&folder), "{folder} 已重定向到 {real}");

    let mut buf = [0u16; 1024];
    let n = unsafe { QueryDosDeviceW(&HSTRING::from(&scope[..2]), Some(&mut buf)) };
    ensure!(n > 0, "无法读取 {} 对应的磁盘", &scope[..2]);
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let device = String::from_utf16(&buf[..end])?;
    Ok(device_text(&format!("{device}{}", &scope[2..])))
}

/// Every version of one Store or MSIX package, `...\WindowsApps\Name_`. The
/// folder names are `Name_Version_Architecture_Resource_PublisherId`, only the
/// system can create them. This also covers the package's programs that run
/// without its identity, and Windows versions without a WFP package condition.
pub fn package(path: &str) -> Option<String> {
    let mut start = 0;
    for part in path.split('\\') {
        start += part.len() + 1;
        if part.eq_ignore_ascii_case("WindowsApps") {
            break;
        }
    }
    let folder = path.get(start..)?.split_once('\\')?.0;
    let parts: Vec<_> = folder.split('_').collect();
    (parts.len() == 5 && parts[0].len() >= 3 && parts[4].len() == 13)
        .then(|| path[..start + parts[0].len() + 1].to_owned())
}

/// Refuse everything that is not one program's own location. A rule for a
/// shared folder would cut or redirect far more than the chosen application.
/// The service relies on this alone, whatever its client offered.
pub fn check(scope: &str, path: &str) -> Result<()> {
    ensure!(
        scope.len() > 3
            // Take the exact spelling of the registered image.
            && path.starts_with(scope)
            && scope.len() < path.len()
            && scope.as_bytes()[0].is_ascii_alphabetic()
            && scope[1..].starts_with(":\\")
            && !scope[3..].contains([':', '/', '|', '*', '?', '"', '<', '>', '\0', '\r', '\n']),
        "目录无效，或不包含所选程序"
    );
    if package(path).as_deref() == Some(scope) {
        return Ok(());
    }
    // The text after the last separator is no folder of its own. It is only
    // accepted as the name that all versions of this program's folder share.
    let (above, stem) = scope.rsplit_once('\\').context("目录无效")?;
    let folder = path[above.len() + 1..].split_once('\\');
    ensure!(
        stem.is_empty() || folder.is_some_and(|(name, _)| siblings(name) == Some(stem)),
        "只能选择完整的目录，或仅版本号不同的同名目录"
    );
    let folded = lower(&scope[3..]);
    let mut parts: Vec<&str> = folded.split('\\').collect();
    let stem = parts.pop().unwrap_or_default();
    // `Common 2.0` must not take `Common Files` with it.
    let stem = stem.trim_end_matches([' ', '-', '_', '.']);
    let shared = if stem.is_empty() {
        common(&parts) >= parts.len()
    } else {
        ensure!(stem.chars().count() >= 3, "目录名前缀过短");
        let above = parts.len();
        SHARED
            .into_iter()
            .filter(|name| name.starts_with(stem))
            .chain([stem])
            .any(|name| {
                parts.truncate(above);
                parts.push(name);
                common(&parts) > above
            })
    };
    ensure!(
        !shared
            && !folded.split('\\').any(|part| part == "windowsapps")
            && !Path::new(&lower(scope)).starts_with(crate::process::windows_root())
            && !system_folders().any(|dir| contains(scope, &dir)),
        "{} 由多个程序共用，范围过大",
        label(scope)
    );
    Ok(())
}

/// Where Windows keeps its shared folders on this computer, in case they were
/// moved to a place that `common` does not know.
fn system_folders() -> impl Iterator<Item = String> {
    [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "PUBLIC",
    ]
    .into_iter()
    .filter_map(|name| std::env::var(name).ok())
    .map(|dir| format!("{}\\", dir.trim_end_matches('\\')))
}

/// The first shared folder that `scope` would take with it.
fn reaches<'a>(scope: &str, folders: &'a [String]) -> Option<&'a String> {
    folders.iter().find(|dir| contains(scope, dir))
}

/// `check` for a new rule. A saved one has to load even if a user has moved a
/// folder since, because the service would not start without its list.
pub(crate) fn check_new(
    scope: &str,
    path: &str,
    folders: impl FnOnce() -> crate::folders::Shared,
) -> Result<()> {
    check(scope, path)?;
    ensure!(!contains_self(scope), "此目录包含 TunnelLatch 自身");
    let (folders, complete) = folders();
    if let Some(dir) = reaches(scope, &folders) {
        bail!("{} 包含共用文件夹 {dir}，范围过大", label(scope));
    }
    complete.context("无法核对用户文件夹的位置，未扩大保护范围")
}

/// The service must not depend on a rule about its own folder.
pub(crate) fn contains_self(scope: &str) -> bool {
    std::env::current_exe()
        .is_ok_and(|exe| contains(scope, exe.to_string_lossy().trim_start_matches(r"\\?\")))
}

/// The most recent version of an image that an update has moved.
pub fn latest(scope: &str, name: &str) -> Option<PathBuf> {
    let mut found = None;
    walk(scope, |file, entry| {
        if file == lower(name)
            && let Ok(time) = entry.metadata().and_then(|m| m.modified())
        {
            let item = (time, entry.path());
            found = found.take().max(Some(item));
        }
    })?;
    Some(found?.1)
}

/// None unless every file was visited.
fn walk(scope: &str, mut visit: impl FnMut(String, &DirEntry)) -> Option<()> {
    let (folder, stem) = scope.rsplit_once('\\')?;
    let stem = lower(stem);
    let mut folders = vec![(format!("{folder}\\").into(), true)];
    let mut left = 50_000;
    while let Some((dir, top)) = folders.pop() {
        for entry in std::fs::read_dir::<PathBuf>(dir).ok()? {
            left -= 1;
            if left == 0 {
                return None;
            }
            let entry = entry.ok()?;
            let name = lower(&entry.file_name().to_string_lossy());
            if top && !name.starts_with(&stem) {
                continue;
            }
            // A link is neither. Images behind it have their real location.
            let kind = entry.file_type().ok()?;
            if kind.is_dir() {
                folders.push((entry.path(), false));
            } else {
                visit(name, &entry);
            }
        }
    }
    Some(())
}

/// Last components of the folders that `common` counts, apart from user names.
const SHARED: [&str; 39] = [
    "windows",
    "windowsapps",
    "modifiablewindowsapps",
    "program files",
    "program files (x86)",
    "program files (arm)",
    "programdata",
    "common files",
    "microsoft",
    "google",
    "adobe",
    "package cache",
    "packages",
    "users",
    "appdata",
    "local",
    "locallow",
    "roaming",
    "programs",
    "temp",
    "desktop",
    "documents",
    "downloads",
    "onedrive",
    "pictures",
    "videos",
    "music",
    "scoop",
    "apps",
    "app",
    "software",
    "tools",
    "games",
    "软件",
    "程序",
    "工具",
    "$recycle.bin",
    "system volume information",
    "recovery",
];

/// How many leading components are common folders rather than one program's.
fn common(parts: &[&str]) -> usize {
    let at = |i: usize| parts.get(i).copied().unwrap_or_default();
    match at(0) {
        "program files" | "program files (x86)" | "program files (arm)" | "programdata" => {
            match at(1) {
                "common files"
                | "microsoft"
                | "google"
                | "adobe"
                | "windowsapps"
                | "modifiablewindowsapps"
                | "package cache"
                | "packages" => 2,
                _ => 1,
            }
        }
        "users" => match at(2) {
            "appdata" => match at(4) {
                "programs" | "microsoft" | "google" | "adobe" | "packages" | "temp" => 5,
                _ => 4,
            },
            "desktop" | "documents" | "downloads" | "onedrive" | "pictures" | "videos"
            | "music" => 3,
            "scoop" => 4,
            _ => 2,
        },
        "apps" | "app" | "programs" | "software" | "tools" | "games" | "软件" | "程序" | "工具" => {
            1
        }
        "windows" | "windowsapps" | "$recycle.bin" | "system volume information" | "recovery" => {
            usize::MAX
        }
        _ => 0,
    }
}

/// Length of the name before a version, `3D Viewer ` in `3D Viewer 5.6.2` and
/// `Viewer ` in `Viewer 2026`.
fn versioned(name: &str) -> Option<usize> {
    name.char_indices().map(|(i, _)| i).find(|&i| {
        let rest = &name[i..];
        let number = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let start = number > 0 && !name[..i].ends_with(|c: char| c.is_ascii_digit());
        let mut after = rest[number..].chars();
        start
            && match after.next() {
                None => number == 4 && (rest.starts_with("19") || rest.starts_with("20")),
                Some(c) => c == '.' && after.next().is_some_and(|c| c.is_ascii_digit()),
            }
    })
}

/// The part of a folder name that side by side versions have in common.
fn siblings(name: &str) -> Option<&str> {
    let n = versioned(name).filter(|_| !generic(name))?;
    Some(&name[..n])
}

fn generic(name: &str) -> bool {
    let name = lower(name);
    if let Some(n) = versioned(&name) {
        return matches!(
            name[..n].trim_end_matches(['-', '_', ' ', '.']),
            "" | "v" | "app" | "version" | "ver"
        );
    }
    matches!(
        name.as_str(),
        "bin"
            | "bin32"
            | "bin64"
            | "x64"
            | "x86"
            | "win32"
            | "win64"
            | "amd64"
            | "arm64"
            | "win-x64"
            | "win-x86"
            | "app"
            | "application"
            | "current"
            | "program"
            | "release"
            | "main"
            | "version"
            | "versions"
    )
}

/// Scopes that can be offered for this image, the recommended one first, then
/// wider ones. None of them reaches a folder shared with other programs.
/// Folders that belong to one version are left out unless there is no other.
pub fn choices(path: &str) -> Vec<String> {
    if let Some(scope) = package(path) {
        return vec![scope];
    }
    // The service decides, so an incomplete list only offers too much.
    let (folders, _) = crate::folders::shared();
    let mut named = false;
    let mut inner = None;
    let mut list = Vec::new();
    let mut offer = |scope: String, pick: bool| {
        let ok = check(&scope, path).is_ok()
            && !contains_self(&scope)
            && reaches(&scope, &folders).is_none();
        match (ok, pick) {
            (true, true) => list.push(scope),
            // The outermost of the folders that only hold one version.
            (true, false) => inner = Some(scope),
            _ => {}
        }
        ok
    };
    let mut dir = path;
    while let Some((parent, _)) = dir.rsplit_once('\\') {
        dir = parent;
        let Some((above, name)) = parent.rsplit_once('\\') else {
            break;
        };
        // Side by side versions share only the start of their names. That is
        // about the program's own folder, not about one further up.
        let siblings = siblings(name)
            .filter(|_| !named)
            .map(|stem| format!("{above}\\{stem}"));
        let siblings = siblings.is_some_and(|scope| offer(scope, true));
        named |= siblings || !generic(name);
        offer(format!("{parent}\\"), named && !siblings);
    }
    if list.is_empty() {
        list.extend(inner);
    }
    list
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggests_the_folder_that_survives_an_update() {
        for (path, expected) in [
            (
                r"C:\Users\li\AppData\Local\Discord\app-1.0.9\Discord.exe",
                r"C:\Users\li\AppData\Local\Discord\",
            ),
            (
                r"C:\Users\li\AppData\Local\Programs\工具\Tool.exe",
                r"C:\Users\li\AppData\Local\Programs\工具\",
            ),
            (
                r"C:\Program Files\Vendor\Suite\bin\x64\main.exe",
                r"C:\Program Files\Vendor\Suite\",
            ),
            (
                r"C:\Program Files\3D Viewer 5.6.2\Viewer.exe",
                r"C:\Program Files\3D Viewer ",
            ),
            (
                r"C:\Program Files\Viewer 2026\bin\Viewer.exe",
                r"C:\Program Files\Viewer ",
            ),
            (
                r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                r"C:\Program Files\Google\Chrome\",
            ),
            (
                r"C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__0123456789abc\bin\a.exe",
                r"C:\Program Files\WindowsApps\A.B_",
            ),
            (r"D:\Tool-9072\Tool.exe", r"D:\Tool-9072\"),
            (r"D:\Apps\bin\1.0\tool.exe", r"D:\Apps\bin\"),
            (r"D:\Apps\Tool\1.2.3-beta\tool.exe", r"D:\Apps\Tool\"),
        ] {
            let list = choices(path);
            assert_eq!(list[0], expected, "{list:?}");
            assert!(list.iter().all(|s| contains(s, path)));
        }
    }

    #[test]
    fn never_offers_folders_shared_by_other_programs() {
        for path in [
            r"C:\tool.exe",
            r"D:\Tools\tool.exe",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Program Files\tool.exe",
            r"C:\Program Files\WindowsApps\Deleted\A.B_1.0\a.exe",
            r"C:\Program Files\Common Files\tool.exe",
            r"C:\Users\li\Downloads\tool.exe",
            r"C:\Users\li\tool.exe",
            r"C:\Users\li\AppData\Local\Temp\tool.exe",
            r"C:\Users\li\AppData\Local\Programs\tool.exe",
        ] {
            assert!(choices(path).is_empty(), "{path} {:?}", choices(path));
        }
    }

    #[test]
    fn rejects_ambiguous_scopes() {
        let path = r"C:\Apps\Editor\1.0\editor.exe";
        check(r"C:\Apps\Editor\", path).unwrap();
        for bad in [
            "",
            r"C:\",
            r"C:",
            r"C:\Apps\Other\",
            r"C:\Apps\..\Apps\Editor\",
            r"C:\Apps\Editor\*",
            r"c:\apps\editor\",
            r"\\host\share\",
            r"C:\Ap",
            path,
            "é:\\x",
        ] {
            assert!(check(bad, path).is_err(), "{bad}");
        }
        // The separator keeps a neighbour with a longer name out.
        assert!(!contains(r"C:\Apps\Editor\", r"C:\Apps\EditorX\a.exe"));
        assert!(contains(r"C:\Apps\Editor\", r"c:\APPS\editor\2.0\a.exe"));
    }

    /// The service accepts any text over its pipe, not only what is offered.
    #[test]
    fn no_prefix_reaches_a_shared_folder() {
        for (path, bad) in [
            (r"C:\Program Files\Editor\e.exe", r"C:\Pro"),
            (r"C:\Program Files\Editor\e.exe", r"C:\Program"),
            (r"C:\Program Files\Editor\e.exe", r"C:\Program Files"),
            (r"C:\Program Files\Editor\e.exe", r"C:\Program Files\Edi"),
            (r"C:\Program Files\Editor\e.exe", r"C:\Program Files\Editor"),
            (
                r"C:\Program Files\Editor\e.exe",
                r"C:\Program Files\Editor\e",
            ),
            (
                r"C:\Program Files\Common 2.0\e.exe",
                r"C:\Program Files\Common ",
            ),
            (r"C:\Program Files\Win 2.0\e.exe", r"C:\Program Files\Win "),
            (
                r"C:\Program Files\Windows3.1\e.exe",
                r"C:\Program Files\Windows",
            ),
            (r"C:\Program Files\微软\e.exe", r"C:\Program Files\微"),
            (r"C:\Program 2.0\e.exe", r"C:\Program "),
            (r"C:\Windows3.1\e.exe", r"C:\Windows"),
            (r"D:\Windows\e.exe", r"D:\Windows\"),
            (r"C:\Users\li 2.0\e.exe", r"C:\Users\li "),
            (r"C:\Users\lin 2.0\e.exe", r"C:\Users\lin "),
            (r"C:\Users\li\AppData 2.0\e.exe", r"C:\Users\li\AppData "),
            (r"C:\Users\li\Down 2.0\e.exe", r"C:\Users\li\Down "),
            (
                r"C:\Users\li\AppData\Local\Program-2.0\e.exe",
                r"C:\Users\li\AppData\Local\Program-",
            ),
            (
                r"C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__0123456789abc\a.exe",
                r"C:\Program Files\WindowsApps\",
            ),
            (
                r"C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__0123456789abc\a.exe",
                r"C:\Program Files\WindowsApps\A.B",
            ),
            (
                r"C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__0123456789abc\a.exe",
                r"C:\Program Files\WindowsApps\A.B_1",
            ),
        ] {
            assert!(check(bad, path).is_err(), "{bad}");
            assert!(!choices(path).iter().any(|s| s == bad), "{bad}");
        }
        check(
            r"C:\Program Files\3D Viewer ",
            r"C:\Program Files\3D Viewer 5.6.2\Viewer.exe",
        )
        .unwrap();
        // The folders of this computer count wherever they are.
        for dir in system_folders() {
            let mut scope = dir.as_str();
            while let Some((above, _)) = scope.trim_end_matches('\\').rsplit_once('\\') {
                let path = format!(r"{scope}Editor\e.exe");
                assert!(check(scope, &path).is_err(), "{scope}");
                scope = &dir[..=above.len()];
            }
        }
    }

    /// `str::to_lowercase` changes the length of some names and depends on the
    /// neighbouring letters. The service must decide like the filter.
    #[test]
    fn text_and_filter_agree_on_every_letter() {
        let filter = |scope: &str, path: &str| device_text(path).starts_with(&device_text(scope));
        for c in ('\u{80}'..='\u{ffff}').chain('\u{10400}'..='\u{10450}') {
            let scope = format!(r"C:\Apps\Α{c}\");
            let same = format!(r"{scope}1.0\{c}.exe");
            assert_eq!(split(&scope, &same).map(|s| s.0), Some(scope.as_str()));
            for other in [same.to_lowercase(), same.to_uppercase()] {
                assert_eq!(contains(&scope, &other), filter(&scope, &other), "{other}");
                if let Some((start, rest)) = split(&scope, &other) {
                    assert_eq!(device_text(start), device_text(&scope), "{other}");
                    assert!(rest.starts_with("1.0\\"), "{other}");
                }
            }
        }
        // The final sigma of `ΟΔΟΣ` has another small letter in Rust.
        assert!(contains(r"C:\Apps\ΟΔΟΣ\", r"C:\Apps\οδοσ\a.exe"));
        assert!(!contains(r"C:\Apps\ΟΔΟΣ\", r"C:\Apps\οδος\a.exe"));
    }

    #[test]
    fn tree_is_the_exact_start_of_the_app_id() {
        let mut id = device_text(r"\Device\HarddiskVolume3\Apps\工具 Ü\1.0\Ünï.exe");
        id.extend([0, 0]);
        let path = r"C:\Apps\工具 Ü\1.0\Ünï.exe";
        assert_eq!(
            tree(&id, path, r"C:\Apps\工具 Ü\").unwrap(),
            device_text(r"\device\harddiskvolume3\apps\工具 Ü\")
        );
        assert!(tree(&id, path, r"C:\Apps\Other\").is_err());
        assert!(tree(&id, r"C:\Apps\工具 Ü\2.0\Ünï.exe", r"C:\Apps\工具 Ü\").is_err());
        assert!(tree(&id, path, path).is_err());
    }
}
