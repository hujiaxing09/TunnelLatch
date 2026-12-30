//! A rule can follow an application's updates by covering its install folder.
//!
//! A scope is the leading text of a path, `C:\Apps\Editor\` for a folder or
//! `C:\Program Files\Viewer ` for all of `Viewer 5.6`, `Viewer 5.8`. WFP compares
//! the leading bytes of the App ID itself, so a version that did not exist when
//! the rule was made is already covered on its first packet. Nothing watches
//! the folder.
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashSet,
    fs::DirEntry,
    path::{Path, PathBuf},
};
use windows::{Win32::Storage::FileSystem::QueryDosDeviceW, core::HSTRING};

pub fn contains(scope: &str, path: &str) -> bool {
    path.to_lowercase().starts_with(&scope.to_lowercase())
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
    ensure!(contains(scope, path), "程序不在所选目录中");
    let rest = path
        .get(scope.len()..)
        .filter(|rest| !rest.is_empty())
        .context("程序不在所选目录中")?;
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
    ensure!(
        real.to_lowercase() == folder.to_lowercase(),
        "{folder} 已重定向到 {real}"
    );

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
    let start = path.to_lowercase().find(r"\windowsapps\")? + r"\windowsapps\".len();
    let folder = path.get(start..)?.split_once('\\')?.0;
    let parts: Vec<_> = folder.split('_').collect();
    (parts.len() == 5 && parts[0].len() >= 3 && parts[4].len() == 13)
        .then(|| path[..start + parts[0].len() + 1].to_owned())
}

/// Refuse folders shared by unrelated programs. A rule for one of them would
/// cut or redirect far more than the application that was chosen.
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
    let lower = scope.to_lowercase();
    let mut parts: Vec<&str> = lower[3..].split('\\').collect();
    let stem = parts.pop().unwrap_or_default();
    ensure!(
        stem.is_empty() || stem.trim().chars().count() >= 3,
        "目录名前缀过短"
    );
    let own = parts.len() + usize::from(!stem.is_empty());
    ensure!(
        !Path::new(&lower).starts_with(crate::process::windows_root())
            && !parts.contains(&"windowsapps")
            && common(&parts) < own,
        "{} 由多个程序共用，范围过大",
        label(scope)
    );
    Ok(())
}

/// The service must not depend on a rule about its own folder.
pub(crate) fn contains_self(scope: &str) -> bool {
    std::env::current_exe()
        .is_ok_and(|exe| contains(scope, exe.to_string_lossy().trim_start_matches(r"\\?\")))
}

/// Lowercase names of the files that could be running from this scope. None if
/// they cannot be listed completely.
pub(crate) fn files(scope: &str) -> Option<HashSet<String>> {
    let mut names = HashSet::new();
    walk(scope, |name, _| {
        names.insert(name);
    })?;
    Some(names)
}

/// The most recent version of an image that an update has moved.
pub fn latest(scope: &str, name: &str) -> Option<PathBuf> {
    let mut found = None;
    walk(scope, |file, entry| {
        if file == name.to_lowercase()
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
    let stem = stem.to_lowercase();
    let mut folders = vec![(format!("{folder}\\").into(), true)];
    let mut left = 50_000;
    while let Some((dir, top)) = folders.pop() {
        for entry in std::fs::read_dir::<PathBuf>(dir).ok()? {
            left -= 1;
            if left == 0 {
                return None;
            }
            let entry = entry.ok()?;
            let name = entry.file_name().to_string_lossy().to_lowercase();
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

/// How many leading components are common folders rather than one program's.
fn common(parts: &[&str]) -> usize {
    let at = |i: usize| parts.get(i).copied().unwrap_or_default();
    match at(0) {
        "program files" | "program files (x86)" | "programdata" => match at(1) {
            "common files" | "microsoft" | "google" | "adobe" => 2,
            _ => 1,
        },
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
        "$recycle.bin" | "system volume information" | "recovery" => usize::MAX,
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

fn generic(name: &str) -> bool {
    let name = name.to_lowercase();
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
    let mut named = false;
    let mut inner = None;
    let mut list = Vec::new();
    let mut offer = |scope: String, pick: bool| {
        let ok = check(&scope, path).is_ok() && !contains_self(&scope);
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
        let siblings = versioned(name)
            .filter(|_| !named && !generic(name))
            .map(|n| format!("{above}\\{}", &name[..n]));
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
