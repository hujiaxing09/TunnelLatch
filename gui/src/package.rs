//! Starts a packaged application (MSIX) the way the Start menu does, by the
//! Application User Model ID that is registered for the user at the desktop.
//! Its files cannot be started directly without losing the package identity.
use crate::process::{self, name};
use anyhow::{Context, Result, ensure};
use std::path::Path;
use tunnellatch::{policy::Snapshot, scope, wfp::lower};
use windows::{
    Management::Deployment::PackageManager,
    Win32::{
        Foundation::*,
        Security::Authorization::ConvertSidToStringSidW,
        Storage::Packaging::Appx::*,
        System::{Com::*, RemoteDesktop::*, Variant::VARIANT},
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::{BSTR, HSTRING, PWSTR, w},
};

/// One entry of a package that Windows can start.
#[derive(Clone, Debug, PartialEq)]
struct Entry {
    id: String,
    /// Below the folder of the package.
    exe: String,
}

/// Family name and the path inside the package for a file in `WindowsApps`,
/// `Vendor.Tool_0123456789abc` and `bin\tool.exe`. The family is the identity
/// that all versions share.
fn split(path: &str) -> Option<(String, &str)> {
    let start = scope::package(path)?.len();
    let (folder, inner) = path[start..].split_once('\\')?;
    let (_, publisher) = folder.rsplit_once('_')?;
    let named = path[..start].rsplit_once('\\')?.1;
    Some((format!("{named}{publisher}"), inner))
}

pub fn is(path: &str) -> bool {
    split(path).is_some()
}

/// The entry that starts this program. With several entries only an exact
/// match counts. A single one is the application itself, even if it starts
/// the registered program through another file.
fn choose<'a>(entries: &'a [Entry], inner: &str) -> Option<&'a Entry> {
    let mut same = entries.iter().filter(|e| lower(&e.exe) == lower(inner));
    match (same.next(), same.next(), entries) {
        (Some(one), None, _) | (None, None, [one]) => Some(one),
        _ => None,
    }
}

/// Copies a text that Windows allocated for the caller.
fn take(text: PWSTR) -> Option<String> {
    if text.is_null() {
        return None;
    }
    let copy = unsafe { text.to_string() }.ok();
    unsafe { CoTaskMemFree(Some(text.0.cast())) };
    copy
}

/// The interface can run as another administrator, so its own account does
/// not tell who will own the new process.
fn desktop_user() -> Result<HSTRING> {
    let mut pid = 0;
    unsafe { GetWindowThreadProcessId(GetShellWindow(), Some(&mut pid)) };
    ensure!(pid != 0, "没有找到当前登录用户的桌面");
    owner(pid).context("无法确认当前登录用户")
}

fn owner(pid: u32) -> Result<HSTRING> {
    let mut list = std::ptr::null_mut();
    let mut count = 0;
    unsafe { WTSEnumerateProcessesW(None, 0, 1, &mut list, &mut count) }?;
    let mut found = None;
    for process in unsafe { std::slice::from_raw_parts(list, count as usize) } {
        if process.ProcessId == pid && !process.pUserSid.is_invalid() {
            let mut sid = PWSTR::null();
            if unsafe { ConvertSidToStringSidW(process.pUserSid, &mut sid) }.is_ok() {
                found = Some(unsafe { sid.to_hstring() });
                unsafe { LocalFree(Some(HLOCAL(sid.0.cast()))) };
            }
        }
    }
    unsafe { WTSFreeMemory(list.cast()) };
    found.context("无法读取进程的所有者")
}

/// Where the current version of the package is for this user. Several families
/// can have the same name, but a user has one version of each.
fn installed(user: &HSTRING, family: &str) -> Result<String> {
    let family = HSTRING::from(family);
    let list =
        PackageManager::new()?.FindPackagesByUserSecurityIdPackageFamilyName(user, &family)?;
    let mut found = Vec::new();
    for package in list {
        if !package.IsFramework()? && !package.IsResourcePackage()? && !package.IsOptional()? {
            found.push(package);
        }
    }
    ensure!(!found.is_empty(), "当前登录用户没有安装此应用包");
    ensure!(found.len() == 1, "当前登录用户有多个匹配的应用包");
    ensure!(found[0].Status()?.VerifyIsOK()?, "应用包正在更新或需要修复");
    Ok(found[0].InstalledPath()?.to_string())
}

fn entries(folder: &str) -> Result<Vec<Entry>> {
    let file = HSTRING::from(Path::new(folder).join("AppxManifest.xml").as_path());
    let mut found = Vec::new();
    unsafe {
        let factory: IAppxFactory = CoCreateInstance(&AppxFactory, None, CLSCTX_INPROC_SERVER)?;
        let mode = STGM_READ | STGM_SHARE_DENY_WRITE;
        let stream = SHCreateStreamOnFileEx(&file, mode.0, 0, false, None)?;
        let list = factory.CreateManifestReader(&stream)?.GetApplications()?;
        while list.GetHasCurrent()?.as_bool() {
            let entry = list.GetCurrent()?;
            // An entry without a program of its own is no reason to guess.
            let exe = entry.GetStringValue(w!("Executable")).ok().and_then(take);
            found.push(Entry {
                id: take(entry.GetAppUserModelId()?).context("应用没有标识")?,
                exe: exe.unwrap_or_default().replace('/', "\\"),
            });
            let _ = list.MoveNext()?;
        }
    }
    Ok(found)
}

/// The ID to start, after comparing what is installed with the rules.
fn resolve(path: &str, folder: &str, entries: &[Entry], state: &Snapshot) -> Result<String> {
    let (family, inner) = split(path).context("不是应用包中的程序")?;
    let entry = choose(entries, inner).context("应用包中有多个入口，无法确认要启动哪一个")?;
    let known = entry.id.split_once('!').is_some_and(|(package, app)| {
        package.eq_ignore_ascii_case(&family)
            && !app.is_empty()
            && app
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c))
    });
    ensure!(known && !entry.exe.is_empty(), "无法确认应用的标识");
    let exe = format!("{}\\{}", folder.trim_end_matches('\\'), entry.exe);
    ensure!(
        state.contains(&exe),
        "当前版本的 {} 不在保护范围内",
        name(&exe)
    );
    ensure!(
        !state.waiting_for(&exe) && !state.is_unconfirmed(&exe),
        "当前版本的 {} 尚未获得授权",
        name(&exe)
    );
    Ok(entry.id.clone())
}

/// Every doubt ends here, before anything was started.
pub fn launch(path: &str, state: &Snapshot) -> Result<()> {
    find(path, state)
        .and_then(|(shell, id)| process::open(&shell, &format!(r"shell:AppsFolder\{id}"), "", ""))
        .context("未能启动此 MSIX 应用，请从开始菜单打开")
}

fn find(path: &str, state: &Snapshot) -> Result<(IShellDispatch2, String)> {
    let (family, _) = split(path).context("不是应用包中的程序")?;
    let folder = installed(&desktop_user()?, &family)?;
    let id = resolve(path, &folder, &entries(&folder)?, state)?;
    let shell = process::desktop().context("无法连接资源管理器")?;
    // The Explorer of the signed-in user has to know the same ID.
    let listed = unsafe {
        shell
            .NameSpace(&VARIANT::from("shell:AppsFolder"))
            .and_then(|apps| apps.ParseName(&BSTR::from(id.as_str())))
            .and_then(|item| item.Path())
    };
    ensure!(
        listed.is_ok_and(|listed| listed.to_string().eq_ignore_ascii_case(&id)),
        "开始菜单中没有登记此应用"
    );
    Ok((shell, id))
}

/// The registered ID a running process has, None for an ordinary program.
#[cfg(test)]
pub fn identity(pid: u32) -> Option<String> {
    use windows::Win32::System::Threading::*;
    let access = PROCESS_QUERY_LIMITED_INFORMATION;
    let h = process::Handle(unsafe { OpenProcess(access, false, pid) }.ok()?);
    let mut buffer = [0u16; 256];
    let mut n = buffer.len() as u32;
    let text = PWSTR(buffer.as_mut_ptr());
    let done = unsafe { GetApplicationUserModelId(h.0, &mut n, Some(text)) };
    done.is_ok().then(|| unsafe { text.to_string() }.ok())?
}

#[cfg(test)]
pub fn same_user_as_the_desktop(pid: u32) -> Result<bool> {
    Ok(owner(pid)? == desktop_user()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = r"C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__0123456789abc\bin\Main.exe";
    const NEW: &str = r"C:\Program Files\WindowsApps\A.B_2.0.0.0_x64__0123456789abc";

    fn entry(app: &str, exe: &str) -> Entry {
        Entry {
            id: format!("A.B_0123456789abc!{app}"),
            exe: exe.into(),
        }
    }

    #[test]
    fn all_versions_of_a_package_have_one_family() {
        let family = "A.B_0123456789abc".to_owned();
        assert_eq!(split(OLD), Some((family.clone(), r"bin\Main.exe")));
        assert_eq!(split(&format!(r"{NEW}\a.exe")), Some((family, "a.exe")));
        let with_resource = r"D:\WindowsApps\A.B_1.0.0.0_neutral_split.x_0123456789abc\a.exe";
        assert_eq!(split(with_resource).unwrap().0, "A.B_0123456789abc");
        for path in [
            r"C:\Apps\Tool\tool.exe",
            r"C:\Program Files\WindowsApps\tool.exe",
            r"C:\Program Files\WindowsApps\A.B_1.0\a.exe",
        ] {
            assert!(!is(path), "{path}");
        }
    }

    #[test]
    fn only_one_possible_entry_is_started() {
        let main = entry("App", r"bin\main.exe");
        let other = entry("Tool", "tool.exe");
        let twin = entry("Safe", r"BIN\Main.exe");
        let inner = r"bin\Main.exe";
        assert_eq!(choose(&[other.clone(), main.clone()], inner), Some(&main));
        // The same program with another entry, or one of several others.
        assert_eq!(choose(&[main.clone(), twin], inner), None);
        assert_eq!(choose(&[main.clone(), other.clone()], "gone.exe"), None);
        assert_eq!(choose(&[], inner), None);
        // An update renamed the program of the only entry.
        let only = [other];
        assert_eq!(choose(&only, inner), only.first());
    }

    #[test]
    fn the_installed_version_has_to_be_protected_and_free() {
        let scope = r"C:\Program Files\WindowsApps\A.B_";
        let mut state = Snapshot {
            paths: vec![OLD.into()],
            scopes: vec![scope.into()],
            ..Default::default()
        };
        let entries = [entry("App", r"bin\main.exe")];
        let id = "A.B_0123456789abc!App";
        assert_eq!(resolve(OLD, NEW, &entries, &state).unwrap(), id);
        let fails = |entries: &[Entry], state: &Snapshot, text: &str| {
            let e = resolve(OLD, NEW, entries, state).unwrap_err().to_string();
            assert!(e.contains(text), "{e}");
        };
        state.waiting = vec![0];
        fails(&entries, &state, "尚未获得授权");
        state.waiting.clear();
        state.unconfirmed = vec![0];
        fails(&entries, &state, "尚未获得授权");
        state.unconfirmed.clear();
        // The rule is for the old file only.
        state.scopes = vec![String::new()];
        fails(&entries, &state, "不在保护范围内");
        let old = OLD.strip_suffix(r"\bin\Main.exe").unwrap();
        assert_eq!(resolve(OLD, old, &entries, &state).unwrap(), id);
        state.scopes = vec![scope.into()];
        fails(&[entry("App", "")], &state, "无法确认应用的标识");
        for id in [
            "Other_0123456789abc!App",
            "A.B_0123456789abc",
            r"A.B_0123456789abc!a\b",
        ] {
            let bad = Entry {
                id: id.into(),
                exe: r"bin\main.exe".into(),
            };
            fails(&[bad], &state, "无法确认应用的标识");
        }
        fails(
            &[entry("A", "a.exe"), entry("B", "b.exe")],
            &state,
            "多个入口",
        );
    }
}
