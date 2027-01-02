//! Starts a packaged application (MSIX) the way the Start menu does, by the
//! Application User Model ID that is registered for the user at the desktop.
//! Its files cannot be started directly without losing the package identity.
//!
//! What can be started is what Explorer lists for that user. `GetAppListEntries`
//! only knows the packages of its own user, which is another one if somebody
//! else confirmed the elevation. Entries that the package hides are not listed,
//! although their IDs would work.
use crate::{
    app_icon,
    process::{self, name},
};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::path::{Component, Path, PathBuf};
use tunnellatch::{policy::Snapshot, scope};
use windows::{
    Management::Deployment::PackageManager,
    Win32::{
        Foundation::*,
        Security::Authorization::ConvertSidToStringSidW,
        Storage::Packaging::Appx::*,
        System::{Com::*, RemoteDesktop::*, Variant::VARIANT},
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::{HSTRING, PWSTR, w},
};

/// One entry of the package in the Start menu.
#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub id: String,
    /// Its name there, in the language of the user.
    pub title: String,
    /// The program that it starts. Empty if that could not be confirmed.
    pub exe: String,
    /// Why it cannot be started.
    pub refusal: Option<String>,
}

/// Only the user can tell which of several entries is meant.
#[derive(Clone, Debug, PartialEq)]
pub struct Choice {
    pub path: String,
    pub entries: Vec<Entry>,
}

#[derive(Debug, PartialEq)]
pub enum Launch {
    /// Holds the name of the entry.
    Started(String),
    Choose(Choice),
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

/// Whether the rule covers every version of the package. The ID starts the one
/// that is installed at that moment, and an update can finish after any check.
/// A rule for one file would then not apply to what starts.
pub fn follows_updates(path: &str, state: &Snapshot) -> bool {
    let all = scope::package(path);
    all.is_some() && all.as_deref() == state.scope_of(path)
}

pub const ONE_VERSION: &str = "这条规则只保护当前版本，更新后启动的新版本可能不受保护。请先把保护范围改为 MSIX 包名目录，或从开始菜单打开";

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

/// IDs and names of what the Start menu of the user lists for this family.
fn listed(shell: &IShellDispatch2, family: &str) -> Result<Vec<(String, String)>> {
    let mut found = Vec::new();
    unsafe {
        let items = shell
            .NameSpace(&VARIANT::from("shell:AppsFolder"))?
            .Items()?;
        for i in 0..items.Count()? {
            let item = items.Item(&VARIANT::from(i))?;
            let id = item.Path()?.to_string();
            let package = id.split_once('!').map(|(package, _)| package);
            if package.is_some_and(|package| package.eq_ignore_ascii_case(family)) {
                found.push((id, item.Name()?.to_string()));
            }
        }
    }
    Ok(found)
}

/// An entry in the manifest of a package. Files are named below its folder.
struct Program {
    id: String,
    exe: String,
    logo: String,
}

/// All entries of a package, with the hidden ones.
fn programs(folder: &str) -> Result<Vec<Program>> {
    let file = HSTRING::from(Path::new(folder).join("AppxManifest.xml").as_path());
    let mut found = Vec::new();
    unsafe {
        let factory: IAppxFactory = CoCreateInstance(&AppxFactory, None, CLSCTX_INPROC_SERVER)?;
        let mode = STGM_READ | STGM_SHARE_DENY_WRITE;
        let stream = SHCreateStreamOnFileEx(&file, mode.0, 0, false, None)?;
        let list = factory.CreateManifestReader(&stream)?.GetApplications()?;
        while list.GetHasCurrent()?.as_bool() {
            let entry = list.GetCurrent()?;
            let value = |name| {
                let text = entry.GetStringValue(name).ok().and_then(take);
                text.unwrap_or_default().replace('/', "\\")
            };
            found.push(Program {
                id: take(entry.GetAppUserModelId()?).context("应用没有标识")?,
                // Some are web pages or run in a program of another package.
                exe: value(w!("Executable")),
                logo: value(w!("Square44x44Logo")),
            });
            let _ = list.MoveNext()?;
        }
    }
    Ok(found)
}

/// The file itself, in the folder where it really is. A package can also name
/// a program that is somewhere else.
fn real_file(folder: &str, exe: &str) -> Option<String> {
    if exe.is_empty() {
        return None;
    }
    let file = std::fs::canonicalize(Path::new(folder).join(exe)).ok()?;
    let path = file.to_str().filter(|_| file.is_file())?;
    Some(path.strip_prefix(r"\\?\").unwrap_or(path).to_owned())
}

/// Pixels of a picture that stands for `stem.png`, such as
/// `stem.targetsize-48.png`. Packages have one for every size and contrast.
fn pixels(file: &str, stem: &str) -> Option<u32> {
    let (named, kind) = file.rsplit_once('.')?;
    let rest = named
        .get(..stem.len())
        .filter(|s| s.eq_ignore_ascii_case(stem));
    let rest = rest.map(|_| named[stem.len()..].to_ascii_lowercase())?;
    if !kind.eq_ignore_ascii_case("png") || rest.contains("contrast") {
        return None;
    }
    if rest.is_empty() {
        return Some(44);
    }
    let number = |key: &str| -> Option<u32> {
        let text = rest
            .strip_prefix('.')?
            .split('_')
            .find_map(|part| part.strip_prefix(key))?;
        text.parse().ok()
    };
    number("targetsize-").or_else(|| Some(44 * number("scale-")? / 100))
}

/// The file that fits a tile best.
fn logo(folder: &str, logo: &str) -> Option<PathBuf> {
    let logo = Path::new(logo);
    // Never follow a name out of the package.
    if !logo
        .components()
        .all(|part| matches!(part, Component::Normal(_)))
    {
        return None;
    }
    let stem = logo.file_stem()?.to_str()?;
    let files = std::fs::read_dir(Path::new(folder).join(logo.parent()?)).ok()?;
    let sizes = files.flatten().filter_map(|file| {
        let size = pixels(file.file_name().to_str()?, stem)?;
        let fits = if size < 48 { u32::MAX - size } else { size };
        Some((fits, file.path()))
    });
    Some(sizes.min()?.1)
}

/// The entry that looks like the program `inner` of a package, and whether it is
/// the one that starts it. None if that is not certain. `there` tells whether the
/// installed version has such a file.
fn likeness<'a>(programs: &'a [Program], inner: &str, there: bool) -> Option<(&'a Program, bool)> {
    // Several can have the same picture, and then it does not matter which one.
    let common = |found: &[&'a Program]| {
        let (first, more) = found.split_first()?;
        let same = |p: &&Program| !p.logo.is_empty() && p.logo.eq_ignore_ascii_case(&first.logo);
        more.iter().all(same).then_some(*first)
    };
    let pick = |fits: &dyn Fn(&Program) -> bool| -> Vec<_> {
        programs.iter().filter(|p| fits(p)).collect()
    };
    let mut own = pick(&|p| p.exe.eq_ignore_ascii_case(inner));
    if own.is_empty() && !there {
        // An update can move a program into another folder.
        own = pick(&|p| name(&p.exe).eq_ignore_ascii_case(name(inner)));
    }
    if own.is_empty() {
        // A helper without an icon belongs to the application, if there is one.
        return Some((common(&pick(&|_| true))?, false));
    }
    Some((common(&own)?, true))
}

/// What a program of a package looks like in the version that is installed now.
/// This has only what is certain.
#[derive(Default)]
pub struct Face {
    pub id: Option<String>,
    /// Whether the entry starts this program, and not another one.
    pub own: bool,
    pub file: Option<String>,
    pub logo: Option<PathBuf>,
}

/// The folder in `path` may be that of an old version, which is gone.
pub fn face(path: &str) -> Option<Face> {
    let (family, inner) = split(path)?;
    let folder = installed(&desktop_user().ok()?, &family).ok()?;
    let programs = programs(&folder).ok()?;
    let file = real_file(&folder, inner);
    let Some((entry, own)) = likeness(&programs, inner, file.is_some()) else {
        return Some(Face {
            file,
            ..Default::default()
        });
    };
    Some(Face {
        id: Some(entry.id.clone()),
        own,
        file: file.or_else(|| real_file(&folder, &entry.exe).filter(|_| own)),
        logo: logo(&folder, &entry.logo),
    })
}

/// Compares what an entry starts with the rule of `path`. Its name or order
/// says nothing.
fn refusal(path: &str, id: &str, exe: &str, state: &Snapshot) -> Option<String> {
    let app = id.split_once('!').map_or("", |(_, app)| app);
    let plain = |c: char| c.is_ascii_alphanumeric() || ".-_".contains(c);
    if app.is_empty() || !app.chars().all(plain) {
        return Some("无法确认应用的标识".into());
    }
    if exe.is_empty() {
        return Some("无法确认它启动的程序".into());
    }
    // The whole folder of this version, so that is also true for the next one.
    let covered = scope::package(path).is_some_and(|all| scope::contains(&all, exe));
    if !covered || !state.contains(exe) {
        return Some(format!("当前版本的 {} 不在保护范围内", name(exe)));
    }
    (state.waiting_for(exe) || state.is_unconfirmed(exe))
        .then(|| format!("当前版本的 {} 尚未获得授权", name(exe)))
}

const FAILED: &str = "未能启动此 MSIX 应用，请从开始菜单打开";
const NO_ENTRY: &str = "开始菜单中没有登记此应用的入口，它可能只由其他程序打开，不能从这里启动";

/// The entry that is meant, or None if the user has to choose. Another one in
/// the Start menu is a reason to ask, even if it cannot be started from here.
fn select<'a>(entries: &'a [Entry], wanted: Option<&str>) -> Result<Option<&'a Entry>> {
    Ok(match (wanted, entries) {
        (_, []) => bail!("{NO_ENTRY}"),
        (Some(id), _) => Some(
            entries
                .iter()
                .find(|e| e.id == id)
                .context("所选入口已不在开始菜单中，请重新点击「启动」")?,
        ),
        (None, [one]) => Some(one),
        (None, several) => {
            let none = several.iter().all(|e| e.refusal.is_some());
            several.first().filter(|_| none)
        }
    })
}

/// Every doubt ends here, before anything was started. `entry` is the ID that
/// the user has chosen, which is checked like any other.
pub fn launch(path: &str, entry: Option<&str>, state: &Snapshot) -> Result<Launch> {
    launch_after(path, entry, state, || {})
}

/// `checked` runs between the last check and the start. A test installs an
/// update there.
pub fn launch_after(
    path: &str,
    entry: Option<&str>,
    state: &Snapshot,
    checked: impl FnOnce(),
) -> Result<Launch> {
    ensure!(follows_updates(path, state), "{ONE_VERSION}");
    let (shell, entries) = find(path, state).context(FAILED)?;
    let Some(entry) = select(&entries, entry)? else {
        return Ok(Launch::Choose(Choice {
            path: path.to_owned(),
            entries,
        }));
    };
    if let Some(reason) = &entry.refusal {
        return Err(anyhow!("{}  {reason}", entry.title)).context(FAILED);
    }
    checked();
    let target = format!("{}{}", app_icon::ENTRIES, entry.id);
    process::open(&shell, &target, "", "").context(FAILED)?;
    Ok(Launch::Started(entry.title.clone()))
}

/// Everything that the Start menu has for the package, with what is known
/// about each entry.
fn find(path: &str, state: &Snapshot) -> Result<(IShellDispatch2, Vec<Entry>)> {
    let (family, _) = split(path).context("不是应用包中的程序")?;
    let folder = installed(&desktop_user()?, &family)?;
    let programs = programs(&folder)?;
    let shell = process::desktop().context("无法连接资源管理器")?;
    let listed = listed(&shell, &family).context("无法读取开始菜单中登记的应用")?;
    let entries = listed.into_iter().map(|(id, title)| {
        let program = programs.iter().find(|p| p.id.eq_ignore_ascii_case(&id));
        let exe = program.and_then(|p| real_file(&folder, &p.exe));
        let exe = exe.unwrap_or_default();
        Entry {
            refusal: refusal(path, &id, &exe, state),
            id,
            title,
            exe,
        }
    });
    Ok((shell, entries.collect()))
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
    use tunnellatch::wfp::lower;

    const OLD: &str = r"C:\Program Files\WindowsApps\A.B_1.0.0.0_x64__0123456789abc\bin\Main.exe";
    const NEW: &str = r"C:\Program Files\WindowsApps\A.B_2.0.0.0_x64__0123456789abc";

    const ID: &str = "A.B_0123456789abc!App";

    fn state(scope: &str) -> Snapshot {
        Snapshot {
            paths: vec![OLD.into()],
            scopes: vec![scope.into()],
            ..Default::default()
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
    fn one_entry_starts_and_several_are_a_question() {
        let entry = |app: &str, refusal: Option<&str>| Entry {
            id: format!("A.B_0123456789abc!{app}"),
            title: format!("{app} title"),
            exe: format!(r"{NEW}\{app}.exe"),
            refusal: refusal.map(str::to_owned),
        };
        let (main, tool) = (entry("App", None), entry("Tool", None));
        let bad = entry("Web", Some("no program"));
        let fails = |entries: &[Entry], wanted: Option<&str>, text: &str| {
            let e = select(entries, wanted).unwrap_err().to_string();
            assert!(e.contains(text), "{e}");
        };
        let only = [main.clone()];
        assert_eq!(select(&only, None).unwrap(), Some(&main));
        // Neither the order nor the registered file decides.
        for two in [
            [main.clone(), tool.clone()],
            [tool.clone(), main.clone()],
            [main.clone(), bad.clone()],
            [bad.clone(), main.clone()],
        ] {
            assert_eq!(select(&two, None).unwrap(), None);
            assert_eq!(select(&two, Some(&main.id)).unwrap(), Some(&main));
        }
        // One that cannot be started is only found to say why.
        let both = [main, bad.clone()];
        assert_eq!(select(&both, Some(&bad.id)).unwrap(), Some(&bad));
        let none = [bad.clone(), bad.clone()];
        assert_eq!(select(&none, None).unwrap(), Some(&bad));
        // It was removed while the user was choosing.
        fails(&both, Some(&tool.id), "重新点击");
        fails(&[], None, "没有登记此应用的入口");
        fails(&[], Some(ID), "没有登记此应用的入口");
    }

    /// The update can come after every check, so the rule has to cover the next
    /// version already, whatever its files are called.
    #[test]
    fn only_a_rule_for_all_versions_may_start_by_id() {
        let scope = r"C:\Program Files\WindowsApps\A.B_";
        let all = state(scope);
        assert!(follows_updates(OLD, &all));
        assert!(all.contains(&format!(r"{NEW}\renamed\other.exe")));
        // The installed version is the listed one, and still it is refused.
        let exact = state("");
        assert!(exact.contains(OLD) && !follows_updates(OLD, &exact));
        let mut ran = false;
        let e = launch_after(OLD, None, &exact, || ran = true).unwrap_err();
        assert!(!ran && e.to_string() == ONE_VERSION);
        // A rule of another program says nothing about this one.
        let other = Snapshot {
            paths: vec![format!(r"{NEW}\bin\Main.exe")],
            ..all
        };
        assert!(other.contains(OLD) && !follows_updates(OLD, &other));
        let plain = r"C:\Apps\Editor\editor.exe";
        assert!(!follows_updates(plain, &state(r"C:\Apps\Editor\")));
    }

    #[test]
    fn the_installed_version_has_to_be_protected_and_free() {
        let scope = r"C:\Program Files\WindowsApps\A.B_";
        let all = state(scope);
        // Other programs of the package count as well, whatever their names.
        for exe in [r"bin\main.exe", r"bin\renamed.exe", "tool.exe"] {
            let exe = format!(r"{NEW}\{exe}");
            assert_eq!(refusal(OLD, ID, &exe, &all), None);
        }
        let exe = format!(r"{NEW}\bin\main.exe");
        let fails = |id: &str, exe: &str, state: &Snapshot, text: &str| {
            let reason = refusal(OLD, id, exe, state).expect("it would start");
            assert!(reason.contains(text), "{reason}");
        };
        let mut held = all.clone();
        held.waiting = vec![0];
        fails(ID, &exe, &held, "尚未获得授权");
        held.waiting.clear();
        held.unconfirmed = vec![0];
        fails(ID, &exe, &held, "尚未获得授权");
        // Another disk, where the rule does not apply, and another package.
        for other in [
            exe.replace("C:", "D:"),
            exe.replace("A.B_", "A.B2_"),
            r"C:\Apps\Tool\main.exe".into(),
        ] {
            fails(ID, &other, &all, "不在保护范围内");
        }
        fails(ID, &exe, &state(""), "不在保护范围内");
        fails(ID, "", &all, "无法确认它启动的程序");
        for id in [
            "A.B_0123456789abc",
            "A.B_0123456789abc!",
            r"A.B_0123456789abc!a\b",
        ] {
            fails(id, &exe, &all, "无法确认应用的标识");
        }
    }

    #[test]
    fn a_picture_is_only_shown_if_it_is_certain() {
        let entry = |id: &str, exe: &str, logo: &str| Program {
            id: id.into(),
            exe: exe.into(),
            logo: logo.into(),
        };
        let find = |programs: &[Program], inner: &str, there: bool| {
            likeness(programs, inner, there).map(|(p, own)| (p.id.clone(), own))
        };
        let found = |id: &str, own: bool| Some((id.to_owned(), own));
        let one = [entry("App", r"bin\Main.exe", "a.png")];
        let two = [
            entry("App", r"bin\Main.exe", "a.png"),
            entry("Tool", r"tool\Tool.exe", "b.png"),
        ];
        assert_eq!(find(&two, r"BIN\main.exe", true), found("App", true));
        assert_eq!(find(&two, r"tool\tool.exe", true), found("Tool", true));
        // Moved by an update, or another file of the same name.
        assert_eq!(find(&two, r"old\tool.exe", false), found("Tool", true));
        assert_eq!(find(&two, r"old\tool.exe", true), None);
        // A helper belongs to the package, and not to one of several entries.
        for there in [true, false] {
            assert_eq!(find(&one, "helper.exe", there), found("App", false));
            assert_eq!(find(&two, "helper.exe", there), None);
            assert_eq!(find(&[], "helper.exe", there), None);
        }
        // Two entries start the same file, or files of the same name.
        for (path, there) in [("main.exe", true), (r"old\main.exe", false)] {
            let twins = |logo: &str, folder: &str| {
                [
                    entry("App", "main.exe", "a.png"),
                    entry("Twin", &format!("{folder}main.exe"), logo),
                ]
            };
            assert_eq!(find(&twins("b.png", ""), path, there), None);
            assert_eq!(find(&twins("A.png", ""), path, there), found("App", true));
            if !there {
                assert_eq!(find(&twins("b.png", r"x\"), path, there), None);
            }
        }
        // What is not in the manifest is not the same.
        let unknown = ["App", "Twin"].map(|id| entry(id, "main.exe", ""));
        assert_eq!(find(&unknown, "main.exe", true), None);
        assert_eq!(find(&unknown[..1], "main.exe", true), found("App", true));
    }

    #[test]
    fn a_tile_gets_the_smallest_picture_that_fills_it() {
        let dir = std::env::temp_dir().join(format!("TL logo {}", std::process::id()));
        std::fs::create_dir_all(dir.join("Assets")).unwrap();
        let folder = dir.to_str().unwrap();
        let find = |name: &str| logo(folder, name)?.file_name()?.to_str().map(str::to_owned);
        // In this order, every one is a better choice than those before it.
        for file in [
            "Small.scale-100.png",
            "Small.png",
            "Small.targetsize-256.png",
            "SMALL.scale-200.png",
            "small.targetsize-48_altform-unplated.png",
        ] {
            std::fs::write(dir.join("Assets").join(file), "").unwrap();
            let found = find(r"Assets\Small.png").unwrap();
            assert!(
                found.eq_ignore_ascii_case(file) || file == "Small.png",
                "{found}"
            );
        }
        for other in [
            "Small.targetsize-48_contrast-white.png",
            "Small.targetsize-48.jpg",
            "Smaller.targetsize-48.png",
        ] {
            std::fs::write(dir.join("Assets").join(other), "").unwrap();
        }
        assert_eq!(
            find(r"Assets\Small.png").unwrap(),
            "small.targetsize-48_altform-unplated.png"
        );
        for outside in [
            r"..\Small.png",
            r"C:\Small.png",
            r"\\server\a\Small.png",
            "",
        ] {
            assert!(
                logo(&format!(r"{folder}\Assets"), outside).is_none(),
                "{outside}"
            );
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_a_file_that_exists_in_its_real_folder_is_confirmed() {
        let dir = std::env::temp_dir().join(format!("TL package {}", std::process::id()));
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join(r"bin\Main.exe"), "").unwrap();
        std::fs::write(dir.with_extension("exe"), "").unwrap();
        let folder = dir.to_str().unwrap();
        let found = real_file(folder, r"bin\main.exe").unwrap();
        assert!(lower(&found).ends_with(r"\bin\main.exe") && !found.starts_with(r"\\?\"));
        for missing in ["", "bin", "gone.exe"] {
            assert_eq!(real_file(folder, missing), None, "{missing}");
        }
        // The way out of the folder is not part of the path any more.
        let name = dir.file_name().unwrap().to_str().unwrap();
        let outside = real_file(folder, &format!(r"..\{name}.exe")).unwrap();
        assert!(!outside.contains(".."));
        assert!(!scope::contains(&format!(r"{folder}\"), &outside));
        std::fs::remove_file(dir.with_extension("exe")).unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
}
