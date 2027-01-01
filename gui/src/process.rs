use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashMap, HashSet},
    path::Path,
};
use windows::{
    Win32::{
        Foundation::*,
        Graphics::Dwm::{DWMWA_CLOAKED, DwmGetWindowAttribute},
        System::{Com::*, RemoteDesktop::ProcessIdToSessionId, Threading::*, Variant::VARIANT},
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::{BSTR, Interface},
};

pub use tunnellatch::process::*;

#[derive(Debug)]
pub struct RunningApp {
    pub path: String,
    pub pids: Vec<u32>,
}

impl RunningApp {
    pub fn label(&self) -> &str {
        match name(&self.path).to_ascii_lowercase().as_str() {
            "chrome.exe" => "Google Chrome · 谷歌浏览器",
            "msedge.exe" => "Microsoft Edge · 微软浏览器",
            "firefox.exe" => "Mozilla Firefox · 火狐浏览器",
            _ => name(&self.path),
        }
    }

    pub fn matches(&self, query: &str) -> bool {
        query.is_empty()
            || self.path.to_lowercase().contains(query)
            || self.label().to_lowercase().contains(query)
            || query
                .parse::<u32>()
                .is_ok_and(|pid| self.pids.contains(&pid))
    }
}

fn group(entries: impl IntoIterator<Item = (String, u32, bool)>) -> Vec<RunningApp> {
    let mut groups = HashMap::new();
    for (path, pid, visible) in entries {
        let (app, has_window) = groups
            .entry(tunnellatch::wfp::lower(&path))
            .or_insert_with(|| (RunningApp { path, pids: vec![] }, false));
        app.pids.push(pid);
        *has_window |= visible;
    }
    // Apply the window filter after merging, so renderer PIDs stay searchable.
    let mut apps: Vec<_> = groups
        .into_values()
        .filter_map(|(app, visible)| visible.then_some(app))
        .collect();
    apps.sort_by_cached_key(|a| (a.label().to_lowercase(), a.path.to_lowercase()));
    apps
}

fn application_window(hwnd: HWND) -> bool {
    unsafe {
        if !IsWindowVisible(hwnd).as_bool() {
            return false;
        }
        let style = GetWindowLongW(hwnd, GWL_EXSTYLE) as u32;
        if style & WS_EX_APPWINDOW.0 == 0
            && (style & WS_EX_TOOLWINDOW.0 != 0 || GetWindow(hwnd, GW_OWNER).is_ok())
        {
            return false;
        }
        let mut cloaked = 0u32;
        let _ = DwmGetWindowAttribute(
            hwnd,
            DWMWA_CLOAKED,
            std::ptr::from_mut(&mut cloaked).cast(),
            size_of::<u32>() as u32,
        );
        cloaked == 0
    }
}

/// User-initiated, local snapshot. No command lines or window titles are read.
pub fn running() -> Result<Vec<RunningApp>> {
    unsafe extern "system" fn collect(hwnd: HWND, state: LPARAM) -> windows::core::BOOL {
        unsafe {
            if application_window(hwnd) {
                let mut pid = 0;
                GetWindowThreadProcessId(hwnd, Some(&mut pid));
                (*(state.0 as *mut HashSet<u32>)).insert(pid);
            }
        }
        TRUE
    }
    let mut visible = HashSet::<u32>::new();
    unsafe {
        // EnumWindows invokes the callback synchronously.
        EnumWindows(
            Some(collect),
            LPARAM(std::ptr::from_mut(&mut visible) as isize),
        )?;
    }
    running_with_windows(&visible)
}

fn running_with_windows(visible: &HashSet<u32>) -> Result<Vec<RunningApp>> {
    let mut current = 0;
    unsafe {
        ProcessIdToSessionId(std::process::id(), &mut current)?;
    }
    let windows = windows_root();
    let entries = snapshot()?;
    // Only query images whose file name could match a window owner.
    let candidates: HashSet<_> = entries
        .iter()
        .filter(|(pid, _, _)| visible.contains(pid))
        .map(|(_, _, exe)| exe.clone())
        .collect();
    Ok(group(entries.into_iter().filter_map(|(pid, _, exe)| {
        if pid == std::process::id() || !exe.ends_with(".exe") || !candidates.contains(&exe) {
            return None;
        }
        let mut session = 0;
        unsafe { ProcessIdToSessionId(pid, &mut session) }.ok()?;
        if session != current {
            return None;
        }
        let h = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?);
        let (path, _) = identity(h.0).ok()?;
        (!system_app(&path, &windows)).then(|| (path, pid, visible.contains(&pid)))
    })))
}

/// The shell of the interactive desktop. What it starts belongs to the user who
/// is signed in there and does not get the elevated token of the controller.
pub fn desktop() -> Result<IShellDispatch2> {
    unsafe {
        let windows: IShellWindows = CoCreateInstance(&ShellWindows, None, CLSCTX_LOCAL_SERVER)?;
        let empty = VARIANT::default();
        // During the first sign-in, Windows shows setup pages and no desktop.
        let desktop = windows
            .FindWindowSW(&empty, &empty, SWC_DESKTOP, &mut 0, SWFO_NEEDDISPATCH)
            .ok()
            .context("没有找到当前用户的桌面，请先登录并完成 Windows 的首次设置")?;
        let provider: IServiceProvider = desktop.cast()?;
        let browser: IShellBrowser = provider.QueryService(&SID_STopLevelBrowser)?;
        let view: IDispatch = browser
            .QueryActiveShellView()?
            .GetItemObject(SVGIO_BACKGROUND)?;
        let folder_view: IShellFolderViewDual = view.cast()?;
        Ok(folder_view.Application()?.cast()?)
    }
}

/// `folder` is the working directory of the new process.
pub fn open(shell: &IShellDispatch2, file: &str, arguments: &str, folder: &str) -> Result<()> {
    let value = |text: &str| {
        if text.is_empty() {
            VARIANT::default()
        } else {
            VARIANT::from(text)
        }
    };
    unsafe {
        shell.ShellExecute(
            &BSTR::from(file),
            &value(arguments),
            &value(folder),
            &VARIANT::from("open"),
            &VARIANT::from(1i32),
        )?;
    }
    Ok(())
}

pub fn launch(path: &str) -> Result<()> {
    let folder = Path::new(path)
        .parent()
        .and_then(Path::to_str)
        .context("程序目录无效")?;
    open(&desktop()?, path, "", folder)
}

/// Shows the file in its folder.
pub fn locate(path: &str) -> Result<()> {
    ensure!(Path::new(path).is_file(), "文件已不在原位置");
    let explorer = format!(r"{}\explorer.exe", windows_root());
    open(&desktop()?, &explorer, &format!("/select,\"{path}\""), "")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_chrome_by_image_path_and_find_by_any_pid() {
        let apps = group([
            (r"D:\Chrome.exe".into(), 37, true),
            (r"C:\Apps\helper.exe".into(), 83, false),
            (r"C:\Apps\Chrome.exe".into(), 42, false),
            (r"c:\apps\chrome.EXE".into(), 81, true),
        ]);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].pids, [42, 81]);
        for q in ["谷歌", "chrome", "google chrome", "42", "81", "apps"] {
            assert!(apps[0].matches(q));
        }
        assert!(!apps[1].matches("81"));
    }

    #[test]
    fn filter_system_components_without_hiding_user_installs() {
        for path in [
            r"C:\WINDOWS\explorer.exe",
            r"C:\Windows\System32\cmd.exe",
            r"C:\Windows\SystemApps\Microsoft.Windows.Search\SearchHost.exe",
            r"C:\Program Files\WindowsApps\Microsoft.WindowsCalculator_11.0_x64\CalculatorApp.exe",
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe",
            r"C:\Program Files\Windows Defender\MsMpEng.exe",
        ] {
            assert!(system_app(path, r"c:\windows"), "{path}");
        }
        for path in [
            r"C:\WindowsTools\cmd.exe",
            r"C:\Program Files\WindowsApps\ThirdParty.Editor_1.2\editor.exe",
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"D:\Apps\explorer.exe",
        ] {
            assert!(!system_app(path, r"c:\windows"), "{path}");
        }
        assert!(system_app(r"D:\WinNT\system32\foo.exe", r"d:\winnt"));
    }

    #[test]
    fn shared_node_instances_follow_their_live_parent_without_duplicate_rules() {
        let code = r"C:\Apps\Code.exe";
        let codex = r"D:\Apps\Codex.exe";
        let node = r"C:\Node\node.exe";
        let families = Families::from([(code.into(), vec![node.into()])]);
        let rows = [
            (1, 0, code),
            (2, 0, codex),
            (3, 1, node),
            (4, 2, node),
            (5, 4, r"D:\child.exe"),
            (6, 0, node),
        ]
        .map(|(pid, parent, path)| Process {
            pid,
            parent,
            path: path.into(),
            created: pid.into(),
            protected: pid != 5,
        });
        let groups = monitor(rows.into(), &families, &[]);
        assert_eq!(
            groups[0].others.iter().map(|p| p.pid).collect::<Vec<_>>(),
            [3, 6]
        );
        assert_eq!(groups[1].others[0].pid, 4);
        assert_eq!(groups[1].unlisted_paths(), [r"D:\child.exe"]);
    }

    #[test]
    fn manual_group_includes_independent_instances_but_not_unlisted_descendants() {
        let parent = r"C:\Apps\Editor\Main.exe";
        let helper = r"D:\Shared\Worker.exe";
        let other = r"D:\Shared\Other.exe";
        let families = Families::from([(parent.into(), vec![helper.into()])]);
        let rows = [
            (1, 0, parent, true),
            (2, 1, helper, true),
            (3, 0, r"d:\shared\worker.EXE", true),
            (4, 2, other, false),
        ]
        .map(|(pid, parent, path, protected)| Process {
            pid,
            parent,
            path: path.into(),
            created: pid.into(),
            protected,
        });
        let groups = monitor(rows.to_vec(), &families, &[]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].main.pid, 1);
        assert_eq!(groups[0].unlisted(), 1);
        assert_eq!(
            groups[0]
                .others
                .iter()
                .map(|p| (p.pid, p.protected))
                .collect::<Vec<_>>(),
            [(2, true), (3, true), (4, false)]
        );
        let surviving = monitor(rows[1..].to_vec(), &families, &[]);
        assert_eq!(surviving[0].root, tunnellatch::wfp::lower(parent));
        assert_eq!(surviving[0].main.pid, 2);
        assert_eq!(surviving[0].unlisted(), 1);
    }

    #[test]
    fn monitor_keeps_one_root_per_image_and_routes_nested_children_once() {
        let app = r"C:\App.exe";
        let helper = r"C:\Helper.exe";
        let other = r"D:\App.exe";
        let rows = [
            (1, 10, app, 100, true), // same time as parent, lower PID
            (2, 1, helper, 120, false),
            (3, 2, helper, 130, false),
            (4, 2, other, 150, true),
            (5, 4, helper, 160, false),
            (6, 10, helper, 50, false), // reused parent PID
            (7, 0, app, 110, true),
            (10, 0, r"c:\APP.exe", 100, true),
        ]
        .map(|(pid, parent, path, created, protected)| Process {
            pid,
            parent,
            path: path.into(),
            created,
            protected,
        });
        let groups = monitor(rows.into(), &Families::new(), &[]);
        assert_eq!(groups.len(), 2);
        assert_eq!(groups[0].main.pid, 10);
        assert_eq!(groups[0].unlisted(), 2);
        assert_eq!(
            groups[0].others.iter().map(|p| p.pid).collect::<Vec<_>>(),
            [7, 1, 2, 3]
        );
        assert_eq!(groups[1].main.pid, 4);
        assert_eq!(groups[1].others.len(), 1);
        assert_eq!(groups[1].others[0].pid, 5);
    }

    fn end(p: &Process, listed: &str) -> Result<String> {
        let target = crate::tasks::Target {
            process: p.clone(),
            service: None,
        };
        let policy = tunnellatch::policy::Snapshot {
            paths: vec![listed.into()],
            ..Default::default()
        };
        crate::tasks::end(&target, &policy)
    }

    /// Windows can keep the file of a program in use for a moment after its end.
    fn patiently(change: impl Fn() -> std::io::Result<()>) -> std::io::Result<()> {
        for _ in 0..50 {
            if change().is_ok() {
                return Ok(());
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
        change()
    }

    #[test]
    fn helper_becomes_a_group_member_only_after_manual_add() -> Result<()> {
        use tunnellatch::policy::Config;
        let exe = std::env::current_exe()?;
        let parent = exe.to_str().unwrap().trim_start_matches(r"\\?\");
        let helper = exe.with_file_name(format!("TL 测试 helper-{}.exe", std::process::id()));
        let path = helper.to_str().unwrap().trim_start_matches(r"\\?\");
        let empty: Config = toml::from_str("version=1\nenabled=false\napps=[]")?;
        let config = empty.edit(&format!("add {parent}"))?;
        std::fs::copy(&exe, &helper)?;
        let result = (|| -> Result<()> {
            let mut child = std::process::Command::new(&helper)
                .args(["--ignored", "--exact", "process::tests::sleeper"])
                .spawn()?;
            let check = (|| -> Result<()> {
                let snapshot = config.snapshot(false, "");
                let rows = list(&snapshot.paths, &[])?.rows;
                let child_proc = rows
                    .iter()
                    .find(|p| p.pid == child.id() && p.path == path)
                    .unwrap();
                assert!(!child_proc.protected);
                let updated = config.edit(&format!("add-children {parent}|{path}"))?;
                let state = updated.snapshot(false, "");
                let groups = monitor(list(&state.paths, &[])?.rows, &state.families, &[]);
                ensure!(
                    groups.len() == 1
                        && groups[0]
                            .others
                            .iter()
                            .any(|p| p.protected && p.pid == child.id())
                );
                ensure!(!snapshot.contains(path));
                Ok(())
            })();
            let _ = child.kill();
            child.wait()?;
            check
        })();
        let removed = patiently(|| std::fs::remove_file(&helper));
        result?;
        removed.context("test program is still in use")
    }

    #[test]
    fn scope_and_terminate_only_the_selected_instance() -> Result<()> {
        let file = std::env::current_exe()?;
        let path = file.to_str().unwrap().to_owned();
        let mut child = std::process::Command::new(file)
            .args(["--ignored", "--exact", "process::tests::sleeper"])
            .spawn()?;
        let result = (|| {
            let rows = list(std::slice::from_ref(&path), &[])?.rows;
            let proc = rows.iter().find(|p| p.pid == child.id()).unwrap();
            assert!(
                running_with_windows(&HashSet::from([child.id()]))?
                    .iter()
                    .any(|a| a.pids.contains(&child.id()) && a.path == path)
            );
            assert!(
                rows.iter()
                    .any(|p| p.pid == std::process::id() && p.protected)
            );
            let end = |p: &Process| end(p, &path);
            assert!(
                end(&Process {
                    created: proc.created + 1,
                    ..proc.clone()
                })
                .is_err()
            );
            assert!(child.try_wait()?.is_none());
            assert!(
                !list(&[format!(r"C:\wrong\{}", name(&path))], &[])?
                    .rows
                    .iter()
                    .any(|p| p.pid == child.id())
            );
            end(proc)?;
            Ok(())
        })();
        if result.is_err() {
            let _ = child.kill();
        }
        child.wait()?;
        result
    }
    fn emulated() -> bool {
        use windows::Win32::System::{SystemInformation::*, Threading::IsWow64Process2};
        let (mut process, mut machine) = Default::default();
        unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, Some(&mut machine)) }.is_ok()
            && machine == IMAGE_FILE_MACHINE_ARM64
    }
    #[test]
    fn a_process_started_by_a_short_path_can_be_added_and_ended() -> Result<()> {
        use windows::Win32::Storage::FileSystem::GetShortPathNameW;
        let dir = std::env::temp_dir().join(format!("TL long folder {}", std::process::id()));
        std::fs::create_dir(&dir)?;
        let result = (|| -> Result<()> {
            let root = std::fs::canonicalize(&dir)?;
            let folder = root.join("Long Folder Name");
            std::fs::create_dir(&folder)?;
            let file = folder.join("Long Program Name.exe");
            std::fs::copy(std::env::current_exe()?, &file)?;
            let path = file
                .to_str()
                .unwrap()
                .trim_start_matches(r"\\?\")
                .to_owned();
            let mut buf = [0u16; 1024];
            let source = windows::core::HSTRING::from(path.as_str());
            let n = unsafe { GetShortPathNameW(&source, Some(&mut buf)) } as usize;
            let alias = String::from_utf16(&buf[..n])?;
            if !alias.to_uppercase().ends_with(r"\LONGFO~1\LONGPR~1.EXE") {
                // A disk can be set up without such names. CI has to have them.
                ensure!(std::env::var_os("CI").is_none(), "no short names: {alias}");
                return Ok(());
            }
            // Other programs are busy in the folders above, whose short names
            // are not the matter here.
            let above = root.to_str().unwrap().trim_start_matches(r"\\?\");
            let alias = format!(r"{above}\LONGFO~1\LONGPR~1.EXE");
            std::thread::sleep(std::time::Duration::from_millis(100));
            let start = || {
                std::process::Command::new(&alias)
                    .args(["--ignored", "--exact", "process::tests::sleeper"])
                    .spawn()
            };
            let mut child = start()?;
            let mut second = start()?;
            let result = (|| {
                let rows = list(std::slice::from_ref(&path), &[])?.rows;
                let shown = rows.iter().find(|p| p.pid == child.id());
                let shown = shown.context("not in the process monitor")?;
                let stale = rows.iter().find(|p| p.pid == second.id());
                let stale = stale.context("not in the process monitor")?;
                ensure!(shown.protected && shown.path == path, "{shown:?}");
                let apps = running_with_windows(&HashSet::from([child.id()]))?;
                ensure!(apps.iter().any(|a| a.path == path), "{apps:?}");
                end(shown, &path)?;
                // Another program gets the whole 8.3 path of the second one.
                let other = root.join(r"Long Folder Zeta\Long Program Zeta.exe");
                match patiently(|| std::fs::rename(&folder, root.join("Backup"))) {
                    // An x64 program that Windows for ARM runs keeps its folder.
                    Err(e) if e.raw_os_error() == Some(5) && emulated() => return Ok(()),
                    done => done?,
                }
                std::fs::create_dir(other.parent().unwrap())?;
                std::fs::copy(std::env::current_exe()?, &other)?;
                let owner = std::fs::canonicalize(&alias)?;
                ensure!(owner == other, "{owner:?}");
                let other = other.to_str().unwrap().trim_start_matches(r"\\?\");
                let found = list(&[path.clone(), other.to_owned()], &[])?;
                let taken = found.rows.iter().any(|p| p.pid == second.id());
                ensure!(!taken, "shown as another program");
                ensure!(
                    found
                        .unreadable
                        .contains(&"long program name.exe".to_owned())
                );
                let apps = running_with_windows(&HashSet::from([second.id()]))?;
                ensure!(apps.iter().all(|a| a.path != other), "{apps:?}");
                ensure!(end(stale, &path).is_err(), "ended without being certain");
                ensure!(second.try_wait()?.is_none());
                Ok(())
            })();
            for process in [&mut child, &mut second] {
                let _ = process.kill();
                process.wait()?;
            }
            result
        })();
        let _ = patiently(|| std::fs::remove_dir_all(&dir));
        result
    }
    #[test]
    #[ignore = "requires Explorer and cargo build --workspace"]
    fn shell_launch_probe() -> Result<()> {
        let dir = std::env::current_exe()?
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .to_owned();
        let file = dir.join(format!("tl-launch-{}.exe", std::process::id()));
        std::fs::copy(dir.join("tlprobe.exe"), &file)?;
        let target = file.to_str().unwrap();
        unsafe {
            CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()?;
        }
        let result = launch(target);
        unsafe {
            CoUninitialize();
        }
        if let Err(e) = result {
            std::fs::remove_file(&file)?;
            return Err(e);
        }
        for _ in 0..50 {
            std::thread::sleep(std::time::Duration::from_millis(100));
            if let Some(probe) = list(&[target.to_owned()], &[])?
                .rows
                .into_iter()
                .find(|p| p.protected)
            {
                end(&probe, target)?;
                std::thread::sleep(std::time::Duration::from_millis(200));
                std::fs::remove_file(&file)?;
                return Ok(());
            }
        }
        std::fs::remove_file(&file)?;
        anyhow::bail!("Explorer did not start the test probe")
    }
    #[test]
    #[ignore = "only spawned as a temporary child by the process test"]
    fn sleeper() {
        std::thread::sleep(std::time::Duration::from_secs(8));
    }
}
