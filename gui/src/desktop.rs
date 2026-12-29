use anyhow::{Result, ensure};
use eframe::egui::{self, IconData, ViewportCommand};
use std::{path::Path, sync::mpsc::Sender};
use tray_icon::{
    MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem},
};
use windows::{
    Win32::{
        Foundation::*,
        System::{
            Com::*, SystemInformation::GetLocalTime, TaskScheduler::*, Threading::*,
            Variant::VARIANT,
        },
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::{GUID, HSTRING, PCWSTR, w},
};
use winreg::{RegKey, enums::HKEY_CURRENT_USER};

const GUID_TRAY: u128 = 0x94cb19d6_9534_47da_845d_08f62ab77c90;
const PREFS: &str = r"Software\TunnelLatch";

pub fn clock() -> String {
    let t = unsafe { GetLocalTime() };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

/// The log file spans days, unlike the list in the window.
pub fn timestamp() -> String {
    let t = unsafe { GetLocalTime() };
    format!("{:04}-{:02}-{:02} {}", t.wYear, t.wMonth, t.wDay, clock())
}

pub fn preference(key: &str, default: bool) -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(PREFS)
        .and_then(|k| k.get_value::<u32, _>(key))
        .map(|v| v != 0)
        .unwrap_or(default)
}
pub fn save(key: &str, value: bool) -> Result<()> {
    RegKey::predef(HKEY_CURRENT_USER)
        .create_subkey(PREFS)?
        .0
        .set_value(key, &u32::from(value))?;
    Ok(())
}

pub fn startup(change: Option<bool>) -> Result<bool> {
    unsafe {
        let scheduler: ITaskService = CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER)?;
        let v = VARIANT::default();
        scheduler.Connect(&v, &v, &v, &v)?;
        let task = scheduler
            .GetFolder(&"\\".into())?
            .GetTask(&"TunnelLatch UI".into())?;
        if let Some(enabled) = change {
            task.SetEnabled(enabled.into())?;
        }
        Ok(task.Enabled()?.as_bool())
    }
}

pub fn elevate(exe: &Path) -> Result<()> {
    let result = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            &HSTRING::from(exe),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    ensure!(result.0 as isize > 32, "未获得管理员权限，无法管理网络规则");
    Ok(())
}

pub fn reveal() -> bool {
    let Ok(me) = std::env::current_exe() else {
        return false;
    };
    let mut previous = None;
    unsafe {
        while let Ok(window) = FindWindowExW(
            None,
            previous,
            PCWSTR::null(),
            w!("TunnelLatch · 应用网络保护"),
        ) {
            // Any program can use this title. It must not keep us from opening.
            if owner(window).is_some_and(|path| same_file(&path, &me)) {
                let _ = ShowWindowAsync(window, SW_RESTORE);
                let _ = SetForegroundWindow(window);
                return true;
            }
            previous = Some(window);
        }
    }
    false
}

fn owner(window: HWND) -> Option<String> {
    use tunnellatch::process::{Handle, identity};
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(window, Some(&mut pid));
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        identity(Handle(process).0).ok().map(|(path, _)| path)
    }
}

fn same_file(path: &str, exe: &Path) -> bool {
    exe.to_str()
        .is_some_and(|exe| path.to_lowercase() == exe.trim_start_matches(r"\\?\").to_lowercase())
}

#[test]
fn a_window_title_alone_does_not_identify_the_running_interface() {
    let me = std::env::current_exe().unwrap();
    assert!(same_file(&me.to_str().unwrap().to_uppercase(), &me));
    assert!(!same_file(r"C:\Other\TunnelLatch.exe", &me));
}

pub fn logo() -> IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/logo-64.png"))
        .expect("embedded application icon")
}

pub enum TrayAction {
    Show,
    Quit,
}
pub fn tray(ctx: &egui::Context, tx: Sender<TrayAction>) -> Result<TrayIcon> {
    let menu = Menu::new();
    let open = MenuItem::new("显示主窗口", true, None);
    let quit = MenuItem::new("退出界面（保留保护）", true, None);
    menu.append_items(&[&open, &quit])?;
    let logo = logo();
    let tray = TrayIconBuilder::new()
        .with_guid(GUID_TRAY)
        .with_icon(tray_icon::Icon::from_rgba(
            logo.rgba,
            logo.width,
            logo.height,
        )?)
        .with_tooltip("TunnelLatch")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()?;
    let ctx = ctx.clone();
    let send = move |action| {
        let _ = tx.send(action);
        reveal();
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.request_repaint();
    };
    let click = send.clone();
    TrayIconEvent::set_event_handler(Some(move |e| {
        if matches!(
            e,
            TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            }
        ) {
            click(TrayAction::Show);
        }
    }));
    let exit = quit.id().clone();
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        send(if e.id == exit {
            TrayAction::Quit
        } else {
            TrayAction::Show
        });
    }));
    Ok(tray)
}

pub fn notify(tray: &TrayIcon, reason: &str) {
    let mut d = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as _,
        hWnd: HWND(tray.window_handle()),
        guidItem: GUID::from_u128(GUID_TRAY),
        uFlags: NIF_GUID | NIF_INFO,
        dwInfoFlags: NIIF_WARNING | NIIF_NOSOUND,
        ..Default::default()
    };
    for (dst, src) in d
        .szInfoTitle
        .iter_mut()
        .zip("TunnelLatch · 网络保护状态变化".encode_utf16())
    {
        *dst = src;
    }
    for (dst, src) in d.szInfo.iter_mut().take(255).zip(reason.encode_utf16()) {
        *dst = src;
    }
    unsafe {
        let _ = Shell_NotifyIconW(NIM_MODIFY, &d);
    }
}
