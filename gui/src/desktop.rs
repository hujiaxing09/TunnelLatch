use crate::control::Tone;
use anyhow::{Result, ensure};
use eframe::egui::{self, IconData, ViewportCommand};
use std::{cell::RefCell, path::Path, sync::mpsc::Sender};
use tray_icon::{
    Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
    menu::{Menu, MenuEvent, MenuItem},
};
use windows::{
    Win32::{
        Foundation::*,
        System::{
            Com::*, LibraryLoader::GetModuleHandleW, SystemInformation::GetLocalTime,
            TaskScheduler::*, Threading::*, Time::*, Variant::VARIANT,
        },
        UI::{Shell::*, WindowsAndMessaging::*},
    },
    core::{GUID, HSTRING, PCWSTR, w},
};
use winreg::{RegKey, enums::HKEY_CURRENT_USER};

const GUID_TRAY: u128 = 0x94cb19d6_9534_47da_845d_08f62ab77c90;
const PREFS: &str = r"Software\TunnelLatch";

pub fn handle(of: &impl wgpu::rwh::HasWindowHandle) -> Option<isize> {
    match of.window_handle().ok()?.as_raw() {
        wgpu::rwh::RawWindowHandle::Win32(handle) => Some(handle.hwnd.get()),
        _ => None,
    }
}

/// Losing keyboard focus doesn't hide a window on a second monitor. Sample
/// the status area and the lower edge before keeping an inactive window busy.
pub fn exposed(frame: &eframe::Frame, ctx: &egui::Context) -> bool {
    let Some(window) = handle(frame) else {
        return false;
    };
    let hwnd = HWND(window as _);
    let mut r = RECT::default();
    unsafe {
        if !IsWindowVisible(hwnd).as_bool()
            || IsIconic(hwnd).as_bool()
            || GetWindowRect(hwnd, &mut r).is_err()
        {
            return false;
        }
        let scale = ctx.pixels_per_point();
        let lock_x = r.right - (170. * scale) as i32;
        let lock_y = r.top + (205. * scale) as i32;
        for x in [lock_x, (r.left + r.right) / 2, r.left + 32, r.right - 32] {
            for y in [lock_y, r.bottom - 32] {
                if WindowFromPoint(POINT { x, y }) == hwnd {
                    return true;
                }
            }
        }
    }
    // Another window can uncover us without changing keyboard focus.
    ctx.request_repaint_after(std::time::Duration::from_millis(300));
    false
}

pub fn clock() -> String {
    let t = unsafe { GetLocalTime() };
    format!("{:02}:{:02}:{:02}", t.wHour, t.wMinute, t.wSecond)
}

/// A process creation time as the clock of this computer showed it.
pub fn local_time(created: u64) -> Option<String> {
    let time = FILETIME {
        dwLowDateTime: created as u32,
        dwHighDateTime: (created >> 32) as u32,
    };
    let (mut utc, mut t) = Default::default();
    unsafe {
        FileTimeToSystemTime(&time, &mut utc).ok()?;
        SystemTimeToTzSpecificLocalTime(None, &utc, &mut t).ok()?;
    }
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    ))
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

/// The real location of a program file in lowercase. The folder chosen in the
/// setup is a link and a drive letter can stand for a folder, so the same file
/// can be started under several names.
pub fn real_name(file: &Path) -> Option<String> {
    let file = std::fs::canonicalize(file).ok()?;
    let name = file.to_str()?;
    let name = name.strip_prefix(r"\\?\").unwrap_or(name);
    Some(tunnellatch::wfp::lower(name))
}

/// Asks another interface that runs from this file to show its window.
pub fn reveal() -> bool {
    let me = std::env::current_exe().ok();
    let Some(me) = me.and_then(|file| real_name(&file)) else {
        return false;
    };
    let mut previous = None;
    unsafe {
        while let Ok(window) = FindWindowExW(Some(HWND_MESSAGE), previous, INBOX, PCWSTR::null()) {
            // Any program can use this name. It must not keep us from opening.
            if let Some((pid, path)) = owner(window)
                && pid != std::process::id()
                && tunnellatch::wfp::lower(&path) == me
            {
                // Only the program that the user has just started may do this.
                let _ = AllowSetForegroundWindow(pid);
                return PostMessageW(Some(window), Ask::Show as u32, WPARAM(0), LPARAM(0)).is_ok();
            }
            previous = Some(window);
        }
    }
    false
}

fn owner(window: HWND) -> Option<(u32, String)> {
    use tunnellatch::process::{Handle, identity};
    let mut pid = 0;
    unsafe {
        GetWindowThreadProcessId(window, Some(&mut pid));
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let (path, _) = identity(Handle(process).0).ok()?;
        Some((pid, path))
    }
}

pub enum Start {
    /// Keep the handle while the interface runs. None if the name was not to be
    /// had.
    First(Option<tunnellatch::process::Handle>),
    /// Another interface runs from this file and shows its window now.
    Running,
}

/// A new interface has no window at first, so two quick starts could not find
/// each other. An unrelated program can use the same name, which must not keep
/// us from opening after a while.
pub fn claim(patience: std::time::Duration) -> Start {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hash = DefaultHasher::new();
    let me = std::env::current_exe().ok();
    me.and_then(|file| real_name(&file)).hash(&mut hash);
    let name = HSTRING::from(format!(r"Local\TunnelLatch.{:016x}", hash.finish()));
    let start = std::time::Instant::now();
    loop {
        let mutex = unsafe { CreateMutexW(None, false, &name) };
        let known = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        if let Ok(mutex) = mutex.map(tunnellatch::process::Handle)
            && !known
        {
            return Start::First(Some(mutex));
        }
        if reveal() {
            return Start::Running;
        }
        if start.elapsed() >= patience {
            return Start::First(None);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Brings the main window back from the tray, the taskbar or behind others.
/// Windows never repaints a hidden window, so a viewport command alone would
/// wait for a frame that never comes. The commands still have to follow with
/// that frame. Otherwise winit takes the window for hidden and ignores the next
/// request to hide it.
pub fn show(window: isize, ctx: &egui::Context) {
    let window = HWND(window as _);
    unsafe {
        let minimized = IsIconic(window).as_bool();
        // A hidden window keeps its size and place, also when maximized.
        let _ = ShowWindow(window, if minimized { SW_RESTORE } else { SW_SHOW });
        let _ = SetForegroundWindow(window);
        // Windows can refuse the focus. The window must not stay behind others
        // then, so it goes above them and no longer than for this moment.
        if GetForegroundWindow() != window {
            for place in [HWND_TOPMOST, HWND_NOTOPMOST] {
                let keep = SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE;
                let _ = SetWindowPos(window, Some(place), 0, 0, 0, 0, keep);
            }
        }
    }
    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
    ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
    ctx.request_repaint();
}

#[test]
fn a_program_is_the_same_under_every_name_of_its_folder() {
    let dir = std::env::temp_dir().join(format!("tl-name-{}", std::process::id()));
    let (folder, link) = (dir.join("Real"), dir.join("Link"));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(folder.join("Tool.exe"), "").unwrap();
    std::fs::write(folder.join("Other.exe"), "").unwrap();
    let done = std::process::Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J"])
        .args([&link, &folder])
        .output()
        .unwrap();
    let name = |file: &Path| real_name(file).unwrap();
    let own = name(&folder.join("Tool.exe"));
    assert_eq!(name(&folder.join("TOOL.exe")), own);
    assert_ne!(name(&folder.join("Other.exe")), own);
    if link.exists() {
        assert_eq!(name(&link.join("Tool.exe")), own);
    } else {
        assert!(std::env::var_os("CI").is_none(), "{done:?}");
    }
    assert!(real_name(&folder.join("Missing.exe")).is_none());
    let _ = std::fs::remove_dir(&link);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_one_interface_claims_the_name_until_it_ends() {
    use std::time::Duration;
    let first = claim(Duration::ZERO);
    assert!(matches!(first, Start::First(Some(_))));
    // Nobody answers for the name, so it opens after all.
    let start = std::time::Instant::now();
    let second = claim(Duration::from_millis(300));
    assert!(matches!(second, Start::First(None)));
    assert!(start.elapsed() >= Duration::from_millis(300));
    drop(first);
    assert!(matches!(claim(Duration::ZERO), Start::First(Some(_))));
}

pub fn logo() -> IconData {
    eframe::icon_data::from_png_bytes(include_bytes!("../assets/logo-64.png"))
        .expect("embedded application icon")
}

/// The logo in the color of a status. Problems also replace the keyhole with
/// an exclamation mark, because red and green alone can look the same.
pub fn status_logo(tone: Tone) -> IconData {
    let mut logo = logo();
    let (top, bottom, mark) = match tone {
        Tone::Idle => return logo,
        Tone::Ok => ([24., 196., 132.], [3., 112., 82.], false),
        Tone::Warn => ([246., 164., 42.], [190., 92., 6.], true),
        Tone::Alert => ([255., 72., 92.], [176., 12., 44.], true),
    };
    let width = logo.width as usize;
    for (i, pixel) in logo.rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let (x, y) = ((i % width) as f32, (i / width) as f32);
        // The arch is white, the keyhole is mint and the background is blue.
        let arch = ((f32::from(pixel[0]) - 100.) / 155.).clamp(0., 1.);
        let both = ((f32::from(pixel[1]) - 110.) / 145.).clamp(0., 1.);
        let sign = if mark {
            let bar = (x - 31.5).hypot(y - y.clamp(30., 42.));
            let dot = (x - 31.5).hypot(y - 53.5);
            (5.5 - bar).max(5.5 - dot).clamp(0., 1.)
        } else {
            (both - arch).max(0.)
        };
        let light = (arch + sign).min(1.);
        let shade = (x + y) / (2. * width as f32);
        for (k, value) in pixel[..3].iter_mut().enumerate() {
            let back = top[k] + (bottom[k] - top[k]) * shade;
            *value = (back + (255. - back) * light) as u8;
        }
    }
    logo
}

pub fn status_icon(tone: Tone) -> Result<Icon> {
    let logo = status_logo(tone);
    Ok(Icon::from_rgba(logo.rgba, logo.width, logo.height)?)
}

#[test]
fn every_status_has_its_own_tray_icon() {
    let icons = Tone::ALL.map(|tone| {
        assert!(status_icon(tone).is_ok());
        status_logo(tone).rgba
    });
    for (i, icon) in icons.iter().enumerate() {
        assert!(icons[..i].iter().all(|other| other != icon));
        // The outline must not change, or the tray icon would appear to jump.
        let alpha = |rgba: &[u8]| rgba.iter().skip(3).step_by(4).copied().collect::<Vec<_>>();
        assert_eq!(alpha(icon), alpha(&icons[0]));
    }
    let edge = |tone: Tone| <[u8; 3]>::try_from(&icons[tone as usize][4 * 325..][..3]).unwrap();
    let [r, g, b] = edge(Tone::Alert);
    assert!(r > 180 && g < 90 && b < 110);
    let [r, g, b] = edge(Tone::Ok);
    assert!(g > 150 && r < 90 && b < g);
}

/// What the interface can be asked for, by itself or by another copy of it.
#[derive(Clone, Copy, Debug, PartialEq)]
#[repr(u32)]
pub enum Ask {
    Wake = WM_APP + 1,
    Quit = WM_APP + 2,
    Show = WM_APP + 3,
}
impl Ask {
    fn from(message: u32) -> Option<Self> {
        let all = [Self::Wake, Self::Quit, Self::Show];
        all.into_iter().find(|ask| *ask as u32 == message)
    }
}

const INBOX: PCWSTR = w!("TunnelLatch.Inbox");
type Handler = Box<dyn Fn(Ask)>;
thread_local! {
    static HANDLER: RefCell<Option<Handler>> = const { RefCell::new(None) };
}

/// Message-only window on the interface thread. Windows never repaints a
/// hidden window, so nothing that has to work in the tray may depend on a
/// frame. Posted messages still arrive, even while a menu is open.
pub struct Inbox(HWND);

impl Inbox {
    pub fn new() -> Result<Self> {
        unsafe extern "system" fn receive(
            window: HWND,
            message: u32,
            w: WPARAM,
            l: LPARAM,
        ) -> LRESULT {
            let Some(ask) = Ask::from(message) else {
                return unsafe { DefWindowProcW(window, message, w, l) };
            };
            HANDLER.with(|handler| {
                if let Ok(handler) = handler.try_borrow()
                    && let Some(handler) = handler.as_ref()
                {
                    handler(ask);
                }
            });
            LRESULT(0)
        }
        unsafe {
            let instance = GetModuleHandleW(None)?.into();
            // Registering the same class again fails without any harm.
            RegisterClassW(&WNDCLASSW {
                lpfnWndProc: Some(receive),
                hInstance: instance,
                lpszClassName: INBOX,
                ..Default::default()
            });
            Ok(Self(CreateWindowExW(
                WINDOW_EX_STYLE::default(),
                INBOX,
                PCWSTR::null(),
                WINDOW_STYLE::default(),
                0,
                0,
                0,
                0,
                Some(HWND_MESSAGE),
                None,
                Some(instance),
                None,
            )?))
        }
    }

    pub fn handle(&self, handler: impl Fn(Ask) + 'static) {
        HANDLER.with(|slot| *slot.borrow_mut() = Some(Box::new(handler)));
    }

    /// Reaches the handler from any thread.
    pub fn sender(&self) -> impl Fn(Ask) + Clone + Send + Sync + 'static {
        let window = self.0.0 as isize;
        move |ask| unsafe {
            let _ = PostMessageW(Some(HWND(window as _)), ask as u32, WPARAM(0), LPARAM(0));
        }
    }
}

impl Drop for Inbox {
    fn drop(&mut self) {
        let _ = HANDLER.try_with(|slot| slot.try_borrow_mut().map(|mut slot| slot.take()));
        unsafe {
            let _ = DestroyWindow(self.0);
        }
    }
}

/// Ask every running interface of this desktop to quit. The setup program uses
/// this before it replaces the files.
pub fn quit_others() {
    let mut previous = None;
    unsafe {
        while let Ok(window) = FindWindowExW(Some(HWND_MESSAGE), previous, INBOX, PCWSTR::null()) {
            let _ = PostMessageW(Some(window), Ask::Quit as u32, WPARAM(0), LPARAM(0));
            previous = Some(window);
        }
    }
}

/// Remove the icon by its fixed identity. This also clears one that was left
/// behind by a copy that was ended from outside.
fn forget_icon() {
    let d = NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as _,
        guidItem: GUID::from_u128(GUID_TRAY),
        uFlags: NIF_GUID,
        ..Default::default()
    };
    unsafe {
        let _ = Shell_NotifyIconW(NIM_DELETE, &d);
    }
}

pub fn remove_tray(tray: TrayIcon) {
    drop(tray);
    forget_icon();
}

/// `quit` outlasts a file dialog, during which nobody listens to the inbox.
pub fn tray(
    quit: Sender<()>,
    send: impl Fn(Ask) + Clone + Send + Sync + 'static,
) -> Result<TrayIcon> {
    forget_icon();
    let menu = Menu::new();
    let open = MenuItem::new("显示主窗口", true, None);
    let exit = MenuItem::new("退出界面（保留保护）", true, None);
    menu.append_items(&[&open, &exit])?;
    let tray = TrayIconBuilder::new()
        .with_guid(GUID_TRAY)
        .with_icon(status_icon(Tone::Idle)?)
        .with_tooltip("TunnelLatch")
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .build()?;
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
            click(Ask::Show);
        }
    }));
    let exit = exit.id().clone();
    MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
        if e.id == exit {
            let _ = quit.send(());
            send(Ask::Wake);
        } else {
            send(Ask::Show);
        }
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
