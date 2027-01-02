//! The tray icon without the interface. It needs nothing but the messages of its
//! own thread: no graphics device, no fonts, no frames and no list of processes.
use crate::{
    Window,
    desktop::{self, Ask},
};
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};
use windows::Win32::UI::WindowsAndMessaging::*;

/// Returns when somebody asks for the window, or if there is no place for an
/// icon, which would leave the user without any way to open it. `reachable` runs
/// as soon as there is an icon, or a window instead.
pub fn wait(shared: &Rc<RefCell<Window>>, reachable: impl FnOnce()) {
    let wanted = Rc::new(Cell::new(false));
    if let Some(inbox) = &shared.borrow().inbox {
        let (window, wanted) = (Rc::downgrade(shared), wanted.clone());
        inbox.handle(move |ask| {
            if ask == Ask::Show {
                wanted.set(true);
            } else if let Some(window) = window.upgrade()
                && let Ok(mut window) = window.try_borrow_mut()
            {
                if ask == Ask::Quit {
                    window.quit();
                }
                window.pump();
            }
        });
    }
    shared.borrow_mut().pump();
    let mut reachable = Some(reachable);
    // At sign-in, the taskbar can come later than this program, or be too busy
    // to take the icon.
    let timer = unsafe { SetTimer(None, 0, 1000, None) };
    let mut tries = 60;
    let mut look = true;
    while !wanted.get() {
        if look {
            let mut window = shared.borrow_mut();
            if window.tray.as_ref().is_some_and(desktop::shown) {
                let _ = unsafe { KillTimer(None, timer) };
                window.pump();
                if let Some(reachable) = reachable.take() {
                    reachable();
                }
            } else if tries > 0 {
                tries -= 1;
                window.tray = None;
                window.show_tray();
            } else {
                // Closing the window ends the program then.
                window.tray = None;
                break;
            }
        }
        let mut message = MSG::default();
        if unsafe { GetMessageW(&mut message, None, 0, 0) }.0 <= 0 {
            break;
        }
        look = message.message == WM_TIMER && message.hwnd.is_invalid();
        if !look {
            unsafe {
                let _ = TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }
    let _ = unsafe { KillTimer(None, timer) };
    if let Some(reachable) = reachable {
        reachable();
    }
}
