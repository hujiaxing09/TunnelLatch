//! Leaves the tray icon to a new process that never loads the interface. Only
//! the end of a process gives back everything that the graphics device, its
//! driver and the fonts have taken.
//!
//! The new process says that it runs and waits. This one decides until the last
//! moment whether it goes or the user wants the window back, and then sends what
//! the other has to know. Both speak through pipes that nobody else can open.
use crate::{Page, Panel, desktop::Place, process::Handle};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    io::{PipeWriter, Read, Write},
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    sync::{Arc, OnceLock},
};
use tunnellatch::policy::Snapshot;
use windows::{
    Win32::{
        Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation},
        System::Threading::*,
    },
    core::{HSTRING, PWSTR},
};

pub const ARGUMENT: &str = "--relay";
/// Without it, the other process ended in the middle.
const END: &str = "\n# complete\n";

/// What the user would miss in the next window, and what was reported already.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    pub page: Page,
    pub installed: bool,
    pub error: String,
    pub logs: Vec<(String, String, bool)>,
    pub place: Option<Place>,
    pub policy: Option<Snapshot>,
}

impl State {
    pub fn new(panel: &Panel, place: Option<Place>) -> Self {
        Self {
            page: panel.page,
            installed: panel.report.installed,
            error: panel.report.error.clone(),
            logs: panel.logs.iter().cloned().collect(),
            place,
            policy: panel.report.policy.clone(),
        }
    }

    fn write(&self) -> Result<String> {
        Ok(toml::to_string(self)? + END)
    }

    fn read(text: &str) -> Option<Self> {
        toml::from_str(text.strip_suffix(END)?).ok()
    }
}

/// Says that this process runs, and waits for what it has to take over. None if
/// it is not needed after all.
pub fn receive() -> Option<State> {
    let mut out = std::io::stdout();
    out.write_all(b"1").and_then(|()| out.flush()).ok()?;
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).ok()?;
    State::read(&text)
}

/// Starts this program again with these two as its input and output. It gets no
/// other handle of this process. The standard library would pass on all that can
/// be inherited, and every process of the row would hold those of the last ones.
fn spawn(input: HANDLE, output: HANDLE) -> Result<Handle> {
    let exe = std::env::current_exe()?;
    let quote = std::iter::once(u16::from(b'"'));
    let mut command: Vec<u16> = quote
        .chain(exe.as_os_str().encode_wide())
        .chain(format!("\" {ARGUMENT}\0").encode_utf16())
        .collect();
    let handles = [input, output];
    let mut info = PROCESS_INFORMATION::default();
    unsafe {
        for handle in handles {
            SetHandleInformation(handle, HANDLE_FLAG_INHERIT.0, HANDLE_FLAG_INHERIT)?;
        }
        let mut size = 0;
        // Fails, and says how much room it needs.
        let _ = InitializeProcThreadAttributeList(None, 1, None, &mut size);
        let mut room = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(room.as_mut_ptr().cast());
        InitializeProcThreadAttributeList(Some(list), 1, None, &mut size)?;
        let startup = STARTUPINFOEXW {
            StartupInfo: STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>() as u32,
                dwFlags: STARTF_USESTDHANDLES,
                hStdInput: input,
                hStdOutput: output,
                ..Default::default()
            },
            lpAttributeList: list,
        };
        let done = UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            Some(handles.as_ptr().cast()),
            size_of_val(&handles),
            None,
            None,
        )
        .and_then(|()| {
            CreateProcessW(
                &HSTRING::from(exe.as_path()),
                Some(PWSTR(command.as_mut_ptr())),
                None,
                None,
                true,
                EXTENDED_STARTUPINFO_PRESENT,
                None,
                None,
                &startup.StartupInfo,
                &mut info,
            )
        });
        DeleteProcThreadAttributeList(list);
        done?;
    }
    drop(Handle(info.hThread));
    Ok(Handle(info.hProcess))
}

/// The new process. It ends with this value, unless the state was given.
pub struct Successor {
    process: Handle,
    /// None once the state was given.
    input: Option<PipeWriter>,
    answer: Arc<OnceLock<bool>>,
}

impl Successor {
    /// `notify` runs once there is an answer.
    pub fn start(notify: impl Fn() + Send + 'static) -> Result<Self> {
        let (theirs, input) = std::io::pipe()?;
        let (mut output, other) = std::io::pipe()?;
        let process = spawn(
            HANDLE(theirs.as_raw_handle()),
            HANDLE(other.as_raw_handle()),
        )
        .context("无法启动托盘进程")?;
        // Only the new process has these now, so its end is an answer as well.
        drop((theirs, other));
        let answer = Arc::new(OnceLock::new());
        let heard = answer.clone();
        std::thread::spawn(move || {
            let _ = heard.set(output.read_exact(&mut [0]).is_ok());
            notify();
        });
        Ok(Self {
            process,
            input: Some(input),
            answer,
        })
    }

    /// None as long as it has not answered. False if it never will.
    pub fn ready(&self) -> Option<bool> {
        self.answer.get().copied()
    }

    pub fn wait(&self) -> bool {
        *self.answer.wait()
    }

    /// It owns the tray icon from now on. This process must end without removing
    /// the icon.
    pub fn give(mut self, state: &State) -> Result<()> {
        let text = state.write()?;
        if let Some(input) = &mut self.input {
            input.write_all(text.as_bytes())?;
        }
        self.input = None;
        Ok(())
    }
}

impl Drop for Successor {
    fn drop(&mut self) {
        if self.input.is_none() {
            return;
        }
        unsafe {
            let _ = TerminateProcess(self.process.0, 1);
            WaitForSingleObject(self.process.0, 2000);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_next_process_knows_what_the_last_one_did() {
        let state = State {
            page: Page::Events,
            installed: true,
            error: "a\n# complete\n\"b\"".into(),
            logs: vec![
                (
                    "12:00:01".into(),
                    "已请求启动 \"工具\"\n第二行".into(),
                    true,
                ),
                ("12:00:00".into(), r"C:\工作目录\a.exe".into(), false),
            ],
            place: Some(Place {
                rect: [-1200, 40, 300, 760],
                maximized: true,
            }),
            policy: Some(Snapshot {
                paths: vec![r"D:\a.exe".into(), r"D:\b.exe".into()],
                scopes: vec![r"D:\".into(), String::new()],
                families: [(r"D:\a.exe".into(), vec![r"D:\b.exe".into()])].into(),
                waiting: vec![1],
                reason: "网卡未就绪".into(),
                ..Default::default()
            }),
        };
        let text = state.write().unwrap();
        assert_eq!(State::read(&text).unwrap(), state);
        // Also if the window closes before the first answer of the service.
        let empty = State::default();
        assert_eq!(State::read(&empty.write().unwrap()).unwrap(), empty);
        // The process that closes can be ended at any moment.
        assert!(State::read("").is_none());
        for (end, _) in text.char_indices() {
            assert!(State::read(&text[..end]).is_none(), "{end}");
        }
    }

    #[test]
    fn a_process_that_ends_early_is_not_waited_for() {
        // The test program does not know the argument and ends with an error.
        let (tx, rx) = std::sync::mpsc::channel();
        let other = Successor::start(move || tx.send(()).unwrap()).unwrap();
        let time = std::time::Duration::from_secs(20);
        rx.recv_timeout(time).unwrap();
        assert_eq!(other.ready(), Some(false));
    }
}
