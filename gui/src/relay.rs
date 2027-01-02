//! Leaves the tray icon to a new process that never loads the interface. Only
//! the end of a process gives back everything that the graphics device, its
//! driver and the fonts have taken.
//!
//! The new process says that it runs and waits. This one sends what the other has
//! to know, and goes once the taskbar shows the new icon. Until then it can take
//! everything back, if the user wants the window or the other process fails.
//! Both speak through pipes that nobody else can open.
use crate::{Page, Panel, desktop::Place, process::Handle};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    io::{PipeReader, PipeWriter, Read, Write},
    os::windows::{ffi::OsStrExt, io::AsRawHandle},
    sync::mpsc::{self, Receiver, RecvTimeoutError, Sender},
    time::{Duration, Instant},
};
use tunnellatch::policy::Snapshot;
use windows::{
    Win32::{
        Foundation::{HANDLE, HANDLE_FLAG_INHERIT, SetHandleInformation, WAIT_OBJECT_0},
        System::{Pipes::PeekNamedPipe, Threading::*},
    },
    core::{HSTRING, PWSTR},
};

pub const ARGUMENT: &str = "--relay";
/// For every answer. Meanwhile, there can be no icon.
const PATIENCE: Duration = Duration::from_secs(10);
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
    answer();
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).ok()?;
    State::read(&text)
}

/// The first time, this process runs. The second time, the user can reach it,
/// and the other one can go. It may be gone already, which changes nothing.
pub fn answer() {
    let mut out = std::io::stdout();
    let _ = out.write_all(b"1").and_then(|()| out.flush());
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

/// How far the new process has come.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Step {
    /// It starts, or makes its icon.
    Busy,
    /// It waits for the state.
    Ready,
    /// The taskbar shows its icon.
    Done,
    /// It has ended or does not answer.
    Failed,
}

/// The next answer. False if the other process ends or takes too long.
fn hear(output: &mut PipeReader, patience: Duration) -> bool {
    let start = Instant::now();
    let mut ready = 0;
    while ready == 0 {
        let pipe = HANDLE(output.as_raw_handle());
        if unsafe { PeekNamedPipe(pipe, None, 0, None, Some(&mut ready), None) }.is_err()
            || start.elapsed() > patience
        {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    output.read_exact(&mut [0]).is_ok()
}

/// Goes along with the new process until it has the icon.
fn follow(
    (mut input, mut output): (PipeWriter, PipeReader),
    texts: Receiver<String>,
    patience: Duration,
    steps: Sender<Step>,
    notify: impl Fn(),
) {
    let tell = |well, step| {
        let _ = steps.send(if well { step } else { Step::Failed });
        notify();
        well
    };
    if !tell(hear(&mut output, patience), Step::Ready) {
        return;
    }
    let text = loop {
        match texts.recv_timeout(Duration::from_millis(500)) {
            Ok(text) => break text,
            // Something was in the way, and may be over.
            Err(RecvTimeoutError::Timeout) => notify(),
            Err(RecvTimeoutError::Disconnected) => return,
        }
    };
    // One that hangs does not read either.
    std::thread::spawn(move || input.write_all(text.as_bytes()));
    tell(hear(&mut output, patience), Step::Done);
}

/// The new process. It ends with this value.
pub struct Successor {
    process: Handle,
    /// None once the state was given.
    texts: Option<Sender<String>>,
    steps: Receiver<Step>,
    step: Step,
}

impl Successor {
    /// `notify` runs after every step.
    pub fn start(notify: impl Fn() + Send + 'static) -> Result<Self> {
        let (theirs, input) = std::io::pipe()?;
        let (output, other) = std::io::pipe()?;
        let process = spawn(
            HANDLE(theirs.as_raw_handle()),
            HANDLE(other.as_raw_handle()),
        )
        .context("无法启动托盘进程")?;
        // Only the new process has these now, so its end is an answer as well.
        drop((theirs, other));
        let (texts, text) = mpsc::channel();
        let (step, steps) = mpsc::channel();
        std::thread::spawn(move || follow((input, output), text, PATIENCE, step, notify));
        Ok(Self {
            process,
            texts: Some(texts),
            steps,
            step: Step::Busy,
        })
    }

    pub fn step(&mut self) -> Step {
        self.step = self.steps.try_iter().last().unwrap_or(self.step);
        if unsafe { WaitForSingleObject(self.process.0, 0) } == WAIT_OBJECT_0 {
            self.step = Step::Failed;
        }
        self.step
    }

    /// It makes its own icon now. This process must not have one any more, and
    /// has to stay until that is done.
    pub fn give(&mut self, state: &State) -> Result<()> {
        let text = state.write()?;
        if let Some(texts) = self.texts.take() {
            self.step = Step::Busy;
            texts.send(text)?;
        }
        Ok(())
    }
}

impl Drop for Successor {
    fn drop(&mut self) {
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
    fn a_process_that_ends_early_has_failed() {
        // The test program does not know the argument and ends with an error.
        let (tx, rx) = mpsc::channel();
        let mut other = Successor::start(move || tx.send(()).unwrap()).unwrap();
        rx.recv_timeout(Duration::from_secs(20)).unwrap();
        assert_eq!(other.step(), Step::Failed);
    }

    /// `play` is the other process, with its input and output.
    fn steps(patience: u64, play: impl FnOnce(PipeReader, PipeWriter) + Send) -> Vec<Step> {
        let (theirs, input) = std::io::pipe().unwrap();
        let (output, other) = std::io::pipe().unwrap();
        let (texts, text) = mpsc::channel();
        let (step, steps) = mpsc::channel();
        let patience = Duration::from_millis(patience);
        // More than any pipe holds.
        texts.send("x".repeat(1 << 20)).unwrap();
        std::thread::scope(|s| {
            s.spawn(|| play(theirs, other));
            follow((input, output), text, patience, step, || {});
        });
        steps.iter().collect()
    }

    #[test]
    fn only_a_process_that_has_the_icon_is_done() {
        use Step::{Done, Failed, Ready};
        let well = steps(20_000, |mut input, mut output| {
            output.write_all(b"1").unwrap();
            let mut text = String::new();
            input.read_to_string(&mut text).unwrap();
            assert_eq!(text.len(), 1 << 20);
            output.write_all(b"1").unwrap();
        });
        assert_eq!(well, [Ready, Done]);
        // It ends at once, before it reads, or before it has an icon.
        assert_eq!(steps(20_000, |_, _| {}), [Failed]);
        let ended = steps(20_000, |_, mut output| output.write_all(b"1").unwrap());
        assert_eq!(ended, [Ready, Failed]);
        let ended = steps(20_000, |mut input, mut output| {
            output.write_all(b"1").unwrap();
            input.read_to_end(&mut Vec::new()).unwrap();
        });
        assert_eq!(ended, [Ready, Failed]);
        // It says nothing, or nothing more and does not even read.
        let wait = || std::thread::sleep(Duration::from_millis(600));
        assert_eq!(steps(200, |_input, _output| wait()), [Failed]);
        let hangs = steps(200, |_input, mut output| {
            output.write_all(b"1").unwrap();
            wait();
        });
        assert_eq!(hangs, [Ready, Failed]);
    }
}
