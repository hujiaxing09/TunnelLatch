use anyhow::{Context, Result, bail, ensure};
use std::{
    fs::{File, OpenOptions},
    mem::size_of,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    time::{Duration, Instant},
};
use windows::{
    Win32::{
        Foundation::*,
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::{
            IO::*,
            Pipes::*,
            Threading::{CreateEventW, INFINITE},
        },
    },
    core::HSTRING,
};
use windows_service::{
    service::{ServiceAccess, ServiceState, ServiceStatus},
    service_manager::{ServiceManager, ServiceManagerAccess},
};

pub const SERVICE: &str = "TunnelLatch";
// Only administrators can create pipes below this prefix. Elsewhere a standard
// process could take the name first and keep the service from starting.
const NAME: &str = r"\\.\pipe\ProtectedPrefix\Administrators\TunnelLatch.config.v1";
const QUERY: &str = r"\\.\pipe\ProtectedPrefix\Administrators\TunnelLatch.status.v1";
const TIMEOUT: Duration = Duration::from_secs(5);
const MAX: usize = 65536;
pub const MAX_COMMAND: usize = 8192;
pub const MAX_BATCH: usize = 48 * 1024;
const DACL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";

pub fn service_status() -> Result<Option<ServiceStatus>> {
    let scm = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?;
    match scm.open_service(SERVICE, ServiceAccess::QUERY_STATUS) {
        Ok(s) => Ok(Some(s.query_status()?)),
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn endpoint(cmd: &str) -> &'static str {
    match cmd {
        "status" | "snapshot" => QUERY,
        _ => NAME,
    }
}

pub struct Server {
    file: File,
    read_only: bool,
}
impl Server {
    fn create(name: &str, acl: &str) -> Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(acl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?;
            let sa = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as _,
                lpSecurityDescriptor: sd.0,
                ..Default::default()
            };
            let h = CreateNamedPipeW(
                &HSTRING::from(name),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                MAX as _,
                MAX as _,
                3000,
                Some(&sa),
            );
            let err = h.is_invalid().then(std::io::Error::last_os_error);
            LocalFree(Some(HLOCAL(sd.0)));
            if let Some(err) = err {
                return Err(err.into());
            }
            Ok(Self {
                file: File::from_raw_handle(h.0),
                read_only: name == QUERY,
            })
        }
    }
    pub fn bind() -> Result<[Self; 2]> {
        Ok([Self::create(NAME, DACL)?, Self::create(QUERY, DACL)?])
    }

    pub fn serve(self, mut answer: impl FnMut(String, Instant) -> Result<String>) -> Result<()> {
        let h = HANDLE(self.file.as_raw_handle());
        loop {
            if let Err(e) = transfer(h, None, |op| unsafe { ConnectNamedPipe(h, Some(op)) }) {
                if e.code() == ERROR_NO_DATA.to_hresult() {
                    let _ = unsafe { DisconnectNamedPipe(h) };
                    continue;
                }
                if e.code() != ERROR_PIPE_CONNECTED.to_hresult() {
                    return Err(e.into());
                }
            }
            self.exchange(Instant::now() + TIMEOUT, &mut answer);
            let _ = unsafe { DisconnectNamedPipe(h) };
        }
    }

    fn exchange(&self, deadline: Instant, answer: impl FnOnce(String, Instant) -> Result<String>) {
        let h = HANDLE(self.file.as_raw_handle());
        let Ok(cmd) = read(h, deadline) else { return };
        let result = validate_command(&cmd).and_then(|()| {
            ensure!(!self.read_only || endpoint(&cmd) == QUERY, "只读管道");
            answer(cmd, deadline)
        });
        let message = match result {
            Ok(s) => format!("OK {s}"),
            Err(e) => format!("ERR {e:#}"),
        };
        let reply = if message.len() > MAX {
            "ERR 响应过长"
        } else {
            &message
        };
        if write(h, reply.as_bytes(), deadline).is_ok() {
            // Disconnect discards unread replies. Wait for the one-shot client
            // to close after reading, subject to the same deadline.
            let mut ack = [0u8];
            let _ = transfer(h, Some(deadline), |op| unsafe {
                ReadFile(h, Some(&mut ack), None, Some(op))
            });
        }
    }
}

// Only the idle listener waits without a deadline. A pending operation owns
// both the OVERLAPPED and the borrowed buffer until completion, even on cancel.
fn transfer(
    h: HANDLE,
    deadline: Option<Instant>,
    start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
) -> windows::core::Result<u32> {
    if deadline.is_some_and(|d| Instant::now() >= d) {
        return Err(ERROR_TIMEOUT.into());
    }
    unsafe {
        let event = CreateEventW(None, true, false, None)?;
        let _event = OwnedHandle::from_raw_handle(event.0);
        let mut op = OVERLAPPED {
            hEvent: event,
            ..Default::default()
        };
        if let Err(e) = start(&mut op)
            && e.code() != ERROR_IO_PENDING.to_hresult()
        {
            return Err(e);
        }
        let ms = deadline.map_or(INFINITE, |d| {
            d.saturating_duration_since(Instant::now())
                .as_millis()
                .max(1) as u32
        });
        let mut n = 0;
        if let Err(e) = GetOverlappedResultEx(h, &op, &mut n, ms, false) {
            let _ = CancelIoEx(h, Some(&op));
            let _ = GetOverlappedResult(h, &op, &mut n, true);
            return Err(e);
        }
        Ok(n)
    }
}

fn write(h: HANDLE, bytes: &[u8], deadline: Instant) -> Result<()> {
    let n = transfer(h, Some(deadline), |op| unsafe {
        WriteFile(h, Some(bytes), None, Some(op))
    })?;
    ensure!(n as usize == bytes.len(), "管道消息写入不完整");
    Ok(())
}

fn read(h: HANDLE, deadline: Instant) -> Result<String> {
    let mut bytes = vec![0; MAX];
    let n = transfer(h, Some(deadline), |op| unsafe {
        ReadFile(h, Some(&mut bytes), None, Some(op))
    })? as usize;
    ensure!(n != 0, "empty pipe message");
    bytes.truncate(n);
    Ok(String::from_utf8(bytes)?)
}

fn open(name: &str) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags((SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION).0 | FILE_FLAG_OVERLAPPED.0)
        .open(name)
}

fn connect(name: &str) -> std::io::Result<File> {
    match open(name) {
        // Earlier services handled reads on the management endpoint too.
        Err(e) if name == QUERY && e.kind() == std::io::ErrorKind::NotFound => connect(NAME),
        Err(e)
            if e.raw_os_error() == Some(ERROR_PIPE_BUSY.0 as i32)
                && unsafe { WaitNamedPipeW(&HSTRING::from(name), 1000) }.as_bool() =>
        {
            open(name)
        }
        result => result,
    }
}

fn validate_command(cmd: &str) -> Result<()> {
    let limit = if cmd.starts_with("add-many ")
        || cmd.starts_with("add-children ")
        || cmd.starts_with("remove-family ")
        || cmd.starts_with("loopback ")
    {
        MAX_BATCH
    } else {
        MAX_COMMAND
    };
    ensure!(
        !cmd.is_empty() && cmd.len() <= limit && !cmd.contains(['\0', '\n', '\r']),
        "命令长度或字符无效"
    );
    Ok(())
}

pub fn request(cmd: &str) -> Result<String> {
    validate_command(cmd)?;
    let deadline = Instant::now() + TIMEOUT;
    let file = connect(endpoint(cmd)).context("打开本机服务管道失败，请检查服务及管理员权限")?;
    let h = HANDLE(file.as_raw_handle());
    let mut pid = 0;
    unsafe {
        GetNamedPipeServerProcessId(h, &mut pid)?;
        SetNamedPipeHandleState(h, Some(&PIPE_READMODE_MESSAGE), None, None)?;
    }
    let scm = service_status()?.context("未安装服务")?;
    ensure!(
        scm.current_state == ServiceState::Running && scm.process_id == Some(pid),
        "无法核对管道服务身份"
    );
    write(h, cmd.as_bytes(), deadline)?;
    let response = read(h, deadline).context("未收到服务响应，请刷新确认操作结果")?;
    match response.strip_prefix("OK ") {
        Some(s) => Ok(s.to_owned()),
        None => bail!(
            "{}",
            response.strip_prefix("ERR ").unwrap_or("服务响应无效")
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_client(server: &Server, name: &str) -> File {
        let h = HANDLE(server.file.as_raw_handle());
        std::thread::scope(|scope| {
            let client = scope.spawn(|| connect(name).unwrap());
            if let Err(e) = transfer(h, Some(Instant::now() + TIMEOUT), |op| unsafe {
                ConnectNamedPipe(h, Some(op))
            }) {
                assert_eq!(e.code(), ERROR_PIPE_CONNECTED.to_hresult());
            }
            client.join().unwrap()
        })
    }

    #[test]
    fn silent_client_and_unread_reply_do_not_pin_the_pipe() {
        let name = format!(r"\\.\pipe\TL-timeout-test-{}", std::process::id());
        let server = Server::create(&name, "D:P(A;;GA;;;WD)").unwrap();
        let h = HANDLE(server.file.as_raw_handle());
        let silent = open(&name).unwrap();
        let short = || Instant::now() + Duration::from_millis(80);
        server.exchange(short(), |_, _| unreachable!());
        unsafe { DisconnectNamedPipe(h).unwrap() };
        drop(silent);

        let client = test_client(&server, &name);
        write(
            HANDLE(client.as_raw_handle()),
            b"status",
            Instant::now() + TIMEOUT,
        )
        .unwrap();
        let mut answered = false;
        server.exchange(short(), |_, _| {
            answered = true;
            Ok("ready".into())
        });
        assert!(answered);
        unsafe { DisconnectNamedPipe(h).unwrap() };
    }

    fn exchange(
        server: &Server,
        name: &str,
        command: &str,
        answer: impl FnOnce(String, Instant) -> Result<String>,
    ) -> String {
        let client = test_client(server, name);
        let deadline = Instant::now() + TIMEOUT;
        std::thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let h = HANDLE(client.as_raw_handle());
                write(h, command.as_bytes(), deadline).unwrap();
                read(h, deadline).unwrap()
            });
            server.exchange(deadline, answer);
            unsafe { DisconnectNamedPipe(HANDLE(server.file.as_raw_handle())).unwrap() };
            reader.join().unwrap()
        })
    }

    #[test]
    fn management_pipe_enforces_command_limits_and_reports_oversized_errors() {
        let name = format!(r"\\.\pipe\TL-limits-test-{}", std::process::id());
        let server = Server::create(&name, "D:P(A;;GA;;;WD)").unwrap();
        let paths = "x".repeat(MAX_COMMAND);
        for (command, expected) in [
            (format!("add {paths}"), "ERR 命令长度或字符无效"),
            ("enable\ndisable".to_owned(), "ERR 命令长度或字符无效"),
            (format!("add-many {paths}"), "ERR 响应过长"),
        ] {
            let response = exchange(&server, &name, &command, |cmd, _| {
                assert!(cmd.starts_with("add-many "));
                bail!("{}", "x".repeat(MAX))
            });
            assert_eq!(response, expected);
        }
    }

    #[test]
    fn query_pipe_rejects_edits_and_delivers_replies() {
        let name = format!(r"\\.\pipe\TL-query-test-{}", std::process::id());
        let mut server = Server::create(&name, "D:P(A;;GA;;;WD)").unwrap();
        server.read_only = true;
        assert_eq!(endpoint("snapshot"), QUERY);
        assert_eq!(endpoint("prepare app"), NAME);
        for (command, expected) in [("enable", "ERR 只读管道"), ("status", "OK ready")] {
            let response = exchange(&server, &name, command, |cmd, _| {
                assert_eq!(cmd, "status");
                Ok("ready".into())
            });
            assert_eq!(response, expected);
        }
    }

    #[test]
    fn local_pipe_rejects_duplicate_and_checks_acl() {
        let name = format!(r"\\.\pipe\TL-acl-test-{}", std::process::id());
        let _s = Server::create(&name, DACL).unwrap();
        assert!(Server::create(&name, DACL).is_err());
        let mut admin = windows::core::BOOL::default();
        let mut sid = PSID::default();
        unsafe {
            ConvertStringSidToSidW(windows::core::w!("S-1-5-32-544"), &mut sid).unwrap();
            CheckTokenMembership(None, sid, &mut admin).unwrap();
            LocalFree(Some(HLOCAL(sid.0)));
        }
        let client = open(&name);
        assert_eq!(client.is_ok(), admin.as_bool());
        if let Err(e) = client {
            assert_eq!(e.raw_os_error(), Some(5));
        }
    }
}
