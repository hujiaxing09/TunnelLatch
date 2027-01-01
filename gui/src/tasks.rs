//! Ends what the process monitor shows: one process, or one Windows service
//! through the service manager. The list on the screen only offers it, every
//! fact is read again right before anything happens.
use crate::process::{self, Handle, Listing, Process, ProcessGroup, identity, name};
use anyhow::{Context, Result, anyhow, bail, ensure};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tunnellatch::{pipe, policy::Snapshot, wfp::lower};
use windows::{
    Win32::{
        Foundation::*,
        Security::*,
        System::{
            ProcessStatus::*, RemoteDesktop::ProcessIdToSessionId, Services::*, Threading::*,
        },
        UI::Shell::IsUserAnAdmin,
    },
    core::{HSTRING, PCWSTR, PWSTR},
};

/// How long to wait for a service that was asked to stop.
const PATIENCE: Duration = Duration::from_secs(20);

const CHANGED: &str = "进程已退出或已更换，请刷新后重新选择";

#[derive(Clone, Debug, PartialEq)]
pub struct Service {
    pub name: String,
    pub title: String,
    /// It has a process of its own instead of a place in a shared one.
    pub own: bool,
}

/// One row of the monitor, and what the user was told would be ended.
#[derive(Clone, Debug, PartialEq)]
pub struct Target {
    pub process: Process,
    pub service: Option<Service>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Detail {
    pub session: Option<u32>,
    pub services: Vec<Service>,
    /// Percent of the whole computer. Needs two samples.
    pub cpu: Option<f32>,
    pub memory: Option<u64>,
    /// Why it cannot be ended here.
    pub refusal: Option<String>,
}
/// A PID alone can belong to another process by now.
pub type Details = HashMap<(u32, u64), Detail>;

pub fn key(p: &Process) -> (u32, u64) {
    (p.pid, p.created)
}

/// Windows stops, or the user is signed out, without one of these. Explorer
/// starts everything the user opens, which says nothing about an application.
const CORE: [&str; 13] = [
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "lsaiso.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "logonui.exe",
    "sihost.exe",
    "explorer.exe",
];

fn within(path: &str, windows: &str) -> bool {
    std::path::Path::new(&lower(path)).starts_with(windows)
}

/// A program elsewhere can have the same name.
fn core(path: &str, windows: &str) -> bool {
    within(path, windows) && CORE.contains(&lower(name(path)).as_str())
}

/// Whether it has a rule, or was started by a program with one. `monitor` shows
/// both, but a chain through Windows itself proves nothing.
fn related(rows: &HashMap<u32, &Process>, p: &Process, windows: &str) -> bool {
    let mut at = p;
    for _ in 0..=rows.len() {
        if core(&at.path, windows) {
            return false;
        }
        if at.protected {
            return true;
        }
        let parent = rows.get(&at.parent).filter(|a| a.created <= at.created);
        let Some(parent) = parent else { return false };
        at = parent;
    }
    false
}

/// What stays the same while the interface runs.
struct Place {
    pid: u32,
    session: u32,
    windows: String,
    /// Path of our own service, if it is installed next to the interface.
    service: Option<String>,
}

impl Place {
    fn read() -> Result<Self> {
        let pid = std::process::id();
        Ok(Self {
            pid,
            session: session(pid).context("无法读取当前会话")?,
            windows: process::windows_root(),
            service: tunnellatch::policy::directory()
                .ok()
                .and_then(|dir| crate::desktop::real_name(&dir.join("tlservice.exe"))),
        })
    }
}

struct Facts<'a> {
    process: &'a Process,
    related: bool,
    /// None whenever Windows did not say.
    session: Option<u32>,
    critical: Option<bool>,
    /// Windows keeps it from everyone, as it does with antivirus programs.
    shielded: bool,
    services: Option<&'a [Service]>,
    /// Started by the service manager.
    managed: Option<bool>,
    /// A service is about to run, and Windows does not say yet in which process.
    starting: bool,
}

impl Facts<'_> {
    /// Anything that is not certain keeps the process running.
    fn refusal(&self, place: &Place) -> Option<String> {
        let path = &self.process.path;
        let no = |text: &str| Some(text.to_owned());
        let Some(services) = self.services else {
            return no("无法核对它是否属于 Windows 服务，请刷新后重试");
        };
        if self.process.pid == place.pid
            || Some(lower(path)) == place.service
            || services
                .iter()
                .any(|s| s.name.eq_ignore_ascii_case(pipe::SERVICE))
        {
            return no("这是 TunnelLatch 自身，不能在这里结束");
        }
        if self.critical == Some(true) || core(path, &place.windows) {
            return no("这是 Windows 关键进程，不能结束");
        }
        if self.critical.is_none() {
            return no("无法确认它是否为 Windows 关键进程，不能结束");
        }
        if self.shielded {
            return no("它受 Windows 进程保护（PPL），管理员也不能结束");
        }
        if !self.related {
            return no("无法确认它属于已登记的应用，不能结束");
        }
        match self.session {
            None => return no("无法读取它所在的会话，不能结束"),
            Some(id) if id != 0 && id != place.session => {
                return no("它属于其他已登录用户的桌面，请切换到该用户后退出");
            }
            _ => {}
        }
        match services {
            [] if self.managed.is_none() || self.managed == Some(true) && self.starting => {
                no("它由 Windows 服务管理器启动，可能有服务正在其中启动，请稍后刷新")
            }
            // Also what is left of a service that has stopped.
            [] => None,
            _ if within(path, &place.windows) => {
                no("这是 Windows 自带程序承载的服务，不能在这里停止")
            }
            [one] if one.own => None,
            list => Some(format!(
                "这是多个服务共用的进程，不能结束。当前承载  {}",
                titles(list)
            )),
        }
    }
}

fn titles(list: &[Service]) -> String {
    let titles: Vec<_> = list.iter().map(|s| s.title.as_str()).collect();
    titles.join("、")
}

fn session(pid: u32) -> Option<u32> {
    let mut id = 0;
    unsafe { ProcessIdToSessionId(pid, &mut id) }.ok()?;
    Some(id)
}

fn critical(h: &Handle) -> Option<bool> {
    let mut critical = Default::default();
    unsafe { IsProcessCritical(h.0, &mut critical) }.ok()?;
    Some(critical.as_bool())
}

/// Only explains a refusal. Windows itself enforces it.
fn shielded(h: &Handle) -> bool {
    let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION::default();
    let size = size_of_val(&info) as u32;
    let read = unsafe {
        let info = (&raw mut info).cast();
        GetProcessInformation(h.0, ProcessProtectionLevelInfo, info, size)
    };
    read.is_ok() && info.ProtectionLevel != PROTECTION_LEVEL_NONE
}

/// Whether the service manager started it. Only names are needed for this, a
/// standard user cannot open that process. It never exits, so its PID stays
/// its own. A program that imitates it only makes us more careful.
fn managed(entries: &[(u32, u32, String)], parent: u32) -> Option<bool> {
    let first = |pid: u32| {
        entries
            .iter()
            .any(|(id, _, exe)| *id == pid && exe == "wininit.exe")
    };
    let mut managers = entries
        .iter()
        .filter(|(_, above, exe)| exe == "services.exe" && first(*above))
        .peekable();
    managers.peek()?;
    Some(managers.any(|(pid, ..)| *pid == parent))
}

struct Sc(SC_HANDLE);
impl Drop for Sc {
    fn drop(&mut self) {
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

/// Which services run in which process. Those that Windows is starting can have
/// the PID 0.
type Hosts = HashMap<u32, Vec<Service>>;

fn service_manager() -> Result<Sc> {
    let access = SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE;
    let scm = unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) };
    Ok(Sc(scm.context("无法连接 Windows 服务管理器")?))
}

fn text(s: PWSTR) -> String {
    if s.is_null() {
        return String::new();
    }
    String::from_utf16_lossy(unsafe { s.as_wide() })
}

fn hosts() -> Result<Hosts> {
    let scm = service_manager()?;
    let mut hosts = Hosts::new();
    // The records need alignment. One call returns 256 KiB at most.
    let mut buffer = vec![0u64; 32 * 1024];
    let mut resume = 0;
    loop {
        let size = size_of_val(buffer.as_slice());
        let bytes = unsafe { std::slice::from_raw_parts_mut(buffer.as_mut_ptr().cast(), size) };
        let (mut needed, mut count) = (0, 0);
        let result = unsafe {
            EnumServicesStatusExW(
                scm.0,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(bytes),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            )
        };
        let more = matches!(&result, Err(e) if is(e, ERROR_MORE_DATA));
        if !more || count == 0 {
            result.context("无法读取 Windows 服务列表")?;
        }
        let records = buffer.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
        for record in unsafe { std::slice::from_raw_parts(records, count as usize) } {
            let status = &record.ServiceStatusProcess;
            let name = text(record.lpServiceName);
            let title = text(record.lpDisplayName);
            hosts.entry(status.dwProcessId).or_default().push(Service {
                title: if title.is_empty() {
                    name.clone()
                } else {
                    title
                },
                name,
                own: own(status),
            });
        }
        if !more {
            return Ok(hosts);
        }
    }
}

fn own(status: &SERVICE_STATUS_PROCESS) -> bool {
    let kind = status.dwServiceType.0;
    kind & SERVICE_WIN32_OWN_PROCESS.0 != 0 && kind & SERVICE_WIN32_SHARE_PROCESS.0 == 0
}

fn status(service: &Sc) -> Result<SERVICE_STATUS_PROCESS> {
    let mut status = SERVICE_STATUS_PROCESS::default();
    let size = size_of_val(&status);
    let bytes = unsafe { std::slice::from_raw_parts_mut((&raw mut status).cast(), size) };
    let mut needed = 0;
    unsafe { QueryServiceStatusEx(service.0, SC_STATUS_PROCESS_INFO, Some(bytes), &mut needed) }
        .context("无法读取服务状态")?;
    Ok(status)
}

/// Titles of the running services that need this one.
fn dependents(service: &Sc) -> Result<Vec<String>> {
    let mut buffer = Vec::<u64>::new();
    for _ in 0..4 {
        let (mut needed, mut count) = (0, 0);
        let size = size_of_val(buffer.as_slice()) as u32;
        let records = buffer.as_mut_ptr().cast::<ENUM_SERVICE_STATUSW>();
        let result = unsafe {
            EnumDependentServicesW(
                service.0,
                SERVICE_ACTIVE,
                (size > 0).then_some(records),
                size,
                &mut needed,
                &mut count,
            )
        };
        match result {
            Ok(()) => {
                let list = unsafe { std::slice::from_raw_parts(records, count as usize) };
                return Ok(list.iter().map(|s| text(s.lpDisplayName)).collect());
            }
            Err(e) if is(&e, ERROR_MORE_DATA) => {
                buffer = vec![0; needed as usize / 8 + 1];
            }
            Err(e) => return Err(e).context("无法核对依赖它的服务"),
        }
    }
    bail!("无法核对依赖它的服务")
}

fn is(e: &windows::core::Error, code: WIN32_ERROR) -> bool {
    e.code() == code.to_hresult()
}

/// Says what is missing instead of only "access denied".
fn denied(e: windows::core::Error, what: &str) -> anyhow::Error {
    if !is(&e, ERROR_ACCESS_DENIED) {
        return anyhow::Error::from(e).context(what.to_owned());
    }
    if unsafe { IsUserAnAdmin() }.as_bool() {
        anyhow!("{what}，权限不足。Windows、安全软件或它自身的权限设置不允许此操作")
    } else {
        anyhow!("{what}，权限不足。请以管理员身份运行 TunnelLatch")
    }
}

/// Lets this thread open programs whose settings keep administrators out, as
/// those of services and of other accounts do. The Task Manager works the same
/// way. Windows starts the interface with this privilege, but not in use.
struct Debugging;
impl Debugging {
    fn start() -> Result<Self> {
        let privilege = "当前账户没有调试权限（SeDebugPrivilege），组策略可能取消了它";
        unsafe {
            ImpersonateSelf(SecurityImpersonation)?;
            let this = Self;
            let mut token = HANDLE::default();
            let access = TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY;
            OpenThreadToken(GetCurrentThread(), access, true, &mut token)?;
            let token = Handle(token);
            let mut state = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                ..Default::default()
            };
            state.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            LookupPrivilegeValueW(None, SE_DEBUG_NAME, &mut state.Privileges[0].Luid)?;
            AdjustTokenPrivileges(token.0, false, Some(&state), 0, None, None)?;
            // It also succeeds if the account does not have the privilege.
            ensure!(GetLastError() != ERROR_NOT_ALL_ASSIGNED, "{privilege}");
            Ok(this)
        }
    }
}
impl Drop for Debugging {
    fn drop(&mut self) {
        let _ = unsafe { RevertToSelf() };
    }
}

/// Only for reading. Without the privilege, some programs stay unknown.
fn reading() -> Option<Debugging> {
    Debugging::start().ok()
}

/// What the monitor shows, also programs that keep administrators out.
pub fn list(policy: &Snapshot) -> Result<Listing> {
    let _reading = reading();
    process::list(&policy.paths, &policy.trees())
}

/// Uses the privilege only if Windows refuses without it.
fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS, what: &str) -> Result<Handle> {
    let attempt = || unsafe { OpenProcess(access, false, pid) }.map(Handle);
    let explain = |e| {
        if is(&e, ERROR_INVALID_PARAMETER) {
            anyhow!(CHANGED)
        } else {
            denied(e, what)
        }
    };
    match attempt() {
        Ok(h) => return Ok(h),
        Err(e) if is(&e, ERROR_ACCESS_DENIED) && unsafe { IsUserAnAdmin() }.as_bool() => {}
        Err(e) => return Err(explain(e)),
    }
    let _debugging = Debugging::start().with_context(|| format!("{what}，权限不足"))?;
    attempt().map_err(explain)
}

/// Whether the process ended in time.
fn ended(h: &Handle, limit: Duration) -> bool {
    unsafe { WaitForSingleObject(h.0, limit.as_millis() as u32) == WAIT_OBJECT_0 }
}

/// Ends the process, or stops the service, that the user confirmed.
pub fn end(target: &Target, policy: &Snapshot) -> Result<String> {
    end_within(target, policy, PATIENCE, || {})
}

/// `ready` runs before the last check of a service. A test changes it there.
fn end_within(
    target: &Target,
    policy: &Snapshot,
    patience: Duration,
    ready: impl FnOnce(),
) -> Result<String> {
    let p = &target.process;
    // Nothing else can get this PID while the handle is open.
    let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
    let h = open(p.pid, access, "无法核对此进程")?;
    // Windows can keep an ended process for a while, but not its path.
    let known = identity(h.0);
    ensure!(!ended(&h, Duration::ZERO), CHANGED);
    let (path, created) = known.context("无法核对此进程的路径")?;
    ensure!(
        created == p.created,
        "PID {} 已属于另一个进程，所选{CHANGED}",
        p.pid
    );
    ensure!(
        path == p.path,
        "PID {} 的程序文件与所选的不同，{CHANGED}",
        p.pid
    );
    // Windows opens the process again to tell its session.
    let reading = reading();
    let place = Place::read()?;
    let rows = process::list(&policy.paths, &policy.trees())?.rows;
    let rows: HashMap<_, _> = rows.iter().map(|row| (row.pid, row)).collect();
    let current = rows
        .get(&p.pid)
        .filter(|row| row.created == created && row.path == path)
        .context("它已不属于已登记的应用，请刷新")?;
    let entries = process::snapshot()?;
    // Read after the process was there. Windows names a service as starting
    // before it starts the process.
    let hosts = hosts()?;
    let services = hosts.get(&p.pid).map(Vec::as_slice).unwrap_or_default();
    let facts = Facts {
        process: current,
        related: related(&rows, current, &place.windows),
        session: session(p.pid),
        critical: critical(&h),
        shielded: shielded(&h),
        services: Some(services),
        managed: managed(&entries, current.parent),
        starting: hosts.contains_key(&0),
    };
    if let Some(reason) = facts.refusal(&place) {
        bail!("{reason}");
    }
    drop(reading);
    match (services, &target.service) {
        ([], None) => {
            let access = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
            let own = open(p.pid, access, "无法结束此进程")?;
            let asked = unsafe { TerminateProcess(own.0, 1) };
            let gone = ended(&own, Duration::from_secs(5));
            // Windows also refuses this for a process that is exiting.
            if let Err(e) = asked
                && !gone
            {
                return Err(denied(e, "无法结束此进程"));
            }
            ensure!(
                gone,
                "已请求结束 {}，但 PID {} 尚未退出，请稍后刷新查看",
                name(&path),
                p.pid
            );
            Ok(format!("已结束 {}  ·  PID {}", name(&path), p.pid))
        }
        ([now], Some(shown)) if now.name == shown.name => stop(now, p.pid, &h, patience, ready),
        _ => bail!("它承载的服务已变化，请刷新后重新选择"),
    }
}

/// Whether the service still is the process that the user saw. Its open handle
/// keeps the PID from being used again, so an equal PID is the same process.
fn unchanged(sc: &Sc, title: &str, pid: u32, process: &Handle) -> Result<()> {
    let now = status(sc)?;
    ensure!(
        now.dwProcessId == pid && own(&now) && !ended(process, Duration::ZERO),
        "服务 {title} 已更换进程或已停止，未发送停止请求，请刷新后重新选择"
    );
    match now.dwCurrentState {
        SERVICE_RUNNING | SERVICE_PAUSED => {}
        SERVICE_STOP_PENDING => bail!("服务 {title} 正在停止，请稍后刷新查看"),
        _ => bail!("服务 {title} 正在切换状态，请稍后重试"),
    }
    ensure!(
        now.dwControlsAccepted & SERVICE_ACCEPT_STOP != 0,
        "服务 {title} 不接受停止请求，未做任何更改"
    );
    Ok(())
}

/// Only asks the service. If it does not stop, it keeps running.
fn stop(
    service: &Service,
    pid: u32,
    process: &Handle,
    patience: Duration,
    ready: impl FnOnce(),
) -> Result<String> {
    let title = &service.title;
    let scm = service_manager()?;
    let access = SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_ENUMERATE_DEPENDENTS;
    let sc = unsafe { OpenServiceW(scm.0, &HSTRING::from(&service.name), access) }
        .map_err(|e| denied(e, &format!("无法停止服务 {title}")))?;
    let sc = Sc(sc);
    unchanged(&sc, title, pid, process)?;
    let others = dependents(&sc)?;
    ensure!(
        others.is_empty(),
        "以下正在运行的服务依赖 {title}，未做任何更改。请先确认并停止它们  {}",
        others.join("、")
    );
    ready();
    // The service manager takes a service, never a PID. If the service is
    // replaced after this line, its new process gets the request. Nothing but
    // this call may follow, which leaves only that moment.
    unchanged(&sc, title, pid, process)?;
    let mut reply = SERVICE_STATUS::default();
    match unsafe { ControlService(sc.0, SERVICE_CONTROL_STOP, &mut reply) } {
        Ok(()) => {}
        Err(e) if is(&e, ERROR_DEPENDENT_SERVICES_RUNNING) => {
            bail!("有正在运行的服务依赖 {title}，未做任何更改")
        }
        Err(e)
            if is(&e, ERROR_SERVICE_CANNOT_ACCEPT_CTRL)
                || is(&e, ERROR_INVALID_SERVICE_CONTROL) =>
        {
            bail!("服务 {title} 目前不接受停止请求，未做任何更改")
        }
        // It has the request and can still follow it.
        Err(e) if is(&e, ERROR_SERVICE_REQUEST_TIMEOUT) => {}
        // Some services exit instead of answering.
        Err(_) if ended(process, Duration::from_secs(1)) => {}
        Err(e) => return Err(denied(e, &format!("服务 {title} 没有接受停止请求"))),
    }
    let start = Instant::now();
    let after = loop {
        let now = status(&sc)?;
        let gone = now.dwCurrentState == SERVICE_STOPPED;
        // Another program can start it again before we look.
        if gone || now.dwProcessId != pid && now.dwProcessId != 0 {
            break now;
        }
        ensure!(
            start.elapsed() < patience,
            "服务 {title} 已收到停止请求，但 {} 秒内没有停止。没有强制结束，请稍后刷新查看",
            patience.as_secs()
        );
        std::thread::sleep(Duration::from_millis(200));
    };
    let ended = ended(process, Duration::from_secs(5));
    let last = status(&sc)?;
    ensure!(
        last.dwCurrentState == SERVICE_STOPPED,
        "服务 {title} 现在由另一个进程运行（PID {}）。它可能在停止后被其他程序或恢复设置重新启动，也可能在发送请求的瞬间更换了进程，请刷新后核对",
        last.dwProcessId
    );
    ensure!(
        ended,
        "服务 {title} 已停止，但它的进程 PID {pid} 尚未退出，请稍后刷新查看"
    );
    Ok(match after.dwWin32ExitCode {
        0 => format!("已停止服务 {title}"),
        code => format!("已停止服务 {title}，它报告了错误代码 {code}"),
    })
}

/// Reads usage and rights of the shown processes.
#[derive(Default)]
pub struct Meter {
    at: Option<Instant>,
    /// Processor time so far, and the last result.
    last: HashMap<(u32, u64), (u64, Option<f32>)>,
}

impl Meter {
    pub fn read(&mut self, groups: &[ProcessGroup]) -> Details {
        let mut details = Details::new();
        let Ok(place) = Place::read() else {
            return details;
        };
        let rows: HashMap<_, _> = groups
            .iter()
            .flat_map(|g| std::iter::once(&g.main).chain(&g.others))
            .map(|p| (p.pid, p))
            .collect();
        if rows.is_empty() {
            *self = Self::default();
            return details;
        }
        let _reading = reading();
        let hosts = hosts().ok();
        let entries = process::snapshot().unwrap_or_default();
        // Two reads in a row would measure next to nothing.
        let elapsed = self.at.map(|at| at.elapsed());
        let fresh = elapsed.is_none_or(|time| time >= Duration::from_secs(1));
        let processors = unsafe { GetActiveProcessorCount(ALL_PROCESSOR_GROUPS) }.max(1);
        let mut samples = HashMap::new();
        for p in rows.values() {
            let access = PROCESS_QUERY_LIMITED_INFORMATION;
            let usage = match unsafe { OpenProcess(access, false, p.pid) }.map(Handle) {
                Ok(h) => processor_time(&h, p.created)
                    .map(|time| (time, h))
                    .ok_or_else(|| "它已退出，PID 已属于另一个进程，请刷新".to_owned()),
                Err(e) if is(&e, ERROR_INVALID_PARAMETER) => Err("它已退出，请刷新".into()),
                Err(e) => Err(format!("{:#}", denied(e, "无法读取此进程"))),
            };
            let (time, h) = match usage {
                Ok(usage) => usage,
                Err(reason) => {
                    let detail = Detail {
                        refusal: Some(reason),
                        ..Default::default()
                    };
                    details.insert(key(p), detail);
                    continue;
                }
            };
            let last = self.last.get(&key(p)).copied();
            let cpu = match (last, elapsed) {
                (Some((_, cpu)), _) if !fresh => cpu,
                (Some((before, _)), Some(elapsed)) => {
                    let used = time.saturating_sub(before) as f64 / 1e7;
                    let share = used / elapsed.as_secs_f64() / f64::from(processors) * 100.;
                    Some(share.min(100.) as f32)
                }
                _ => None,
            };
            let before = last.filter(|_| !fresh).map_or(time, |(before, _)| before);
            samples.insert(key(p), (before, cpu));
            let services = hosts
                .as_ref()
                .map(|hosts| hosts.get(&p.pid).map(Vec::as_slice).unwrap_or_default());
            let facts = Facts {
                process: p,
                related: related(&rows, p, &place.windows),
                session: session(p.pid),
                critical: critical(&h),
                shielded: shielded(&h),
                services,
                managed: managed(&entries, p.parent),
                starting: hosts.as_ref().is_none_or(|hosts| hosts.contains_key(&0)),
            };
            details.insert(
                key(p),
                Detail {
                    session: facts.session,
                    services: services.unwrap_or_default().to_vec(),
                    cpu,
                    memory: memory(&h),
                    refusal: facts.refusal(&place),
                },
            );
        }
        self.last = samples;
        if fresh {
            self.at = Some(Instant::now());
        }
        details
    }
}

/// In units of 100 ns. None if the PID belongs to another process.
fn processor_time(h: &Handle, created: u64) -> Option<u64> {
    let mut times = [FILETIME::default(); 4];
    let [start, exit, kernel, user] = &mut times;
    unsafe { GetProcessTimes(h.0, start, exit, kernel, user) }.ok()?;
    let [start, _, kernel, user] =
        times.map(|t| u64::from(t.dwHighDateTime) << 32 | u64::from(t.dwLowDateTime));
    (start == created).then_some(kernel + user)
}

/// Memory that no other process shares.
fn memory(h: &Handle) -> Option<u64> {
    let mut counters = PROCESS_MEMORY_COUNTERS_EX::default();
    let size = size_of_val(&counters) as u32;
    unsafe { GetProcessMemoryInfo(h.0, (&raw mut counters).cast(), size) }.ok()?;
    Some(counters.PrivateUsage as u64)
}

#[cfg(test)]
mod tests;
