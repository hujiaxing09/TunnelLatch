use super::*;
use std::{os::windows::process::CommandExt, path::PathBuf, process::Command};

const WINDOWS: &str = r"c:\windows";

fn row(pid: u32, parent: u32, path: &str, protected: bool) -> Process {
    Process {
        pid,
        parent,
        path: path.into(),
        created: pid.into(),
        protected,
    }
}

/// Kept until the end of the test, so that any closure can use it.
fn services(list: &[(&str, bool)]) -> &'static [Service] {
    let list = list.iter().map(|(name, own)| Service {
        name: (*name).into(),
        title: format!("{name} title"),
        own: *own,
    });
    list.collect::<Vec<_>>().leak()
}

#[test]
fn only_what_a_listed_program_started_belongs_to_it() {
    let list = [
        row(10, 1, r"C:\App\main.exe", true),
        row(20, 10, r"D:\Tools\helper.exe", false),
        row(30, 20, r"C:\Windows\System32\cmd.exe", false),
        row(40, 99, r"D:\Tools\helper.exe", false),
        // The parent is younger, so its PID was used again.
        row(5, 10, r"D:\Tools\old.exe", false),
        // The application restarted Explorer, which then opened a program.
        row(50, 10, r"C:\Windows\explorer.exe", false),
        row(60, 50, r"D:\Other\editor.exe", false),
        row(70, 50, r"C:\App\main.exe", true),
        row(80, 1, r"C:\Windows\System32\svchost.exe", true),
        row(90, 80, r"D:\Other\broker.exe", false),
    ];
    let rows: HashMap<_, _> = list.iter().map(|p| (p.pid, p)).collect();
    let found: Vec<_> = list
        .iter()
        .filter(|p| related(&rows, p, WINDOWS))
        .map(|p| p.pid)
        .collect();
    assert_eq!(found, [10, 20, 30, 70]);
    // What is shown as unknown is exactly what cannot be ended for this reason.
    let policy = Snapshot {
        paths: vec![list[0].path.clone(), list[8].path.clone()],
        ..Default::default()
    };
    let groups = process::monitor(list.to_vec(), &Default::default(), &[]);
    let owners = crate::owner::read(&groups, &policy, WINDOWS);
    let mut known: Vec<_> = owners.keys().map(|(pid, _)| *pid).collect();
    known.sort();
    assert_eq!(known, found);
    // Two processes that name each other as parent, created at the same time.
    let mut circle = [row(7, 8, r"D:\a.exe", false), row(8, 7, r"D:\b.exe", false)];
    for p in &mut circle {
        p.created = 1;
    }
    let rows: HashMap<_, _> = circle.iter().map(|p| (p.pid, p)).collect();
    assert!(!related(&rows, &circle[0], WINDOWS));
}

#[test]
fn every_doubt_keeps_the_process_running() {
    let place = Place {
        pid: 1,
        session: 2,
        windows: WINDOWS.into(),
        service: Some(r"c:\program files\tunnellatch\tlservice.exe".into()),
    };
    let app = row(100, 50, r"C:\App\agent.exe", true);
    let with = |p: &Process, change: &dyn Fn(&mut Facts)| {
        let mut facts = Facts {
            process: p,
            related: true,
            session: Some(0),
            critical: Some(false),
            shielded: false,
            services: Some(&[]),
            managed: Some(false),
        };
        change(&mut facts);
        facts.refusal(&place)
    };
    for session in [0, 2] {
        assert_eq!(with(&app, &|f| f.session = Some(session)), None);
    }
    let one = services(&[("Agent", true)]);
    let managed = |f: &mut Facts| f.managed = Some(true);
    let hosted = with(&app, &|f| {
        f.services = Some(one);
        f.managed = Some(true);
    });
    assert_eq!(hosted, None);

    let refused = |p: &Process, change: &dyn Fn(&mut Facts), text: &str| {
        let reason = with(p, change).unwrap_or_default();
        assert!(reason.contains(text), "{text} not in {reason:?}");
    };
    refused(&app, &|f| f.related = false, "已登记");
    refused(&app, &|f| f.session = None, "会话");
    refused(&app, &|f| f.session = Some(3), "其他已登录用户");
    refused(&app, &|f| f.critical = None, "无法确认");
    refused(&app, &|f| f.critical = Some(true), "关键进程");
    refused(&app, &|f| f.services = None, "无法核对");
    refused(&app, &managed, "服务管理器");
    refused(&app, &|f| f.managed = None, "服务管理器");
    refused(&app, &|f| f.shielded = true, "PPL");
    // One that is alone in a shared process now can get company at any time.
    let shared = services(&[("One", false)]);
    refused(&app, &|f| f.services = Some(shared), "One title");
    let two = services(&[("One", false), ("Two", false)]);
    refused(&app, &|f| f.services = Some(two), "One title、Two title");

    let own = services(&[("tunnellatch", true)]);
    refused(&app, &|f| f.services = Some(own), "TunnelLatch");
    let itself = row(1, 0, r"C:\App\main.exe", true);
    refused(&itself, &|_| {}, "TunnelLatch");
    let stopped = row(101, 50, r"C:\Program Files\TunnelLatch\TLService.exe", true);
    refused(&stopped, &|_| {}, "TunnelLatch");
    for exe in CORE {
        let path = format!(r"C:\Windows\System32\{}", exe.to_uppercase());
        refused(&row(102, 50, &path, true), &|_| {}, "关键进程");
        let copy = format!(r"C:\App\{exe}");
        assert_eq!(with(&row(103, 50, &copy, true), &|_| {}), None);
    }
    let spooler = row(104, 50, r"C:\Windows\System32\spoolsv.exe", true);
    refused(&spooler, &|f| f.services = Some(one), "Windows 自带");
    // An application can start such a program for itself.
    let shell = row(105, 100, r"C:\Windows\System32\cmd.exe", false);
    assert_eq!(with(&shell, &|_| {}), None);
}

#[test]
fn the_service_manager_is_known_by_its_place() {
    let entry = |pid, parent, exe: &str| (pid, parent, exe.to_owned());
    let mut list = vec![entry(500, 400, "wininit.exe"), entry(900, 1, "app.exe")];
    assert_eq!(managed(&list, 600), None);
    list.push(entry(600, 500, "services.exe"));
    list.push(entry(700, 900, "services.exe"));
    let found = [600, 700, 900].map(|parent| managed(&list, parent).unwrap());
    assert_eq!(found, [true, false, false]);
}

/// An open handle keeps the PID and the ended process.
#[test]
fn an_ended_process_is_reported_as_such() -> Result<()> {
    let exe = std::env::current_exe()?;
    let path = exe.to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
    let mut child = Command::new(&exe)
        .arg("--list")
        .stdout(std::process::Stdio::null())
        .spawn()?;
    let mut process = row(child.id(), 0, &path, true);
    let h = HANDLE(std::os::windows::io::AsRawHandle::as_raw_handle(&child));
    child.wait()?;
    let mut times = [FILETIME::default(); 4];
    let [start, exit, kernel, user] = &mut times;
    unsafe { GetProcessTimes(h, start, exit, kernel, user) }?;
    process.created = u64::from(start.dwHighDateTime) << 32 | u64::from(start.dwLowDateTime);
    let target = Target {
        process,
        service: None,
    };
    let e = end(&target, &policy_for(vec![path], "")).unwrap_err();
    assert!(e.to_string().contains("已退出"), "{e:#}");
    drop(child);
    Ok(())
}

#[test]
fn missing_rights_are_named() {
    let error = |code: WIN32_ERROR| windows::core::Error::from(code);
    let text = |e| format!("{:#}", denied(e, "无法停止服务 A"));
    let refused = text(error(ERROR_ACCESS_DENIED));
    assert!(refused.contains("无法停止服务 A，权限不足"), "{refused}");
    let admin = unsafe { IsUserAnAdmin() }.as_bool();
    assert_eq!(refused.contains("请以管理员身份运行"), !admin);
    assert!(!text(error(ERROR_SERVICE_NOT_ACTIVE)).contains("权限不足"));
}

/// All groups of the monitor for these rules.
fn look(meter: &mut Meter, policy: &Snapshot) -> Result<(Vec<Process>, Details)> {
    let groups = process::monitor(list(policy)?.rows, &policy.families, &policy.trees());
    let details = meter.read(&groups);
    let rows = groups.into_iter().flat_map(|g| {
        let mut rows = vec![g.main];
        rows.extend(g.others);
        rows
    });
    Ok((rows.collect(), details))
}

fn policy_for(paths: Vec<String>, scope: &str) -> Snapshot {
    Snapshot {
        scopes: paths.iter().map(|_| scope.to_owned()).collect(),
        paths,
        ..Default::default()
    }
}

#[test]
fn usage_needs_two_samples_and_the_same_process() -> Result<()> {
    let exe = std::env::current_exe()?;
    let path = exe.to_str().unwrap().trim_start_matches(r"\\?\").to_owned();
    let policy = policy_for(vec![path], "");
    let mut meter = Meter::default();
    let own = |(rows, details): (Vec<Process>, Details)| {
        let p = rows.into_iter().find(|p| p.pid == std::process::id());
        let p = p.expect("this test is running");
        (p.created, details[&key(&p)].clone())
    };
    let (created, first) = own(look(&mut meter, &policy)?);
    assert!(first.cpu.is_none() && first.memory.unwrap() > 100_000);
    // Nobody can end the test through the monitor, it stands for the interface.
    assert!(first.refusal.unwrap().contains("TunnelLatch"));
    meter.at = meter.at.map(|at| at - Duration::from_secs(5));
    let time = meter.last.get_mut(&(std::process::id(), created)).unwrap();
    time.0 = 0;
    let (_, second) = own(look(&mut meter, &policy)?);
    let cpu = second.cpu.unwrap();
    assert!(cpu > 0. && cpu <= 100., "{cpu}");
    // The next read is too soon to measure anything new.
    let (_, third) = own(look(&mut meter, &policy)?);
    assert_eq!(third.cpu, Some(cpu));
    let handle = Handle(unsafe {
        OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, std::process::id())
    }?);
    assert!(processor_time(&handle, created + 1).is_none());
    Ok(())
}

/// Windows PowerShell uses the debug privilege and hands it on to these tests.
/// The interface gets it from the desktop, where it is not in use. Returns
/// whether it was, or removes it for good.
fn debug_privilege(change: TOKEN_PRIVILEGES_ATTRIBUTES) -> Result<bool> {
    let mut token = HANDLE::default();
    let access = TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY;
    unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) }?;
    let token = Handle(token);
    let mut new = TOKEN_PRIVILEGES {
        PrivilegeCount: 1,
        ..Default::default()
    };
    new.Privileges[0].Attributes = change;
    let (mut old, mut size) = (TOKEN_PRIVILEGES::default(), 0);
    unsafe {
        LookupPrivilegeValueW(None, SE_DEBUG_NAME, &mut new.Privileges[0].Luid)?;
        let room = size_of_val(&old) as u32;
        AdjustTokenPrivileges(
            token.0,
            false,
            Some(&new),
            room,
            Some(&mut old),
            Some(&mut size),
        )?;
    }
    Ok(old.PrivilegeCount > 0)
}

fn like_the_interface() -> Result<()> {
    if debug_privilege(Default::default())? {
        println!("the debug privilege was in use, as in every child of PowerShell");
    }
    Ok(())
}

/// Takes all rights on this process from everyone.
fn keep_everyone_out() -> Result<()> {
    let mut acl = ACL::default();
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let pointer = PSECURITY_DESCRIPTOR((&raw mut descriptor).cast());
    unsafe {
        InitializeAcl(&mut acl, size_of::<ACL>() as u32, ACL_REVISION)?;
        InitializeSecurityDescriptor(pointer, 1)?;
        SetSecurityDescriptorDacl(pointer, true, Some(&acl), false)?;
        SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, pointer)?;
    }
    Ok(())
}

fn closed(pid: u32) -> bool {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.map(Handle);
    h.is_err_and(|e| is(&e, ERROR_ACCESS_DENIED))
}

fn wait_for<T>(what: &str, find: impl Fn() -> Option<T>) -> Result<T> {
    for _ in 0..100 {
        if let Some(found) = find() {
            return Ok(found);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    bail!("waited in vain for {what}")
}

fn child_of(parent: u32) -> Option<u32> {
    let entries = process::snapshot().ok()?;
    let child = entries.iter().find(|(_, above, _)| *above == parent)?;
    Some(child.0)
}

fn running(pid: u32) -> bool {
    process::snapshot().is_ok_and(|list| list.iter().any(|(id, ..)| *id == pid))
}

/// A folder with programs that a test starts, until the end of the test.
struct Folder(PathBuf);
impl Folder {
    /// `App\agent.exe` is in the list, `Other\worker.exe` is not.
    fn new(at: PathBuf) -> Result<(Self, String, String)> {
        let text = |file: &PathBuf| {
            file.to_str()
                .unwrap()
                .trim_start_matches(r"\\?\")
                .to_owned()
        };
        let files = [at.join(r"App\agent.exe"), at.join(r"Other\worker.exe")];
        for file in &files {
            std::fs::create_dir_all(file.parent().unwrap())?;
            std::fs::copy(std::env::current_exe()?, file)?;
        }
        let at = std::fs::canonicalize(at)?;
        let files = [at.join(r"App\agent.exe"), at.join(r"Other\worker.exe")];
        Ok((Self(at), text(&files[0]), text(&files[1])))
    }
}
impl Drop for Folder {
    fn drop(&mut self) {
        for _ in 0..50 {
            if std::fs::remove_dir_all(&self.0).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// Starts this test program again as one of the helpers below.
fn helper(exe: &str, test: &str) -> Command {
    let mut command = Command::new(exe);
    let test = format!("tasks::tests::{test}");
    command.args(["--ignored", "--exact", "--nocapture", &test]);
    command.creation_flags(CREATE_NO_WINDOW.0);
    command
}

/// An application whose programs refuse everyone, administrators included.
#[test]
#[ignore = "needs the debug privilege of an administrator"]
fn elevated_programs_that_keep_everyone_out_can_be_ended() -> Result<()> {
    like_the_interface()?;
    let at = std::env::temp_dir().join(format!("TL closed {}", std::process::id()));
    let (_folder, agent, worker) = Folder::new(at)?;
    let policy = policy_for(vec![agent.clone()], "");
    let mut parent = helper(&agent, "closed_parent").spawn()?;
    let result = (|| -> Result<()> {
        let pid = parent.id();
        let child = wait_for("the child", || child_of(pid))?;
        wait_for("the closed programs", || {
            (closed(pid) && closed(child)).then_some(())
        })?;
        let mut meter = Meter::default();
        let mut find = |pid: u32| -> Result<Target> {
            let (rows, details) = look(&mut meter, &policy)?;
            let p = rows.into_iter().find(|p| p.pid == pid);
            let process = p.with_context(|| format!("PID {pid} is not in the monitor"))?;
            let detail = &details[&key(&process)];
            ensure!(detail.refusal.is_none(), "{detail:?}");
            ensure!(detail.memory.is_some() && detail.session.is_some());
            Ok(Target {
                process,
                service: None,
            })
        };
        let (main, other) = (find(pid)?, find(child)?);
        ensure!(main.process.protected && main.process.path == agent);
        ensure!(!other.process.protected && other.process.path == worker);

        // The account can lack the privilege. That is not a process that changed.
        let output = helper(
            std::env::current_exe()?.to_str().unwrap(),
            "without_privilege",
        )
        .env(
            "TL_TARGET",
            format!("{}|{}|{agent}", pid, main.process.created),
        )
        .output()?;
        let text = String::from_utf8_lossy(&output.stdout);
        println!("{text}");
        ensure!(output.status.success() && text.contains("1 passed"));
        ensure!(running(pid) && running(child));

        // Neither does the privilege help to end another process with this PID.
        for created in [other.process.created + 1, other.process.created - 1] {
            let mut wrong = other.clone();
            wrong.process.created = created;
            let e = end(&wrong, &policy).unwrap_err().to_string();
            ensure!(e.contains("已属于另一个进程"), "{e}");
        }
        ensure!(running(child));
        println!("{}", end(&other, &policy)?);
        ensure!(!running(child) && running(pid));
        println!("{}", end(&main, &policy)?);
        ensure!(parent.try_wait()?.is_some());
        Ok(())
    })();
    let _ = parent.kill();
    parent.wait()?;
    result
}

#[test]
#[ignore = "only started by the test above"]
fn closed_parent() -> Result<()> {
    let exe = std::env::current_exe()?;
    let worker = exe
        .parent()
        .unwrap()
        .with_file_name("Other")
        .join("worker.exe");
    let mut child = helper(worker.to_str().unwrap(), "closed_worker").spawn()?;
    keep_everyone_out()?;
    std::thread::sleep(Duration::from_secs(60));
    child.kill()?;
    Ok(())
}

#[test]
#[ignore = "only started by the test above"]
fn closed_worker() -> Result<()> {
    keep_everyone_out()?;
    std::thread::sleep(Duration::from_secs(60));
    Ok(())
}

#[test]
#[ignore = "only started by the test above"]
fn without_privilege() -> Result<()> {
    debug_privilege(SE_PRIVILEGE_REMOVED)?;
    let text = std::env::var("TL_TARGET")?;
    let parts: Vec<_> = text.split('|').collect();
    let [pid, created, path] = parts[..] else {
        bail!("no target")
    };
    let process = Process {
        created: created.parse()?,
        ..row(pid.parse()?, 0, path, true)
    };
    let target = Target {
        process,
        service: None,
    };
    let e = end(&target, &policy_for(vec![path.into()], "")).unwrap_err();
    println!("refused: {e:#}");
    let e = format!("{e:#}");
    assert!(e.contains("权限不足") && e.contains("SeDebugPrivilege"));
    Ok(())
}

/// The right to open other accounts' programs must not stay behind.
#[test]
#[ignore = "needs the debug privilege of an administrator"]
fn elevated_debugging_ends_with_its_use() -> Result<()> {
    let borrowed = || {
        let mut token = HANDLE::default();
        let open = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token) };
        match open {
            Ok(()) => {
                drop(Handle(token));
                true
            }
            Err(e) => {
                assert_eq!(e.code(), ERROR_NO_TOKEN.to_hresult());
                false
            }
        }
    };
    assert!(!borrowed());
    let debugging = Debugging::start()?;
    assert!(borrowed());
    drop(debugging);
    assert!(!borrowed());
    Ok(())
}

/// Only reads. Every program of this computer is treated as if it were listed.
#[test]
#[ignore = "needs administrator rights to read every process"]
fn elevated_windows_itself_is_never_offered() -> Result<()> {
    let entries = process::snapshot()?;
    let mut paths = std::collections::BTreeSet::new();
    let mut kept_from_all = 0;
    for (pid, ..) in &entries {
        if let Ok(h) = open(*pid, PROCESS_QUERY_LIMITED_INFORMATION, "")
            && let Ok((path, _)) = identity(h.0)
        {
            let exe = lower(name(&path));
            assert!(exe != "csrss.exe" || shielded(&h), "{path}");
            assert!(*pid != std::process::id() || !shielded(&h));
            kept_from_all += usize::from(shielded(&h));
            paths.insert(path);
        }
    }
    println!("{kept_from_all} processes are protected by Windows");
    let (rows, details) = look(
        &mut Meter::default(),
        &policy_for(paths.into_iter().collect(), ""),
    )?;
    let hosts = hosts()?;
    let windows = process::windows_root();
    let mut services = 0;
    let mut kept = 0;
    for p in &rows {
        let detail = &details[&key(p)];
        let hosted = hosts.get(&p.pid).map(Vec::as_slice).unwrap_or_default();
        let access = PROCESS_QUERY_LIMITED_INFORMATION;
        let shielded = open(p.pid, access, "").is_ok_and(|h| shielded(&h));
        if shielded || core(&p.path, &windows) || !hosted.is_empty() && within(&p.path, &windows) {
            services += hosted.len();
            kept += 1;
            assert!(detail.refusal.is_some(), "{p:?} {detail:?}");
        }
    }
    println!("{} processes, {kept} kept, {services} services", rows.len());
    assert!(kept > 5 && services > 20);
    for exe in ["csrss.exe", "services.exe", "lsass.exe", "svchost.exe"] {
        let known = rows.iter().any(|p| lower(name(&p.path)) == exe);
        assert!(known, "{exe} was not read");
    }
    Ok(())
}

// Such a handle belongs to the whole process.
unsafe impl Send for Sc {}

/// A service made of this test program. Its name tells how it behaves.
struct Fake {
    sc: Sc,
    name: String,
}

impl Fake {
    fn new(exe: &str, name: &str, with: &[&str], needs: &str, account: &str) -> Result<Self> {
        let prefix = format!("TLT{}-", std::process::id());
        let full = format!("{prefix}{name}");
        // Services share a process only if they have the same command.
        let mut names: Vec<_> = with.iter().map(|n| format!("{prefix}{n}")).collect();
        names.push(full.clone());
        names.sort();
        let command = format!(
            "\"{exe}\" --ignored --exact tasks::tests::service_body {}",
            names.join(" ")
        );
        let kind = if with.is_empty() {
            SERVICE_WIN32_OWN_PROCESS
        } else {
            SERVICE_WIN32_SHARE_PROCESS
        };
        let needs = if needs.is_empty() {
            HSTRING::new()
        } else {
            HSTRING::from(format!("{prefix}{needs}\0"))
        };
        let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_CREATE_SERVICE) }?;
        let scm = Sc(scm);
        let sc = unsafe {
            CreateServiceW(
                scm.0,
                &HSTRING::from(&full),
                &HSTRING::from(format!("TunnelLatch test {name}")),
                SERVICE_ALL_ACCESS,
                kind,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_NORMAL,
                &HSTRING::from(command),
                None,
                None,
                &needs,
                &HSTRING::from(account),
                None,
            )
        }?;
        let fake = Self {
            sc: Sc(sc),
            name: full,
        };
        fake.start()?;
        Ok(fake)
    }

    fn start(&self) -> Result<()> {
        unsafe { StartServiceW(self.sc.0, None) }.with_context(|| self.name.clone())?;
        self.wait(SERVICE_RUNNING)
    }

    fn ask_to_stop(&self) {
        let mut reply = SERVICE_STATUS::default();
        let _ = unsafe { ControlService(self.sc.0, SERVICE_CONTROL_STOP, &mut reply) };
    }

    fn wait(&self, state: SERVICE_STATUS_CURRENT_STATE) -> Result<()> {
        for _ in 0..150 {
            if status(&self.sc)?.dwCurrentState == state {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        bail!("{} did not get to {state:?}", self.name)
    }

    /// PID, unless it is not running.
    fn pid(&self) -> Option<u32> {
        let now = status(&self.sc).unwrap();
        (now.dwCurrentState != SERVICE_STOPPED).then_some(now.dwProcessId)
    }

    fn start_type(&self) -> SERVICE_START_TYPE {
        let mut buffer = vec![0u64; 1024];
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let mut needed = 0;
        unsafe {
            QueryServiceConfigW(self.sc.0, Some(config), 8192, &mut needed).unwrap();
            (*config).dwStartType
        }
    }
}

impl Drop for Fake {
    fn drop(&mut self) {
        self.ask_to_stop();
        if !["stuck", "deaf", "moody"]
            .iter()
            .any(|kind| self.name.ends_with(kind))
        {
            let _ = self.wait(SERVICE_STOPPED);
        }
        // Some of them ignore the request on purpose.
        if let Some(pid) = self.pid()
            && let Ok(h) = open(pid, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, "")
        {
            let _ = unsafe { TerminateProcess(h.0, 1) };
            ended(&h, Duration::from_secs(5));
        }
        let _ = unsafe { DeleteService(self.sc.0) };
    }
}

/// Creates real services and removes them again, for a disposable computer.
#[test]
#[ignore = "elevated disposable Windows host only, requires TL_TEST_SERVICES=1"]
fn isolated_services_and_their_processes_end_only_as_asked() -> Result<()> {
    ensure!(
        std::env::var("TL_TEST_SERVICES")? == "1",
        "test not enabled"
    );
    like_the_interface()?;
    // The accounts of services cannot read the folders of a user.
    let folder = format!(
        r"{}\TLServices{}",
        std::env::var("SystemDrive")?,
        std::process::id()
    );
    let (_folder, agent, worker) = Folder::new(folder.clone().into())?;
    let policy = policy_for(vec![agent.clone()], &format!(r"{folder}\App\"));
    let mut meter = Meter::default();
    let mut find = |pid: u32| -> Result<(Target, Detail)> {
        let (rows, mut details) = look(&mut meter, &policy)?;
        let p = rows.into_iter().find(|p| p.pid == pid);
        let p = p.with_context(|| format!("PID {pid} is not in the monitor"))?;
        let detail = details.remove(&key(&p)).unwrap_or_default();
        let target = Target {
            process: p,
            service: detail.services.first().cloned(),
        };
        Ok((target, detail))
    };
    let refuses = |target: &Target, text: &str| {
        let e = end_within(target, &policy, Duration::from_secs(2), || {}).unwrap_err();
        let e = format!("{e:#}");
        println!("refused: {e}");
        assert!(e.contains(text), "{text} not in {e}");
    };
    let new = |name: &str| Fake::new(&agent, name, &[], "", "LocalSystem");

    // Services of every account are found in session 0 and stop as usual.
    let bystander = new("bystander")?;
    let of_its_own = format!(r"NT SERVICE\TLT{}-own", std::process::id());
    for account in [
        "LocalSystem",
        r"NT AUTHORITY\LocalService",
        r"NT AUTHORITY\NetworkService",
        &of_its_own,
    ] {
        let fake = Fake::new(&agent, "own", &[], "", account)?;
        let pid = fake.pid().unwrap();
        let right = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid) }.map(Handle);
        println!("{account}: administrators may end it: {}", right.is_ok());
        let (target, detail) = find(pid)?;
        assert_eq!(detail.session, Some(0), "{account}");
        assert_eq!(target.service.as_ref().unwrap().name, fake.name);
        assert!(
            target.process.protected && detail.refusal.is_none(),
            "{detail:?}"
        );
        println!("{account}: {}", end(&target, &policy)?);
        assert_eq!(fake.pid(), None);
        assert_eq!(fake.start_type(), SERVICE_DEMAND_START);
        refuses(&target, "已退出或已更换");
    }

    // Its helper in session 0 is an ordinary process outside the rules.
    let parent = new("parent")?;
    let pid = parent.pid().unwrap();
    let child = process::snapshot()?
        .into_iter()
        .find(|(_, parent, _)| *parent == pid)
        .context("the service has no child")?;
    let (target, detail) = find(child.0)?;
    assert_eq!(
        (target.process.path.as_str(), detail.session),
        (worker.as_str(), Some(0))
    );
    assert!(!target.process.protected && target.service.is_none());
    assert_eq!(detail.refusal, None);
    let mut other = target.clone();
    other.process.created += 1;
    refuses(&other, "已退出或已更换");
    let mut other = target.clone();
    other.process.path = agent.clone();
    refuses(&other, "已退出或已更换");
    let nothing = policy_for(vec![format!(r"{folder}\none.exe")], "");
    assert!(
        end(&target, &nothing)
            .unwrap_err()
            .to_string()
            .contains("不属于")
    );
    println!("{}", end(&target, &policy)?);
    assert!(!process::snapshot()?.iter().any(|(pid, ..)| *pid == child.0));
    assert_eq!(parent.pid(), Some(pid), "the service went on");
    // The user confirmed the end of a process, not the stop of a service.
    let (mut target, _) = find(pid)?;
    target.service = None;
    refuses(&target, "服务已变化");
    drop(parent);

    // The helper of a stopped service has lost its connection to the list.
    let parent = new("orphan-parent")?;
    let pid = parent.pid().unwrap();
    let child = process::snapshot()?
        .into_iter()
        .find(|(_, parent, _)| *parent == pid);
    let (helper, _) = find(child.unwrap().0)?;
    end(&find(pid)?.0, &policy)?;
    refuses(&helper, "不属于");
    let access = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
    let h = open(helper.process.pid, access, "")?;
    unsafe { TerminateProcess(h.0, 1) }?;

    // A service and its helper that keep everyone out.
    let fake = new("closed-parent")?;
    let pid = fake.pid().unwrap();
    let child = wait_for("the child", || child_of(pid))?;
    wait_for("the closed programs", || {
        (closed(pid) && closed(child)).then_some(())
    })?;
    let (target, detail) = find(child)?;
    assert_eq!(detail.refusal, None);
    println!("{}", end(&target, &policy)?);
    assert!(!running(child) && fake.pid() == Some(pid));
    println!("{}", end(&find(pid)?.0, &policy)?);
    assert!(fake.pid().is_none() && !running(pid));

    // A service can put a helper of LocalSystem on the desktop of the user.
    let fake = new("desktop-parent")?;
    let pid = fake.pid().unwrap();
    let child = wait_for("the child", || child_of(pid))?;
    let (target, detail) = find(child)?;
    assert_eq!(detail.session, session(std::process::id()));
    assert_eq!((detail.refusal, target.process.protected), (None, false));
    println!("session {:?}: {}", detail.session, end(&target, &policy)?);
    assert!(!running(child) && fake.pid() == Some(pid));
    drop(fake);

    // Two services in one process, even after one of them has stopped.
    let one = Fake::new(&agent, "one", &["two"], "", "LocalSystem")?;
    let two = Fake::new(&agent, "two", &["one"], "", "LocalSystem")?;
    let pid = one.pid();
    assert_eq!(pid, two.pid(), "not a shared process");
    let (target, detail) = find(pid.unwrap())?;
    assert!(detail.services.len() == 2 && detail.refusal.is_some());
    refuses(&target, "共用");
    let mut plain = target.clone();
    plain.service = None;
    refuses(&plain, "共用");
    drop(two);
    let (target, detail) = find(pid.unwrap())?;
    assert!(detail.services.len() == 1 && detail.refusal.is_some());
    refuses(&target, "共用");
    assert_eq!(one.pid(), pid);

    // A dependent service is named and not stopped.
    let base = new("base")?;
    let needs = Fake::new(&agent, "needs", &[], "base", "LocalSystem")?;
    let (target, _) = find(base.pid().unwrap())?;
    refuses(&target, "TunnelLatch test needs");
    assert!(base.pid().is_some() && needs.pid().is_some());
    end(&find(needs.pid().unwrap())?.0, &policy)?;
    end(&target, &policy)?;
    assert_eq!((base.pid(), needs.pid()), (None, None));

    // Whatever a service answers, it is never forced.
    let deaf = new("deaf")?;
    let pid = deaf.pid();
    refuses(&find(pid.unwrap())?.0, "不接受停止请求");
    assert_eq!(deaf.pid(), pid);
    let moody = new("moody")?;
    let pid = moody.pid();
    // Windows does not pass on that it answers with an error.
    refuses(&find(pid.unwrap())?.0, "没有强制结束");
    assert_eq!(moody.pid(), pid);
    assert_eq!(status(&moody.sc)?.dwCurrentState, SERVICE_RUNNING);
    // Exits at once, without an answer to the service manager.
    let fake = new("abrupt")?;
    let pid = fake.pid().unwrap();
    println!("{}", end(&find(pid)?.0, &policy)?);
    assert!(fake.pid().is_none() && !running(pid));

    // A process that outlives its service looks like the next two cases.
    let fake = new("outlived")?;
    let pid = fake.pid().unwrap();
    let (target, _) = find(pid)?;
    refuses(&target, "尚未退出");
    assert!(fake.pid().is_none() && running(pid));
    refuses(&target, "服务管理器");
    let (target, detail) = find(pid)?;
    assert!(target.service.is_none() && detail.refusal.is_some());
    refuses(&target, "服务管理器");
    assert!(running(pid));
    let h = open(pid, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, "")?;
    unsafe { TerminateProcess(h.0, 1) }?;

    // Windows leaves out a running service that administrators may not query.
    let allow = |fake: &Fake, administrators: &str| -> Result<()> {
        let rights = format!("D:(A;;GA;;;SY)(A;;{administrators};;;BA)");
        let done = Command::new("sc.exe")
            .args(["sdset", &fake.name, &rights])
            .status()?;
        ensure!(done.success(), "sc sdset failed");
        Ok(())
    };
    let hidden = new("hidden")?;
    let pid = hidden.pid().unwrap();
    let (before, detail) = find(pid)?;
    assert!(before.service.is_some() && detail.refusal.is_none());
    allow(&hidden, "CCSWRC")?;
    assert!(!hosts()?.values().flatten().any(|s| s.name == hidden.name));
    let (target, detail) = find(pid)?;
    assert!(target.service.is_none() && detail.refusal.is_some());
    for target in [target, before] {
        refuses(&target, "服务管理器");
    }
    assert_eq!(hidden.pid(), Some(pid));
    assert_eq!(status(&hidden.sc)?.dwCurrentState, SERVICE_RUNNING);

    // Nor is there always one while it is starting, however long that takes.
    let before: Vec<_> = process::snapshot()?.iter().map(|(pid, ..)| *pid).collect();
    let seen = std::thread::scope(|scope| -> Result<usize> {
        let start = scope.spawn(|| Fake::new(&agent, "lazy", &[], "", "LocalSystem"));
        let mut seen = 0;
        while !start.is_finished() {
            for p in list(&policy)?.rows {
                let entries = process::snapshot()?;
                if before.contains(&p.pid) || managed(&entries, p.parent) != Some(true) {
                    continue;
                }
                let target = Target {
                    process: p,
                    service: None,
                };
                let e = end(&target, &policy).unwrap_err();
                if seen == 0 {
                    println!("while starting: {e:#}");
                }
                seen += 1;
            }
        }
        let fake = start.join().unwrap()?;
        ensure!(fake.pid().is_some());
        Ok(seen)
    })?;
    println!("looked {seen} times at a starting service");
    assert!(seen > 3);

    let slow = new("slow")?;
    let start = Instant::now();
    println!("{}", end(&find(slow.pid().unwrap())?.0, &policy)?);
    assert!(start.elapsed() > Duration::from_secs(2) && slow.pid().is_none());
    let stuck = new("stuck")?;
    let pid = stuck.pid();
    let (target, _) = find(pid.unwrap())?;
    refuses(&target, "没有强制结束");
    refuses(&target, "正在停止");
    assert_eq!(stuck.pid(), pid);

    // Something happens to the service after the checks that take time. Nobody
    // may get a request that was meant for the process the user saw.
    let mut late = |fake: &Fake, text: &str, happens: &dyn Fn()| -> Result<()> {
        let (target, detail) = find(fake.pid().unwrap())?;
        assert_eq!(detail.refusal, None);
        let e = end_within(&target, &policy, Duration::from_secs(2), happens).unwrap_err();
        println!("changed meanwhile: {e:#}");
        assert!(e.to_string().contains(text), "{text} not in {e:#}");
        Ok(())
    };
    let fake = new("replaced")?;
    let old = fake.pid();
    late(&fake, "未发送停止请求", &|| {
        fake.ask_to_stop();
        fake.wait(SERVICE_STOPPED).unwrap();
        fake.start().unwrap();
    })?;
    let replaced = fake.pid();
    assert!(replaced.is_some() && replaced != old);
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(fake.pid(), replaced, "the new process was stopped");
    assert_eq!(status(&fake.sc)?.dwCurrentState, SERVICE_RUNNING);
    late(&fake, "未发送停止请求", &|| {
        let access = PROCESS_TERMINATE | PROCESS_SYNCHRONIZE;
        let h = open(fake.pid().unwrap(), access, "").unwrap();
        unsafe { TerminateProcess(h.0, 1) }.unwrap();
        assert!(ended(&h, Duration::from_secs(5)));
    })?;
    fake.wait(SERVICE_STOPPED)?;
    fake.start()?;
    late(&fake, "未发送停止请求", &|| {
        fake.ask_to_stop();
        fake.wait(SERVICE_STOPPED).unwrap();
    })?;
    assert_eq!(fake.pid(), None);
    let fake = new("late-stuck")?;
    let pid = fake.pid();
    late(&fake, "正在停止", &|| {
        fake.ask_to_stop();
        fake.wait(SERVICE_STOP_PENDING).unwrap();
    })?;
    assert_eq!(fake.pid(), pid);

    // A service can keep even administrators from stopping it.
    let locked = new("locked")?;
    let pid = locked.pid();
    allow(&locked, "CCLCSWLOCRRC")?;
    refuses(&find(pid.unwrap())?.0, "权限不足");
    assert_eq!(locked.pid(), pid);
    assert!(bystander.pid().is_some());
    Ok(())
}

/// Needs the installed service, see lab/Test-Tunnel.ps1.
#[test]
#[ignore = "disposable Windows host with TunnelLatch only, requires TL_TEST_SERVICES=1"]
fn isolated_own_service_cannot_be_stopped() -> Result<()> {
    ensure!(
        std::env::var("TL_TEST_SERVICES")? == "1",
        "test not enabled"
    );
    let pid = || Some(pipe::service_status().ok()??.process_id);
    let before = pid().flatten().context("the service is not running")?;
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, before) }?;
    let (path, _) = identity(Handle(h).0)?;
    let policy = policy_for(vec![path], "");
    let (rows, details) = look(&mut Meter::default(), &policy)?;
    let p = rows.into_iter().find(|p| p.pid == before);
    let p = p.context("not in the monitor")?;
    let detail = &details[&key(&p)];
    ensure!(
        detail
            .refusal
            .as_ref()
            .is_some_and(|r| r.contains("TunnelLatch"))
    );
    for service in [None, detail.services.first().cloned()] {
        let process = p.clone();
        let e = end(&Target { process, service }, &policy).unwrap_err();
        println!("refused: {e:#}");
        ensure!(e.to_string().contains("TunnelLatch"));
    }
    ensure!(pid().flatten() == Some(before));
    Ok(())
}

/// Started by Windows as one of the services above. The names of its services are the
/// last arguments, after those of the test program.
#[test]
#[ignore = "only started by Windows as a test service"]
fn service_body() {
    let names: Vec<_> = std::env::args().filter(|a| a.starts_with("TLT")).collect();
    let any = |kind: &str| names.iter().any(|name| name.ends_with(kind));
    let outlived = any("outlived");
    if any("lazy") {
        std::thread::sleep(Duration::from_secs(3));
    }
    let names: Vec<_> = names.iter().map(HSTRING::from).collect();
    let mut table: Vec<_> = names
        .iter()
        .map(|name| SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_ptr().cast_mut()),
            lpServiceProc: Some(service_main),
        })
        .collect();
    table.push(SERVICE_TABLE_ENTRYW::default());
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.unwrap();
    if outlived {
        std::thread::sleep(Duration::from_secs(60));
    }
}

/// What a test service keeps for its control handler.
struct Body {
    stop: std::sync::atomic::AtomicBool,
    abrupt: bool,
    moody: bool,
}

unsafe extern "system" fn control(
    code: u32,
    _: u32,
    _: *mut core::ffi::c_void,
    body: *mut core::ffi::c_void,
) -> u32 {
    let body = unsafe { &*body.cast::<Body>() };
    if code == SERVICE_CONTROL_STOP {
        if body.abrupt {
            std::process::exit(0);
        }
        if body.moody {
            return ERROR_SERVICE_CANNOT_ACCEPT_CTRL.0;
        }
        body.stop.store(true, std::sync::atomic::Ordering::SeqCst);
    }
    0
}

/// Starts a helper with the rights of this service in the session of the test,
/// whose PID is in the name of the service.
fn on_the_desktop(name: &str, worker: &str) -> Result<Handle> {
    let test = name["TLT".len()..].split('-').next().unwrap().parse()?;
    let session = session(test).context("the test is gone")?;
    let (mut own, mut token) = (HANDLE::default(), HANDLE::default());
    let mut info = PROCESS_INFORMATION::default();
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let command = format!("\"{worker}\" --ignored --exact tasks::tests::worker");
    let mut command: Vec<u16> = command.encode_utf16().chain([0]).collect();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own)?;
        let own = Handle(own);
        let level = SecurityImpersonation;
        DuplicateTokenEx(
            own.0,
            TOKEN_ALL_ACCESS,
            None,
            level,
            TokenPrimary,
            &mut token,
        )?;
        let token = Handle(token);
        SetTokenInformation(token.0, TokenSessionId, (&raw const session).cast(), 4)?;
        CreateProcessAsUserW(
            Some(token.0),
            None,
            Some(PWSTR(command.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            None,
            &startup,
            &mut info,
        )?;
    }
    drop(Handle(info.hThread));
    Ok(Handle(info.hProcess))
}

unsafe extern "system" fn service_main(_: u32, args: *mut PWSTR) {
    let name = unsafe { (*args).to_string() }.unwrap();
    let is = |kind: &str| name.ends_with(kind);
    let body: &'static Body = Box::leak(Box::new(Body {
        stop: Default::default(),
        abrupt: is("abrupt"),
        moody: is("moody"),
    }));
    let context = std::ptr::from_ref(body).cast();
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(&HSTRING::from(&name), Some(control), Some(context))
    };
    let handle = handle.unwrap();
    let report = |state, accepts| {
        let shared = is("one") || is("two");
        let status = SERVICE_STATUS {
            dwServiceType: if shared {
                SERVICE_WIN32_SHARE_PROCESS
            } else {
                SERVICE_WIN32_OWN_PROCESS
            },
            dwCurrentState: state,
            dwControlsAccepted: accepts,
            dwWaitHint: 10_000,
            ..Default::default()
        };
        unsafe { SetServiceStatus(handle, &status) }.unwrap();
    };
    let exe = std::env::current_exe().unwrap();
    let worker = exe
        .parent()
        .unwrap()
        .with_file_name("Other")
        .join("worker.exe");
    let worker = worker.to_str().unwrap();
    let mut desktop = is("desktop-parent").then(|| on_the_desktop(&name, worker).unwrap());
    let kind = if is("closed-parent") {
        "closed_worker"
    } else {
        "worker"
    };
    let mut child =
        (is("parent") && desktop.is_none()).then(|| helper(worker, kind).spawn().unwrap());
    if is("closed-parent") {
        keep_everyone_out().unwrap();
    }
    let accepts = if is("deaf") { 0 } else { SERVICE_ACCEPT_STOP };
    report(SERVICE_RUNNING, accepts);
    while !body.stop.load(std::sync::atomic::Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
    }
    report(SERVICE_STOP_PENDING, 0);
    if is("slow") {
        std::thread::sleep(Duration::from_secs(3));
    }
    while is("stuck") {
        std::thread::sleep(Duration::from_secs(1));
    }
    if let Some(child) = child.as_mut().filter(|_| !is("orphan-parent")) {
        let _ = child.kill();
    }
    if let Some(h) = desktop.take() {
        let _ = unsafe { TerminateProcess(h.0, 1) };
    }
    report(SERVICE_STOPPED, 0);
}

#[test]
#[ignore = "only started by the test service"]
fn worker() {
    std::thread::sleep(Duration::from_secs(120));
}
