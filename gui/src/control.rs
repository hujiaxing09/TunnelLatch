use crate::{
    owner,
    package::{self, Launch},
    process,
    tasks::{self, Target},
};
use anyhow::{Context, Result, ensure};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant},
};
use tunnellatch::{
    network::{self, Adapter, Identity},
    pipe,
    policy::Snapshot,
};
use windows::Win32::System::Com::*;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub installed: bool,
    pub policy: Option<Snapshot>,
    pub error: String,
    /// None means the adapters could not be read, not that there are none.
    pub adapters: Option<Vec<Adapter>>,
    /// None means the process list could not be read, not that it is empty.
    pub groups: Option<Vec<process::ProcessGroup>>,
    pub unreadable: Vec<String>,
    /// Usage and rights of the processes in `groups`.
    pub details: tasks::Details,
    pub owners: owner::Owners,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Running {
    Unknown,
    No,
    Count(usize),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Status {
    Offline,
    Off,
    Blocked,
    Active,
}
/// How urgent the status is. The window, its icon and the tray share it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub enum Tone {
    /// Nothing is protected yet, or the first answer is still pending.
    #[default]
    Idle,
    Ok,
    Warn,
    Alert,
}
impl Tone {
    pub const ALL: [Self; 4] = [Self::Idle, Self::Ok, Self::Warn, Self::Alert];
}

/// What this window can say about the chosen adapter. The service decides on
/// its own whether traffic is allowed.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Link {
    Unknown,
    Missing,
    Waiting,
    Ready,
}

impl Report {
    pub fn link(&self, id: &Identity) -> Link {
        match &self.adapters {
            None => Link::Unknown,
            Some(list) => match list.iter().find(|a| a.identity == *id) {
                None => Link::Missing,
                Some(a) if a.ipv4 => Link::Ready,
                Some(_) => Link::Waiting,
            },
        }
    }

    pub fn tone(&self) -> Tone {
        match (self.status(), &self.policy) {
            (Status::Blocked, _) => Tone::Alert,
            // Green needs every listed program online through the adapter.
            (Status::Active, Some(s)) if s.waiting.is_empty() && s.unconfirmed.is_empty() => {
                Tone::Ok
            }
            (Status::Active, _) => Tone::Warn,
            (Status::Offline, _) if !self.error.is_empty() => Tone::Warn,
            (Status::Offline | Status::Off, _) => Tone::Idle,
        }
    }

    pub fn status(&self) -> Status {
        match &self.policy {
            None => Status::Offline,
            Some(s) if !s.enabled => Status::Off,
            Some(s) if s.granted => Status::Active,
            Some(_) => Status::Blocked,
        }
    }

    pub fn label(&self) -> &'static str {
        match self.status() {
            Status::Offline if self.error.is_empty() => "正在连接服务",
            Status::Offline if !self.installed => "尚未安装服务",
            Status::Offline => "保护状态未知",
            Status::Off => "保护未开启",
            _ if self.policy.as_ref().is_some_and(|s| !s.waiting.is_empty()) => "等待旧实例退出",
            Status::Active
                if self
                    .policy
                    .as_ref()
                    .is_some_and(|s| !s.unconfirmed.is_empty()) =>
            {
                "部分程序需要处理"
            }
            Status::Blocked
                if self
                    .policy
                    .as_ref()
                    .is_some_and(|s| !s.unconfirmed.is_empty()) =>
            {
                "路径需要核对"
            }
            Status::Blocked => "仅保留阻断",
            Status::Active => "保护已开启",
        }
    }

    /// Whether anything but the usage of the processes is different. Programs
    /// that are at work change that all the time.
    pub fn differs(&self, old: &Self) -> bool {
        let Self {
            installed,
            policy,
            error,
            adapters,
            groups,
            unreadable,
            details: _,
            owners,
        } = self;
        *installed != old.installed
            || *policy != old.policy
            || *error != old.error
            || *adapters != old.adapters
            || *groups != old.groups
            || *unreadable != old.unreadable
            || *owners != old.owners
    }

    /// Protected instances of a main program and its saved children.
    pub fn running(&self, root: &str) -> Running {
        let Some(groups) = &self.groups else {
            return Running::Unknown;
        };
        let key = tunnellatch::wfp::lower(root);
        let count = groups
            .iter()
            .find(|g| g.root == key)
            .map_or(0, |g| 1 + g.others.len() - g.unlisted());
        if count > 0 {
            return Running::Count(count);
        }
        let children = self.policy.as_ref().and_then(|s| s.members(root));
        let unknown = std::iter::once(&key)
            .chain(children.into_iter().flatten())
            .any(|path| {
                self.unreadable
                    .contains(&tunnellatch::wfp::lower(process::name(path)))
            });
        if unknown {
            Running::Unknown
        } else {
            Running::No
        }
    }

    fn fail(&mut self, error: String) {
        if !self.error.is_empty() {
            self.error.push('\n');
        }
        self.error.push_str(&error);
    }

    /// `light` leaves out the processes, which only the window shows.
    fn read(cached: Option<&Self>, meter: &mut tasks::Meter, light: bool) -> Self {
        let mut report = Self::default();
        let result = (|| -> Result<()> {
            report.installed = pipe::service_status()?.is_some();
            ensure!(
                report.installed,
                "请运行 TunnelLatch 安装程序以安装后台服务"
            );
            let snapshot: Snapshot = toml::from_str(&pipe::request("snapshot")?)
                .context("界面与后台服务的版本不一致，请重新运行安装程序")?;
            if light {
                report.policy = Some(snapshot);
                return Ok(());
            }
            if let Some(old) = cached
                && old.error.is_empty()
                && old.groups.is_some()
                && let Some(policy) = &old.policy
                && policy.paths == snapshot.paths
                && policy.scopes == snapshot.scopes
                && policy.enabled == snapshot.enabled
                && policy.families == snapshot.families
                && policy.waiting == snapshot.waiting
            {
                report.groups.clone_from(&old.groups);
                report.unreadable.clone_from(&old.unreadable);
                report.details.clone_from(&old.details);
                report.owners.clone_from(&old.owners);
                report.policy = Some(snapshot);
                return Ok(());
            }
            let trees = snapshot.trees();
            let listing = tasks::list(&snapshot);
            let policy = report.policy.insert(snapshot);
            let listing = listing.context("进程列表读取失败，运行状态未知")?;
            let groups = process::monitor(listing.rows, &policy.families, &trees);
            report.details = meter.read(&groups);
            report.owners = owner::read(&groups, policy, &process::windows_root());
            report.groups = Some(groups);
            report.unreadable = listing.unreadable;
            Ok(())
        })();
        if let Err(e) = result {
            report.fail(format!("{e:#}"));
        }
        match network::adapters() {
            Ok(list) => report.adapters = Some(list),
            Err(e) => report.fail(format!("网卡读取失败  {e:#}")),
        }
        report
    }
}

/// What came of an action.
#[derive(Debug)]
pub enum Reply {
    Done(String),
    /// Nothing was started yet.
    Choose(package::Choice),
}

#[derive(Clone)]
pub enum Action {
    Edit(String),
    Batch(String),
    /// The second part is the entry of a package that the user has chosen.
    Launch(String, Option<String>),
    End(Target),
    /// Show a file in its folder.
    Locate(String),
    /// The result of an action that ran beside the others.
    Done(Result<String, String>),
    Refresh,
    Network,
}

impl Action {
    /// Name of the button that confirms this action.
    pub fn verb(&self) -> &'static str {
        let command = match self {
            Self::Edit(command) => command.split(' ').next().unwrap_or_default(),
            Self::End(target) if target.service.is_some() => "stop",
            Self::End(_) => "end",
            _ => "",
        };
        match command {
            "add" => "添加",
            "remove-path" | "remove-family" => "移除",
            "select" => "切换",
            "loopback" => "保存",
            "disable" => "停用保护",
            "end" => "结束进程",
            "stop" => "停止服务",
            _ => "确认",
        }
    }

    fn apply(&self) -> Result<Reply> {
        let done = match self {
            Self::Batch(command) => crate::batch::submit(command, pipe::request)?,
            Self::Edit(cmd) => {
                let (op, arg) = cmd.split_once(' ').unwrap_or((cmd, ""));
                pipe::request(cmd)?;
                match op {
                    "add" => format!("已添加 {}", process::name(arg)),
                    "cover" => format!("已更新 {} 的保护范围", process::name(arg)),
                    "remove-path" => format!("已移除 {}", process::name(arg)),
                    "remove-family" => format!(
                        "已移除 {} 及其子程序",
                        process::name(arg.split('|').next().unwrap_or_default())
                    ),
                    "select" => "已更新网卡和地址设置".into(),
                    "loopback" => "已更新本机回环访问设置".into(),
                    "disable" => "已停用保护，程序可直接联网".into(),
                    _ => "已提交保护策略，请查看各程序的授权状态".into(),
                }
            }
            Self::Launch(path, entry) => {
                let state = pipe::request(&format!("prepare {path}"))?;
                let state: Snapshot = toml::from_str(&state)?;
                if package::is(path) {
                    match package::launch(path, entry.as_deref(), &state)? {
                        Launch::Started(title) => format!("已请求启动 {title}"),
                        Launch::Choose(choice) => return Ok(Reply::Choose(choice)),
                    }
                } else {
                    let image = current_image(&state, path)?;
                    process::launch(&image).context("资源管理器未能启动程序")?;
                    format!("已请求启动 {}", process::name(path))
                }
            }
            Self::End(target) => {
                let now: Snapshot = toml::from_str(&pipe::request("snapshot")?)?;
                tasks::end(target, &now)?
            }
            Self::Locate(path) => {
                process::locate(path).context("无法打开文件位置")?;
                String::new()
            }
            Self::Done(result) => result.clone().map_err(anyhow::Error::msg)?,
            Self::Refresh | Self::Network => String::new(),
        };
        Ok(Reply::Done(done))
    }
}

/// An update may have replaced the registered folder. Only look below the one
/// that the same rule covers.
fn current_image(state: &Snapshot, path: &str) -> Result<String> {
    if std::path::Path::new(path).is_file() {
        return Ok(path.into());
    }
    let found = state
        .scope_of(path)
        .and_then(|scope| tunnellatch::scope::latest(scope, process::name(path)))
        .context("程序已不在原位置，请从开始菜单启动，或重新添加")?;
    let found = found.to_str().context("文件名不是有效的 Unicode")?;
    ensure!(state.contains(found), "新版本不在保护范围内");
    Ok(found.into())
}

pub struct Update {
    pub report: Report,
    pub reply: Option<Result<Reply>>,
}

fn network_changed(pending: &AtomicBool, wake: &Sender<Action>) {
    if !pending.swap(true, Ordering::Relaxed) {
        let _ = wake.send(Action::Network);
    }
}

/// `notify` runs after every update. `light` can change at any time.
pub fn start(
    light: Arc<AtomicBool>,
    notify: impl Fn() + Send + 'static,
) -> (Sender<Action>, Receiver<Update>) {
    let (commands, jobs) = mpsc::channel();
    let (tx, rx) = mpsc::channel();
    let wake = commands.clone();
    let back = commands.clone();
    thread::spawn(move || {
        let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        let pending = Arc::new(AtomicBool::new(false));
        let flag = pending.clone();
        let _watch = network::Watch::start(move || network_changed(&flag, &wake));
        let mut previous = None;
        let mut next_full = Instant::now();
        let mut meter = tasks::Meter::default();
        loop {
            let mut job = jobs.recv_timeout(next_full.saturating_duration_since(Instant::now()));
            if matches!(job, Ok(Action::Network)) {
                // A user command ends the coalescing window immediately. Its
                // own full refresh also covers the pending network change.
                job = jobs.recv_timeout(Duration::from_millis(150));
                pending.store(false, Ordering::Relaxed);
            }
            let reply = match job {
                // A service can take a while to stop. The status has to stay
                // current meanwhile, so the answer comes as another job.
                Ok(action @ Action::End(_)) => {
                    let back = back.clone();
                    thread::spawn(move || {
                        let result = match action.apply() {
                            Ok(Reply::Done(text)) => Ok(text),
                            Ok(Reply::Choose(_)) => Ok(String::new()),
                            Err(e) => Err(format!("{e:#}")),
                        };
                        let _ = back.send(Action::Done(result));
                    });
                    None
                }
                Ok(action) => Some(action.apply()),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break,
            };
            let light = light.load(Ordering::Relaxed);
            let report = if reply.is_some() || Instant::now() >= next_full {
                let report = Report::read(None, &mut meter, light);
                next_full = Instant::now() + Duration::from_secs(4);
                report
            } else {
                Report::read(previous.as_ref(), &mut meter, light)
            };
            if reply.is_some() || previous.as_ref() != Some(&report) {
                previous = Some(report.clone());
                if tx.send(Update { report, reply }).is_err() {
                    break;
                }
                notify();
            }
        }
        if com.is_ok() {
            unsafe {
                CoUninitialize();
            }
        }
    });
    (commands, rx)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn network_burst_keeps_one_wakeup_and_user_order() {
        let (tx, rx) = mpsc::channel();
        let pending = AtomicBool::new(false);
        for cmd in ["enable", "disable"] {
            for _ in 0..1000 {
                network_changed(&pending, &tx);
            }
            tx.send(Action::Edit(cmd.into())).unwrap();
        }
        assert!(matches!(rx.try_recv(), Ok(Action::Network)));
        for expected in ["enable", "disable"] {
            assert!(matches!(rx.try_recv(), Ok(Action::Edit(cmd)) if cmd == expected));
        }
        assert!(rx.try_recv().is_err());
        pending.store(false, Ordering::Relaxed);
        network_changed(&pending, &tx);
        assert!(matches!(rx.try_recv(), Ok(Action::Network)));
    }
    #[test]
    fn usage_alone_makes_no_difference_outside_the_monitor() {
        let old = Report::default();
        let mut new = old.clone();
        new.details.insert((1, 1), Default::default());
        assert!(new != old && !new.differs(&old));
        new.groups = Some(Vec::new());
        assert!(new.differs(&old));
    }
    #[test]
    fn launches_the_updated_version_inside_the_same_scope_only() {
        let dir = std::env::temp_dir().join(format!("tl-launch-{}", std::process::id()));
        for version in ["1.0", "2.0"] {
            std::fs::create_dir_all(dir.join(version)).unwrap();
        }
        let new = dir.join("2.0").join("Tool.exe");
        std::fs::write(&new, "").unwrap();
        let old = dir.join("1.0").join("tool.exe").display().to_string();
        let mut state = Snapshot {
            paths: vec![old.clone()],
            scopes: vec![format!("{}\\", dir.display())],
            ..Default::default()
        };
        assert_eq!(
            current_image(&state, &old).unwrap(),
            new.display().to_string()
        );
        state.scopes = vec![String::new()];
        assert!(current_image(&state, &old).is_err());
        std::fs::write(&old, "").unwrap();
        assert_eq!(current_image(&state, &old).unwrap(), old);
        std::fs::remove_dir_all(dir).unwrap();
    }
    /// Lab scripts say what to start, and what has to run then or why not.
    #[test]
    #[ignore = "disposable Windows desktop only, see lab/TestPackage.ps1"]
    fn isolated_launch_like_the_button() -> Result<()> {
        let get = |name: &str| std::env::var(name).unwrap_or_default();
        let path = get("TL_TEST_LAUNCH");
        ensure!(!path.is_empty(), "test not enabled");
        let (starts, refused, scope) = (
            get("TL_TEST_STARTS"),
            get("TL_TEST_REFUSED"),
            get("TL_TEST_SCOPE"),
        );
        // `id=name=color` of every entry that has to be offered, and the ID of
        // the one that the user picks.
        let (offers, pick) = (get("TL_TEST_OFFERS"), get("TL_TEST_PICK"));
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.ok()?;
        let scope = scope.trim_end_matches('*');
        let launch = |entry: Option<&str>| -> Result<Reply> {
            if scope.is_empty() {
                return Action::Launch(path.clone(), entry.map(str::to_owned)).apply();
            }
            let state = Snapshot {
                paths: vec![path.clone()],
                scopes: vec![scope.trim_matches('-').into()],
                ..Default::default()
            };
            // An update that finishes after the last check.
            let update = get("TL_TEST_UPDATE");
            let install = || {
                if !update.is_empty() {
                    let command = format!("Add-AppxPackage -ForceApplicationShutdown '{update}'");
                    let done = std::process::Command::new("powershell.exe")
                        .args(["-NoProfile", "-Command", &command])
                        .status();
                    assert!(done.unwrap().success(), "the update was not installed");
                }
            };
            package::launch_after(&path, entry, &state, install).map(|launch| match launch {
                Launch::Started(title) => Reply::Done(title),
                Launch::Choose(choice) => Reply::Choose(choice),
            })
        };
        let before = running(&starts)?;
        let clock = Instant::now();
        let mut result = launch(None);
        println!("{result:#?} after {} ms", clock.elapsed().as_millis());
        if !offers.is_empty() {
            let Ok(Reply::Choose(choice)) = result else {
                anyhow::bail!("there was no choice");
            };
            let mut found = Vec::new();
            for entry in &choice.entries {
                let app = entry.id.split_once('!').unwrap().1;
                let icon = format!("{}{}", crate::app_icon::ENTRIES, entry.id);
                found.push(format!("{app}={}={}", entry.title, color(&icon)));
            }
            found.sort();
            ensure!(found == offers.split('|').collect::<Vec<_>>(), "{found:?}");
            thread::sleep(Duration::from_secs(1));
            ensure!(running(&starts)? == before, "started without a choice");
            let wanted = format!("!{pick}");
            let entry = choice.entries.iter().find(|e| e.id.ends_with(&wanted));
            result = launch(Some(&entry.context("no such entry")?.id));
            println!("{result:?}");
        }
        if !refused.is_empty() {
            let e = format!("{:#}", result.err().context("it was started")?);
            let reason = match refused.as_str() {
                "permit" => "未获得该程序的联网授权",
                "waiting" => "旧实例",
                "scope" => "只保护当前版本",
                "hidden" => "没有登记此应用的入口",
                "missing" => "没有安装此应用包",
                _ => anyhow::bail!("unknown reason {refused}"),
            };
            ensure!(e.contains(reason), "another reason");
            ensure!(!package::is(&path) || scope.is_empty() || e.contains("开始菜单"));
            thread::sleep(Duration::from_secs(1));
            ensure!(running(&starts)? == before, "it was started anyway");
            return Ok(());
        }
        ensure!(matches!(result?, Reply::Done(_)), "there was a choice");
        for _ in 0..100 {
            thread::sleep(Duration::from_millis(100));
            let rows = process::list(std::slice::from_ref(&starts), &[])?.rows;
            if let Some(p) = rows.into_iter().find(|p| p.protected) {
                let identity = package::identity(p.pid);
                println!("{p:?} {identity:?}");
                ensure!(package::same_user_as_the_desktop(p.pid)?);
                let state = Snapshot {
                    paths: vec![starts.clone()],
                    ..Default::default()
                };
                let target = Target {
                    process: p,
                    service: None,
                };
                println!("{}", tasks::end(&target, &state)?);
                ensure!(identity.is_some() == package::is(&path), "package identity");
                ensure!(pick.is_empty() || identity.unwrap().ends_with(&format!("!{pick}")));
                return Ok(());
            }
        }
        anyhow::bail!("{starts} is not running")
    }
    /// Programs that were started from the folder of this one.
    fn running(program: &str) -> Result<usize> {
        let Some((folder, _)) = program.rsplit_once('\\') else {
            return Ok(0);
        };
        let tree = tunnellatch::wfp::lower(&format!("{folder}\\"));
        let trees = [(tree, tunnellatch::wfp::lower(program))];
        let rows = process::list(&[program.to_owned()], &trees)?.rows;
        Ok(rows.iter().filter(|p| p.protected).count())
    }
    /// The tile of a listed program, whose file can be that of an old version.
    #[test]
    #[ignore = "disposable Windows desktop only, see lab/TestPackage.ps1"]
    fn isolated_icon_of_a_package() -> Result<()> {
        let path = std::env::var("TL_TEST_ICON")?;
        let clock = Instant::now();
        let color = color(&path);
        println!("{path} is {color} after {} ms", clock.elapsed().as_millis());
        ensure!(color == std::env::var("TL_TEST_COLOR")?);
        Ok(())
    }
    /// The color in the middle of the icon.
    fn color(path: &str) -> &'static str {
        let path = path.to_owned();
        let icon = thread::spawn(move || crate::app_icon::load(&path));
        let Some(icon) = icon.join().unwrap() else {
            return "none";
        };
        let [w, h] = icon.size;
        match icon[(w / 2, h / 2)].to_array() {
            [200..=255, 0..=50, 0..=50, 255] => "red",
            [0..=50, 0..=50, 200..=255, 255] => "blue",
            other => {
                println!("{other:?}");
                "other"
            }
        }
    }
    #[test]
    fn unreadable_processes_are_never_reported_as_stopped() {
        let root = r"C:\App\Main.exe";
        let mut r = Report {
            policy: Some(Snapshot {
                paths: vec![root.into(), r"D:\Helper.exe".into()],
                families: [(root.into(), vec![r"D:\Helper.exe".into()])].into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(r.running(root), Running::Unknown);
        r.groups = Some(vec![]);
        assert_eq!(r.running(root), Running::No);
        for exe in ["main.exe", "helper.exe"] {
            r.unreadable = vec![exe.into()];
            assert_eq!(r.running(root), Running::Unknown, "{exe}");
        }
        r.unreadable = vec!["other.exe".into()];
        assert_eq!(r.running(root), Running::No);
        // A second failure must not hide the first one.
        r.fail("a".into());
        r.fail("b".into());
        assert_eq!(r.error, "a\nb");
    }
    #[test]
    fn only_a_confirmed_enabled_policy_can_launch() {
        let mut r = Report::default();
        assert_eq!((r.status(), r.tone()), (Status::Offline, Tone::Idle));
        r.error = "x".into();
        assert_eq!(r.tone(), Tone::Warn);
        r.policy = Some(Snapshot {
            granted: true,
            ..Default::default()
        });
        assert_eq!((r.status(), r.tone()), (Status::Off, Tone::Idle));
        r.policy = Some(Snapshot {
            enabled: true,
            ..Default::default()
        });
        assert_eq!((r.status(), r.tone()), (Status::Blocked, Tone::Alert));
        r.policy.as_mut().unwrap().granted = true;
        assert_eq!(r.status(), Status::Active);
        assert_eq!((r.label(), r.tone()), ("保护已开启", Tone::Ok));
        // One unconfirmed image keeps the others online, but never looks fine.
        r.policy.as_mut().unwrap().unconfirmed = vec![0];
        assert_eq!((r.label(), r.tone()), ("部分程序需要处理", Tone::Warn));
        r.policy.as_mut().unwrap().waiting = vec![0];
        assert_eq!(r.tone(), Tone::Warn);
        r.policy.as_mut().unwrap().granted = false;
        assert_eq!(r.tone(), Tone::Alert);
    }
}
