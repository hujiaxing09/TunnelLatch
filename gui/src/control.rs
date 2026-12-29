use crate::process::{self, Process};
use anyhow::{Context, Result, ensure};
use eframe::egui::Context as Gui;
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
    network::{self, Adapter},
    pipe,
    policy::Snapshot,
};
use windows::Win32::System::Com::*;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub installed: bool,
    pub policy: Option<Snapshot>,
    pub error: String,
    pub adapters: Vec<Adapter>,
    pub groups: Vec<process::ProcessGroup>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Status {
    Offline,
    Off,
    Blocked,
    Active,
}
impl Report {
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
            Status::Blocked => "仅保留阻断",
            Status::Active => "保护已开启",
        }
    }

    fn read(cached: Option<&Self>) -> Self {
        let mut report = Self::default();
        let result = (|| -> Result<()> {
            report.installed = pipe::service_status()?.is_some();
            ensure!(
                report.installed,
                "请运行 TunnelLatch 安装程序以安装后台服务"
            );
            let snapshot: Snapshot =
                toml::from_str(&pipe::request("snapshot")?).context("请确认界面与服务版本一致")?;
            ensure!(snapshot.standard, "请安装配套的标准版后台服务");
            if let Some(old) = cached
                && old.error.is_empty()
                && let Some(policy) = &old.policy
                && policy.paths == snapshot.paths
                && policy.enabled == snapshot.enabled
                && policy.families == snapshot.families
                && policy.waiting == snapshot.waiting
            {
                report.groups.clone_from(&old.groups);
                report.policy = Some(snapshot);
                return Ok(());
            }
            let groups = process::list(&snapshot.paths).map(|rows| {
                process::monitor(
                    rows,
                    snapshot.families.as_ref().unwrap_or(&Default::default()),
                )
            });
            report.policy = Some(snapshot);
            report.groups = groups.context("进程列表读取失败")?;
            Ok(())
        })();
        if let Err(e) = result {
            report.error = format!("{e:#}");
        }
        match network::adapters() {
            Ok(list) => report.adapters = list,
            Err(e) => report.error = format!("网卡读取失败  {e:#}"),
        }
        report
    }
}

#[derive(Clone)]
pub enum Action {
    Edit(String),
    Batch(String),
    Launch(String),
    End(Process),
    Refresh,
    Network,
}

impl Action {
    fn apply(&self) -> Result<String> {
        match self {
            Self::Batch(command) => crate::batch::submit(command, pipe::request),
            Self::Edit(cmd) => {
                let (op, arg) = cmd.split_once(' ').unwrap_or((cmd, ""));
                pipe::request(cmd)?;
                Ok(match op {
                    "add" => format!("已添加 {}", process::name(arg)),
                    "remove-path" => format!("已移除 {}", process::name(arg)),
                    "remove-family" => format!(
                        "已移除 {} 及其子程序",
                        process::name(arg.split('|').next().unwrap_or_default())
                    ),
                    "select" => "已更新网卡和地址设置".into(),
                    "disable" => "已停用保护，程序可直接联网".into(),
                    _ => "已提交保护策略，请查看各程序的授权状态".into(),
                })
            }
            Self::Launch(path) => {
                pipe::request(&format!("prepare {path}"))?;
                process::launch(path).context("资源管理器未能启动程序")?;
                Ok(format!("已请求启动 {}", process::name(path)))
            }
            Self::End(p) => {
                let now: Snapshot = toml::from_str(&pipe::request("snapshot")?)?;
                ensure!(now.contains(&p.path), "该程序已不在保护列表");
                process::terminate(p)?;
                Ok(format!(
                    "已请求结束 {} · PID {}",
                    process::name(&p.path),
                    p.pid
                ))
            }
            Self::Refresh | Self::Network => Ok(String::new()),
        }
    }
}

pub struct Update {
    pub report: Report,
    pub reply: Option<Result<String>>,
}

fn network_changed(pending: &AtomicBool, wake: &Sender<Action>) {
    if !pending.swap(true, Ordering::Relaxed) {
        let _ = wake.send(Action::Network);
    }
}

pub fn start(ctx: Gui) -> (Sender<Action>, Receiver<Update>) {
    let (commands, jobs) = mpsc::channel();
    let (tx, rx) = mpsc::channel();
    let wake = commands.clone();
    thread::spawn(move || {
        let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        let pending = Arc::new(AtomicBool::new(false));
        let flag = pending.clone();
        let _watch = network::Watch::start(move || network_changed(&flag, &wake));
        let mut previous = None;
        let mut next_full = Instant::now();
        loop {
            let mut job = jobs.recv_timeout(next_full.saturating_duration_since(Instant::now()));
            if matches!(job, Ok(Action::Network)) {
                // A user command ends the coalescing window immediately. Its
                // own full refresh also covers the pending network change.
                job = jobs.recv_timeout(Duration::from_millis(150));
                pending.store(false, Ordering::Relaxed);
            }
            let reply = match job {
                Ok(action) => Some(action.apply()),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => break,
            };
            let report = if reply.is_some() || Instant::now() >= next_full {
                let report = Report::read(None);
                next_full = Instant::now() + Duration::from_secs(4);
                report
            } else {
                Report::read(previous.as_ref())
            };
            if reply.is_some() || previous.as_ref() != Some(&report) {
                previous = Some(report.clone());
                if tx.send(Update { report, reply }).is_err() {
                    break;
                }
                ctx.request_repaint();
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
    fn only_a_confirmed_enabled_policy_can_launch() {
        let mut r = Report::default();
        assert_eq!(r.status(), Status::Offline);
        r.policy = Some(Snapshot {
            granted: true,
            ..Default::default()
        });
        assert_eq!(r.status(), Status::Off);
        r.policy = Some(Snapshot {
            enabled: true,
            ..Default::default()
        });
        assert_eq!(r.status(), Status::Blocked);
        r.policy.as_mut().unwrap().granted = true;
        assert_eq!(r.status(), Status::Active);
    }
}
