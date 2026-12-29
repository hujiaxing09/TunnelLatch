use crate::{
    network::{self, Grant},
    pipe,
    policy::{self, Base, Config},
    wfp,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::SeqCst},
        mpsc::{self, Receiver, RecvTimeoutError, Sender},
    },
    thread,
    time::{Duration, Instant},
};
use windows_service::service::{PowerEventParam, ServiceControl};

// An update publishes its invalidation before the worker can consume the wakeup.
#[derive(Default)]
struct Revision {
    serial: AtomicU64,
    pending: AtomicBool,
    asleep: AtomicBool,
    stopping: AtomicBool,
}
impl Revision {
    fn valid(&self, n: u64) -> bool {
        self.serial.load(SeqCst) == n
            && !self.asleep.load(SeqCst)
            && !self.pending.load(SeqCst)
            && !self.stopping.load(SeqCst)
    }
    fn invalidate(&self) -> bool {
        self.serial.fetch_add(1, SeqCst);
        !self.pending.swap(true, SeqCst)
    }
}

struct Gate<T> {
    lease: Option<(u64, Grant, T)>,
    reason: String,
}
impl<T> Gate<T> {
    fn closed() -> Self {
        Self {
            lease: None,
            reason: "启动检查".into(),
        }
    }
    fn revoke(&mut self, reason: &str) {
        if self.lease.take().is_some() {
            tracing::info!(%reason,"动态授权已撤销");
        }
        self.reason = reason.to_owned();
    }
    fn granted(&self, revision: &Revision) -> bool {
        self.lease
            .as_ref()
            .is_some_and(|(n, _, _)| revision.valid(*n))
    }
    fn audit(&mut self, check: impl FnOnce(&T) -> Result<()>) -> Result<()> {
        if let Some((_, _, lease)) = &self.lease
            && let Err(e) = check(lease)
        {
            self.revoke(&format!("策略复核失败，已撤销授权。{e:#}"));
            return Err(e);
        }
        Ok(())
    }
    fn refresh(
        &mut self,
        revision: &Revision,
        probe: impl FnOnce() -> Result<Grant>,
        issue: impl FnOnce(Grant, u64) -> Result<T>,
    ) -> Result<()> {
        let n = revision.serial.load(SeqCst);
        let result = (|| {
            ensure!(revision.valid(n), "等待网络或电源事件稳定");
            let grant = probe()?;
            ensure!(revision.valid(n), "检查结果已过期");
            if self
                .lease
                .as_ref()
                .is_some_and(|(v, g, _)| *v == n && *g == grant)
            {
                return Ok(());
            }
            self.revoke("重新验证");
            let lease = issue(grant, n)?;
            ensure!(revision.valid(n), "授权提交期间状态已变更");
            self.lease = Some((n, grant, lease));
            self.reason = format!(
                "已提交网络接口授权，LUID={} IPv4=true IPv6=blocked",
                grant.luid
            );
            tracing::info!(epoch = n, ?grant, "已提交授权");
            Ok(())
        })();
        if let Err(e) = &result {
            self.revoke(&format!("{e:#}"));
        }
        result
    }
}

enum Event {
    Change,
    Stop,
    PipeError(String),
    Command(String, Instant, Sender<Result<String>>),
}
#[derive(Clone)]
pub struct Signals {
    tx: Sender<Event>,
    revision: Arc<Revision>,
}
impl Signals {
    fn changed(&self) {
        if self.revision.invalidate() {
            let _ = self.tx.send(Event::Change);
        }
    }
    pub fn handle(&self, control: ServiceControl) -> bool {
        match control {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                self.revision.stopping.store(true, SeqCst);
                let _ = self.tx.send(Event::Stop);
            }
            ServiceControl::PowerEvent(p) => {
                match p {
                    PowerEventParam::Suspend => self.revision.asleep.store(true, SeqCst),
                    PowerEventParam::ResumeAutomatic
                    | PowerEventParam::ResumeCritical
                    | PowerEventParam::ResumeSuspend
                    | PowerEventParam::QuerySuspendFailed => {
                        self.revision.asleep.store(false, SeqCst)
                    }
                    _ => {}
                }
                self.changed();
            }
            ServiceControl::Interrogate => {}
            _ => return false,
        }
        true
    }
}

pub struct Worker {
    signals: Signals,
    rx: Receiver<Event>,
    installed: Base,
    waiting: Vec<usize>,
}
impl Worker {
    pub fn channel() -> (Self, Signals) {
        let (tx, rx) = mpsc::channel();
        let signals = Signals {
            tx,
            revision: Arc::default(),
        };
        (
            Self {
                signals: signals.clone(),
                rx,
                installed: Base::default(),
                waiting: Vec::new(),
            },
            signals,
        )
    }
    fn check_instances(&mut self, gate: &mut Gate<wfp::Lease>, config: &Config) -> bool {
        let pending = if config.enabled {
            crate::process::waiting(&config.apps).unwrap_or_else(|e| {
                tracing::error!(error=%e, "无法核对启用前的进程，暂不授权");
                (0..config.apps.len()).collect()
            })
        } else {
            Vec::new()
        };
        if self.waiting == pending {
            return false;
        }
        gate.revoke("待退出的程序发生变化");
        self.waiting = pending;
        true
    }
    fn refresh(&mut self, gate: &mut Gate<wfp::Lease>, config: &Config) -> Result<()> {
        let base = config.base();
        if base.ids != self.installed.ids {
            gate.revoke("应用身份变更");
        } else if gate.lease.is_some() && !gate.granted(&self.signals.revision) {
            gate.revoke("网络或电源事件");
        }
        if let Err(e) = gate.audit(|lease| lease.audit(&base.ids)) {
            tracing::error!(error=%e, "策略复核失败，仅修复拒绝，等待下次验证");
            wfp::replace_base(&base.ids)?;
            return Ok(());
        }
        if config.enabled && gate.lease.is_none() {
            wfp::replace_base(&base.ids)?;
        }
        self.installed = base;
        self.check_network(gate, config);
        Ok(())
    }
    fn check_network(&self, gate: &mut Gate<wfp::Lease>, config: &Config) {
        if !config.enabled {
            gate.revoke("已停用");
            return;
        }
        let rev = &self.signals.revision;
        let previous = gate.reason.clone();
        let result = gate.refresh(
            rev,
            || {
                if let Some(issue) = &self.installed.issue {
                    bail!("{issue}");
                }
                ensure!(
                    self.waiting.len() < config.apps.len(),
                    "已下发阻断，请完全退出启用前运行的程序，等待自动授权"
                );
                network::verify(
                    config.interface.as_ref().context("未选接口")?,
                    &network::adapters()?,
                    config.source,
                )
            },
            |grant, n| wfp::authorize(&self.installed.ids, &self.waiting, grant, || rev.valid(n)),
        );
        if let Err(e) = result
            && previous != gate.reason
        {
            tracing::warn!(error=%e,"仅保留拒绝");
        }
    }
    fn publish(
        &mut self,
        dir: &std::path::Path,
        gate: &mut Gate<wfp::Lease>,
        config: &mut Config,
        mut new: Config,
    ) -> Result<()> {
        gate.revoke("应用保护配置变更");
        if new.enabled && !config.enabled {
            // Block the saved identities before doing any filesystem probes.
            self.installed.ids = new.ids();
            wfp::replace_base(&self.installed.ids)?;
        }
        let base = new.base();
        policy::commit(dir, &self.installed.ids, &mut new, &base)?;
        self.installed = base;
        *config = new;
        self.check_instances(gate, config);
        tracing::info!(
            enabled = config.enabled,
            applications = config.apps.len(),
            "配置已提交"
        );
        self.check_network(gate, config);
        Ok(())
    }
    pub fn run(mut self, ready: impl FnOnce() -> Result<()>) -> Result<()> {
        let dir = policy::directory()?;
        let _lock = policy::lock(&dir)?;
        let mut config = policy::load(&dir)?;
        self.installed = config.base();
        wfp::replace_base(&self.installed.ids)?;
        let signal = self.signals.clone();
        let _watch = network::Watch::start(move || signal.changed())?;
        for server in pipe::Server::bind()? {
            let sender = self.signals.tx.clone();
            thread::spawn(move || {
                let result = server.serve(|command, deadline| {
                    let (tx, rx) = mpsc::channel();
                    sender
                        .send(Event::Command(command, deadline, tx))
                        .map_err(|_| anyhow::anyhow!("服务停止"))?;
                    rx.recv_timeout(deadline.saturating_duration_since(Instant::now()))?
                });
                if let Err(e) = result {
                    let _ = sender.send(Event::PipeError(format!("{e:#}")));
                }
            });
        }
        // A blocked policy worker must not indefinitely retain a dynamic session.
        let (beat, monitor) = mpsc::channel();
        thread::spawn(move || {
            loop {
                match monitor.recv_timeout(Duration::from_secs(90)) {
                    Ok(()) => {}
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => std::process::abort(),
                }
            }
        });
        let mut gate = Gate::closed();
        self.check_instances(&mut gate, &config);
        self.check_network(&mut gate, &config);
        ready()?;
        let mode = "标准模式";
        tracing::info!(mode, "服务就绪");
        const INTERVAL: Duration = Duration::from_secs(45);
        let mut next = Instant::now() + INTERVAL;
        let mut retry = Instant::now();
        let mut settle = None;
        loop {
            beat.send(())?;
            if self.signals.revision.stopping.load(SeqCst) {
                break;
            }
            if settle.is_some_and(|at| Instant::now() >= at) {
                self.signals.revision.pending.store(false, SeqCst);
                settle = None;
                next = Instant::now();
            }
            if Instant::now() >= next {
                self.refresh(&mut gate, &config)?;
                next = Instant::now() + INTERVAL;
            }
            let mut wake = settle.unwrap_or(next).min(next);
            if !self.waiting.is_empty() {
                if Instant::now() >= retry {
                    if self.check_instances(&mut gate, &config) {
                        self.refresh(&mut gate, &config)?;
                    }
                    retry = Instant::now() + Duration::from_secs(4);
                }
                wake = wake.min(retry);
            }
            match self
                .rx
                .recv_timeout(wake.saturating_duration_since(Instant::now()))
            {
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) | Ok(Event::Stop) => break,
                Ok(Event::PipeError(e)) => bail!("管道错误 {e}"),
                Ok(Event::Change) => {
                    gate.revoke("网络或电源事件");
                    // Debounce grants only. An enable must not queue behind a sleep.
                    settle = Some(Instant::now() + Duration::from_millis(150));
                }
                Ok(Event::Command(cmd, deadline, reply)) => {
                    // Drop expired queued requests. Once a policy commit starts,
                    // let it finish even if the caller stops waiting.
                    if Instant::now() >= deadline {
                        continue;
                    }
                    if cmd == "snapshot" || cmd.starts_with("prepare ") {
                        let path = cmd.strip_prefix("prepare ");
                        if path.is_some() {
                            if !self.waiting.is_empty() {
                                self.check_instances(&mut gate, &config);
                            }
                            self.refresh(&mut gate, &config)?;
                        }
                        let result = (|| {
                            let granted = gate.granted(&self.signals.revision);
                            let reason = if !granted && gate.lease.is_some() {
                                "网络发生变化，正在重新验证"
                            } else {
                                &gate.reason
                            };
                            let mut snapshot = config.snapshot(granted, reason);
                            snapshot.waiting.clone_from(&self.waiting);
                            if let Some(path) = path {
                                ensure!(
                                    snapshot.paths.iter().any(|p| p == path),
                                    "程序不在保护列表"
                                );
                                ensure!(!snapshot.group_waiting(path), "请先完全退出本组的旧实例");
                                ensure!(granted, "未获得该程序的联网授权，请检查保护状态");
                            }
                            Ok(toml::to_string(&snapshot)?)
                        })();
                        let _ = reply.send(result);
                        continue;
                    }
                    if cmd != "status" {
                        let new = match config.edit(&cmd) {
                            Ok(c) => c,
                            Err(e) => {
                                let _ = reply.send(Err(e));
                                continue;
                            }
                        };
                        if new != config {
                            if let Err(e) = self.publish(&dir, &mut gate, &mut config, new) {
                                let _ = reply.send(Err(anyhow::anyhow!(
                                    "策略提交失败，需核对配置与规则。{e:#}"
                                )));
                                return Err(e);
                            }
                        } else if cmd == "enable" || cmd.starts_with("select ") {
                            self.refresh(&mut gate, &config)?;
                        }
                    }
                    let (state, reason) =
                        if gate.lease.is_some() && !gate.granted(&self.signals.revision) {
                            ("正在验证", "网络发生变化")
                        } else if gate.lease.is_none() && config.enabled {
                            ("仅拒绝", gate.reason.as_str())
                        } else {
                            ("策略状态", gate.reason.as_str())
                        };
                    let mut summary = config.summary();
                    for i in &self.waiting {
                        summary.push_str(&format!("{}  仅阻断，等待旧实例退出\n", i + 1));
                    }
                    let _ = reply.send(Ok(format!("{mode}  {state}  {reason}\n{summary}")));
                }
            }
        }
        gate.revoke("服务停止");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    const TEST: Grant = Grant {
        luid: 17,
        source: None,
    };
    struct Token<'a>(&'a Cell<u32>);
    impl Drop for Token<'_> {
        fn drop(&mut self) {
            self.0.set(self.0.get() + 1);
        }
    }
    #[test]
    fn failed_audit_revokes_even_if_interface_did_not_change() {
        let rev = Revision::default();
        let count = Cell::new(0);
        let mut gate = Gate::closed();
        gate.refresh(&rev, || Ok(TEST), |_, _| Ok(Token(&count)))
            .unwrap();
        gate.audit(|_| Ok(())).unwrap();
        assert!(gate.granted(&rev));
        assert!(gate.audit(|_| bail!("missing filter")).is_err());
        assert!(!gate.granted(&rev));
        assert_eq!(count.get(), 1);
        assert!(gate.reason.contains("missing filter"));
        gate.audit(|_| unreachable!()).unwrap();
    }
    #[test]
    fn revoke_on_probe_failure_and_recover() {
        let rev = Revision::default();
        let count = Cell::new(0);
        let mut gate = Gate::closed();
        gate.refresh(&rev, || Ok(TEST), |_, _| Ok(Token(&count)))
            .unwrap();
        gate.refresh(&rev, || Ok(TEST), |_, _| panic!("no needless rule churn"))
            .unwrap();
        assert!(
            gate.refresh(&rev, || bail!("interface lost"), |_, _| unreachable!())
                .is_err()
        );
        assert!(gate.lease.is_none());
        assert_eq!(count.get(), 1);
        gate.refresh(&rev, || Ok(TEST), |_, _| Ok(Token(&count)))
            .unwrap();
        drop(gate);
        assert_eq!(count.get(), 2);
    }
    #[test]
    fn invalidate_during_probe_and_commit() {
        let rev = Revision::default();
        let count = Cell::new(0);
        let mut gate = Gate::closed();
        assert!(
            gate.refresh(
                &rev,
                || {
                    rev.invalidate();
                    Ok(TEST)
                },
                |_, _| unreachable!()
            )
            .is_err()
        );
        assert!(!rev.invalidate());
        rev.pending.store(false, SeqCst);
        assert!(
            gate.refresh(
                &rev,
                || Ok(TEST),
                |_, _| {
                    rev.invalidate();
                    Ok(Token(&count))
                }
            )
            .is_err()
        );
        assert!(gate.lease.is_none());
        assert_eq!(count.get(), 1);
        rev.pending.store(false, SeqCst);
        assert!(
            gate.refresh(&rev, || Ok(TEST), |_, _| bail!("transaction failed"))
                .is_err()
        );
        assert!(gate.lease.is_none());
    }
    #[test]
    fn online_faults_and_reconnect_only_grant_the_verified_interface() {
        use crate::network::{Adapter, Identity};
        let id = Identity {
            guid: "tunnel".into(),
            description: "TUN".into(),
            kind: 53,
        };
        let ip = "10.0.0.2".parse().unwrap();
        let mut nic = Adapter {
            identity: id.clone(),
            alias: "same name".into(),
            up: true,
            luid: 42,
            ipv4: true,
            addresses: vec![ip],
        };
        let rev = Revision::default();
        let count = Cell::new(0);
        let mut gate = Gate::closed();
        let mut step =
            |list: &[Adapter], fixed, expected: Option<(u64, Option<std::net::Ipv4Addr>)>| {
                rev.invalidate();
                assert!(!gate.granted(&rev));
                gate.revoke("change");
                rev.pending.store(false, SeqCst);
                let result = gate.refresh(
                    &rev,
                    || network::verify(&id, list, fixed),
                    |_, _| Ok(Token(&count)),
                );
                assert_eq!(result.is_ok(), expected.is_some());
                assert_eq!(
                    gate.lease.as_ref().map(|(_, g, _)| (g.luid, g.source)),
                    expected
                );
            };
        step(&[nic.clone()], Some(ip), Some((42, Some(ip))));
        step(&[], Some(ip), None);
        nic.identity.guid = "other".into();
        step(&[nic.clone()], Some(ip), None);
        nic.identity = id.clone();
        nic.luid = 43;
        nic.ipv4 = false;
        step(&[nic.clone()], Some(ip), None);
        nic.ipv4 = true;
        nic.addresses = vec!["10.0.0.3".parse().unwrap()];
        step(&[nic.clone()], Some(ip), None);
        step(&[nic.clone()], None, Some((43, None)));
        nic.addresses = vec![ip];
        step(&[nic.clone()], Some(ip), Some((43, Some(ip))));
        nic.up = false;
        step(&[nic], Some(ip), None);
        assert_eq!(count.get(), 3);
    }
    #[test]
    fn event_storm_and_shutdown_cannot_restore_old_lease() {
        let (worker, sig) = Worker::channel();
        let rev = &sig.revision;
        let mut gate = Gate::closed();
        gate.refresh(rev, || Ok(TEST), |_, _| Ok(())).unwrap();
        for _ in 0..1000 {
            sig.changed();
        }
        assert!(!gate.granted(rev));
        assert!(matches!(worker.rx.try_recv(), Ok(Event::Change)));
        assert!(worker.rx.try_recv().is_err());
        rev.pending.store(false, SeqCst);
        assert!(!gate.granted(rev));
        assert!(
            gate.refresh(
                rev,
                || Ok(TEST),
                |_, _| {
                    sig.handle(ServiceControl::Shutdown);
                    Ok(())
                }
            )
            .is_err()
        );
        assert!(gate.lease.is_none());
    }
    #[test]
    fn suspend_resume_stop() {
        let (_w, s) = Worker::channel();
        let r = &s.revision;
        assert!(r.valid(0));
        s.handle(ServiceControl::PowerEvent(PowerEventParam::Suspend));
        r.pending.store(false, SeqCst);
        assert!(!r.valid(1));
        s.handle(ServiceControl::PowerEvent(PowerEventParam::ResumeAutomatic));
        r.pending.store(false, SeqCst);
        assert!(r.valid(2));
        assert!(!r.valid(0));
        s.handle(ServiceControl::Stop);
        assert!(!r.valid(2));
    }
}
