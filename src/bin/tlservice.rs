use anyhow::Result;
use std::{ffi::OsString, sync::Mutex, time::Duration};
use tunnellatch::{event_log::EventLog, pipe::SERVICE, policy, worker::Worker};
use windows_service::{
    define_windows_service,
    service::*,
    service_control_handler::{self, ServiceControlHandlerResult},
    service_dispatcher,
};

define_windows_service!(entry, service_main);

fn main() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE, entry)
}

fn service_main(_: Vec<OsString>) {
    if let Err(e) = run() {
        tracing::error!(error=%e,"服务启动或运行失败");
    }
}

fn run() -> Result<()> {
    let (worker, signals) = Worker::channel();
    let control = signals.clone();
    let scm = service_control_handler::register(SERVICE, move |event| {
        if control.handle(event) {
            ServiceControlHandlerResult::NoError
        } else {
            ServiceControlHandlerResult::NotImplemented
        }
    })?;
    let status = |state, code| {
        let starting = state == ServiceState::StartPending;
        scm.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP
                    | ServiceControlAccept::SHUTDOWN
                    | ServiceControlAccept::POWER_EVENT
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(code),
            checkpoint: starting as u32,
            wait_hint: if starting {
                Duration::from_secs(30)
            } else {
                Duration::ZERO
            },
            process_id: None,
        })
    };
    status(ServiceState::StartPending, 0)?;
    if let Ok(dir) = policy::directory()
        && let Ok(log) = EventLog::service(&dir)
    {
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(Mutex::new(log))
            .init();
    }
    let result = (|| {
        anyhow::ensure!(std::env::args_os().nth(1).is_none(), "未知服务启动参数");
        worker.run(|| Ok(status(ServiceState::Running, 0)?))
    })();
    if let Err(e) = &result {
        tracing::error!("服务错误 {e:#}");
    }
    // A nonzero code makes SCM restart the service. A requested stop must stay
    // stopped, or it would race the uninstaller and the recovery tool.
    let failed = result.is_err() && !signals.stopping();
    status(ServiceState::Stopped, failed as u32)?;
    result
}
