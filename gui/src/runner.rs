//! The event loop of the interface.
use eframe::{AppCreator, NativeOptions, UserEvent};
use std::sync::Mutex;
use winit::{
    application::ApplicationHandler,
    event::{DeviceEvent, DeviceId, StartCause, WindowEvent},
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop},
    platform::run_on_demand::EventLoopExtRunOnDemand,
    window::WindowId,
};

/// After a request to repaint, eframe 0.33 polls until the window is painted.
/// Windows never paints a hidden window, so the interface would keep a whole
/// core busy while it is in the tray. Waiting is enough, as the request reaches
/// a visible window as a message, which ends the wait.
struct Patient<'a>(eframe::EframeWinitApplication<'a>);

impl ApplicationHandler<UserEvent> for Patient<'_> {
    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        self.0.about_to_wait(event_loop);
        if event_loop.control_flow() == ControlFlow::Poll {
            event_loop.set_control_flow(ControlFlow::Wait);
        }
    }
    fn new_events(&mut self, event_loop: &ActiveEventLoop, cause: StartCause) {
        self.0.new_events(event_loop, cause);
    }
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        self.0.resumed(event_loop);
    }
    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UserEvent) {
        self.0.user_event(event_loop, event);
    }
    fn window_event(&mut self, event_loop: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        self.0.window_event(event_loop, id, event);
    }
    fn device_event(&mut self, event_loop: &ActiveEventLoop, id: DeviceId, event: DeviceEvent) {
        self.0.device_event(event_loop, id, event);
    }
    fn suspended(&mut self, event_loop: &ActiveEventLoop) {
        self.0.suspended(event_loop);
    }
    fn exiting(&mut self, event_loop: &ActiveEventLoop) {
        self.0.exiting(event_loop);
    }
    fn memory_warning(&mut self, event_loop: &ActiveEventLoop) {
        self.0.memory_warning(event_loop);
    }
}

/// On a loop that is not its own, eframe only logs why it gives up, for example
/// without a usable graphics device. The user has to see that.
struct Failure(Mutex<Option<String>>);
static FAILURE: Failure = Failure(Mutex::new(None));

impl log::Log for Failure {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() == log::Level::Error && metadata.target().starts_with("eframe")
    }
    fn log(&self, record: &log::Record) {
        if self.enabled(record.metadata())
            && let Some(reason) = record
                .args()
                .to_string()
                .strip_prefix("Exiting because of error: ")
        {
            *self.0.lock().unwrap() = Some(reason.to_owned());
        }
    }
    fn flush(&self) {}
}

pub fn run(name: &str, options: NativeOptions, creator: AppCreator) -> anyhow::Result<()> {
    if log::set_logger(&FAILURE).is_ok() {
        log::set_max_level(log::LevelFilter::Error);
    }
    let mut event_loop = EventLoop::with_user_event().build()?;
    let mut app = Patient(eframe::create_native(name, options, creator, &event_loop));
    event_loop.run_app_on_demand(&mut app)?;
    match FAILURE.0.lock().unwrap().take() {
        Some(reason) => Err(anyhow::anyhow!(reason)),
        None => Ok(()),
    }
}
