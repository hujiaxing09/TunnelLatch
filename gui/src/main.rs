#![windows_subsystem = "windows"]
mod app_icon;
mod batch;
mod control;
mod coverage;
mod desktop;
mod dialogs;
mod hero;
mod loopback;
mod monitor;
mod owner;
mod package;
mod picker;
mod process;
mod runner;
mod style;
mod tasks;
mod view;

use anyhow::Context as _;
use control::{Action, Reply, Report, Status, Tone, Update};
use desktop::Ask;
use eframe::egui::*;
use std::{
    cell::RefCell,
    collections::VecDeque,
    io::Write,
    rc::Rc,
    sync::mpsc::{self, Receiver, Sender},
    time::{Duration, Instant},
};
use tunnellatch::{event_log::EventLog, network::Adapter, pipe, policy};
use windows::Win32::{System::Com::*, UI::Shell::IsUserAnAdmin};

#[derive(Clone, Copy, Default, PartialEq)]
enum Page {
    #[default]
    Home,
    Processes,
    Events,
    Settings,
}
enum Dialog {
    Adapter,
    Source(Adapter),
    Confirm(String, String, Action),
    End(tasks::Target, Option<owner::Owner>),
    Process(tasks::Target, Option<owner::Owner>),
    Launch(package::Choice),
    Loopback(loopback::Edit),
    Coverage(coverage::Edit),
    Details(String),
}
#[derive(Default)]
struct Panel {
    brand: Option<(Tone, TextureHandle)>,
    icons: app_icon::Icons,
    /// The last list that could be read. A failed read changes nothing here.
    adapters: Vec<Adapter>,
    expanded: std::collections::HashSet<String>,
    expanded_families: std::collections::HashSet<String>,
    picker: Option<picker::Picker>,
    page: Page,
    /// Search text and order of the process monitor.
    query: String,
    sort: monitor::Sort,
    report: Report,
    busy: bool,
    dark: bool,
    motion: bool,
    /// Frames are drawn by the processor, so there should be fewer of them.
    software: bool,
    /// A second window can have keyboard focus while this one is still visible.
    exposed: bool,
    animation: hero::Clock,
    close_to_tray: bool,
    startup: Option<bool>,
    dialog: Option<Dialog>,
    next: Option<Action>,
    event_log: Option<EventLog>,
    logs: VecDeque<(String, String, bool)>,
    notice: Option<(Instant, String)>,
}

impl Panel {
    fn prune_icons(&mut self) {
        let (Some(policy), Some(groups)) = (&self.report.policy, &self.report.groups) else {
            // A failed read says nothing about what is still there.
            return;
        };
        // After an update, the file that runs is not the one in the rule.
        let processes = groups.iter().flat_map(|g| g.others.iter().chain([&g.main]));
        let mut paths: std::collections::HashSet<_> = processes
            .map(|p| &p.path)
            .chain(&policy.paths)
            .map(|path| tunnellatch::wfp::lower(path))
            .collect();
        if let Some(Dialog::Launch(choice)) = &self.dialog {
            for entry in &choice.entries {
                let icon = format!("{}{}", app_icon::ENTRIES, entry.id);
                paths.extend([&icon, &entry.exe].map(|p| tunnellatch::wfp::lower(p)));
            }
        }
        self.icons.keep(paths);
    }

    fn clock(&mut self, ctx: &Context, animated: bool) -> f64 {
        let (now, visible) = ctx.input(|i| {
            (
                i.time,
                i.viewport().minimized != Some(true) && (i.focused || self.exposed),
            )
        });
        let running = self.motion && animated && visible;
        if running {
            if self.software {
                ctx.request_repaint_after(Duration::from_secs_f64(1. / 30.));
            } else {
                // Let the swap chain pace frames, including on high refresh displays.
                ctx.request_repaint();
            }
        }
        let t = self.animation.advance(running.then_some(now));
        if self.motion { t } else { 2. }
    }

    fn log(&mut self, message: String, warning: bool) {
        let time = desktop::clock();
        if let Some(file) = &mut self.event_log {
            let level = if warning { "WARN" } else { "INFO" };
            let stamp = desktop::timestamp();
            let _ = file.write_all(format!("{stamp} {level} {message}\n").as_bytes());
        }
        self.logs.push_front((time, message, warning));
        self.logs.truncate(200);
    }
    fn message(&mut self, message: String, warning: bool) {
        self.log(message.clone(), warning);
        if warning {
            self.dialog = Some(Dialog::Details(message));
        } else {
            self.notice = Some((Instant::now(), message));
        }
    }
    fn receive(&mut self, update: Update, tray: Option<&tray_icon::TrayIcon>) {
        let r = update.report;
        let previous = self.report.status();
        let changed = previous != r.status()
            || self.report.error != r.error
            || self.report.policy.as_ref().map(|v| &v.reason)
                != r.policy.as_ref().map(|v| &v.reason)
            || self.report.policy.as_ref().map(|v| &v.waiting)
                != r.policy.as_ref().map(|v| &v.waiting)
            || self.report.policy.as_ref().map(|v| &v.identity_issue)
                != r.policy.as_ref().map(|v| &v.identity_issue)
            || self.report.policy.as_ref().map(|v| &v.loopback_issue)
                != r.policy.as_ref().map(|v| &v.loopback_issue);
        if changed {
            let mut info = r.label().to_owned();
            if r.status() == Status::Blocked {
                info.push_str(&format!("  ·  {}", r.policy.as_ref().unwrap().reason));
            }
            if !r.error.is_empty() {
                info.push_str(&format!("  ·  {}", r.error));
            }
            let loopback = r
                .policy
                .as_ref()
                .map(|s| s.loopback_issue.as_str())
                .unwrap_or_default();
            if !loopback.is_empty() {
                info.push_str(&format!("  ·  本机回环保持阻断  {loopback}"));
            }
            let identity = r
                .policy
                .as_ref()
                .map(|s| s.identity_issue.as_str())
                .unwrap_or_default();
            if r.status() == Status::Active && !identity.is_empty() {
                info.push_str(&format!("  ·  {identity}"));
            }
            let warning = matches!(r.status(), Status::Blocked | Status::Offline)
                || !identity.is_empty()
                || !r.error.is_empty()
                || !loopback.is_empty();
            if let Some(t) = tray {
                let _ = t.set_tooltip(Some(format!("TunnelLatch · {}", r.label())));
                if warning && (previous != Status::Offline || r.status() == Status::Blocked) {
                    desktop::notify(t, &info);
                }
            }
            self.log(info, warning);
        }
        if let Some(adapters) = &r.adapters
            && self.adapters != *adapters
        {
            let known = std::mem::replace(&mut self.adapters, adapters.clone());
            for a in adapters {
                if !known.contains(a) {
                    self.log(
                        format!(
                            "{}  ·  {}  {}",
                            a.alias,
                            if a.ipv4 {
                                "网卡就绪"
                            } else {
                                "等待连接"
                            },
                            a.addresses
                                .iter()
                                .map(ToString::to_string)
                                .collect::<Vec<_>>()
                                .join(" / ")
                        ),
                        false,
                    );
                }
            }
            for a in known {
                if !adapters.iter().any(|b| b.identity == a.identity) {
                    self.log(format!("{}  ·  网卡已移除", a.alias), true);
                }
            }
        }
        let processes_changed = self.report.groups != r.groups
            || self.report.policy.as_ref().map(|p| &p.paths) != r.policy.as_ref().map(|p| &p.paths);
        // Keep expanded rows across a failed read.
        if processes_changed && let Some(groups) = &r.groups {
            self.expanded
                .retain(|key| groups.iter().any(|g| g.root == *key));
        }
        // Saved groups can outlive every running instance. Keep their UI
        // state separate and collapse a group when new children are added.
        self.expanded_families.retain(|root| {
            let old = self.report.policy.as_ref().and_then(|s| s.members(root));
            let new = r.policy.as_ref().and_then(|s| s.members(root));
            old.zip(new).is_some_and(|(old, new)| {
                !new.is_empty() && new.iter().all(|child| old.contains(child))
            })
        });
        self.report = r;
        if processes_changed && self.picker.is_none() {
            self.prune_icons();
        }
        if let Some(reply) = update.reply {
            self.busy = false;
            match reply {
                Ok(Reply::Done(s)) if s.is_empty() => {}
                Ok(Reply::Done(s)) => self.message(s, false),
                Ok(Reply::Choose(choice)) => self.dialog = Some(Dialog::Launch(choice)),
                Err(e) => self.message(format!("{e:#}"), true),
            }
        }
    }
}

struct Window {
    panel: Panel,
    jobs: Sender<Action>,
    updates: Receiver<Update>,
    tray: Option<tray_icon::TrayIcon>,
    tray_tone: Tone,
    window_tone: Tone,
    quit: Receiver<()>,
    start_hidden: bool,
    inbox: Option<desktop::Inbox>,
}

impl Window {
    fn new(ctx: &Context, software: bool) -> anyhow::Result<Self> {
        style::fonts(ctx)?;
        let inbox = desktop::Inbox::new()?;
        let send = inbox.sender();
        let (jobs, updates) = control::start(move || send(Ask::Wake));
        let (tx, quit) = mpsc::channel();
        let tray = desktop::tray(tx, inbox.sender());
        let mut panel = Panel {
            event_log: policy::directory()
                .ok()
                .and_then(|dir| EventLog::desktop(&dir)),
            dark: desktop::preference("Dark", true),
            motion: desktop::preference("Motion", true),
            software,
            close_to_tray: desktop::preference("CloseToTray", true),
            startup: desktop::startup(None).ok(),
            ..Default::default()
        };
        if let Err(e) = &tray {
            panel.log(format!("无法创建托盘图标  {e}"), true);
        }
        Ok(Self {
            panel,
            jobs,
            updates,
            tray: tray.ok(),
            tray_tone: Tone::Idle,
            window_tone: Tone::Idle,
            quit,
            start_hidden: std::env::args().any(|a| a == "--tray"),
            inbox: Some(inbox),
        })
    }
}

impl Window {
    /// Everything that must go on while the window is hidden in the tray.
    /// Tells whether the window shows any of it.
    fn pump(&mut self) -> bool {
        if self.quit.try_recv().is_ok() {
            self.quit();
        }
        let mut shown = false;
        while let Ok(update) = self.updates.try_recv() {
            // A frame can take a while to draw without a graphics card.
            shown |= self.panel.page == Page::Processes
                || update.reply.is_some()
                || update.report.differs(&self.panel.report);
            self.panel.receive(update, self.tray.as_ref());
        }
        let tone = self.panel.report.tone();
        if let Some(tray) = &self.tray
            && self.tray_tone != tone
            && let Ok(icon) = desktop::status_icon(tone)
            && tray.set_icon(Some(icon)).is_ok()
        {
            // After a failure, for example while Explorer restarts, the next
            // update tries again.
            self.tray_tone = tone;
        }
        shown
    }

    /// Settings are saved as they change and the service runs on its own, so
    /// nothing is left to finish. Closing the window instead would need a
    /// frame, which a hidden window never gets.
    fn quit(&mut self) -> ! {
        if let Some(tray) = self.tray.take() {
            desktop::remove_tray(tray);
        }
        std::process::exit(0);
    }
}

/// The window is shared with the inbox, which works without frames.
struct Interface(Rc<RefCell<Window>>);

impl Interface {
    fn new(cc: &eframe::CreationContext) -> anyhow::Result<Self> {
        let software = cc
            .wgpu_render_state
            .as_ref()
            .is_some_and(|state| state.adapter.get_info().device_type == wgpu::DeviceType::Cpu);
        let window = Rc::new(RefCell::new(Window::new(&cc.egui_ctx, software)?));
        let shared = Rc::downgrade(&window);
        let main = desktop::handle(cc).context("无法取得窗口")?;
        let ctx = cc.egui_ctx.clone();
        if let Some(inbox) = &window.borrow().inbox {
            inbox.handle(move |ask| {
                // Windows can answer with events of the window at once, so
                // nothing may be borrowed here.
                if ask == Ask::Show {
                    desktop::show(main, &ctx);
                }
                // While a file dialog is open, the frame that opened it still
                // holds the window. The next one handles the updates.
                let shown = if let Some(window) = shared.upgrade()
                    && let Ok(mut window) = window.try_borrow_mut()
                {
                    match ask {
                        Ask::Quit => window.quit(),
                        Ask::Show => window.start_hidden = false,
                        Ask::Wake => {}
                    }
                    window.pump()
                } else {
                    true
                };
                if shown {
                    ctx.request_repaint();
                }
            });
        }
        Ok(Self(window))
    }
}

// Leave minimize/restore to Windows. A failed tray must never cancel the close
// request or leave an unreachable hidden window.
fn tray_visibility(ctx: &Context, start_hidden: bool, close_to_tray: bool) {
    if close_to_tray && ctx.input(|i| i.viewport().close_requested()) {
        ctx.send_viewport_cmd(ViewportCommand::CancelClose);
        // winit skips a request to hide a window that it takes for hidden, which
        // happens if something else has shown it.
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
    } else if start_hidden {
        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
    }
}

impl eframe::App for Interface {
    fn update(&mut self, ctx: &Context, frame: &mut eframe::Frame) {
        let mut window = self.0.borrow_mut();
        let panel = &mut window.panel;
        panel.exposed = panel.motion
            && (panel.page == Page::Home || panel.report.tone() == Tone::Alert)
            && !ctx.input(|i| i.focused)
            && desktop::exposed(frame, ctx);
        window.update(ctx);
    }

    fn clear_color(&self, visuals: &Visuals) -> [f32; 4] {
        style::backdrop(visuals)
    }

    // Runs before the graphics device is torn down, which can take a while.
    fn on_exit(&mut self) {
        let mut window = self.0.borrow_mut();
        window.inbox = None;
        if let Some(tray) = window.tray.take() {
            desktop::remove_tray(tray);
        }
    }
}

impl Window {
    fn update(&mut self, ctx: &Context) {
        self.pump();
        if self.tray.is_some() {
            tray_visibility(
                ctx,
                std::mem::take(&mut self.start_hidden),
                self.panel.close_to_tray,
            );
        }
        let tone = self.panel.report.tone();
        if self.window_tone != tone {
            self.window_tone = tone;
            let icon = std::sync::Arc::new(desktop::status_logo(tone));
            ctx.send_viewport_cmd(ViewportCommand::Icon(Some(icon)));
        }
        self.panel.draw(ctx);
        if let Some(job) = self.panel.next.take() {
            self.panel.busy = self.jobs.send(job).is_ok();
            if !self.panel.busy {
                self.panel
                    .message("后台通信已停止，请重新打开界面".into(), true);
            }
            ctx.request_repaint();
        }
    }
}

fn options() -> eframe::NativeOptions {
    use eframe::egui_wgpu::{WgpuConfiguration, WgpuSetup, WgpuSetupCreateNew};
    let graphics = WgpuSetupCreateNew {
        power_preference: wgpu::PowerPreference::LowPower,
        device_descriptor: std::sync::Arc::new(|_| wgpu::DeviceDescriptor {
            memory_hints: wgpu::MemoryHints::MemoryUsage,
            required_limits: wgpu::Limits {
                // Direct3D reserves room for all of them when it starts. For the
                // million that wgpu asks for, this is 61 MB without a graphics
                // card. A texture takes two, and every icon is one.
                max_non_sampler_bindings: 1 << 14,
                ..Default::default()
            },
            ..Default::default()
        }),
        ..Default::default()
    };
    eframe::NativeOptions {
        wgpu_options: WgpuConfiguration {
            wgpu_setup: WgpuSetup::CreateNew(graphics),
            // One spare frame, so that a late one does not halve the rate.
            desired_maximum_frame_latency: Some(2),
            ..Default::default()
        },
        viewport: ViewportBuilder::default()
            .with_inner_size([1080., 720.])
            .with_min_inner_size([830., 540.])
            .with_title("TunnelLatch · 应用网络保护")
            .with_icon(desktop::logo()),
        centered: true,
        ..Default::default()
    }
}

fn run() -> anyhow::Result<()> {
    if std::env::args().any(|a| a == "--quit") {
        desktop::quit_others();
        return Ok(());
    }
    if desktop::reveal() {
        return Ok(());
    }
    if pipe::service_status()?.is_some() && !unsafe { IsUserAnAdmin() }.as_bool() {
        return desktop::elevate(&std::env::current_exe()?);
    }
    let desktop::Start::First(_claim) = desktop::claim(Duration::from_secs(15)) else {
        return Ok(());
    };
    let com = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
    let result = runner::run(
        "TunnelLatch",
        options(),
        Box::new(|c| Ok(Box::new(Interface::new(c)?))),
    );
    if com.is_ok() {
        unsafe {
            CoUninitialize();
        }
    }
    result
}

fn main() {
    if let Err(e) = run() {
        rfd::MessageDialog::new()
            .set_title("TunnelLatch")
            .set_description(format!("{e:#}"))
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
}
#[cfg(test)]
mod gallery;
