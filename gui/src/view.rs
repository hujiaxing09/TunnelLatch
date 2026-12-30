use super::*;
use crate::{
    control::{Link, Running},
    process::name,
    style::*,
};
use eframe::egui::emath::GuiRounding;
use std::net::Ipv4Addr;
use tunnellatch::scope;

const NAV: [(Page, &str, &str); 4] = [
    (Page::Home, "保护中心", "\u{E83D}"),
    (Page::Processes, "进程监控", "\u{E9D9}"),
    (Page::Events, "事件日志", "\u{E81C}"),
    (Page::Settings, "偏好设置", "\u{E713}"),
];

pub const BUSY: &str = "正在处理上一个操作，请稍候";

/// Empty for the strict default. A wider mode is always visible in the list.
fn loopback_note(s: &policy::Snapshot, path: &str) -> String {
    s.loopback_of(path)
        .filter(|mode| !mode.is_strict())
        .map(|mode| format!("本机回环 {}", loopback::describe(mode)))
        .unwrap_or_default()
}

// Offscreen rows can disappear between key-down and activation. A path
// belongs to exactly one protection group, regardless of display order.
pub(super) fn protection_id(path: &str, action: &str) -> Id {
    Id::new(("protection-list", path, action))
}

fn loopback_button(
    ui: &Ui,
    r: Rect,
    s: &policy::Snapshot,
    path: &str,
    locked: Option<&str>,
) -> Response {
    let note = loopback_note(s, path);
    let state = if note.is_empty() {
        "本机回环 严格。点击修改".into()
    } else if !s.enabled {
        format!("{note}\n保护开启后生效")
    } else if !s.loopback_issue.is_empty() {
        format!("{note}\n未生效，保持阻断  {}", s.loopback_issue)
    } else if s.waiting_for(path) || s.is_unconfirmed(path) || !s.loopback_granted {
        format!("{note}\n尚未生效，保持阻断")
    } else {
        format!("{note}\n已授权，与所选网卡是否在线无关")
    };
    let kind = if note.is_empty() {
        Kind::Ghost
    } else {
        Kind::Soft
    };
    button_with_id(
        ui,
        protection_id(path, "loopback"),
        r,
        "",
        "\u{E71B}",
        kind,
        locked.is_none(),
    )
    .on_hover_text(locked.unwrap_or(&state))
}

fn subtitle(r: &Report) -> String {
    let Some(s) = &r.policy else {
        return r.error.clone();
    };
    if s.enabled && !s.unconfirmed.is_empty() {
        return format!(
            "{} 条规则仅阻断，需要核对。{}",
            s.unconfirmed.len(),
            s.identity_issue
        );
    }
    if !s.waiting.is_empty() {
        return if s.waiting_note.is_empty() {
            "请完全退出旧实例，之后自动授权".into()
        } else {
            s.waiting_note.clone()
        };
    }
    match r.status() {
        Status::Active => {
            let local = s
                .loopback
                .iter()
                .flatten()
                .filter(|mode| !mode.is_strict())
                .count();
            let mut text = format!("{} 个应用仅允许通过指定网卡联网", s.roots().count());
            let exact = (0..s.paths.len())
                .filter(|&i| s.scope_at(i).is_none())
                .count();
            if exact > 0 {
                text.push_str(&format!("，{exact} 条规则在程序换目录后失效"));
            }
            if local > 0 {
                text.push_str(&format!("，{local} 条规则可访问本机回环"));
            }
            text
        }
        Status::Blocked => s.reason.clone(),
        _ if s.paths.is_empty() => "添加需要保护的程序，然后选择网卡".into(),
        _ if s.interface.is_none() => "选择允许联网的网卡和本机地址".into(),
        _ => "开启后再启动程序，避免已有连接直接联网".into(),
    }
}

pub(super) fn tile(icons: &mut app_icon::Icons, p: &Painter, pos: Pos2, path: &str, size: f32) {
    let r = center(pos, size, size);
    if !p.clip_rect().intersects(r) {
        return;
    }
    if let Some(id) = icons.get(p.ctx(), path) {
        p.image(id, r, Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)), WHITE);
        return;
    }
    let n = name(path);
    let color = rgb([0x5566dd, 0x08867c, 0x8551bd, 0x246daa, 0xba5e24]
        [n.bytes().next().unwrap_or_default() as usize % 5]);
    p.rect_filled(r, size * 0.26, color);
    if n.eq_ignore_ascii_case("tlprobe.exe") {
        icon(p, pos, "\u{E774}", size * 0.53, WHITE);
    } else {
        p.text(
            pos,
            Align2::CENTER_CENTER,
            n.chars().next().unwrap_or('A').to_uppercase(),
            FontId::new(size * 0.48, FontFamily::Name("bold".into())),
            WHITE,
        );
    }
}

impl Panel {
    pub fn draw(&mut self, ctx: &Context) {
        let c = Colors::new(self.dark);
        let theme = if self.dark { Theme::Dark } else { Theme::Light };
        if ctx.theme() != theme {
            ctx.set_theme(theme);
        }
        // Without motion, every transition ends in the frame it starts. This
        // includes the fades of dialogs and tooltips.
        let time = if self.motion { 0.1 } else { 0. };
        if ctx.style().animation_time != time {
            ctx.all_styles_mut(|s| s.animation_time = time);
        }
        set_busy(ctx, self.busy);
        if !self.busy
            && self.dialog.is_none()
            && self.picker.is_none()
            && ctx.input(|i| i.key_pressed(Key::F5))
        {
            self.next = Some(Action::Refresh);
        }
        let tone = self.report.tone();
        let look = hero::Look::now(ctx, tone);
        let alert = tone == Tone::Alert;
        let t = self.clock(ctx, alert || self.page == Page::Home);
        let compact = ctx.content_rect().width() < 940.;
        SidePanel::left("navigation")
            .exact_width(if compact { 164. } else { 198. })
            .resizable(false)
            .show_separator_line(false)
            .frame(
                Frame::NONE
                    .fill(c.card)
                    .inner_margin(Margin::symmetric(15, 24)),
            )
            .show(ctx, |ui| {
                let side = ui.max_rect() + Margin::symmetric(15, 24);
                ui.painter()
                    .vline(side.right() - 0.5, side.y_range(), (1., c.line));
                let r = rect(ui, 38.);
                let p = ui.painter();
                let x = r.left_center() + vec2(5., 0.);
                if self.brand.as_ref().is_none_or(|(shown, _)| *shown != tone) {
                    let logo = desktop::status_logo(tone);
                    let image = ColorImage::from_rgba_unmultiplied(
                        [logo.width as usize, logo.height as usize],
                        &logo.rgba,
                    );
                    let texture = ctx.load_texture("TunnelLatch", image, TextureOptions::LINEAR);
                    self.brand = Some((tone, texture));
                }
                let brand = &self.brand.as_ref().unwrap().1;
                let light = look.glow.gamma_multiply(if c.dark { 0.42 } else { 0.3 });
                hero::glow(p, x + vec2(17., 0.), 46., light);
                p.image(
                    brand.id(),
                    center(x + vec2(17., 0.), 34., 34.),
                    Rect::from_min_max(Pos2::ZERO, pos2(1., 1.)),
                    WHITE,
                );
                bold(
                    p,
                    x + vec2(43., 0.),
                    "TunnelLatch",
                    if compact { 15. } else { 18. },
                    c.fg,
                );
                ui.add_space(31.);
                for (page, label, glyph) in NAV {
                    let r = rect(ui, 44.);
                    let res = hit(ui, r, true);
                    if res.clicked() {
                        self.page = page;
                    }
                    let selected = page == self.page;
                    let fg = if selected { c.blue } else { c.dim };
                    let p = ui.painter();
                    if selected {
                        let end = c.soft.gamma_multiply(0.25);
                        hero::gradient(p, r, 10., (6, 1), |u, _| c.soft.lerp_to_gamma(end, u));
                        let bar = center(r.left_center() + vec2(2., 0.), 3.5, 20.);
                        p.add(
                            Shadow {
                                offset: [0, 0],
                                blur: 12,
                                spread: 1,
                                color: c.blue.gamma_multiply(0.55),
                            }
                            .as_shape(bar, 2),
                        );
                        p.rect_filled(bar, 2, c.blue);
                    } else if res.hovered() || res.has_focus() {
                        p.rect_filled(r, 10, c.bg);
                    }
                    icon(p, r.left_center() + vec2(24., 0.), glyph, 17., fg);
                    bold(p, r.left_center() + vec2(46., 0.), label, 14., fg);
                }
                let r = ui.max_rect();
                let a = r.left_bottom() + vec2(10., -49.);
                ui.painter().hline(r.x_range(), a.y - 26., (1., c.line));
                let color = match tone {
                    Tone::Idle => c.dim,
                    Tone::Ok => c.green,
                    Tone::Warn => c.amber,
                    Tone::Alert => c.red,
                };
                let p = ui.painter();
                let dot = a + vec2(6., 0.);
                let beat = hero::cycle(t, if alert { 1.5 } else { 3.6 });
                p.circle_filled(dot, 4. + 7. * beat, color.gamma_multiply(0.4 * (1. - beat)));
                p.circle_filled(dot, 4., color);
                let area = Rect::from_min_max(a + vec2(19., -10.), pos2(r.right(), a.y + 10.));
                line(p, area, self.report.label(), 13., color, true);
                let mode = if self.report.policy.is_some() {
                    concat!("标准模式  ·  v", env!("CARGO_PKG_VERSION"))
                } else {
                    concat!("服务未连接  ·  v", env!("CARGO_PKG_VERSION"))
                };
                text(p, a + vec2(0., 31.), mode, 12., c.dim);
            });
        CentralPanel::default()
            .frame(
                Frame::NONE
                    .fill(c.bg)
                    .inner_margin(Margin::symmetric(if compact { 22 } else { 32 }, 24)),
            )
            .show(ctx, |ui| {
                let corner = ui.max_rect().right_top();
                let haze = look.glow.gamma_multiply(if c.dark { 0.13 } else { 0.12 });
                hero::glow(ui.painter(), corner, 520., haze);
                let r = rect(ui, 38.);
                let title = NAV.iter().find(|n| n.0 == self.page).unwrap().1;
                bold(ui.painter(), r.left_center(), title, 25., c.fg);
                if button(
                    ui,
                    center(r.right_center() - vec2(18., 0.), 36., 36.),
                    "",
                    if self.dark { "\u{E706}" } else { "\u{E708}" },
                    Kind::Ghost,
                    true,
                )
                .on_hover_text("切换明暗主题")
                .clicked()
                {
                    self.switch_theme();
                }
                if button(
                    ui,
                    center(r.right_center() - vec2(61., 0.), 36., 36.),
                    "",
                    "\u{E72C}",
                    Kind::Ghost,
                    !self.busy,
                )
                .on_hover_text(if self.busy {
                    BUSY
                } else {
                    "刷新状态（F5）"
                })
                .clicked()
                {
                    self.next = Some(Action::Refresh);
                }
                if self.busy {
                    text(
                        ui.painter(),
                        r.right_center() - vec2(150., 0.),
                        "同步中…",
                        13.,
                        c.dim,
                    );
                }
                ui.add_space(10.);
                // The scroll bar runs in the margin instead of over the cards.
                let width = ui.available_width();
                let mut area = ui.available_rect_before_wrap();
                area.max.x += 16.;
                ui.scope_builder(UiBuilder::new().max_rect(area), |ui| {
                    ScrollArea::vertical()
                        .id_salt(title)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            ui.set_width(width);
                            match self.page {
                                Page::Home => self.home(ui, c, look, t),
                                Page::Processes => self.processes(ui, c),
                                Page::Events => self.events(ui, c),
                                Page::Settings => self.settings(ui, c),
                            }
                        });
                });
            });
        let alarm = hero::fade(ctx, "alarm", alert, 0.4);
        if alarm > 0. {
            let pulse = 0.34 + 0.4 * hero::wave(t, 1.5);
            hero::alarm(ctx, rgb(0xff2f4d), alarm * pulse);
        }
        if let Some(d) = self.dialog.take() {
            self.modal(ctx, c, d);
        } else if let Some(picker) = self.picker.take() {
            self.show_picker(ctx, c, picker);
        }
        if let Some((time, s)) = &self.notice {
            let duration = Duration::from_secs(6);
            if time.elapsed() < duration {
                notice(ctx, s);
                ctx.request_repaint_after(duration.saturating_sub(time.elapsed()));
            } else {
                self.notice = None;
            }
        }
    }

    fn home(&mut self, ui: &mut Ui, c: Colors, look: hero::Look, t: f64) {
        let status = self.report.status();
        let active = status == Status::Active;
        let blocked = status == Status::Blocked;
        // The reason why the controls below cannot be used, if any.
        let locked = if self.busy {
            Some(BUSY)
        } else if self.report.policy.is_some() {
            None
        } else if self.report.installed {
            Some("服务未连接，请点击「重新连接」")
        } else {
            Some("请先安装后台服务")
        };
        let live = locked.is_none();
        let empty = policy::Snapshot::default();
        let s = self.report.policy.as_ref().unwrap_or(&empty);
        let r = rect(ui, 190.);
        let p = ui.painter();
        if ui.is_rect_visible(r.expand(32.)) {
            hero::draw(p, r, look, self.report.tone(), t);
        }
        let a = r.min + vec2(28., 46.);
        let dot = a + vec2(6., 0.);
        hero::glow(p, dot, 17., look.glow.gamma_multiply(0.8));
        p.circle_filled(dot, 4.5, look.light);
        bold(p, a + vec2(25., 0.), self.report.label(), 26., WHITE);
        let sub = subtitle(&self.report);
        let info = slot(r.translate(vec2(0., -8.)), 28., 240.);
        line(p, info, &sub, 14., Color32::from_white_alpha(228), false);
        ui.interact(
            center(info.center(), info.width(), 22.),
            ui.id().with("why"),
            Sense::hover(),
        )
        .on_hover_text(&sub);
        let button_rect = center(a + vec2(63., 93.), 126., 38.);
        let (label, ic) = if status == Status::Offline {
            if self.report.installed {
                ("重新连接", "\u{E72C}")
            } else {
                ("安装说明", "\u{E946}")
            }
        } else if s.enabled {
            ("停用保护", "\u{E7E8}")
        } else if s.paths.is_empty() {
            ("添加应用", "\u{E710}")
        } else if s.interface.is_none() {
            ("选择网卡", "\u{E774}")
        } else {
            ("开启保护", "\u{E72E}")
        };
        // Turning protection off must not be the most inviting action.
        let kind = if s.enabled { Kind::Glass } else { Kind::Light };
        let main = button(ui, button_rect, label, ic, kind, !self.busy);
        let clicked = main.clicked();
        if self.busy {
            main.on_hover_text(BUSY);
        }
        if clicked {
            if status == Status::Offline {
                if self.report.installed {
                    self.next = Some(Action::Refresh);
                } else {
                    self.dialog = Some(Dialog::Details(
                        "请运行 TunnelLatch 标准版安装程序。标准模式使用 Windows 自带的网络过滤功能，无需另装驱动。若已安装界面预览版，请先卸载。".into(),
                    ));
                }
            } else if s.enabled {
                self.dialog = Some(Dialog::Confirm(
                    "停用全部保护？".into(),
                    "所有列表应用都将恢复自由联网，包括正在运行的进程。停用不会结束程序。".into(),
                    Action::Edit("disable".into()),
                ));
            } else if s.paths.is_empty() {
                self.pick();
                return;
            } else if s.interface.is_none() {
                self.dialog = Some(Dialog::Adapter);
            } else {
                self.next = Some(Action::Edit("enable".into()));
            }
        }
        if (blocked || active && !s.unconfirmed.is_empty())
            && button(
                ui,
                center(a + vec2(192., 93.), 106., 38.),
                "查看原因",
                "",
                Kind::Light,
                true,
            )
            .clicked()
        {
            self.dialog = Some(Dialog::Details(sub));
        }
        ui.add_space(7.);
        let r = rect(ui, 82.);
        let half = (r.width() - 14.) / 2.;
        let selected = self
            .report
            .adapters
            .iter()
            .flatten()
            .find(|a| Some(&a.identity) == s.interface.as_ref());
        let adapter = selected
            .map(|a| a.alias.as_str())
            .or_else(|| s.interface.as_ref().map(|i| i.description.as_str()))
            .unwrap_or("选择网卡");
        let (ip_title, ip) = match s.source {
            Some(ip) => ("本机 IPv4  ·  固定", ip.to_string()),
            None => selected
                .and_then(|a| a.addresses.first())
                .map(|ip| ("本机 IPv4  ·  跟随网卡", ip.to_string()))
                .unwrap_or_else(|| ("本机 IPv4", "自动跟随网卡".into())),
        };
        for (i, title, desc, glyph) in [
            (0, "网络接口", adapter, "\u{E774}"),
            (1, ip_title, ip.as_str(), "\u{E8CE}"),
        ] {
            let card = Rect::from_min_size(
                r.min + vec2((half + 14.) * i as f32, 0.),
                vec2(half, r.height()),
            );
            let hint = locked.unwrap_or(desc);
            let response = hit(ui, card, live).on_hover_text(hint);
            let p = ui.painter();
            panel(p, card, c);
            if live && (response.hovered() || response.has_focus()) {
                p.rect_stroke(card, 13, (1., c.blue), StrokeKind::Inside);
            }
            let pos = card.left_center() + vec2(37., 0.);
            p.rect_filled(center(pos, 39., 39.), 11, c.soft);
            icon(p, pos, glyph, 19., c.blue);
            text(p, pos + vec2(34., -13.), title, 12., c.dim);
            // The state of the chosen adapter itself, enabled or not.
            let state = s.interface.as_ref().filter(|_| i == 0);
            if let Some(id) = state {
                let (label, color) = match self.report.link(id) {
                    Link::Ready => ("已就绪", c.green),
                    Link::Waiting => ("未就绪", c.red),
                    Link::Missing => ("已断开", c.red),
                    // A failed read says nothing about the adapter itself.
                    Link::Unknown => ("状态未知", c.amber),
                };
                if color != c.green {
                    p.rect_stroke(card, 13, (1.5, color), StrokeKind::Inside);
                }
                chip(p, card.right_center() - vec2(42., 0.), label, color);
            }
            line(
                p,
                slot(
                    card.translate(vec2(0., 11.)),
                    71.,
                    if state.is_some() { 132. } else { 42. },
                ),
                desc,
                15.,
                c.fg,
                true,
            );
            icon(
                p,
                card.right_center() - vec2(22., 0.),
                "\u{E70D}",
                12.,
                c.dim,
            );
            if response.clicked() {
                self.dialog = Some(match (i, selected) {
                    (1, Some(a)) => Dialog::Source(a.clone()),
                    _ => Dialog::Adapter,
                });
            }
        }
        ui.add_space(12.);
        let r = rect(ui, 40.);
        bold(ui.painter(), r.left_center(), "保护列表", 18., c.fg);
        let badge = r.left_center() + vec2(94., 0.);
        ui.painter().rect_filled(center(badge, 30., 22.), 7, c.soft);
        ui.painter().text(
            badge,
            Align2::CENTER_CENTER,
            s.roots().count(),
            FontId::proportional(13.),
            c.blue,
        );
        if button(
            ui,
            center(r.right_center() - vec2(55., 0.), 110., 36.),
            "添加应用",
            "\u{E710}",
            Kind::Solid,
            live,
        )
        .on_hover_text(locked.unwrap_or("从运行中的应用或 EXE 文件添加"))
        .clicked()
        {
            self.pick();
            return;
        }
        ui.add_space(2.);
        if s.paths.is_empty() {
            let r = rect(ui, 171.);
            let p = ui.painter();
            panel(p, r, c);
            let mid = r.center();
            icon(p, mid - vec2(0., 46.), "\u{E8A9}", 27., c.blue);
            p.text(
                mid - vec2(0., 7.),
                Align2::CENTER_CENTER,
                if live {
                    "从运行中的应用或 EXE 文件添加，也可以先试用测试程序"
                } else {
                    "连接服务后即可管理应用"
                },
                FontId::proportional(14.),
                c.dim,
            );
            if live
                && button(
                    ui,
                    center(mid + vec2(0., 37.), 162., 35.),
                    "添加测试程序",
                    "\u{E710}",
                    Kind::Soft,
                    true,
                )
                .clicked()
            {
                match policy::directory() {
                    Ok(dir) => {
                        self.next = Some(Action::Edit(format!(
                            "add {}",
                            dir.join("tlprobe.exe").display()
                        )))
                    }
                    Err(e) => self.message(e.to_string(), true),
                }
            }
            return;
        }
        let mut loopback = None;
        let mut coverage = None;
        for path in s.roots() {
            let r = rect(ui, 75.);
            // An expanded group can have visible children below a clipped
            // header. Collapsed rows need only reserve their scroll height.
            if !ui.is_rect_visible(r.expand(12.)) && !self.expanded_families.contains(path) {
                continue;
            }
            let members = s.members(path).filter(|m| !m.is_empty());
            let right = r.right_center();
            let p = ui.painter();
            panel(p, r, c);
            tile(
                &mut self.icons,
                p,
                r.left_center() + vec2(37., 0.),
                path,
                38.,
            );
            let area = slot(r, 70., if members.is_some() { 468. } else { 356. });
            line(
                p,
                area.translate(vec2(0., -11.)),
                name(path),
                15.,
                c.fg,
                true,
            );
            let note = loopback_note(s, path);
            let scope = s.scope_of(path);
            let place = match scope {
                Some(scope) => format!("更新后仍受保护  ·  {}", scope::label(scope)),
                None => format!("仅此路径  ·  {path}"),
            };
            let detail = if note.is_empty() {
                place
            } else {
                format!("{note}  ·  {place}")
            };
            line(
                p,
                area.translate(vec2(0., 12.)),
                &detail,
                12.5,
                if note.is_empty() { c.dim } else { c.amber },
                false,
            );
            let running = self.report.running(path);
            let waiting = s.group_waiting(path);
            let hint = format!("{path}\n仅统计已加入保护列表的实例。点击查看进程。");
            if hit_with_id(ui, protection_id(path, "details"), area, true)
                .on_hover_text(hint)
                .clicked()
            {
                self.page = Page::Processes;
                self.expanded.insert(tunnellatch::wfp::lower(path));
            }
            if let Some(children) = members {
                let open = self.expanded_families.contains(path);
                if button_with_id(
                    ui,
                    protection_id(path, "children"),
                    center(right - vec2(409., 0.), 100., 30.),
                    &format!("子程序 {}", children.len()),
                    if open { "\u{E70D}" } else { "\u{E76C}" },
                    Kind::Soft,
                    true,
                )
                .on_hover_text(if open {
                    "收起子程序"
                } else {
                    "展开已加入保护的子程序"
                })
                .clicked()
                {
                    if open {
                        self.expanded_families.remove(path);
                    } else {
                        self.expanded_families.insert(path.clone());
                    }
                }
            }
            let unconfirmed = s.is_unconfirmed(path);
            let (label, color) = match running {
                _ if unconfirmed => ("需重新核对".into(), c.amber),
                _ if waiting => ("待退出".into(), c.amber),
                Running::Unknown => ("状态未知".into(), c.amber),
                Running::Count(n) => (format!("{n} 个进程"), c.green),
                Running::No => ("未运行".into(), c.dim),
            };
            // The edge follows the network state, not whether it is running.
            let state = match status {
                Status::Blocked => c.red,
                Status::Active if waiting || unconfirmed => c.amber,
                Status::Active => c.green,
                _ => c.line,
            };
            edge(ui.painter(), r, state);
            p_marker(ui.painter(), right - vec2(338., 0.), label, color);
            if running == Running::Unknown {
                ui.interact(
                    center(right - vec2(300., 0.), 84., 28.),
                    protection_id(path, "unknown"),
                    Sense::hover(),
                )
                .on_hover_text(if self.report.error.is_empty() {
                    "存在无法读取的同名进程，不能确认是否正在运行"
                } else {
                    &self.report.error
                });
            }
            if button_with_id(
                ui,
                protection_id(path, "processes"),
                center(right - vec2(243., 0.), 30., 32.),
                "",
                "\u{E9D9}",
                Kind::Ghost,
                true,
            )
            .on_hover_text("查看进程")
            .clicked()
            {
                self.page = Page::Processes;
                self.expanded.insert(tunnellatch::wfp::lower(path));
            }
            if button_with_id(
                ui,
                protection_id(path, "coverage"),
                center(right - vec2(207., 0.), 30., 32.),
                "",
                "\u{E895}",
                if scope.is_some() {
                    Kind::Soft
                } else {
                    Kind::Ghost
                },
                locked.is_none(),
            )
            .on_hover_text(locked.map_or_else(
                || match scope {
                    Some(scope) => format!(
                        "保护范围 {}\n更新后的版本同样受保护。点击修改",
                        scope::label(scope)
                    ),
                    None => {
                        "保护范围 仅此路径\n更新到新目录后不受保护。点击改为保护整个安装目录".into()
                    }
                },
                str::to_owned,
            ))
            .clicked()
            {
                coverage = Some(path.clone());
            }
            if loopback_button(
                ui,
                center(right - vec2(171., 0.), 30., 32.),
                s,
                path,
                locked,
            )
            .clicked()
            {
                loopback = Some(path.clone());
            }
            let package = scope.is_some_and(|s| scope::package(path).as_deref() == Some(s));
            if button_with_id(
                ui,
                protection_id(path, "launch"),
                center(right - vec2(105., 0.), 80., 33.),
                "启动",
                "\u{E768}",
                Kind::Soft,
                active && live && !waiting && !unconfirmed && !package,
            )
            .on_hover_text(match status {
                _ if package => "MSIX 应用由系统启动，请从开始菜单打开".into(),
                _ if !live => locked.unwrap_or_default().to_owned(),
                _ if unconfirmed => format!("暂不能启动\n{}", s.identity_issue),
                _ if waiting => format!(
                    "暂不能启动\n请先退出本组的旧实例，等待授权\n{}",
                    s.waiting_note
                ),
                Status::Active => "启动一个新实例".into(),
                Status::Blocked => format!("暂不能启动，当前仅保留阻断\n{}", s.reason),
                _ => "暂不能启动\n保护未开启，请先点击上方的「开启保护」".into(),
            })
            .clicked()
            {
                self.next = Some(Action::Launch(path.clone()));
            }
            if button_with_id(
                ui,
                protection_id(path, "remove"),
                center(right - vec2(33., 0.), 34., 34.),
                "",
                "\u{E74D}",
                Kind::Ghost,
                live,
            )
            .on_hover_text(locked.unwrap_or("从保护列表移除"))
            .clicked()
            {
                let (command, extra) = if let Some(children) = members {
                    (
                        format!("remove-family {path}|{}", children.join("|")),
                        format!(
                            "\n\n将同时移除以下 {} 个子程序的保护，包括其他应用调用的同路径实例。\n{}",
                            children.len(),
                            children.join("\n")
                        ),
                    )
                } else {
                    (format!("remove-path {path}"), String::new())
                };
                self.dialog = Some(Dialog::Confirm(
                    format!("移除 {}？", name(path)),
                    format!(
                        "将解除以下范围内所有程序的网络限制，保留程序和进程。移除最后一项会停用保护。\n\n{}{extra}",
                        scope.map_or_else(|| path.clone(), scope::label)
                    ),
                    Action::Edit(command),
                ));
            }
            if !self.expanded_families.contains(path) {
                continue;
            }
            for child in members.into_iter().flatten() {
                let row = rect(ui, 52.);
                if !ui.is_rect_visible(row) {
                    continue;
                }
                let p = ui.painter();
                let left = row.left_center();
                p.rect_filled(slot(row, 30., 0.), 10, c.card);
                tile(&mut self.icons, p, left + vec2(58., 0.), child, 28.);
                let area = slot(row, 84., 122.);
                line(
                    p,
                    area.translate(vec2(0., -10.)),
                    &format!(
                        "{}  ·  {}",
                        if s.is_unconfirmed(child) {
                            "子程序需重新核对"
                        } else if s.waiting_for(child) {
                            "子程序待重启"
                        } else {
                            "子程序"
                        },
                        name(child)
                    ),
                    13.5,
                    c.fg,
                    true,
                );
                let note = loopback_note(s, child);
                let detail = if note.is_empty() {
                    child.clone()
                } else {
                    format!("{note}  ·  {child}")
                };
                line(
                    p,
                    area.translate(vec2(0., 10.)),
                    &detail,
                    12.,
                    if note.is_empty() { c.dim } else { c.amber },
                    false,
                );
                ui.interact(area, protection_id(child, "child-details"), Sense::hover())
                    .on_hover_text(child);
                if loopback_button(
                    ui,
                    center(row.right_center() - vec2(97., 0.), 30., 30.),
                    s,
                    child,
                    locked,
                )
                .clicked()
                {
                    loopback = Some(child.clone());
                }
                if button_with_id(
                    ui,
                    protection_id(child, "remove-child"),
                    center(row.right_center() - vec2(42., 0.), 68., 30.),
                    "移除",
                    "",
                    Kind::Ghost,
                    live,
                )
                .on_hover_text(locked.unwrap_or("仅移除此子程序"))
                .clicked()
                {
                    self.dialog = Some(Dialog::Confirm(
                        format!("移除 {}？", name(child)),
                        format!(
                            "{child}\n\n将解除此路径所有实例的网络限制。主程序和其他子程序仍保留在保护列表中。"
                        ),
                        Action::Edit(format!("remove-path {child}")),
                    ));
                }
            }
        }
        if let Some(path) = loopback {
            self.edit_loopback(&path);
        }
        if let Some(path) = coverage {
            self.edit_coverage(&path);
        }
    }

    fn pick(&mut self) {
        self.picker = Some(picker::Picker::open());
    }

    fn processes(&mut self, ui: &mut Ui, c: Colors) {
        let r = rect(ui, 43.);
        let msg = if self.report.policy.is_none() {
            "服务未连接，无法核对程序列表"
        } else if !self.report.error.is_empty() {
            &self.report.error
        } else {
            "范围外的 EXE 即使所选网卡在线也可能直连。加入后请重启相关应用和子程序，无需重复加入。"
        };
        line(ui.painter(), r, msg, 14., c.dim, false);
        let known = self.report.groups.is_some();
        let groups = self.report.groups.as_deref().unwrap_or_default();
        if !self.report.unreadable.is_empty() {
            let r = rect(ui, 24.);
            let msg = format!(
                "以下程序有实例无法读取，运行状态未知  {}",
                self.report.unreadable.join("  ")
            );
            line(ui.painter(), r, &msg, 13., c.amber, false);
        }
        if groups.is_empty() {
            let r = rect(ui, 182.);
            panel(ui.painter(), r, c);
            ui.painter().text(
                r.center() - vec2(0., 22.),
                Align2::CENTER_CENTER,
                if known {
                    "暂未发现匹配的进程"
                } else {
                    "运行状态未知，未能读取进程列表"
                },
                FontId::proportional(16.),
                if known { c.dim } else { c.amber },
            );
            if button(
                ui,
                center(r.center() + vec2(0., 27.), 128., 36.),
                "返回保护中心",
                "",
                Kind::Soft,
                true,
            )
            .clicked()
            {
                self.page = Page::Home;
            }
        }
        for group in groups {
            let key = group.root.clone();
            let mut open = self.expanded.contains(&key);
            let paths = group.unlisted_paths();
            for (index, proc) in std::iter::once(&group.main)
                .chain(&group.others)
                .enumerate()
            {
                let main = index == 0;
                if !main && !open {
                    break;
                }
                let r = rect(ui, if main { 76. } else { 56. });
                if !ui.is_rect_visible(r) {
                    continue;
                }
                let expandable = main && !group.others.is_empty();
                let bulk = main && !paths.is_empty();
                let extra = if bulk { 106. } else { 0. };
                let row = ui.interact(
                    slot(r, 0., 106. + extra),
                    ui.id().with((proc.pid, proc.created)),
                    if expandable {
                        Sense::click()
                    } else {
                        Sense::hover()
                    },
                );
                let hovered = expandable && (row.hovered() || row.has_focus());
                if expandable && row.clicked() {
                    open = !open;
                    if open {
                        self.expanded.insert(key.clone());
                    } else {
                        self.expanded.remove(&key);
                    }
                }
                if expandable {
                    row.on_hover_cursor(CursorIcon::PointingHand)
                        .on_hover_text(format!(
                            "{}其他实例和子进程\n{}\n父进程  {}",
                            if open { "收起" } else { "展开" },
                            proc.path,
                            proc.parent
                        ));
                } else {
                    row.on_hover_text(format!("{}\n父进程  {}", proc.path, proc.parent));
                }
                let p = ui.painter();
                let left = r.left_center();
                let end = r.right_center();
                let area = slot(r, if main { 92. } else { 108. }, 298. + extra);
                if main {
                    panel(p, r, c);
                    if hovered {
                        p.rect_stroke(r, 13, (1., c.blue), StrokeKind::Inside);
                    }
                    if expandable {
                        icon(
                            p,
                            left + vec2(20., 0.),
                            if open { "\u{E70D}" } else { "\u{E76C}" },
                            14.,
                            c.blue,
                        );
                    }
                    tile(&mut self.icons, p, left + vec2(58., 0.), &proc.path, 38.);
                } else {
                    let x = left.x + 20.;
                    p.vline(
                        x,
                        r.top() - 8.0..=if index == group.others.len() {
                            left.y
                        } else {
                            r.bottom()
                        },
                        (1.5, c.line),
                    );
                    p.hline(x..=x + 34., left.y, (1.5, c.line));
                    p.rect_filled(slot(r, 54., 0.), 10, c.card);
                    tile(&mut self.icons, p, left + vec2(81., 0.), &proc.path, 28.);
                }
                line(
                    p,
                    area.translate(vec2(0., -11.)),
                    name(&proc.path),
                    if main { 15. } else { 13.5 },
                    c.fg,
                    true,
                );
                line(
                    p,
                    area.translate(vec2(0., 11.)),
                    &proc.path,
                    12.,
                    c.dim,
                    false,
                );
                text(
                    p,
                    end - vec2(283. + extra, 11.),
                    format!("PID  {}", proc.pid),
                    13.,
                    c.fg,
                );
                let detail = if main {
                    format!("共 {} 个进程", group.others.len() + 1)
                } else {
                    format!("父进程  {}", proc.parent)
                };
                text(p, end - vec2(283. + extra, -11.), detail, 12., c.dim);
                let (label, color) = if !proc.protected {
                    ("范围外", c.amber)
                } else if self
                    .report
                    .policy
                    .as_ref()
                    .is_some_and(|s| s.waiting_for(&proc.path))
                {
                    ("待退出", c.amber)
                } else if self
                    .report
                    .policy
                    .as_ref()
                    .is_some_and(|s| s.is_unconfirmed(&proc.path))
                {
                    ("已阻断", c.red)
                } else {
                    match self.report.status() {
                        Status::Active => ("已授权", c.green),
                        Status::Blocked => ("已阻断", c.red),
                        _ => ("未保护", c.dim),
                    }
                };
                if main {
                    edge(p, r, color);
                }
                p_marker(
                    p,
                    end - vec2(175. + extra, if bulk { 11. } else { 0. }),
                    label.into(),
                    color,
                );
                if bulk {
                    text(
                        p,
                        end - vec2(175. + extra, -11.),
                        format!("{} 项范围外", paths.len()),
                        12.,
                        c.amber,
                    );
                    if button(
                        ui,
                        center(end - vec2(161., 0.), 102., 33.),
                        "一键加入保护",
                        "",
                        Kind::Soft,
                        !self.busy,
                    )
                    .on_hover_text(if self.busy {
                        BUSY.into()
                    } else {
                        format!("查看并选择要加入的子程序\n\n{}", paths.join("\n"))
                    })
                    .clicked()
                    {
                        self.dialog = Some(Dialog::Children(children::Children::new(&key, &paths)));
                        return;
                    }
                }
                let b = center(end - vec2(60., 0.), 84., 33.);
                if proc.protected {
                    if button(ui, b, "结束", "", Kind::Ghost, !self.busy)
                        .on_hover_text(if self.busy {
                            BUSY.into()
                        } else {
                            format!("仅结束 PID {}", proc.pid)
                        })
                        .clicked()
                    {
                        self.dialog = Some(Dialog::End(proc.clone()));
                    }
                } else if button(ui, b, "加入保护", "", Kind::Soft, !self.busy)
                    .on_hover_text(if self.busy {
                        BUSY
                    } else {
                        "加入主程序组，对此 EXE 路径的所有实例生效"
                    })
                    .clicked()
                {
                    let path = proc.path.clone();
                    self.add_children(&key, &path);
                    return;
                }
            }
        }
    }
    fn events(&mut self, ui: &mut Ui, c: Colors) {
        let r = rect(ui, 43.);
        text(
            ui.painter(),
            r.left_center(),
            "本次运行的网络变化和操作记录",
            14.,
            c.dim,
        );
        if button(
            ui,
            center(r.right_center() - vec2(53., 0.), 106., 34.),
            "服务日志",
            "\u{E8A5}",
            Kind::Soft,
            self.report.installed,
        )
        .on_hover_text(if self.report.installed {
            "查看后台服务最近的记录"
        } else {
            "请先安装后台服务"
        })
        .clicked()
        {
            self.dialog = Some(Dialog::Details(
                match policy::directory()
                    .and_then(|d| Ok(std::fs::read_to_string(d.join("log").join("events.log"))?))
                {
                    Ok(content) => content
                        .lines()
                        .rev()
                        .take(80)
                        .collect::<Vec<_>>()
                        .join("\n\n"),
                    Err(e) => format!("未读取到服务日志  {e}"),
                },
            ));
        }
        for (time, msg, warn) in &self.logs {
            let r = rect(ui, 56.);
            let p = ui.painter();
            panel(p, r, c);
            text(p, r.left_center() + vec2(18., 0.), time, 13., c.dim);
            p.circle_filled(
                r.left_center() + vec2(97., 0.),
                3.5,
                if *warn { c.amber } else { c.blue },
            );
            line(p, slot(r, 115., 20.), msg, 14., c.fg, false);
            if hit(ui, r, true).on_hover_text(msg).clicked() {
                self.dialog = Some(Dialog::Details(msg.clone()));
            }
        }
    }
    fn switch_theme(&mut self) {
        self.dark = !self.dark;
        if let Err(e) = desktop::save("Dark", self.dark) {
            self.message(e.to_string(), true);
        }
    }
    fn settings(&mut self, ui: &mut Ui, c: Colors) {
        for (i, title, desc, on) in [
            (0, "深色模式", "切换界面配色", Some(self.dark)),
            (
                3,
                "动态效果",
                "窗口可见时播放状态动画。远程桌面卡顿时可关闭",
                Some(self.motion),
            ),
            (
                1,
                "关闭窗口时收起到托盘",
                "最小化保留在任务栏。单击托盘图标恢复，右键可退出界面",
                Some(self.close_to_tray),
            ),
            (
                2,
                "开机自启动",
                "安装账户登录后以管理员权限启动到托盘。后台服务随系统启动",
                self.startup,
            ),
        ] {
            let r = rect(ui, 83.);
            let p = ui.painter();
            panel(p, r, c);
            bold(p, r.left_center() + vec2(21., -12.), title, 15., c.fg);
            line(
                p,
                slot(r.translate(vec2(0., 14.)), 21., 90.),
                desc,
                13.,
                c.dim,
                false,
            );
            let toggle = r.right_center() - vec2(47., 0.);
            if let Some(enabled) = on {
                let k = ui.ctx().animate_bool(Id::new(("toggle", i)), enabled);
                let off = c.dim.gamma_multiply(0.7);
                hero::gradient(p, center(toggle, 45., 25.), 12.5, (4, 1), |u, _| {
                    off.lerp_to_gamma(c.primary.lerp_to_gamma(rgb(0x8656ee), u), k)
                });
                p.circle_filled(toggle + vec2(20. * k - 10., 0.), 9., WHITE);
                if hit(ui, r, true).clicked() {
                    match i {
                        0 => self.switch_theme(),
                        3 => {
                            self.motion = !self.motion;
                            if let Err(e) = desktop::save("Motion", self.motion) {
                                self.message(e.to_string(), true);
                            }
                        }
                        1 => {
                            self.close_to_tray = !self.close_to_tray;
                            if let Err(e) = desktop::save("CloseToTray", self.close_to_tray) {
                                self.message(e.to_string(), true);
                            }
                        }
                        _ => match desktop::startup(Some(!enabled)) {
                            Ok(v) => self.startup = Some(v),
                            Err(e) => self.message(format!("无法修改自启动设置  {e}"), true),
                        },
                    }
                }
            } else {
                text(p, toggle - vec2(23., 0.), "不可用", 13., c.dim);
            }
        }
        ui.add_space(14.);
        ui.label(RichText::new("关于 TunnelLatch").size(16.).color(c.fg));
        let note = concat!(
            "仅支持独立 TUN 和全隧道 TAP。保护开启时只授权 IPv4，阻断 IPv6。",
            "纯系统代理不受支持。请勿将隧道客户端、远程桌面、系统服务或共享宿主加入列表。",
            "请在授权后启动应用，已有连接可能无法立即中断。"
        );
        ui.label(RichText::new(note).size(14.).color(c.dim));
    }

    pub(super) fn select(&mut self, a: &Adapter, ip: Option<Ipv4Addr>) {
        let mode = ip.map(|s| s.to_string()).unwrap_or_else(|| "auto".into());
        let action = Action::Edit(format!("select {} {mode}", a.identity.guid));
        if let Some(s) = self.report.policy.as_ref() {
            if s.interface.as_ref() == Some(&a.identity) && s.source == ip {
                return;
            }
            if s.enabled {
                self.dialog = Some(Dialog::Confirm(
                    "切换全部应用的网络设置？".into(),
                    format!(
                        "将改用 {}，{}。切换时会重新授权，现有连接可能中断。",
                        a.alias,
                        ip.map(|v| format!("固定为 {v}"))
                            .unwrap_or_else(|| "自动跟随地址".into())
                    ),
                    action,
                ));
            } else {
                self.next = Some(action);
            }
        }
    }
}

/// Measured from its own text every time. An egui area would keep the width of
/// the previous message and squeeze a longer one into it.
pub(super) fn notice(ctx: &Context, message: &str) -> Rect {
    let p = ctx.layer_painter(LayerId::new(Order::Tooltip, Id::new("notice")));
    let screen = ctx.content_rect();
    let pad = vec2(20., 13.);
    let limit = (screen.width() - 48.).min(720.) - 2. * pad.x;
    let g = p.layout(message.into(), FontId::proportional(14.), WHITE, limit);
    let size = g.size() + 2. * pad;
    let corner = pos2(
        screen.center().x - size.x / 2.,
        screen.bottom() - 24. - size.y,
    );
    let r = Rect::from_min_size(corner, size).round_to_pixels(ctx.pixels_per_point());
    p.add(ctx.style().visuals.popup_shadow.as_shape(r, 12));
    p.rect(
        r,
        12,
        rgb(0x1f294c),
        (1., rgb(0x46558f)),
        StrokeKind::Inside,
    );
    p.galley(r.min + pad, g, WHITE);
    r
}

fn p_marker(p: &Painter, pos: Pos2, label: String, color: Color32) {
    p.circle_filled(pos, 3.5, color);
    text(p, pos + vec2(10., 0.), label, 13., color);
}
