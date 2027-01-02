use super::*;
use crate::{style::*, view::BUSY};

impl Panel {
    pub(super) fn modal(&mut self, ctx: &Context, c: Colors, mut dialog: Dialog) {
        // Each step owns its measured size and scroll offset. In particular,
        // an adapter list scrolled to the bottom must not offset the IP list.
        let (id, title) = match &dialog {
            Dialog::Adapter => (Id::new("adapters"), "选择网卡"),
            Dialog::Source(a) => (Id::new(("addresses", &a.identity.guid)), "选择本机 IPv4"),
            Dialog::Details(_) => (Id::new("details"), "详细信息"),
            Dialog::Confirm(t, ..) => (Id::new(("confirm", t)), t.as_str()),
            Dialog::End(t, _) if t.service.is_some() => {
                (Id::new(("end", t.process.pid)), "停止这个服务？")
            }
            Dialog::End(t, _) => (Id::new(("end", t.process.pid)), "结束这个进程？"),
            Dialog::Process(t, _) => (Id::new(("process", t.process.pid)), "进程详细信息"),
            Dialog::Launch(d) => (Id::new(("entries", &d.path)), "选择要启动的入口"),
            Dialog::Loopback(d) => (Id::new(("loopback", &d.path)), "本机回环访问"),
            Dialog::Coverage(d) => (Id::new(("coverage", &d.path)), "保护范围"),
        };
        let title = title.to_owned();
        let screen = ctx.content_rect();
        let width = (screen.width() - 96.).clamp(260., 580.);
        let danger = match &dialog {
            Dialog::Confirm(_, _, Action::Edit(s)) => {
                s == "disable" || s.starts_with("remove-path ") || s.starts_with("remove-family ")
            }
            Dialog::End(..) => true,
            _ => false,
        };
        let mut close = false;
        let modal = Modal::new(id)
            .area(Modal::default_area(id).default_width(width + 48.))
            .frame(style::dialog(c).inner_margin(24))
            .backdrop_color(Color32::from_black_alpha(if c.dark { 150 } else { 90 }))
            .show(ctx, |ui| {
                ui.set_width(width);
                let r = rect(ui, if danger { 44. } else { 32. });
                if danger {
                    let mark = center(r.left_center() + vec2(22., 0.), 44., 44.);
                    ui.painter()
                        .rect_filled(mark, 13, c.red.gamma_multiply(0.15));
                    icon(ui.painter(), mark.center(), "\u{E7BA}", 20., c.red);
                }
                let left = if danger { 58. } else { 0. };
                line(ui.painter(), slot(r, left, 42.), &title, 19., c.fg, true);
                close = button(
                    ui,
                    center(r.right_center() - vec2(16., 0.), 32., 32.),
                    "",
                    "\u{E711}",
                    Kind::Ghost,
                    true,
                )
                .on_hover_text("关闭")
                .clicked();
                ui.add_space(6.);

                let footer = !matches!(
                    dialog,
                    Dialog::Adapter | Dialog::Details(_) | Dialog::Process(..) | Dialog::Launch(_)
                );
                let height = (screen.height() - if footer { 216. } else { 156. }).clamp(90., 454.);
                ui.spacing_mut().scroll = eframe::egui::style::ScrollStyle::solid();
                ScrollArea::vertical()
                    .id_salt(id)
                    // The centered Area starts with the previous frame's height.
                    // Reserve the whole budget before shrinking to actual content.
                    .min_scrolled_height(height)
                    .max_height(height)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        match &mut dialog {
                            Dialog::Adapter => self.adapters(ui, c),
                            Dialog::Source(a) => close |= self.sources(ui, c, a),
                            Dialog::Launch(d) => close |= self.entries(ui, c, d),
                            Dialog::Loopback(d) => d.show(ui, c),
                            Dialog::Coverage(d) => d.show(ui, c),
                            Dialog::End(t, owner) => {
                                let facts = self.facts(t, owner.as_ref());
                                ending(ui, c, t.service.is_some(), facts);
                            }
                            Dialog::Process(t, owner) => self.inspect(ui, c, t, owner.as_ref()),
                            Dialog::Confirm(_, msg, _) | Dialog::Details(msg) => {
                                ui.add(
                                    Label::new(RichText::new(msg.as_str()).size(14.).color(c.fg))
                                        .wrap()
                                        .selectable(true),
                                );
                            }
                        }
                    });
                match &dialog {
                    Dialog::Source(_) => {
                        let back = rect(ui, 36.);
                        if button(ui, back, "选择其他网卡", "\u{E72B}", Kind::Ghost, true).clicked()
                        {
                            self.dialog = Some(Dialog::Adapter);
                        }
                    }
                    Dialog::Confirm(_, _, job) => {
                        close |= self.confirm(ui, Ok(job), job.verb(), danger);
                    }
                    Dialog::End(t, _) => {
                        let job = Action::End(t.clone());
                        close |= self.confirm(ui, Ok(&job), job.verb(), true);
                    }
                    Dialog::Loopback(d) => {
                        let job = d.command().ok().map(Action::Edit);
                        close |= self.confirm(
                            ui,
                            job.as_ref().ok_or("请先填写有效的端口"),
                            "保存",
                            false,
                        );
                    }
                    Dialog::Coverage(d) => {
                        let job = d.job();
                        let state = job.as_ref().map_err(|e| *e);
                        close |= self.confirm(ui, state, d.verb(), false);
                    }
                    _ => {}
                }
            });
        // A click beside the dialog must not throw away choices made in it.
        let keep = matches!(dialog, Dialog::Loopback(_) | Dialog::Coverage(_))
            && modal.backdrop_response.clicked();
        let dismissed = !keep && modal.should_close();
        if !close && !dismissed && self.dialog.is_none() {
            self.dialog = Some(dialog);
        } else {
            if matches!(dialog, Dialog::Launch(_)) {
                self.prune_icons();
            }
            ctx.request_repaint();
        }
    }

    /// `job` holds the action, or the reason why there is nothing to submit yet.
    fn confirm(
        &mut self,
        ui: &mut Ui,
        job: Result<&Action, &str>,
        label: &str,
        danger: bool,
    ) -> bool {
        ui.add_space(12.);
        let r = rect(ui, 37.);
        if button(
            ui,
            center(r.right_center() - vec2(164., 0.), 90., 35.),
            "取消",
            "",
            Kind::Ghost,
            true,
        )
        .clicked()
        {
            return true;
        }
        let on = !self.busy && job.is_ok();
        let response = button(
            ui,
            center(r.right_center() - vec2(55., 0.), 110., 35.),
            label,
            "",
            if danger { Kind::Danger } else { Kind::Solid },
            on,
        );
        // Enter submits, except where a slip would cut or free a connection.
        // egui also reports Enter on a focused button as a click, so that has
        // to be refused as well. The mouse and Space remain deliberate choices.
        let enter = ui.input(|i| i.key_pressed(Key::Enter));
        let clicked = if danger && enter {
            response.clicked_by(PointerButton::Primary)
        } else {
            response.clicked()
        };
        // A held key must not run from one dialog into the next.
        let enter = on
            && !danger
            && ui.memory(|m| m.focused().is_none())
            && ui.input(|i| {
                i.events.iter().any(|e| {
                    matches!(
                        e,
                        Event::Key {
                            key: Key::Enter,
                            pressed: true,
                            repeat: false,
                            ..
                        }
                    )
                })
            });
        if let Some(reason) = job.err().or(self.busy.then_some(BUSY)) {
            response.on_hover_text(reason);
        }
        if clicked || enter {
            self.next = job.ok().cloned();
            return true;
        }
        false
    }

    fn adapters(&mut self, ui: &mut Ui, c: Colors) {
        ui.label(RichText::new("仅显示支持的虚拟网卡。纯系统代理无法使用。").color(c.dim));
        let adapters = self.report.adapters.as_deref().unwrap_or_default();
        if adapters.is_empty() {
            if self.report.adapters.is_some() {
                ui.label("没有找到可用网卡。请连接隧道后刷新。");
            } else {
                ui.colored_label(c.amber, "网卡读取失败，当前状态未知。请稍后刷新。");
            }
            let r = rect(ui, 36.);
            if button(ui, r, "刷新网卡", "\u{E72C}", Kind::Soft, !self.busy).clicked() {
                self.next = Some(Action::Refresh);
            }
        }
        for a in adapters {
            let selected = self
                .report
                .policy
                .as_ref()
                .is_some_and(|s| s.interface.as_ref() == Some(&a.identity));
            let kind = if a.identity.kind == 53 { "TUN" } else { "TAP" };
            let ips = a
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("    ");
            let width = ui.available_width() - 32.;
            let p = ui.painter();
            let title = p.layout(
                a.alias.clone(),
                FontId::new(15., FontFamily::Name("bold".into())),
                c.fg,
                width - 76.,
            );
            let addresses = p.layout(
                format!("{kind}    {ips}"),
                FontId::proportional(13.),
                c.dim,
                width,
            );
            let guid = p.layout(
                a.identity.guid.clone(),
                FontId::proportional(12.),
                c.dim,
                width,
            );
            let r = rect(
                ui,
                34. + title.size().y + addresses.size().y + guid.size().y,
            );
            let response = ui
                .interact(r, ui.id().with(&a.identity.guid), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            let p = ui.painter();
            panel(p, r, c);
            if response.hovered() || response.has_focus() {
                p.rect_filled(r.shrink(1.), 12, c.soft);
            }
            if selected {
                p.rect_stroke(r, 13, (1.5, c.blue), StrokeKind::Inside);
            }
            text(
                p,
                r.right_top() + vec2(-65., 22.),
                if a.ipv4 { "已就绪" } else { "未就绪" },
                13.,
                if a.ipv4 { c.green } else { c.amber },
            );
            let mut pos = r.min + vec2(16., 12.);
            for galley in [title, addresses, guid] {
                let h = galley.size().y;
                p.galley(pos, galley, c.fg);
                pos.y += h + 5.;
            }
            if response.clicked() {
                self.dialog = Some(Dialog::Source(a.clone()));
            }
        }
    }

    /// Nothing is marked from the start, so that no key can start the wrong one.
    fn entries(&mut self, ui: &mut Ui, c: Colors, choice: &package::Choice) -> bool {
        let note = "此应用在开始菜单中登记了多个入口，请选择一个。将以当前登录用户的身份启动。";
        wrapped(ui, note, c.dim);
        for entry in &choice.entries {
            let reason = if self.busy {
                Some(BUSY)
            } else {
                entry.refusal.as_deref()
            };
            let on = reason.is_none();
            let r = rect(ui, 62.);
            let response = hit_with_id(ui, Id::new(("entry", &entry.id)), r, on);
            response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, on, &entry.title));
            let p = ui.painter();
            let hover = on && (response.hovered() || response.has_focus());
            p.rect_filled(r, 10, if hover { c.soft } else { c.bg });
            if response.has_focus() {
                p.rect_stroke(r, 10, (1.5, c.blue), StrokeKind::Inside);
            }
            let icon = r.left_center() + vec2(33., 0.);
            view::entry_tile(&mut self.icons, p, icon, entry, 38.);
            let area = slot(r, 66., 18.);
            let fg = if on { c.fg } else { c.dim };
            let above = area.translate(vec2(0., -11.));
            line(p, above, &entry.title, 14.5, fg, true);
            // Two entries can have the same name.
            let app = entry.id.split_once('!').map_or("", |(_, app)| app);
            let (below, color) = match &entry.refusal {
                Some(reason) => (format!("{app}  ·  {reason}"), c.amber),
                None => (format!("{app}  ·  {}", process::name(&entry.exe)), c.dim),
            };
            let place = area.translate(vec2(0., 11.));
            line(p, place, &below, 12., color, false);
            let clicked = response.clicked();
            response.on_hover_text(reason.unwrap_or(&entry.exe));
            if clicked {
                let id = Some(entry.id.clone());
                self.next = Some(Action::Launch(choice.path.clone(), id));
                return true;
            }
        }
        false
    }

    fn sources(&mut self, ui: &mut Ui, c: Colors, a: &Adapter) -> bool {
        ui.add(Label::new(RichText::new(&a.alias).size(16.).color(c.blue)).wrap());
        ui.add(
            Label::new(
                "自动跟随允许网卡更换地址。固定的地址消失时会阻断联网。设置对列表中所有程序生效。",
            )
            .wrap(),
        );
        for source in std::iter::once(None).chain(a.addresses.iter().copied().map(Some)) {
            let selected =
                self.report.policy.as_ref().is_some_and(|s| {
                    s.interface.as_ref() == Some(&a.identity) && s.source == source
                });
            let label = source
                .map(|ip| format!("固定为 {ip}"))
                .unwrap_or_else(|| "自动跟随网卡".into());
            let r = rect(ui, 43.);
            if button(
                ui,
                r,
                &label,
                if selected { "\u{E73E}" } else { "" },
                if selected { Kind::Solid } else { Kind::Soft },
                !self.busy,
            )
            .clicked()
            {
                self.select(a, source);
                return true;
            }
        }
        if a.addresses.is_empty() {
            ui.label("网卡尚无可选地址，连接后可固定。");
        }
        false
    }
}

fn wrapped(ui: &mut Ui, text: &str, color: Color32) {
    ui.add(Label::new(RichText::new(text).size(14.).color(color)).wrap());
}

/// Names and values on separate lines, so that nothing has to be read out of a
/// sentence before something is ended.
fn table(ui: &mut Ui, c: Colors, facts: Vec<(&str, String)>) {
    ui.add_space(4.);
    Frame::NONE
        .fill(c.bg)
        .stroke((1., c.line))
        .corner_radius(12)
        .inner_margin(Margin::symmetric(18, 15))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 11.;
            for (key, value) in facts {
                ui.horizontal_top(|ui| {
                    let r = ui.allocate_exact_size(vec2(74., 19.), Sense::hover()).0;
                    text(ui.painter(), r.left_center(), key, 13., c.dim);
                    let value = RichText::new(value).size(14.).color(c.fg);
                    ui.add(Label::new(value).wrap().selectable(true));
                });
            }
        });
    ui.add_space(4.);
}

fn ending(ui: &mut Ui, c: Colors, service: bool, facts: Vec<(&str, String)>) {
    let (first, last) = if service {
        (
            "将请求 Windows 正常停止以下服务。不会强制结束，也不修改启动类型。",
            "如有正在运行的服务依赖它，则不做任何更改。停止后可在 Windows 的「服务」中重新启动。",
        )
    } else {
        (
            "将强制结束以下进程，未保存的数据可能丢失。",
            "只结束这一个实例，其他实例和保护规则会保留。",
        )
    };
    wrapped(ui, first, c.fg);
    table(ui, c, facts);
    wrapped(ui, last, c.dim);
}

impl Panel {
    /// Everything the monitor knows about one process.
    fn inspect(
        &self,
        ui: &mut Ui,
        c: Colors,
        target: &tasks::Target,
        owner: Option<&owner::Owner>,
    ) {
        let p = &target.process;
        let mut facts = self.facts(target, owner);
        let detail = self.report.details.get(&tasks::key(p));
        facts.push((
            "网络保护",
            if p.protected {
                "在保护范围内".into()
            } else {
                "不在保护范围内".into()
            },
        ));
        if let Some(time) = desktop::local_time(p.created) {
            facts.push(("启动时间", time));
        }
        facts.push(("CPU", monitor::percent(detail.and_then(|d| d.cpu))));
        facts.push(("专用内存", monitor::size(detail.and_then(|d| d.memory))));
        table(ui, c, facts);
        match detail.map(|d| &d.refusal) {
            None => wrapped(ui, "它已退出或尚未核对，以上为打开时的信息。", c.amber),
            Some(Some(reason)) => wrapped(ui, reason, c.amber),
            Some(None) => {}
        }
    }
}
