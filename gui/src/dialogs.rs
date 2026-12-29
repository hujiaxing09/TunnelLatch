use super::*;
use crate::style::*;

impl Panel {
    pub(super) fn modal(&mut self, ctx: &Context, c: Colors, mut dialog: Dialog) {
        // Each step owns its measured size and scroll offset. In particular,
        // an adapter list scrolled to the bottom must not offset the IP list.
        let (id, title) = match &dialog {
            Dialog::Adapter => (Id::new("adapters"), "选择网卡"),
            Dialog::Source(a) => (Id::new(("addresses", &a.identity.guid)), "选择本机 IPv4"),
            Dialog::Details(_) => (Id::new("details"), "详细信息"),
            Dialog::Confirm(t, ..) => (Id::new(("confirm", t)), t.as_str()),
            Dialog::Children(d) => (Id::new(("children", &d.root)), "选择要加入保护的子程序"),
            Dialog::Loopback(d) => (Id::new(("loopback", &d.path)), "本机回环访问"),
        };
        let title = title.to_owned();
        let screen = ctx.content_rect();
        let width = (screen.width() - 80.).clamp(260., 510.);
        let mut close = false;
        let modal = Modal::new(id)
            .area(Modal::default_area(id).default_width(width + 48.))
            .frame(Frame::NONE.corner_radius(17).fill(c.card).inner_margin(24))
            .show(ctx, |ui| {
                ui.set_width(width);
                let r = rect(ui, 32.);
                line(ui.painter(), slot(r, 0., 42.), &title, 19., c.fg, true);
                close = button(ui, center(r.right_center() - vec2(16., 0.), 32., 32.),
                    "", "\u{E711}", Kind::Ghost, true).on_hover_text("关闭").clicked();

                let footer = !matches!(dialog, Dialog::Adapter | Dialog::Details(_));
                let height = (screen.height() - if footer { 192. } else { 138. }).clamp(90., 454.);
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
                            Dialog::Children(d) => d.show(ui, c, &mut self.icons),
                            Dialog::Loopback(d) => d.show(ui, c),
                            Dialog::Confirm(_, msg, _) | Dialog::Details(msg) => {
                                ui.add(Label::new(RichText::new(msg.as_str()).size(14.).color(c.fg))
                                    .wrap().selectable(true));
                            }
                        }
                    });
                match &dialog {
                    Dialog::Source(_) => {
                        let back = rect(ui, 36.);
                        if button(ui, back, "选择其他网卡", "\u{E72B}", Kind::Ghost, true).clicked() {
                            self.dialog = Some(Dialog::Adapter);
                        }
                    }
                    Dialog::Confirm(_, _, job) => {
                        let danger = matches!(job, Action::End(_))
                            || matches!(job, Action::Edit(s) if s == "disable" || s.starts_with("remove-path ") || s.starts_with("remove-family "));
                        close |= self.confirm(ui, Some(job), "确认", danger);
                    }
                    Dialog::Children(d) => {
                        let paths = d.selected();
                        let job = if paths.is_empty() {
                            None
                        } else {
                            self.children_job(&d.root, &paths.join("|"))
                                .map_err(|e| self.dialog = Some(Dialog::Details(e.into())))
                                .ok()
                        };
                        let label = format!("加入 {} 项", paths.len());
                        close |= self.confirm(ui, job.as_ref(), &label, false);
                    }
                    Dialog::Loopback(d) => {
                        let job = d.command().ok().map(Action::Edit);
                        close |= self.confirm(ui, job.as_ref(), "保存", false);
                    }
                    _ => {}
                }
            });
        if !close && !modal.should_close() && self.dialog.is_none() {
            self.dialog = Some(dialog);
        } else {
            ctx.request_repaint();
        }
    }

    fn confirm(&mut self, ui: &mut Ui, job: Option<&Action>, label: &str, danger: bool) -> bool {
        ui.add_space(6.);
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
        if button(
            ui,
            center(r.right_center() - vec2(55., 0.), 110., 35.),
            label,
            "",
            if danger { Kind::Danger } else { Kind::Solid },
            !self.busy && job.is_some(),
        )
        .clicked()
        {
            self.next = job.cloned();
            return true;
        }
        false
    }

    fn adapters(&mut self, ui: &mut Ui, c: Colors) {
        ui.label(RichText::new("仅显示支持的虚拟网卡。纯系统代理无法使用。").color(c.dim));
        if self.report.adapters.is_empty() {
            ui.label("没有找到可用网卡。请连接隧道后刷新。");
            let r = rect(ui, 36.);
            if button(ui, r, "刷新网卡", "\u{E72C}", Kind::Soft, !self.busy).clicked() {
                self.next = Some(Action::Refresh);
            }
        }
        for a in &self.report.adapters {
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
                p.rect_filled(r, 12, c.soft);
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
