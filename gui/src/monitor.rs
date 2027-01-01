//! The process monitor: a small task manager for the listed applications and
//! what they started. Every row is one process or one service.
use super::*;
use crate::{
    owner::Owner,
    process::{Process, ProcessGroup, name},
    style::*,
    tasks::{Detail, Details, Target, key},
    view::{BUSY, tile},
};
use std::collections::{HashMap, HashSet};
use tunnellatch::wfp::lower;

#[derive(Clone, Copy, Default, PartialEq, Debug)]
pub enum Sort {
    /// Children below the process that started them.
    #[default]
    Tree,
    Cpu,
    Memory,
}

/// Distances from the right end of a row, without the column for programs
/// that are not in the list.
const END: f32 = 52.;
const STATUS: f32 = 176.;
const MEMORY: f32 = 192.;
const CPU: f32 = 266.;
const NAME: f32 = 318.;
const JOIN: f32 = 108.;
/// A process below the main one has less room for its name than this if the
/// window is narrow. Then its text takes three lines instead of two.
const TIGHT: f32 = 230.;
/// How long a group takes to open or close, in seconds.
const FOLD: f32 = 0.15;

/// Belongs to one process. Rows move when others appear or the order changes,
/// a click or a key must not reach the wrong one.
pub(super) fn row_id(p: &Process, part: &str) -> Id {
    Id::new(("monitor", p.pid, p.created, part))
}

fn matches(p: &Process, detail: Option<&Detail>, query: &str) -> bool {
    query.is_empty()
        || lower(&p.path).contains(query)
        || p.pid.to_string() == query
        || detail.is_some_and(|d| {
            d.services
                .iter()
                .any(|s| lower(&s.name).contains(query) || lower(&s.title).contains(query))
        })
}

fn usage(p: &Process, details: &Details) -> (f32, u64) {
    let detail = details.get(&key(p));
    (
        detail.and_then(|d| d.cpu).unwrap_or_default(),
        detail.and_then(|d| d.memory).unwrap_or_default(),
    )
}

/// None as long as no process of the group could be read.
fn total(group: &ProcessGroup, details: &Details) -> (Option<f32>, Option<u64>) {
    let mut sum = (None, None);
    for detail in std::iter::once(&group.main)
        .chain(&group.others)
        .filter_map(|p| details.get(&key(p)))
    {
        if let Some(cpu) = detail.cpu {
            sum.0 = Some(sum.0.unwrap_or_default() + cpu);
        }
        if let Some(memory) = detail.memory {
            sum.1 = Some(sum.1.unwrap_or_default() + memory);
        }
    }
    sum
}

fn descending<T>(list: &mut [T], sort: Sort, usage: impl Fn(&T) -> (f32, u64)) {
    match sort {
        Sort::Tree => {}
        Sort::Cpu => list.sort_by(|a, b| usage(b).0.total_cmp(&usage(a).0)),
        Sort::Memory => list.sort_by_key(|a| std::cmp::Reverse(usage(a).1)),
    }
}

/// The processes below the main one in the order they are shown, and how deep
/// they are.
fn arrange<'a>(group: &'a ProcessGroup, sort: Sort, details: &Details) -> Vec<(&'a Process, u8)> {
    if sort != Sort::Tree {
        let mut list: Vec<_> = group.others.iter().map(|p| (p, 0)).collect();
        descending(&mut list, sort, |(p, _)| usage(p, details));
        return list;
    }
    let mut children = HashMap::<u32, Vec<&Process>>::new();
    let mut open = Vec::new();
    for p in &group.others {
        let below = group
            .others
            .iter()
            .any(|a| a.pid == p.parent && a.pid != p.pid && a.created <= p.created);
        if below {
            children.entry(p.parent).or_default().push(p);
        } else {
            open.push((p, 0));
        }
    }
    open.reverse();
    let mut list = Vec::new();
    while let Some((p, depth)) = open.pop() {
        list.push((p, depth));
        let below = children.remove(&p.pid).unwrap_or_default();
        open.extend(below.into_iter().rev().map(|c| (c, (depth + 1).min(4))));
    }
    // Equal creation times can make a circle, which has no first process.
    let seen: HashSet<_> = list.iter().map(|(p, _)| p.pid).collect();
    list.extend(
        group
            .others
            .iter()
            .filter(|p| !seen.contains(&p.pid))
            .map(|p| (p, 0)),
    );
    list
}

pub fn percent(cpu: Option<f32>) -> String {
    cpu.map_or("—".into(), |cpu| format!("{cpu:.1}%"))
}

pub fn size(bytes: Option<u64>) -> String {
    let Some(bytes) = bytes else {
        return "—".into();
    };
    let mega = bytes as f64 / 1024. / 1024.;
    if mega < 1000. {
        format!("{mega:.1} MB")
    } else {
        format!("{:.2} GB", mega / 1024.)
    }
}

pub fn target(p: &Process, details: &Details) -> Target {
    Target {
        process: p.clone(),
        service: details
            .get(&key(p))
            .and_then(|d| d.services.first())
            .cloned(),
    }
}

/// How much of a group is visible, 0 to 1. egui draws new frames only until it
/// has the final value, and has it at once while motion is turned off.
fn folding(ctx: &Context, root: &str, open: bool) -> f32 {
    let motion = ctx.style().animation_time > 0.;
    ctx.animate_bool_with_time_and_easing(
        Id::new(("monitor-fold", root)),
        open,
        if motion { FOLD } else { 0. },
        emath::easing::cubic_out,
    )
}

/// The rows stay where they belong and appear from above, while those below
/// make room. What is not visible yet is neither drawn nor clickable.
fn unfold(ui: &mut Ui, rows: usize, height: f32, shown: f32, add: impl FnOnce(&mut Ui)) {
    if shown == 1. {
        return add(ui);
    }
    let gap = ui.spacing().item_spacing.y;
    let top = ui.cursor().min;
    let whole = vec2(ui.available_width(), rows as f32 * (height + gap) - gap);
    let end = top.y + (whole.y + gap) * shown - gap;
    let mut part = ui.new_child(UiBuilder::new().max_rect(Rect::from_min_size(top, whole)));
    let mut clip = ui.clip_rect();
    // The lines to the children start at the edge of the row above.
    clip.min.y = clip.min.y.max(top.y - gap);
    clip.max.y = clip.max.y.min(end);
    part.set_clip_rect(clip);
    part.multiply_opacity(shown);
    add(&mut part);
    ui.advance_cursor_after_rect(Rect::from_min_max(top, pos2(top.x + whole.x, end)));
}

/// What the user asked for on one of the rows.
enum Command {
    Toggle(String),
    End(Target, Option<Owner>),
    Details(Target, Option<Owner>),
    Join(String, String),
    Locate(String),
}

impl Panel {
    pub(super) fn processes(&mut self, ui: &mut Ui, c: Colors) {
        let r = rect(ui, 34.);
        let msg = if self.report.policy.is_none() {
            "服务未连接，无法核对程序列表"
        } else if !self.report.error.is_empty() {
            &self.report.error
        } else {
            "范围外的 EXE 即使所选网卡在线也可能直连。加入后请重启相关应用和子程序，无需重复加入。"
        };
        line(ui.painter(), r, msg, 14., c.dim, false);
        let groups = self.report.groups.clone();
        let known = groups.is_some();
        let mut groups = groups.unwrap_or_default();
        if !self.report.unreadable.is_empty() {
            let r = rect(ui, 24.);
            let msg = format!(
                "以下程序有实例无法读取或确认，运行状态未知  {}",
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
            return;
        }
        self.toolbar(ui, c, &groups);
        let query = lower(self.query.trim());
        let details = std::mem::take(&mut self.report.details);
        let owners = std::mem::take(&mut self.report.owners);
        descending(&mut groups, self.sort, |g| {
            let (cpu, memory) = total(g, &details);
            (cpu.unwrap_or_default(), memory.unwrap_or_default())
        });
        let join = if groups.iter().any(|g| g.unlisted() > 0) {
            JOIN
        } else {
            0.
        };
        self.columns(ui, c, join);
        let tight = ui.available_width() - 92. - NAME - join < TIGHT;
        let mut command = None;
        let mut found = false;
        for group in &groups {
            let main = matches(&group.main, details.get(&key(&group.main)), &query);
            let rows: Vec<_> = arrange(group, self.sort, &details)
                .into_iter()
                .filter(|(p, _)| matches(p, details.get(&key(p)), &query))
                .collect();
            if !main && rows.is_empty() {
                continue;
            }
            found = true;
            // A search shows what it found without changing what was open.
            let open = !query.is_empty() || self.expanded.contains(&group.root);
            let row = Row {
                group,
                p: &group.main,
                detail: details.get(&key(&group.main)),
                owner: owners.get(&key(&group.main)),
                header: true,
                open,
                depth: 0,
                last: false,
                join,
                tight,
            };
            // The same numbers that decide the order of the groups.
            let sum = (!group.others.is_empty()).then(|| total(group, &details));
            command = self.row(ui, c, &row, &details, sum).or(command);
            let shown = if query.is_empty() {
                folding(ui.ctx(), &group.root, open)
            } else {
                1.
            };
            if shown == 0. {
                continue;
            }
            let height = Row::height(false, tight);
            unfold(ui, rows.len(), height, shown, |ui| {
                for (i, (p, depth)) in rows.iter().enumerate() {
                    let row = Row {
                        p,
                        detail: details.get(&key(p)),
                        owner: owners.get(&key(p)),
                        header: false,
                        depth: *depth,
                        last: i + 1 == rows.len(),
                        ..row
                    };
                    let asked = self.row(ui, c, &row, &details, None);
                    command = asked.or(command.take());
                }
            });
        }
        self.report.details = details;
        self.report.owners = owners;
        if !found {
            let r = rect(ui, 90.);
            ui.painter().text(
                r.center(),
                Align2::CENTER_CENTER,
                "没有匹配的进程或服务",
                FontId::proportional(14.),
                c.dim,
            );
        }
        match command {
            Some(Command::Toggle(root)) => {
                if !self.expanded.remove(&root) {
                    self.expanded.insert(root);
                }
                ui.ctx().request_repaint();
            }
            Some(Command::End(target, owner)) => self.dialog = Some(Dialog::End(target, owner)),
            Some(Command::Details(target, owner)) => {
                self.dialog = Some(Dialog::Process(target, owner));
            }
            Some(Command::Join(root, path)) => self.add_child(&root, &path),
            Some(Command::Locate(path)) => self.next = Some(Action::Locate(path)),
            None => {}
        }
    }

    fn toolbar(&mut self, ui: &mut Ui, c: Colors, groups: &[ProcessGroup]) {
        let r = rect(ui, 38.);
        let width = (r.width() * 0.33).clamp(205., 300.);
        let field = Rect::from_min_size(r.min, vec2(width, r.height()));
        let id = Id::new("monitor-search");
        let edit = ui.put(
            field,
            TextEdit::singleline(&mut self.query)
                .id(id)
                .background_color(c.card)
                .text_color(c.fg)
                .hint_text("搜索名称、路径、PID、服务")
                .vertical_align(Align::Center)
                .margin(Margin::symmetric(11, 8)),
        );
        let edit = edit.on_hover_text("Ctrl+F");
        let free = self.dialog.is_none() && self.picker.is_none();
        if free && ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F)) {
            edit.request_focus();
        }
        if edit.has_focus() && ui.input(|i| i.key_pressed(Key::Escape)) {
            self.query.clear();
        }
        let foldable: Vec<_> = groups.iter().filter(|g| !g.others.is_empty()).collect();
        let open = foldable.iter().all(|g| self.expanded.contains(&g.root));
        if !foldable.is_empty()
            && self.query.trim().is_empty()
            && button(
                ui,
                center(r.right_center() - vec2(48., 0.), 96., 32.),
                if open { "全部收起" } else { "全部展开" },
                "",
                Kind::Ghost,
                true,
            )
            .clicked()
        {
            for group in foldable {
                if open {
                    self.expanded.remove(&group.root);
                } else {
                    self.expanded.insert(group.root.clone());
                }
            }
        }
        let details = &self.report.details;
        let all = || {
            groups
                .iter()
                .flat_map(|g| std::iter::once(&g.main).chain(&g.others))
        };
        let services = all()
            .filter(|p| details.get(&key(p)).is_some_and(|d| !d.services.is_empty()))
            .count();
        let (mut cpu, mut memory) = (None, None);
        for (a, b) in groups.iter().map(|g| total(g, details)) {
            cpu = a.map(|a| a + cpu.unwrap_or_default()).or(cpu);
            memory = b.map(|b| b + memory.unwrap_or_default()).or(memory);
        }
        let mut text = format!("{} 个应用  ·  {} 个进程", groups.len(), all().count());
        if services > 0 {
            text.push_str(&format!("  ·  {services} 个服务"));
        }
        text.push_str(&format!(
            "  ·  CPU {}  ·  内存 {}",
            percent(cpu),
            size(memory)
        ));
        let area = slot(r, width + 16., 104.);
        line(ui.painter(), area, &text, 13., c.dim, false);
        ui.interact(area, Id::new("monitor-total"), Sense::hover())
            .on_hover_text(text);
    }

    /// Clicking a title sorts by it, as in the Task Manager.
    fn columns(&mut self, ui: &mut Ui, c: Colors, join: f32) {
        let r = rect(ui, 22.);
        let right = r.right() - join;
        let y = r.center().y;
        for (sort, label, area, align) in [
            (
                Sort::Tree,
                "名称",
                slot(r, 20., NAME + join),
                Align2::LEFT_CENTER,
            ),
            (
                Sort::Cpu,
                "CPU",
                center(pos2(right - CPU - 20., y), 48., 22.),
                Align2::RIGHT_CENTER,
            ),
            (
                Sort::Memory,
                "内存",
                center(pos2(right - MEMORY - 30., y), 66., 22.),
                Align2::RIGHT_CENTER,
            ),
        ] {
            let left = align == Align2::LEFT_CENTER;
            let area = if left {
                area.with_max_x(area.left() + 70.)
            } else {
                area
            };
            let id = Id::new(("monitor-sort", label));
            let res = hit_with_id(ui, id, area, true).on_hover_text(match sort {
                Sort::Tree => "按应用和启动关系排列",
                Sort::Cpu => "按 CPU 占用排序，占整台电脑的比例",
                Sort::Memory => "按专用内存排序，不含与其他进程共享的部分",
            });
            if res.clicked() {
                self.sort = sort;
            }
            let on = self.sort == sort;
            let mark = if on && !left { " ↓" } else { "" };
            let pos = if left {
                area.left_center()
            } else {
                area.right_center()
            };
            let color = if on || res.hovered() || res.has_focus() {
                c.blue
            } else {
                c.dim
            };
            let title = format!("{label}{mark}");
            ui.painter()
                .text(pos, align, title, FontId::proportional(12.), color);
        }
        text(
            ui.painter(),
            pos2(right - STATUS + 10., y),
            "网络状态",
            12.,
            c.dim,
        );
    }

    /// Network state of the rule, not whether the process runs.
    fn network(&self, p: &Process, c: Colors) -> (&'static str, Color32) {
        if !p.protected {
            return ("范围外", c.amber);
        }
        let policy = self.report.policy.as_ref();
        if policy.is_some_and(|s| s.waiting_for(&p.path)) {
            return ("待退出", c.amber);
        }
        if policy.is_some_and(|s| s.is_unconfirmed(&p.path)) {
            return ("已阻断", c.red);
        }
        match self.report.status() {
            Status::Active => ("已授权", c.green),
            Status::Blocked => ("已阻断", c.red),
            _ => ("未保护", c.dim),
        }
    }

    fn row(
        &mut self,
        ui: &mut Ui,
        c: Colors,
        row: &Row,
        details: &Details,
        sum: Option<(Option<f32>, Option<u64>)>,
    ) -> Option<Command> {
        let Row {
            group,
            p,
            owner,
            join,
            ..
        } = *row;
        let r = rect(ui, Row::height(row.header, row.tight));
        if !ui.is_rect_visible(r) {
            return None;
        }
        let mut command = None;
        let count = group.others.len();
        let foldable = row.header && count > 0;
        let area = slot(r, 0., 100. + join);
        let response = ui.interact(area, row_id(p, "row"), Sense::click());
        if response.clicked() || response.secondary_clicked() {
            response.request_focus();
        }
        let target = target(p, details);
        let service = target.service.as_ref();
        let refusal = match row.detail {
            Some(detail) => detail
                .refusal
                .as_deref()
                .or(owner.is_none().then_some("归属未知，不能结束")),
            None => Some("尚未核对此进程，请刷新"),
        };
        let locked = if self.busy { Some(BUSY) } else { refusal };
        let verb = if service.is_some() {
            "停止服务"
        } else {
            "结束"
        };
        // Enter counts as a click, so it works without a mouse.
        if foldable && response.clicked() && self.query.trim().is_empty() {
            command = Some(Command::Toggle(group.root.clone()));
        } else if !foldable && response.clicked() && ui.input(|i| i.key_pressed(Key::Enter))
            || response.double_clicked() && !foldable
        {
            command = Some(Command::Details(target.clone(), owner.cloned()));
        }
        let free = self.dialog.is_none() && self.picker.is_none();
        if free
            && response.has_focus()
            && ui.input(|i| i.key_pressed(Key::Delete) || i.modifiers.alt && i.key_pressed(Key::E))
        {
            match locked {
                None => command = Some(Command::End(target.clone(), owner.cloned())),
                Some(reason) => self.notice = Some((Instant::now(), reason.into())),
            }
        }
        response.context_menu(|ui| {
            ui.set_min_width(150.);
            let end = ui.add_enabled(locked.is_none(), Button::new(format!("{verb}…")));
            if end.clicked() {
                command = Some(Command::End(target.clone(), owner.cloned()));
            }
            end.on_disabled_hover_text(locked.unwrap_or_default());
            if !p.protected {
                let on = !self.busy;
                if ui.add_enabled(on, Button::new("加入保护")).clicked() {
                    command = Some(Command::Join(group.root.clone(), p.path.clone()));
                }
            }
            ui.separator();
            if ui.button("详细信息").clicked() {
                command = Some(Command::Details(target.clone(), owner.cloned()));
            }
            if ui
                .add_enabled(!self.busy, Button::new("打开文件位置"))
                .clicked()
            {
                command = Some(Command::Locate(p.path.clone()));
            }
            if ui.button("复制完整路径").clicked() {
                ui.ctx().copy_text(p.path.clone());
            }
        });

        let (label, color) = self.network(p, c);
        let active = response.has_focus();
        let hovered = response.hovered() || active;
        let painter = ui.painter();
        let left = r.left_center();
        let end = r.right_center();
        let indent = 14. * f32::from(row.depth);
        let start = if row.header { 84. } else { 92. + indent };
        if row.header {
            panel(painter, r, c);
            edge(painter, r, color);
            if foldable {
                let glyph = if row.open { "\u{E70D}" } else { "\u{E76C}" };
                icon(painter, left + vec2(20., 0.), glyph, 13., c.blue);
            }
            tile(&mut self.icons, painter, left + vec2(54., 0.), &p.path, 34.);
        } else {
            let x = left.x + 20.;
            let bottom = if row.last { left.y } else { r.bottom() };
            painter.vline(x, r.top() - 8.0..=bottom, (1.5, c.line));
            painter.hline(x..=x + 22. + indent, left.y, (1.5, c.line));
            painter.rect_filled(slot(r, 44. + indent, 0.), 10, c.card);
            tile(
                &mut self.icons,
                painter,
                left + vec2(68. + indent, 0.),
                &p.path,
                26.,
            );
        }
        if hovered {
            let frame = if row.header {
                r
            } else {
                slot(r, 44. + indent, 0.)
            };
            let stroke = if active {
                (1.5, c.blue)
            } else {
                (1., c.blue.gamma_multiply(0.5))
            };
            painter.rect_stroke(
                frame,
                if row.header { 13 } else { 10 },
                stroke,
                StrokeKind::Inside,
            );
        }
        let area = slot(r, start, NAME + join);
        let title = if foldable {
            format!("{}（{}）", name(&p.path), count + 1)
        } else {
            name(&p.path).to_owned()
        };
        let height = if row.header { 15. } else { 13.5 };
        let tag = Owner::tag(owner);
        let color_of_tag = if owner.is_some() { c.dim } else { c.amber };
        let mut facts = format!("PID {}", p.pid);
        match row.detail.map_or(&[][..], |d| &d.services) {
            [] => {}
            [one] => facts.push_str(&format!("  ·  服务 {}", one.title)),
            [first, more @ ..] => {
                let count = more.len() + 1;
                facts.push_str(&format!("  ·  服务 {} 等 {count} 个", first.title));
            }
        }
        let color_of_facts = if service.is_some() { c.blue } else { c.dim };
        if row.tight {
            let at = |y: f32| area.translate(vec2(0., y));
            line(painter, at(-18.), &title, height, c.fg, true);
            line(painter, at(1.), &facts, 12., color_of_facts, false);
            line(painter, at(18.), &tag, 12., color_of_tag, false);
        } else {
            // The name gets what it needs, as long as the owner has some room.
            let above = area.translate(vec2(0., -10.));
            let small = FontId::proportional(12.);
            let wanted = painter.layout_no_wrap(tag.clone(), small, c.dim).size().x + 1.;
            let room = slot(above, 0., wanted.min(above.width() * 0.4) + 10.);
            let used = line(painter, room, &title, height, c.fg, true);
            line(
                painter,
                slot(above, used + 10., 0.),
                &tag,
                12.,
                color_of_tag,
                false,
            );
            facts.push_str(&format!("  ·  {}", p.path));
            let below = area.translate(vec2(0., 10.));
            line(painter, below, &facts, 12., color_of_facts, false);
        }
        let (cpu, memory) = sum.unwrap_or_else(|| {
            let detail = row.detail;
            (detail.and_then(|d| d.cpu), detail.and_then(|d| d.memory))
        });
        for (x, value) in [(CPU - 4., percent(cpu)), (MEMORY - 3., size(memory))] {
            painter.text(
                end - vec2(x + join, 0.),
                Align2::RIGHT_CENTER,
                value,
                FontId::proportional(13.),
                c.fg,
            );
        }
        view::marker(painter, end - vec2(STATUS + join, 0.), label.into(), color);
        response.on_hover_text(self.summary(row, sum.is_some()));

        let place = center(end - vec2(END + JOIN - 4., 0.), 102., 32.);
        let outside = if row.header { group.unlisted() } else { 0 };
        if p.protected && outside > 0 {
            // Otherwise a closed group would not tell.
            ui.painter().text(
                place.center(),
                Align2::CENTER_CENTER,
                format!("{outside} 个在范围外"),
                FontId::proportional(12.),
                c.amber,
            );
        } else if !p.protected
            && button_with_id(
                ui,
                row_id(p, "join"),
                place,
                "加入保护",
                "",
                Kind::Soft,
                !self.busy,
            )
            .on_hover_text(if self.busy {
                BUSY
            } else {
                "加入主程序组，对此 EXE 路径的所有实例生效"
            })
            .clicked()
        {
            command = Some(Command::Join(group.root.clone(), p.path.clone()));
        }
        let hint = match (locked, service) {
            (Some(reason), _) => reason.to_owned(),
            (None, Some(service)) => format!("请求 Windows 正常停止服务 {}", service.title),
            (None, None) => format!("仅结束 PID {}", p.pid),
        };
        if button_with_id(
            ui,
            row_id(p, "end"),
            center(end - vec2(END, 0.), 84., 32.),
            verb,
            "",
            Kind::Ghost,
            locked.is_none(),
        )
        .on_hover_text(hint)
        .clicked()
        {
            command = Some(Command::End(target, owner.cloned()));
        }
        command
    }

    fn summary(&self, row: &Row, sum: bool) -> String {
        let p = row.p;
        let mut text = p.path.clone();
        for service in row.detail.iter().flat_map(|d| &d.services) {
            text.push_str(&format!("\n服务 {}（{}）", service.title, service.name));
        }
        match row.owner {
            Some(owner) => {
                text.push_str(&format!("\n所属应用 {}\n{}", owner.app, owner.reason()));
            }
            None => text.push_str("\n归属未知"),
        }
        if sum {
            text.push_str(&format!(
                "\nCPU 和内存为整组合计，此进程自身  {}  ·  {}",
                percent(row.detail.and_then(|d| d.cpu)),
                size(row.detail.and_then(|d| d.memory))
            ));
        }
        text.push_str(
            match (row.header && !row.group.others.is_empty(), row.open) {
                (true, false) => "\n单击展开，右键查看更多操作",
                (true, true) => "\n单击收起，右键查看更多操作",
                _ => "\n双击查看详细信息，右键查看更多操作",
            },
        );
        text
    }

    /// What is shown before something is ended, and in the details.
    pub(super) fn facts(
        &self,
        target: &Target,
        owner: Option<&Owner>,
    ) -> Vec<(&'static str, String)> {
        let p = &target.process;
        let detail = self.report.details.get(&key(p));
        let mut facts = vec![("程序", name(&p.path).to_owned())];
        // Several can share one process. It cannot be ended then.
        let services = match detail.map(|d| &d.services) {
            Some(list) if list.len() > 1 => list.iter().collect(),
            _ => Vec::from_iter(&target.service),
        };
        for service in services {
            facts.push(("服务", format!("{}（{}）", service.title, service.name)));
        }
        facts.push(("PID", p.pid.to_string()));
        let parent = self
            .report
            .groups
            .iter()
            .flatten()
            .flat_map(|g| std::iter::once(&g.main).chain(&g.others))
            .find(|a| a.pid == p.parent && a.created <= p.created);
        facts.push((
            "父进程",
            parent.map_or_else(
                || p.parent.to_string(),
                |a| format!("{}（PID {}）", name(&a.path), a.pid),
            ),
        ));
        if let Some(session) = detail.and_then(|d| d.session) {
            facts.push((
                "会话",
                if session == 0 {
                    "0，后台服务".into()
                } else {
                    format!("{session}，桌面")
                },
            ));
        }
        facts.push(("完整路径", p.path.clone()));
        match owner {
            Some(owner) => {
                facts.push(("所属应用", name(&owner.app).to_owned()));
                facts.push(("主程序", owner.app.clone()));
                facts.push(("归属依据", owner.reason()));
            }
            None => facts.push(("所属应用", "归属未知".into())),
        }
        facts
    }
}

#[derive(Clone, Copy)]
struct Row<'a> {
    group: &'a ProcessGroup,
    p: &'a Process,
    detail: Option<&'a Detail>,
    owner: Option<&'a Owner>,
    /// The first row of the group. It stands for all while they are hidden.
    header: bool,
    open: bool,
    depth: u8,
    last: bool,
    join: f32,
    tight: bool,
}

impl Row<'_> {
    fn height(header: bool, tight: bool) -> f32 {
        match (header, tight) {
            (true, false) => 64.,
            (true, true) => 78.,
            (false, false) => 48.,
            (false, true) => 64.,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tasks::Service;

    fn group(rows: &[(u32, u32)]) -> ProcessGroup {
        let mut rows: Vec<_> = rows
            .iter()
            .map(|&(pid, parent)| Process {
                pid,
                parent,
                path: format!(r"C:\App\{pid}.exe"),
                created: 5,
                protected: true,
            })
            .collect();
        ProcessGroup {
            root: "root".into(),
            main: rows.remove(0),
            others: rows,
        }
    }

    #[test]
    fn children_follow_their_parent_and_nobody_is_lost() {
        let group = group(&[
            (1, 0),
            (2, 1),
            (3, 2),
            (4, 1),
            (5, 3),
            (6, 99),
            (7, 8),
            (8, 7),
        ]);
        let show = |sort, details: &Details| {
            let list = arrange(&group, sort, details);
            list.iter().map(|(p, d)| (p.pid, *d)).collect::<Vec<_>>()
        };
        let none = Details::new();
        assert_eq!(
            show(Sort::Tree, &none),
            [(2, 0), (3, 1), (5, 2), (4, 0), (6, 0), (7, 0), (8, 0)]
        );
        let mut details = Details::new();
        for (pid, cpu, memory) in [(3, 9., 1), (6, 2., 700)] {
            let detail = Detail {
                cpu: Some(cpu),
                memory: Some(memory),
                ..Default::default()
            };
            details.insert((pid, 5), detail);
        }
        assert_eq!(show(Sort::Cpu, &details)[..2], [(3, 0), (6, 0)]);
        assert_eq!(show(Sort::Memory, &details)[..2], [(6, 0), (3, 0)]);
        assert_eq!(show(Sort::Memory, &details).len(), 7);
        assert_eq!(total(&group, &details), (Some(11.), Some(701)));
        assert_eq!(total(&group, &none), (None, None));
    }

    #[test]
    fn search_covers_path_pid_and_service() {
        let p = Process {
            pid: 412,
            parent: 1,
            path: r"C:\Apps\Ünit\Agent.exe".into(),
            created: 1,
            protected: true,
        };
        let detail = Detail {
            services: vec![Service {
                name: "VendorAgent".into(),
                title: "远程维护代理".into(),
                own: true,
            }],
            ..Default::default()
        };
        for query in ["", "agent", "ünit", "412", "vendoragent", "维护"] {
            assert!(matches(&p, Some(&detail), &lower(query)), "{query}");
        }
        for query in ["41", "other"] {
            assert!(!matches(&p, Some(&detail), query), "{query}");
        }
        assert!(!matches(&p, None, "维护"));
    }

    #[test]
    fn usage_is_short_and_unknown_is_not_zero() {
        assert_eq!(size(None), "—");
        assert_eq!(size(Some(0)), "0.0 MB");
        assert_eq!(size(Some(12_900_000)), "12.3 MB");
        assert_eq!(size(Some(3 << 30)), "3.00 GB");
        assert_eq!(
            (percent(None), percent(Some(3.06))),
            ("—".into(), "3.1%".into())
        );
    }
}
