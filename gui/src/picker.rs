use super::*;
use crate::{process::RunningApp, style::*, view::tile};

#[derive(Default)]
pub struct Picker {
    pub apps: Vec<RunningApp>,
    pub query: String,
    pub(super) error: String,
    pub(super) focus: bool,
    pub(super) package: bool,
}

impl Picker {
    pub fn open() -> Self {
        let mut picker = Self {
            focus: true,
            ..Default::default()
        };
        picker.refresh();
        picker
    }

    fn refresh(&mut self) {
        match process::running() {
            Ok(apps) => {
                self.apps = apps;
                self.error.clear();
            }
            Err(e) => self.error = format!("无法读取进程  {e:#}"),
        }
    }

    fn rows(
        &self,
        icons: &mut app_icon::Icons,
        ui: &mut Ui,
        c: Colors,
        policy: &policy::Snapshot,
    ) -> Option<String> {
        if !self.error.is_empty() {
            ui.colored_label(c.amber, &self.error);
            return None;
        }
        let query = self.query.trim().to_lowercase();
        let mut found = false;
        for app in self.apps.iter().filter(|a| a.matches(&query)) {
            found = true;
            let added = !self.package
                && policy
                    .paths
                    .iter()
                    .any(|path| path.to_lowercase() == app.path.to_lowercase());
            let r = rect(ui, 66.);
            if !ui.is_rect_visible(r) {
                continue;
            }
            let res = ui.interact(
                r,
                ui.id().with(&app.path),
                if added {
                    Sense::hover()
                } else {
                    Sense::click()
                },
            );
            let p = ui.painter();
            let hover = !added && (res.hovered() || res.has_focus());
            p.rect_filled(r, 10, if hover { c.soft } else { c.bg });
            tile(icons, p, r.left_center() + vec2(30., 0.), &app.path, 38.);
            let area = slot(r, 62., 154.);
            line(
                p,
                area.translate(vec2(0., -11.)),
                app.label(),
                14.,
                c.fg,
                true,
            );
            line(
                p,
                slot(r, 62., 85.).translate(vec2(0., 11.)),
                &app.path,
                12.,
                c.dim,
                false,
            );
            let end = r.right_center();
            text(
                p,
                end - vec2(143., 11.),
                format!("{} 个进程", app.pids.len()),
                12.,
                c.dim,
            );
            if added {
                text(p, end - vec2(65., 0.), "已添加", 13., c.dim);
            } else {
                bold(p, end - vec2(56., 0.), "添加", 13.5, c.blue);
                if res.clicked() {
                    return Some(app.path.clone());
                }
            }
            res.on_hover_cursor(if added {
                CursorIcon::Default
            } else {
                CursorIcon::PointingHand
            })
            .on_hover_text(format!(
                "{}\nPID  {}",
                app.path,
                app.pids
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
        if !found {
            ui.add_space(30.);
            ui.vertical_centered(|ui| {
                ui.colored_label(
                    c.dim,
                    "没有找到匹配的程序。打开应用窗口后点刷新，或选择 EXE 文件。",
                );
            });
        }
        None
    }
}

impl Panel {
    fn plan_package(&mut self, path: &str) {
        let Some(policy) = &self.report.policy else {
            return;
        };
        match tunnellatch::package::resolve(path) {
            Err(e) => self.message(format!("未添加跨版本规则。{e:#}"), true),
            Ok(pfn) => {
                if policy.contains(&format!("msix:{pfn}")) {
                    self.message("该包已在列表中".into(), false);
                    return;
                }
                let replace = policy.contains(path);
                let change = if replace {
                    "将替换此路径的单独规则，整包回环重置为严格。"
                } else {
                    "整包回环默认为严格。"
                };
                let op = if replace {
                    "replace-package"
                } else {
                    "add-package"
                };
                self.dialog = Some(Dialog::Confirm(
                    "确认按整个 MSIX 包保护？".into(),
                    format!(
                        "{pfn}\n\n范围扩大到所有用户、同包其他应用及未来版本中携带此包身份的进程。换包、无包身份的更新器和外部子程序不在范围内。\n\n{change}请退出原有实例后再启动。"
                    ),
                    Action::Edit(format!("{op} {pfn} {path}")),
                ));
            }
        }
    }

    pub(super) fn plan_app(&mut self, path: &str) {
        let Some(policy) = self.report.policy.as_ref() else {
            return;
        };
        if policy.contains(path) {
            self.message("程序已在保护列表中，无需重复加入".into(), false);
            return;
        }
        let job = Action::Edit(format!("add {path}"));
        if policy.enabled {
            self.dialog = Some(Dialog::Confirm(
                "添加此 EXE？".into(),
                format!(
                    "{path}\n\n仅覆盖此路径，更新换路径后不受保护。若程序正在运行，将先阻断，旧实例全部退出后再授权。其他 EXE 需单独加入。"
                ),
                job,
            ));
        } else {
            self.next = Some(job);
        }
    }

    pub(super) fn children_job(&self, root: &str, paths: &str) -> Result<Action, &'static str> {
        let Some(policy) = self.report.policy.as_ref() else {
            return Err("服务未连接，请刷新后重试");
        };
        let Some(parent) = policy.roots().find(|p| p.to_lowercase() == root) else {
            return Err("主程序已移除，请刷新后重试");
        };
        if policy.families.is_none() {
            return Err("当前服务不支持子程序分组，请更新标准版服务");
        }
        Ok(Action::Batch(format!("add-children {parent}|{paths}")))
    }

    pub(super) fn add_children(&mut self, root: &str, paths: &str) {
        match self.children_job(root, paths) {
            Ok(job) => self.next = Some(job),
            Err(e) => self.message(e.into(), true),
        }
    }

    pub(super) fn edit_loopback(&mut self, path: &str) {
        let Some(policy) = self.report.policy.as_ref() else {
            return;
        };
        let Some(mode) = policy.loopback_of(path) else {
            self.message("当前服务不支持本机回环设置，请更新标准版服务".into(), true);
            return;
        };
        let children = policy.members(path).cloned().unwrap_or_default();
        self.dialog = Some(Dialog::Loopback(loopback::Edit::new(path, children, mode)));
    }

    pub fn show_picker(&mut self, ctx: &Context, c: Colors, mut picker: Picker) {
        let Some(policy) = self.report.policy.as_ref() else {
            return;
        };
        let mut close = false;
        let mut file = false;
        let mut chosen = None;
        let modal = Modal::new("picker".into())
            .frame(style::dialog(c).inner_margin(23))
            .backdrop_color(Color32::from_black_alpha(if c.dark { 150 } else { 90 }));
        let modal = modal.show(ctx, |ui| {
            ui.set_width(584.);
            let r = rect(ui, 36.);
            bold(ui.painter(), r.left_center(), "添加应用", 20., c.fg);
            file = button(
                ui,
                center(r.right_center() - vec2(116., 0.), 140., 34.),
                "选择 EXE 文件",
                "\u{E8E5}",
                Kind::Soft,
                true,
            )
            .clicked();
            close = button(
                ui,
                center(r.right_center() - vec2(15., 0.), 31., 32.),
                "",
                "\u{E711}",
                Kind::Ghost,
                true,
            )
            .on_hover_text("关闭")
            .clicked();
            ui.add_space(4.);
            ui.horizontal(|ui| {
                let field = ui.add_sized(
                    [ui.available_width() - 48., 36.],
                    TextEdit::singleline(&mut picker.query)
                        .background_color(c.bg)
                        .text_color(c.fg)
                        .hint_text("搜索正在运行的应用、路径或 PID")
                        .margin(Margin::symmetric(11, 8)),
                );
                if picker.focus {
                    field.request_focus();
                    picker.focus = false;
                }
                let r = rect(ui, 36.);
                if button(ui, r, "", "\u{E72C}", Kind::Soft, true)
                    .on_hover_text("刷新应用列表")
                    .clicked()
                {
                    picker.refresh();
                }
            });
            let r = rect(ui, 24.);
            text(ui.painter(), r.left_center(), "正在运行的应用", 13., c.dim);
            ui.painter().text(
                r.right_center(),
                Align2::RIGHT_CENTER,
                "已隐藏系统组件和无窗口程序",
                FontId::proportional(12.),
                c.dim,
            );
            let height = (ctx.content_rect().height() - 275.).clamp(180., 358.);
            chosen = ScrollArea::vertical()
                .id_salt(&picker.query)
                .max_height(height)
                .min_scrolled_height(height)
                .auto_shrink([false, false])
                .show(ui, |ui| picker.rows(&mut self.icons, ui, c, policy))
                .inner;
            ui.checkbox(
                &mut picker.package,
                "跨版本保护整个 MSIX 包（实验性，所有用户及同包应用）",
            );
            ui.label(
                RichText::new(if picker.package {
                    "仅匹配同一包身份。普通 Win32 和包外进程不支持跨版本保护。"
                } else {
                    "默认仅保护精确 EXE 路径。更新换路径后，新版本不受此规则保护。"
                })
                .size(13.)
                .color(c.dim),
            );
        });
        if file
            && let Some(path) = rfd::FileDialog::new()
                .set_title("选择需要保护的程序")
                .add_filter("应用程序", &["exe"])
                .pick_file()
        {
            chosen = Some(path.display().to_string());
        }
        if let Some(path) = chosen {
            if picker.package {
                self.plan_package(&path);
            } else {
                self.plan_app(&path);
            }
            ctx.request_repaint();
        } else if !close && !modal.should_close() {
            self.picker = Some(picker);
        }
        if self.picker.is_none() {
            self.prune_icons();
        }
    }
}

#[test]
fn unsupported_package_never_falls_back_to_path() {
    let mut panel = Panel::default();
    panel.report.policy = Some(policy::Snapshot::default());
    let exe = std::env::current_exe().unwrap();
    panel.plan_package(exe.to_str().unwrap());
    assert!(panel.next.is_none());
    assert!(
        matches!(panel.dialog,Some(Dialog::Details(ref text)) if text.contains("不支持跨版本保护"))
    );
    assert!(!Picker::default().package);
}
