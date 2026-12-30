use super::*;
use crate::style::*;
use tunnellatch::loopback::Loopback;

pub struct Edit {
    pub path: String,
    pub children: Vec<String>,
    pub mode: usize,
    pub ports: String,
    pub with_children: bool,
    /// The rule covers a folder, so the mode applies to every program in it.
    pub scope: Option<String>,
}

const MODES: [(&str, &str); 3] = [
    ("严格（默认）", "禁止访问本机回环地址"),
    (
        "兼容",
        "允许访问 127.0.0.0/8 的全部端口，用于依赖本机组件通信的程序",
    ),
    ("自定义端口", "只允许访问登记的 127.0.0.0/8 端口"),
];

pub fn describe(mode: &Loopback) -> String {
    match mode {
        Loopback::Strict => "严格".into(),
        Loopback::Compatible => "兼容".into(),
        Loopback::Ports(_) => format!("端口 {mode}"),
    }
}

impl Edit {
    pub fn new(path: &str, children: Vec<String>, current: &Loopback) -> Self {
        let (mode, ports) = match current {
            Loopback::Strict => (0, String::new()),
            Loopback::Compatible => (1, String::new()),
            Loopback::Ports(_) => (2, current.to_string()),
        };
        Self {
            path: path.into(),
            children,
            mode,
            ports,
            with_children: false,
            scope: None,
        }
    }

    pub fn selected(&self) -> anyhow::Result<Loopback> {
        Ok(match self.mode {
            0 => Loopback::Strict,
            1 => Loopback::Compatible,
            _ => {
                let ports = self
                    .ports
                    .split([',', '，', '、', ' ', '　'])
                    .filter(|s| !s.is_empty())
                    .collect::<Vec<_>>()
                    .join(",");
                let mode: Loopback = ports.parse()?;
                // The field takes numbers only, never the name of a wider mode.
                anyhow::ensure!(matches!(mode, Loopback::Ports(_)), "请填写端口数字");
                mode
            }
        })
    }

    pub fn command(&self) -> anyhow::Result<String> {
        let mut command = format!("loopback {} {}", self.selected()?, self.path);
        if self.with_children {
            for child in &self.children {
                command.push('|');
                command.push_str(child);
            }
        }
        Ok(command)
    }

    pub fn show(&mut self, ui: &mut Ui, c: Colors) {
        ui.add(Label::new(RichText::new(&self.path).size(13.).color(c.dim)).wrap());
        for (i, (title, detail)) in MODES.into_iter().enumerate() {
            let on = self.mode == i;
            let r = rect(ui, 58.);
            let response = ui
                .interact(r, ui.id().with(title), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            if response.clicked() {
                self.mode = i;
            }
            response.widget_info(|| WidgetInfo::selected(WidgetType::RadioButton, true, on, title));
            let p = ui.painter();
            let hover = response.hovered() || response.has_focus();
            p.rect_filled(r, 10, if on || hover { c.soft } else { c.bg });
            let dot = r.left_center() + vec2(22., 0.);
            p.circle_stroke(dot, 8., (1.5, if on { c.blue } else { c.dim }));
            if on {
                p.circle_filled(dot, 4., c.blue);
            }
            bold(p, r.left_center() + vec2(42., -11.), title, 14., c.fg);
            line(
                p,
                slot(r, 42., 12.).translate(vec2(0., 11.)),
                detail,
                12.5,
                c.dim,
                false,
            );
        }
        if self.mode == 2 {
            ui.add_sized(
                [ui.available_width(), 36.],
                TextEdit::singleline(&mut self.ports)
                    .background_color(c.bg)
                    .text_color(c.fg)
                    .hint_text("例如 8080, 9000，最多 16 个")
                    .margin(Margin::symmetric(11, 8)),
            );
        }
        if self.mode != 0 {
            let warning = if self.mode == 1 {
                "注意  本机代理也监听回环地址。程序可能通过它间接访问公网或局域网，这部分流量不经过所选网卡的限制。只对可信程序使用此模式，能确定端口时请改用自定义端口。"
            } else {
                "注意  请勿登记代理软件的端口，否则程序可以通过代理间接访问公网。同一端口上的服务更换后，许可仍然有效。"
            };
            ui.add(Label::new(RichText::new(warning).size(13.).color(c.amber)).wrap());
        }
        if let Some(scope) = self.scope.as_ref().filter(|_| self.mode != 0) {
            let text = format!(
                "此许可对目录内的所有程序生效，包括以后更新出现的程序  {}",
                tunnellatch::scope::label(scope)
            );
            ui.add(Label::new(RichText::new(text).size(13.).color(c.amber)).wrap());
        }
        if !self.children.is_empty() {
            ui.checkbox(
                &mut self.with_children,
                format!("同时应用到 {} 个子程序", self.children.len()),
            )
            .on_hover_text(self.children.join("\n"));
        }
        if let Err(e) = self.selected() {
            ui.colored_label(c.amber, format!("{e:#}"));
        } else {
            ui.add(
                Label::new(
                    RichText::new("仅在保护开启时生效，与所选网卡是否在线无关。IPv6 回环 ::1 和局域网地址仍被阻断。")
                        .size(12.5)
                        .color(c.dim),
                )
                .wrap(),
            );
        }
    }
}

#[test]
fn ports_are_normalized_and_cannot_widen_the_mode() {
    let mut edit = Edit::new(
        r"C:\a.exe",
        vec![r"C:\b.exe".into()],
        &"9000,80".parse().unwrap(),
    );
    assert_eq!((edit.mode, edit.ports.as_str()), (2, "80,9000"));
    edit.ports = " 9000，80、443 ".into();
    assert_eq!(edit.command().unwrap(), r"loopback 80,443,9000 C:\a.exe");
    edit.with_children = true;
    assert_eq!(
        edit.command().unwrap(),
        r"loopback 80,443,9000 C:\a.exe|C:\b.exe"
    );
    for bad in ["", "compatible", "strict", "0", "80-90", "70000"] {
        edit.ports = bad.into();
        assert!(edit.command().is_err(), "{bad}");
    }
    edit.mode = 0;
    edit.with_children = false;
    assert_eq!(edit.command().unwrap(), r"loopback strict C:\a.exe");
}
