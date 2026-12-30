//! How much of an application one rule covers. Shown before a program is
//! added, because an exact path stops protecting it after most updates.
use super::*;
use crate::style::*;
use tunnellatch::scope;

/// This compares folder names, not the signed identity of a package.
const PACKAGE: &str = "按包名匹配 WindowsApps 下的目录，对所有用户生效，包括同一包中的其他程序和以后更新的版本。只核对包名，不区分发布者，其他发布者的同名包也会受限。包外的更新器和子程序仍需单独添加。";

pub struct Edit {
    pub path: String,
    /// Offered folders, the recommended one first. The exact path comes last.
    pub scopes: Vec<String>,
    pub pick: usize,
    /// None while the program is not in the list yet.
    current: Option<usize>,
    /// Other rules that would become part of the chosen folder.
    listed: Vec<String>,
    /// Folder this rule covers now, and rules that may access loopback.
    saved: Option<String>,
    loopback: Vec<String>,
}

impl Edit {
    /// None if the service or the location only allows an exact path.
    pub fn new(policy: &policy::Snapshot, path: &str) -> Option<Self> {
        policy.scopes.as_ref()?;
        let mut scopes = scope::choices(path);
        let listed = policy.paths.iter().any(|p| p == path);
        let saved = policy.scope_of(path);
        // Keep a scope that was chosen elsewhere, e.g. with tlctl.
        if let Some(saved) = saved.filter(|s| !scopes.iter().any(|o| o == s)) {
            scopes.push(saved.into());
        }
        if scopes.is_empty() {
            return None;
        }
        let current = listed.then(|| {
            scopes
                .iter()
                .position(|s| Some(s.as_str()) == saved)
                .unwrap_or(scopes.len())
        });
        Some(Self {
            path: path.into(),
            pick: current.filter(|&i| i < scopes.len()).unwrap_or(0),
            current,
            listed: policy
                .paths
                .iter()
                .filter(|p| *p != path)
                .cloned()
                .collect(),
            saved: saved.map(str::to_owned),
            loopback: policy
                .paths
                .iter()
                .filter(|p| policy.loopback_of(p).is_some_and(|m| !m.is_strict()))
                .cloned()
                .collect(),
            scopes,
        })
    }

    pub fn verb(&self) -> &'static str {
        if self.current.is_some() {
            "保存"
        } else {
            "添加"
        }
    }

    pub fn job(&self) -> Result<Action, &'static str> {
        if self.current == Some(self.pick) {
            return Err("保护范围没有变化");
        }
        Ok(Action::Edit(match self.scopes.get(self.pick) {
            Some(scope) => format!("cover {scope}|{}", self.path),
            None if self.current.is_some() => format!("cover |{}", self.path),
            None => format!("add {}", self.path),
        }))
    }

    /// Saving takes loopback access away, the new folder has more programs.
    fn resets_loopback(&self) -> bool {
        self.scopes.get(self.pick).is_some_and(|scope| {
            !self
                .saved
                .as_ref()
                .is_some_and(|old| scope::contains(old, scope))
                && self.loopback.iter().any(|p| scope::contains(scope, p))
        })
    }

    pub fn show(&mut self, ui: &mut Ui, c: Colors) {
        ui.add(Label::new(RichText::new(&self.path).size(13.).color(c.dim)).wrap());
        for i in 0..=self.scopes.len() {
            let on = self.pick == i;
            let scope = self.scopes.get(i);
            let title = match scope {
                None => "仅此 EXE 文件",
                Some(s) if scope::package(&self.path).as_ref() == Some(s) => "MSIX 包名目录",
                Some(s) if s.ends_with('\\') && i > 0 => "更大范围的目录",
                Some(s) if s.ends_with('\\') => "整个安装目录",
                Some(_) => "所有版本的目录",
            };
            let title = if i == 0 {
                format!("{title}（推荐）")
            } else {
                title.into()
            };
            let detail = scope.map_or_else(
                || "更新到新目录后不受保护，程序可以直接联网".into(),
                |s| scope::label(s),
            );
            let r = rect(ui, 58.);
            let response = ui
                .interact(r, ui.id().with(("coverage", i)), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand);
            if response.clicked() {
                self.pick = i;
            }
            response
                .widget_info(|| WidgetInfo::selected(WidgetType::RadioButton, true, on, &title));
            let p = ui.painter();
            let hover = response.hovered() || response.has_focus();
            p.rect_filled(r, 10, if on || hover { c.soft } else { c.bg });
            let dot = r.left_center() + vec2(22., 0.);
            p.circle_stroke(dot, 8., (1.5, if on { c.blue } else { c.dim }));
            if on {
                p.circle_filled(dot, 4., c.blue);
            }
            bold(p, r.left_center() + vec2(42., -11.), &title, 14., c.fg);
            line(
                p,
                slot(r, 42., 12.).translate(vec2(0., 11.)),
                &detail,
                12.5,
                c.dim,
                false,
            );
            response.on_hover_text(detail);
        }
        let note =
            |text: String, color| Label::new(RichText::new(text).size(13.).color(color)).wrap();
        let Some(scope) = self.scopes.get(self.pick) else {
            ui.add(note(
                "注意  很多程序每次更新都会换一个目录或文件名。换路径后的新版本不受此规则保护。"
                    .into(),
                c.amber,
            ));
            return;
        };
        let package = scope::package(&self.path).as_ref() == Some(scope);
        ui.add(note(
            if package {
                PACKAGE.into()
            } else {
                "目录内的所有程序，包括以后更新出现的版本，都只能通过所选网卡联网。目录外的程序仍需单独添加。请确认目录内没有隧道客户端。".into()
            },
            c.fg,
        ));
        let merged: Vec<_> = self
            .listed
            .iter()
            .filter(|p| scope::contains(scope, p))
            .map(String::as_str)
            .collect();
        if !merged.is_empty() {
            ui.add(note(
                format!("目录内已有的 {} 条规则将合并。", merged.len()),
                c.amber,
            ))
            .on_hover_text(merged.join("\n"));
        }
        if self.resets_loopback() {
            ui.add(note(
                "本机回环访问将重置为严格，原来的许可不会带给目录内的其他程序。如仍需要，请在保存后重新设置。"
                    .into(),
                c.amber,
            ));
        }
        ui.add(note(
            "正在运行的旧实例全部退出后才会授权，之后再启动程序。".into(),
            c.dim,
        ));
    }
}

#[test]
fn recommends_the_folder_and_only_submits_a_change() {
    let path = r"D:\Apps\Editor\app-1.0\Editor.exe";
    let mut policy = policy::Snapshot::default();
    assert!(Edit::new(&policy, path).is_none(), "an old service");
    policy.scopes = Some(vec![]);
    assert!(Edit::new(&policy, r"D:\Editor.exe").is_none());
    let mut edit = Edit::new(&policy, path).unwrap();
    let command = |edit: &Edit| match edit.job() {
        Ok(Action::Edit(cmd)) => cmd,
        _ => String::new(),
    };
    let wanted = format!(r"cover D:\Apps\Editor\|{path}");
    assert_eq!((command(&edit), edit.verb()), (wanted.clone(), "添加"));
    edit.pick = edit.scopes.len();
    assert_eq!(command(&edit), format!("add {path}"));

    // An existing exact rule opens with the recommendation, not its old state.
    policy.paths = vec![path.into(), r"D:\Apps\Editor\tool.exe".into()];
    policy.scopes = Some(vec![String::new(); 2]);
    let mut edit = Edit::new(&policy, path).unwrap();
    assert_eq!((command(&edit), edit.verb()), (wanted, "保存"));
    edit.pick = edit.scopes.len();
    assert!(edit.job().is_err());

    // A wider folder never takes over loopback access without saying so.
    policy.loopback = Some(vec!["8080".parse().unwrap(), Default::default()]);
    let mut edit = Edit::new(&policy, path).unwrap();
    assert!(edit.resets_loopback());
    edit.pick = edit.scopes.len();
    assert!(!edit.resets_loopback());

    policy.scopes = Some(vec![r"D:\Apps\Editor\".into(), String::new()]);
    assert!(!Edit::new(&policy, path).unwrap().resets_loopback());
    let mut edit = Edit::new(&policy, path).unwrap();
    assert!(edit.job().is_err());
    edit.pick = edit.scopes.len();
    assert_eq!(command(&edit), format!("cover |{path}"));
}
