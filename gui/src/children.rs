//! Decide which running helpers are preselected before a bulk add. This is
//! advice for the confirmation list only. The service never sees it.
use super::*;
use crate::style::*;
use process::name;
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Origin {
    App,
    Elsewhere,
    Shared,
    Tunnel,
    System,
}

// Runtimes and hosts that unrelated applications start from the same path.
const SHARED: [&str; 22] = [
    "node.exe",
    "python.exe",
    "pythonw.exe",
    "java.exe",
    "javaw.exe",
    "dotnet.exe",
    "ruby.exe",
    "perl.exe",
    "php.exe",
    "deno.exe",
    "bun.exe",
    "git.exe",
    "bash.exe",
    "sh.exe",
    "ssh.exe",
    "pwsh.exe",
    "powershell.exe",
    "cmd.exe",
    "conhost.exe",
    "openconsole.exe",
    "wsl.exe",
    "msedgewebview2.exe",
];
const TUNNEL: [&str; 14] = [
    "openvpn",
    "wireguard",
    "tailscale",
    "zerotier",
    "sing-box",
    "clash",
    "mihomo",
    "v2ray",
    "xray",
    "tun2socks",
    "teamviewer",
    "anydesk",
    "sunlogin",
    "todesk",
];

/// The folder of the main program, unless many products share it.
fn app_folder(root: &str) -> Option<&Path> {
    let folder = Path::new(root).parent()?;
    let last = folder.file_name()?.to_str()?;
    (!matches!(
        last,
        "program files"
            | "program files (x86)"
            | "programdata"
            | "programs"
            | "desktop"
            | "downloads"
            | "users"
    ))
    .then_some(folder)
}

impl Origin {
    pub fn of(root: &str, path: &str, windows: &str) -> Self {
        let root = tunnellatch::wfp::lower(root);
        let path = tunnellatch::wfp::lower(path);
        let exe = name(&path);
        if process::system_app(&path, windows) {
            Self::System
        } else if TUNNEL.iter().any(|prefix| exe.starts_with(prefix)) {
            Self::Tunnel
        } else if app_folder(&root).is_some_and(|dir| Path::new(&path).starts_with(dir)) {
            Self::App
        } else if SHARED.contains(&exe) {
            Self::Shared
        } else {
            Self::Elsewhere
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::App => "主程序目录",
            Self::Elsewhere => "其他目录",
            Self::Shared => "共享组件",
            Self::Tunnel => "疑似隧道或远程工具",
            Self::System => "系统组件",
        }
    }
}

pub struct Item {
    pub path: String,
    pub origin: Origin,
    pub on: bool,
}

/// The list is fixed when the dialog opens. Processes that start later are
/// never added without being shown.
pub struct Children {
    pub root: String,
    pub items: Vec<Item>,
}

impl Children {
    pub fn new(root: &str, paths: &[&str]) -> Self {
        let windows = process::windows_root();
        let mut items: Vec<_> = paths
            .iter()
            .map(|path| {
                let origin = Origin::of(root, path, &windows);
                Item {
                    path: (*path).to_owned(),
                    origin,
                    on: origin == Origin::App,
                }
            })
            .collect();
        items.sort_by_key(|item| item.origin as u8);
        Self {
            root: root.to_owned(),
            items,
        }
    }

    pub fn selected(&self) -> Vec<&str> {
        self.items
            .iter()
            .filter(|item| item.on)
            .map(|item| item.path.as_str())
            .collect()
    }

    pub fn show(&mut self, ui: &mut Ui, c: Colors, icons: &mut app_icon::Icons) {
        let note = concat!(
            "默认只勾选主程序目录内的程序。规则按路径生效，",
            "勾选后，其他应用调用的同一程序也会受限。请确认其他项目确实属于此应用。"
        );
        ui.add(Label::new(RichText::new(note).size(13.).color(c.dim)).wrap());
        for item in &mut self.items {
            let r = rect(ui, 54.);
            let response = ui
                .interact(r, ui.id().with(&item.path), Sense::click())
                .on_hover_cursor(CursorIcon::PointingHand)
                .on_hover_text(&item.path);
            if response.clicked() {
                item.on = !item.on;
            }
            response.widget_info(|| {
                WidgetInfo::selected(WidgetType::Checkbox, true, item.on, name(&item.path))
            });
            let p = ui.painter();
            let hover = response.hovered() || response.has_focus();
            p.rect_filled(r, 10, if hover { c.soft } else { c.bg });
            let left = r.left_center();
            let mark = center(left + vec2(22., 0.), 18., 18.);
            if item.on {
                p.rect_filled(mark, 5, c.primary);
                icon(p, mark.center(), "\u{E73E}", 11., WHITE);
            } else {
                p.rect_stroke(mark, 5, (1.5, c.dim), StrokeKind::Inside);
            }
            view::tile(icons, p, left + vec2(54., 0.), &item.path, 28.);
            line(
                p,
                slot(r, 78., 126.).translate(vec2(0., -10.)),
                name(&item.path),
                13.5,
                c.fg,
                true,
            );
            line(
                p,
                slot(r, 78., 14.).translate(vec2(0., 10.)),
                &item.path,
                12.,
                c.dim,
                false,
            );
            p.text(
                r.right_center() + vec2(-14., -10.),
                Align2::RIGHT_CENTER,
                item.origin.label(),
                FontId::proportional(12.),
                if item.origin == Origin::App {
                    c.dim
                } else {
                    c.amber
                },
            );
        }
    }
}

#[test]
fn only_files_inside_a_dedicated_app_folder_are_preselected() {
    let root = r"C:\Program Files\Editor\editor.exe";
    for (path, origin) in [
        (r"c:\program files\editor\bin\Helper.exe", Origin::App),
        // A bundled runtime has its own path, so its rule affects nobody else.
        (r"C:\Program Files\Editor\node.exe", Origin::App),
        (r"C:\Program Files\nodejs\node.exe", Origin::Shared),
        (r"C:\Program Files\Editor2\helper.exe", Origin::Elsewhere),
        (r"D:\Vendor\updater.exe", Origin::Elsewhere),
        (r"C:\Windows\System32\cmd.exe", Origin::System),
        (
            r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application\msedgewebview2.exe",
            Origin::System,
        ),
        (r"C:\Program Files\Editor\openvpn.exe", Origin::Tunnel),
        (r"C:\Program Files\Editor\wireguard.exe", Origin::Tunnel),
        // Only the start of their names is like a tunnel's.
        (r"C:\Program Files\Editor\openviewer.exe", Origin::App),
        (r"C:\Program Files\Editor\openvideo.exe", Origin::App),
        (r"D:\Tools\Clash for Windows.exe", Origin::Tunnel),
    ] {
        assert_eq!(Origin::of(root, path, r"c:\windows"), origin, "{path}");
    }
    // A program dropped into a common folder does not own its neighbours.
    for root in [
        r"C:\main.exe",
        r"C:\Program Files\main.exe",
        r"C:\Users\a\Downloads\main.exe",
        r"C:\Users\a\Desktop\main.exe",
    ] {
        let near = root.replace("main", "other");
        assert_eq!(Origin::of(root, &near, r"c:\windows"), Origin::Elsewhere);
    }
    let list = Children::new(
        &tunnellatch::wfp::lower(root),
        &[
            r"D:\Vendor\updater.exe",
            r"C:\Program Files\Editor\openvpn.exe",
            r"C:\Program Files\Editor\OpenViewer.exe",
        ],
    );
    assert_eq!(list.selected(), [r"C:\Program Files\Editor\OpenViewer.exe"]);
}
