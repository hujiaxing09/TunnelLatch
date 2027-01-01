use crate::hero::gradient;
use eframe::egui::{self, *};
use std::{
    fs,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
    sync::Arc,
};
use windows::{
    Win32::{
        Foundation::{CloseHandle, HANDLE},
        Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ},
        System::Memory::{CreateFileMappingW, FILE_MAP_READ, MapViewOfFile, PAGE_READONLY},
    },
    core::PCWSTR,
};

/// The five fonts take 37 MB, and egui copies what it is given as a buffer. A
/// mapped file takes no memory of this process. Windows reads the parts that
/// are drawn and shares them with other programs.
fn map(path: &Path) -> std::io::Result<&'static [u8]> {
    // The bytes must never change. Nobody can write to the file as long as it
    // is open here, which is until the program ends.
    let file = fs::OpenOptions::new()
        .read(true)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_DELETE).0)
        .open(path)?;
    let size = file.metadata()?.len() as usize;
    unsafe {
        let section = CreateFileMappingW(
            HANDLE(file.as_raw_handle()),
            None,
            PAGE_READONLY,
            0,
            0,
            PCWSTR::null(),
        )?;
        let view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
        let error = std::io::Error::last_os_error();
        let _ = CloseHandle(section);
        if view.Value.is_null() {
            return Err(error);
        }
        std::mem::forget(file);
        Ok(std::slice::from_raw_parts(view.Value.cast(), size))
    }
}

pub fn fonts(ctx: &Context) -> anyhow::Result<()> {
    let dir = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("Fonts");
    let mut defs = FontDefinitions::empty();
    for (name, file) in [
        ("ui", "segoeui.ttf"),
        ("semibold", "seguisb.ttf"),
        ("symbols", "segmdl2.ttf"),
        ("chinese", "msyh.ttc"),
        ("bold", "msyhbd.ttc"),
    ] {
        let data = map(&dir.join(file))
            .map_err(|e| anyhow::anyhow!("无法读取字体 {file}，请安装简体中文字体。{e}"))?;
        defs.font_data
            .insert(name.into(), Arc::new(FontData::from_static(data)));
    }
    let normal = vec!["ui".into(), "chinese".into()];
    defs.families
        .insert(FontFamily::Proportional, normal.clone());
    defs.families.insert(FontFamily::Monospace, normal);
    defs.families.insert(
        FontFamily::Name("bold".into()),
        vec!["semibold".into(), "bold".into()],
    );
    defs.families
        .insert(FontFamily::Name("icons".into()), vec!["symbols".into()]);
    ctx.set_fonts(defs);
    ctx.all_styles_mut(|s| {
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(14.));
        s.spacing.item_spacing = vec2(8., 8.);
        // Tooltips and menus.
        s.spacing.menu_margin = Margin::symmetric(13, 9);
        s.spacing.tooltip_width = 460.;
        s.interaction.tooltip_delay = 0.25;
    });
    for theme in [Theme::Dark, Theme::Light] {
        ctx.set_visuals_of(theme, visuals(theme == Theme::Dark));
    }
    Ok(())
}

fn visuals(dark: bool) -> Visuals {
    let c = Colors::new(dark);
    let mut v = if dark {
        Visuals::dark()
    } else {
        Visuals::light()
    };
    v.widgets.noninteractive.fg_stroke.color = c.fg;
    v.widgets.noninteractive.bg_stroke.color = c.line;
    v.widgets.inactive.bg_stroke = Stroke::new(1_f32, c.dim.gamma_multiply(0.55));
    v.window_fill = if dark { rgb(0x1b2238) } else { c.card };
    v.window_stroke = Stroke::new(1_f32, c.line);
    v.menu_corner_radius = 9.into();
    v.popup_shadow = Shadow {
        offset: [0, 6],
        blur: 20,
        spread: 0,
        color: Color32::from_black_alpha(if dark { 130 } else { 38 }),
    };
    v.selection.bg_fill = c.primary.gamma_multiply(0.45);
    v.selection.stroke.color = c.fg;
    v
}

pub const WHITE: Color32 = Color32::WHITE;
pub fn rgb(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}
#[derive(Clone, Copy)]
pub struct Colors {
    pub dark: bool,
    pub bg: Color32,
    pub card: Color32,
    pub fg: Color32,
    pub dim: Color32,
    pub line: Color32,
    pub blue: Color32,
    pub soft: Color32,
    pub primary: Color32,
    pub green: Color32,
    pub amber: Color32,
    pub red: Color32,
}
impl Colors {
    pub fn new(dark: bool) -> Self {
        let c = |l, d| rgb(if dark { d } else { l });
        Self {
            dark,
            bg: c(0xf1f4fb, 0x090c16),
            card: c(0xffffff, 0x121727),
            fg: c(0x141a35, 0xeef2ff),
            dim: c(0x5b6682, 0x9ca8c6),
            line: c(0xdde3f0, 0x262e48),
            blue: c(0x3f52d6, 0xa0b2ff),
            soft: c(0xe9eeff, 0x212948),
            primary: c(0x4c5ee8, 0x5b6cf6),
            green: c(0x007a59, 0x52e6b0),
            amber: c(0xa0500a, 0xffc56d),
            red: c(0xc51f3e, 0xff8492),
        }
    }
}

/// Every frame starts in this color at no cost. If there is no graphics card, a
/// page that fills the window with it once more keeps a slow processor busy for
/// 0.3 s.
pub fn backdrop(visuals: &Visuals) -> [f32; 4] {
    Colors::new(visuals.dark_mode).bg.to_normalized_gamma_f32()
}

pub fn rect(ui: &mut Ui, height: f32) -> Rect {
    ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover())
        .0
}
pub fn panel(p: &Painter, r: Rect, c: Colors) {
    if !c.dark {
        p.add(
            Shadow {
                offset: [0, 3],
                blur: 12,
                spread: 0,
                color: rgb(0x33407a).gamma_multiply(0.09),
            }
            .as_shape(r, 13),
        );
    }
    p.rect(r, 13, c.card, (1., c.line), StrokeKind::Inside);
}
/// Colored edge that shows the state of a card at a glance.
pub fn edge(p: &Painter, r: Rect, color: Color32) {
    let bar = Rect::from_x_y_ranges(r.left()..=r.left() + 4., r.y_range());
    p.with_clip_rect(p.clip_rect().intersect(bar))
        .rect_filled(r, 13, color);
}
/// Short text on a tinted pill, aligned to its right end.
pub fn chip(p: &Painter, right: Pos2, label: &str, color: Color32) {
    let g = p.layout_no_wrap(label.into(), family("", 12.), color);
    let w = g.size().x + 31.;
    let r = Rect::from_min_size(right - vec2(w, 11.5), vec2(w, 23.));
    p.rect_filled(r, 12, color.gamma_multiply(0.13));
    p.circle_filled(r.left_center() + vec2(12., 0.), 3., color);
    p.galley(r.left_center() + vec2(20., -g.size().y / 2.), g, color);
}
pub fn dialog(c: Colors) -> Frame {
    Frame::NONE
        .corner_radius(18)
        .fill(c.card)
        .stroke((1., c.line))
        .shadow(Shadow {
            offset: [0, 14],
            blur: 44,
            spread: 0,
            color: Color32::from_black_alpha(if c.dark { 150 } else { 60 }),
        })
}
fn family(style: &str, size: f32) -> FontId {
    match style {
        "" => FontId::proportional(size),
        other => FontId::new(size, FontFamily::Name(other.to_owned().into())),
    }
}
pub fn text(p: &Painter, pos: Pos2, s: impl ToString, size: f32, color: Color32) {
    p.text(pos, Align2::LEFT_CENTER, s, family("", size), color);
}
pub fn bold(p: &Painter, pos: Pos2, s: impl ToString, size: f32, color: Color32) {
    p.text(pos, Align2::LEFT_CENTER, s, family("bold", size), color);
}
/// Returns how much of the width it needed.
pub fn line(p: &Painter, r: Rect, s: &str, size: f32, color: Color32, strong: bool) -> f32 {
    let mut job = egui::text::LayoutJob::simple_singleline(
        s.into(),
        family(if strong { "bold" } else { "" }, size),
        color,
    );
    job.wrap.max_width = r.width().max(1.);
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let g = p.layout_job(job);
    let width = g.size().x;
    p.galley(r.left_center() - vec2(0., g.size().y / 2.), g, color);
    width
}
pub fn icon(p: &Painter, pos: Pos2, s: &str, size: f32, color: Color32) {
    p.text(pos, Align2::CENTER_CENTER, s, family("icons", size), color);
}
pub fn center(pos: Pos2, w: f32, h: f32) -> Rect {
    Rect::from_center_size(pos, vec2(w, h))
}
pub fn slot(r: Rect, left: f32, right: f32) -> Rect {
    Rect::from_x_y_ranges(r.left() + left..=r.right() - right, r.y_range())
}

/// A command is being processed. Controls pause for a moment, which must not
/// look like a refusal.
pub fn set_busy(ctx: &Context, busy: bool) {
    ctx.data_mut(|d| d.insert_temp(Id::new("busy"), busy));
}
fn is_busy(ui: &Ui) -> bool {
    ui.data(|d| d.get_temp(Id::new("busy")).unwrap_or_default())
}

fn auto_id(ui: &mut Ui) -> Id {
    let id = ui.next_auto_id();
    ui.skip_ahead_auto_ids(1);
    id
}

pub fn hit(ui: &mut Ui, r: Rect, enabled: bool) -> Response {
    let id = auto_id(ui);
    hit_with_id(ui, id, r, enabled)
}

pub fn hit_with_id(ui: &Ui, id: Id, r: Rect, enabled: bool) -> Response {
    // egui can activate a focused button with Enter even when its entire
    // interaction rectangle is clipped, e.g. an expanded group's header.
    let sense = if enabled && ui.is_rect_visible(r) {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui.interact(r, id, sense);
    response.on_hover_cursor(if enabled {
        CursorIcon::PointingHand
    } else if is_busy(ui) {
        CursorIcon::Progress
    } else {
        CursorIcon::NotAllowed
    })
}

#[derive(Clone, Copy)]
pub enum Kind {
    Solid,
    Soft,
    Ghost,
    /// Bright and glassy buttons on the status scene.
    Light,
    Glass,
    Danger,
}

pub fn button(ui: &mut Ui, r: Rect, label: &str, glyph: &str, kind: Kind, on: bool) -> Response {
    let id = auto_id(ui);
    button_with_id(ui, id, r, label, glyph, kind, on)
}

pub fn button_with_id(
    ui: &Ui,
    id: Id,
    r: Rect,
    label: &str,
    glyph: &str,
    kind: Kind,
    on: bool,
) -> Response {
    let c = Colors::new(ui.visuals().dark_mode);
    let response = hit_with_id(ui, id, r, on);
    let hovered = on && (response.hovered() || response.has_focus());
    // Pointing at an unavailable button marks it clearly as blocked.
    let denied = !on && response.hovered() && !is_busy(ui);
    let glyph = if denied { "\u{E733}" } else { glyph };
    let scene = matches!(kind, Kind::Light | Kind::Glass);
    let (mut bg, mut fg) = match kind {
        Kind::Solid => (c.primary, WHITE),
        Kind::Light => (WHITE, rgb(0x141a35)),
        Kind::Glass => (Color32::from_white_alpha(30), WHITE),
        Kind::Ghost => (Color32::TRANSPARENT, c.dim),
        Kind::Soft => (c.soft, c.blue),
        Kind::Danger => (rgb(0xd62f4c), WHITE),
    };
    if !on {
        (bg, fg) = match kind {
            _ if scene && denied => (Color32::from_black_alpha(120), WHITE),
            _ if denied => (c.red.gamma_multiply(0.13), c.red),
            _ if scene => (
                Color32::from_white_alpha(24),
                Color32::from_white_alpha(130),
            ),
            Kind::Ghost => (bg, c.dim.gamma_multiply(0.42)),
            _ => (c.line.gamma_multiply(0.36), c.dim.gamma_multiply(0.55)),
        };
    }
    if hovered {
        bg = match kind {
            Kind::Ghost => c.soft,
            Kind::Soft => c.blue.gamma_multiply(0.19),
            Kind::Glass => Color32::from_white_alpha(58),
            _ => bg.gamma_multiply(0.88),
        };
    }
    let p = ui.painter();
    let end = match kind {
        Kind::Solid if on => Some(rgb(0x8656ee)),
        Kind::Danger if on => Some(rgb(0xb3203f)),
        _ => None,
    };
    if let Some(end) = end {
        let end = if hovered {
            end.gamma_multiply(0.88)
        } else {
            end
        };
        gradient(p, r, 9., (4, 1), |u, _| bg.lerp_to_gamma(end, u));
    } else {
        p.rect_filled(r, 9, bg);
    }
    if denied {
        p.rect_stroke(r, 9, (1.2, fg.gamma_multiply(0.7)), StrokeKind::Inside);
    } else if matches!(kind, Kind::Glass) {
        let edge = Color32::from_white_alpha(70);
        p.rect_stroke(r, 9, (1., edge), StrokeKind::Inside);
    }
    if response.has_focus() {
        p.rect_stroke(r.expand(2.), 11, (1., c.blue), StrokeKind::Outside);
    }
    if label.is_empty() {
        icon(p, r.center(), glyph, 16., fg);
    } else {
        let g = p.layout_no_wrap(label.into(), family("bold", 13.5), fg);
        let left = r.center().x - g.size().x / 2. + if glyph.is_empty() { 0. } else { 10.5 };
        if !glyph.is_empty() {
            icon(p, pos2(left - 14., r.center().y), glyph, 13., fg);
        }
        p.galley(pos2(left, r.center().y - g.size().y / 2.), g, fg);
    }
    response.widget_info(|| WidgetInfo::labeled(WidgetType::Button, on, label));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fonts_are_drawn_from_their_files_without_a_copy() {
        let ctx = Context::default();
        fonts(&ctx).unwrap();
        let _ = ctx.run(Default::default(), |ctx| {
            CentralPanel::default().show(ctx, |ui| ui.label("应用网络保护"));
        });
        ctx.fonts_mut(|fonts| {
            assert!(fonts.has_glyphs(&FontId::proportional(14.), "TunnelLatch 应用网络保护"));
            let data = &fonts.definitions().font_data;
            assert_eq!(data.len(), 5);
            for (name, font) in data {
                assert!(matches!(font.font, std::borrow::Cow::Borrowed(_)), "{name}");
            }
        });
    }

    #[test]
    fn a_mapped_file_cannot_change() {
        let path = std::env::temp_dir().join(format!("tl-map-{}", std::process::id()));
        assert!(map(&path).is_err());
        fs::write(&path, "").unwrap();
        assert!(map(&path).is_err());
        fs::write(&path, "first").unwrap();
        let data = map(&path).unwrap();
        assert_eq!(data, b"first");
        assert!(fs::write(&path, "other").is_err());
        assert!(fs::OpenOptions::new().append(true).open(&path).is_err());
        // An update of Windows puts a new file in its place.
        let old = path.with_extension("old");
        fs::rename(&path, &old).unwrap();
        fs::write(&path, "other").unwrap();
        assert_eq!(data, b"first");
        fs::remove_file(&path).unwrap();
        // Windows may keep it until this process ends.
        let _ = fs::remove_file(&old);
    }
}
