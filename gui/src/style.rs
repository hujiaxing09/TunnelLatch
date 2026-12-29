use eframe::egui::{self, *};
use std::{fs, path::PathBuf, sync::Arc};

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
        let data = fs::read(dir.join(file))
            .map_err(|e| anyhow::anyhow!("无法读取字体 {file}，请安装简体中文字体。{e}"))?;
        defs.font_data
            .insert(name.into(), Arc::new(FontData::from_owned(data)));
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
    });
    Ok(())
}

pub const WHITE: Color32 = Color32::WHITE;
pub fn rgb(v: u32) -> Color32 {
    Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8)
}
#[derive(Clone, Copy)]
pub struct Colors {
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
}
impl Colors {
    pub fn new(dark: bool) -> Self {
        let c = |l, d| rgb(if dark { d } else { l });
        Self {
            bg: c(0xf4f6fb, 0x10121b),
            card: c(0xffffff, 0x1a1e2c),
            fg: c(0x171d38, 0xf1f3ff),
            dim: c(0x626c85, 0xa7b0c9),
            line: c(0xe2e6f0, 0x30364a),
            blue: c(0x4054d4, 0xa3b1ff),
            soft: c(0xecf0ff, 0x292f50),
            primary: c(0x4559df, 0x5366e8),
            green: c(0x008564, 0x55dcba),
            amber: c(0xaa580e, 0xffc781),
        }
    }
}

pub fn rect(ui: &mut Ui, height: f32) -> Rect {
    ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::hover())
        .0
}
pub fn panel(p: &Painter, r: Rect, c: Colors) {
    p.rect(r, 13, c.card, (1., c.line), StrokeKind::Inside);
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
pub fn line(p: &Painter, r: Rect, s: &str, size: f32, color: Color32, strong: bool) {
    let mut job = egui::text::LayoutJob::simple_singleline(
        s.into(),
        family(if strong { "bold" } else { "" }, size),
        color,
    );
    job.wrap.max_width = r.width().max(1.);
    job.wrap.max_rows = 1;
    job.wrap.break_anywhere = true;
    let g = p.layout_job(job);
    p.galley(r.left_center() - vec2(0., g.size().y / 2.), g, color);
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

pub fn hit(ui: &mut Ui, r: Rect, enabled: bool) -> Response {
    let id = ui.next_auto_id();
    ui.skip_ahead_auto_ids(1);
    let sense = if enabled {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui.interact(r, id, sense);
    if enabled {
        response.on_hover_cursor(CursorIcon::PointingHand)
    } else {
        response
    }
}

#[derive(Clone, Copy)]
pub enum Kind {
    Solid,
    Soft,
    Ghost,
    Light,
    Danger,
}

pub fn button(ui: &mut Ui, r: Rect, label: &str, glyph: &str, kind: Kind, on: bool) -> Response {
    let c = Colors::new(ui.visuals().dark_mode);
    let response = hit(ui, r, on);
    let hovered = on && (response.hovered() || response.has_focus());
    let (mut bg, mut fg) = match kind {
        Kind::Solid => (c.primary, WHITE),
        Kind::Light => (WHITE, rgb(0x3043b9)),
        Kind::Ghost => (Color32::TRANSPARENT, c.dim),
        Kind::Soft => (c.soft, c.blue),
        Kind::Danger => (rgb(0xc53d54), WHITE),
    };
    if !on {
        bg = if matches!(kind, Kind::Light) {
            Color32::from_white_alpha(45)
        } else {
            c.line.gamma_multiply(0.54)
        };
        fg = if matches!(kind, Kind::Light) {
            Color32::from_white_alpha(200)
        } else {
            c.dim
        };
    }
    if hovered {
        bg = match kind {
            Kind::Ghost => c.soft,
            Kind::Soft => c.blue.gamma_multiply(0.19),
            _ => bg.gamma_multiply(0.88),
        };
    }
    let p = ui.painter();
    p.rect_filled(r, 8, bg);
    if response.has_focus() {
        p.rect_stroke(r.expand(2.), 9, (1., c.blue), StrokeKind::Outside);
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

// Draw a transparent, faceted shield above a field of curved signal lines.
pub fn hero(p: &Painter, r: Rect, active: bool, blocked: bool) {
    let p = p.with_clip_rect(p.clip_rect().intersect(r));
    let (start, end) = if blocked {
        (0x463469, 0x9e506b)
    } else if active {
        (0x153b63, 0x087d87)
    } else {
        (0x293577, 0x5164e7)
    };
    let mut mesh = Mesh::default();
    let inner = r.shrink(17.);
    for (i, corner) in [
        inner.right_bottom(),
        inner.left_bottom(),
        inner.left_top(),
        inner.right_top(),
    ]
    .iter()
    .enumerate()
    {
        for step in 0..=10 {
            let angle = (10 * i + step) as f32 * std::f32::consts::PI / 20.;
            let pos = *corner + Vec2::angled(angle) * 17.;
            let t = (pos.x - r.left()) / r.width();
            mesh.colored_vertex(pos, rgb(start).lerp_to_gamma(rgb(end), t));
        }
    }
    for i in 2..mesh.vertices.len() as u32 {
        mesh.add_triangle(0, i - 1, i);
    }
    p.add(mesh);
    let base = r.right_center() - vec2(128., 0.);
    for i in 0..22 {
        let t = i as f32;
        let points = (0..=64)
            .map(|j| {
                let u = j as f32 / 64.;
                let x = base.x - 300. + 429. * u;
                let y = base.y + 20. + (u * 5.8 + t * 0.075).sin() * 33. + (t - 11.) * 2.6;
                pos2(x, y)
            })
            .collect();
        p.add(Shape::line(
            points,
            Stroke::new(0.9_f32, Color32::from_white_alpha((6. + t * 1.6) as u8)),
        ));
    }
    for (x, y) in [
        (-105., -36.),
        (-76., 38.),
        (79., -23.),
        (91., 31.),
        (-155., 14.),
    ] {
        let a = base + vec2(x, y);
        p.circle_filled(a, 6., Color32::from_white_alpha(30));
        p.circle_filled(a, 2.1, Color32::from_white_alpha(180));
    }
    for (radius, alpha) in [(75., 23), (62., 60)] {
        p.circle_stroke(base, radius, (1., Color32::from_white_alpha(alpha)));
    }
    let shield = [
        (0., -54.),
        (45., -37.),
        (42., 0.),
        (37., 16.),
        (28., 29.),
        (15., 42.),
        (0., 52.),
        (-15., 42.),
        (-28., 29.),
        (-37., 16.),
        (-42., 0.),
        (-45., -37.),
    ];
    let points: Vec<_> = shield.iter().map(|(x, y)| base + vec2(*x, *y)).collect();
    p.add(Shape::convex_polygon(
        points.iter().map(|&a| a + vec2(0., 5.)).collect(),
        Color32::from_black_alpha(36),
        Stroke::NONE,
    ));
    p.add(Shape::convex_polygon(
        points.clone(),
        Color32::from_white_alpha(63),
        (1.8, Color32::from_white_alpha(210)),
    ));
    p.add(Shape::convex_polygon(
        points[..7].to_vec(),
        Color32::from_white_alpha(45),
        Stroke::NONE,
    ));
    p.add(Shape::closed_line(
        points.iter().map(|&a| base + (a - base) * 0.87).collect(),
        (1., Color32::from_white_alpha(100)),
    ));
    if active {
        p.add(Shape::line(
            vec![
                base + vec2(-17., -4.),
                base + vec2(-5., 8.),
                base + vec2(18., -16.),
            ],
            (6., WHITE),
        ));
    } else {
        p.circle_stroke(base - vec2(0., 12.), 10., (4., WHITE));
        p.rect_filled(center(base + vec2(0., 5.), 34., 25.), 5, WHITE);
        p.circle_filled(base + vec2(0., 4.), 3.6, rgb(start));
        p.rect_filled(center(base + vec2(0., 8.), 3., 7.), 2, rgb(start));
    }
}
