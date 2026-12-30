//! Status scene of the protection center. Everything is drawn from the current
//! tone and one clock, so a still frame shows the same state as the animation.
use crate::{control::Tone, style::*};
use eframe::egui::*;
use std::f32::consts::{PI, TAU};

/// Only advance the scene for time actually spent animating. A second layout
/// pass has the same timestamp. A slow frame or resume mustn't skip a sweep.
#[derive(Default)]
pub struct Clock {
    last: Option<f64>,
    elapsed: f64,
}

impl Clock {
    pub fn advance(&mut self, now: Option<f64>) -> f64 {
        if let (Some(previous), Some(current)) = (self.last, now) {
            self.elapsed += (current - previous).clamp(0., 0.05);
        }
        self.last = now;
        self.elapsed
    }
}

/// Colors of one status. A change blends from the old set to the new one.
#[derive(Clone, Copy)]
pub struct Look {
    pub base: [Color32; 2],
    pub glow: Color32,
    pub light: Color32,
    pub mid: Color32,
    pub deep: Color32,
}

impl Look {
    fn of(tone: Tone) -> Self {
        let [a, b, glow, light, mid, deep] = match tone {
            Tone::Idle => [0x0e1534, 0x1f2d6e, 0x6f8cff, 0xe6ecff, 0xabbcff, 0x627bf2],
            Tone::Ok => [0x06261f, 0x0b4a3f, 0x34efa8, 0xdcffeb, 0x86f7c2, 0x35d99b],
            Tone::Warn => [0x2a1b08, 0x57390f, 0xffb045, 0xffefcf, 0xffcc74, 0xe98c1d],
            Tone::Alert => [0x2c0811, 0x641324, 0xff3d58, 0xffd6d8, 0xff727f, 0xe2223f],
        }
        .map(rgb);
        Self {
            base: [a, b],
            glow,
            light,
            mid,
            deep,
        }
    }

    pub fn now(ctx: &Context, tone: Tone) -> Self {
        let mut look = Self::of(tone);
        for other in Tone::ALL {
            let left = fade(ctx, ("tone", other), other == tone, 0.6);
            if other == tone || left == 0. {
                continue;
            }
            let old = Self::of(other);
            let [start, end] = &mut look.base;
            for (new, old) in [
                (start, old.base[0]),
                (end, old.base[1]),
                (&mut look.glow, old.glow),
                (&mut look.light, old.light),
                (&mut look.mid, old.mid),
                (&mut look.deep, old.deep),
            ] {
                *new = new.lerp_to_gamma(old, left);
            }
        }
        look
    }
}

/// Transition between two states. It is instant while motion is turned off.
pub fn fade(ctx: &Context, id: impl std::hash::Hash, on: bool, seconds: f32) -> f32 {
    let motion = ctx.style().animation_time > 0.;
    ctx.animate_bool_with_time(Id::new(id), on, if motion { seconds } else { 0. })
}

/// Position in a repeating cycle, 0 to 1. Kept in f64 so that motion stays
/// smooth after the window has been open for weeks.
pub fn cycle(t: f64, seconds: f64) -> f32 {
    (t / seconds).rem_euclid(1.) as f32
}
pub fn wave(t: f64, seconds: f64) -> f32 {
    (cycle(t, seconds) * TAU).sin() * 0.5 + 0.5
}
fn bell(x: f32, width: f32) -> f32 {
    (-(x / width) * (x / width)).exp()
}

/// A continuous leading edge lights the next ticks before the sweep reaches
/// them. Wrapping a one-sided sawtooth used to switch a tick on in one frame.
fn tick_light(angle: f32) -> f32 {
    let behind = angle.rem_euclid(TAU);
    let trail = (1. - behind / TAU).powi(4);
    let lead = bell(TAU - behind, 2. * TAU / 60.);
    trail.max(lead)
}

/// Round light that fades to nothing.
pub fn glow(p: &Painter, at: Pos2, radius: f32, color: Color32) {
    const N: u32 = 40;
    let mut mesh = Mesh::default();
    mesh.reserve_vertices(1 + 3 * N as usize);
    mesh.reserve_triangles(5 * N as usize);
    mesh.colored_vertex(at, color);
    for (size, alpha) in [(0.32, 0.62), (0.62, 0.2), (1., 0.)] {
        for i in 0..N {
            let dir = Vec2::angled(i as f32 / N as f32 * TAU);
            mesh.colored_vertex(at + dir * radius * size, color.gamma_multiply(alpha));
        }
    }
    for i in 0..N {
        let j = (i + 1) % N;
        mesh.add_triangle(0, 1 + i, 1 + j);
        for ring in [1, 1 + N] {
            mesh.add_triangle(ring + i, ring + j, ring + N + i);
            mesh.add_triangle(ring + j, ring + N + i, ring + N + j);
        }
    }
    p.add(mesh);
}

/// Rounded rectangle with a free color at every point. `color` receives the
/// position inside the rectangle, 0 to 1 on both axes.
pub fn gradient(
    p: &Painter,
    r: Rect,
    radius: f32,
    grid: (u32, u32),
    color: impl Fn(f32, f32) -> Color32,
) {
    const ARC: u32 = 7;
    let radius = radius.min(r.width() / 2.).min(r.height() / 2.);
    let mut xs = Vec::new();
    for i in 0..=ARC {
        let a = i as f32 / ARC as f32 * PI / 2.;
        xs.push((radius * (1. - a.cos()), radius * (1. - a.sin())));
    }
    let middle = r.width() - 2. * radius;
    for i in 1..grid.0 {
        xs.push((radius + middle * i as f32 / grid.0 as f32, 0.));
    }
    for i in (0..=ARC).rev() {
        let (x, inset) = xs[i as usize];
        xs.push((r.width() - x, inset));
    }
    let tint = |pos: Pos2| {
        let at = (pos - r.min) / r.size();
        color(at.x, at.y)
    };
    let mut mesh = Mesh::default();
    let rows = grid.1 + 1;
    mesh.reserve_vertices(xs.len() * (rows as usize + 4));
    mesh.reserve_triangles(2 * (xs.len() - 1) * grid.1 as usize + 4 * xs.len());
    for &(x, inset) in &xs {
        for j in 0..rows {
            let y = inset + (r.height() - 2. * inset) * j as f32 / grid.1 as f32;
            let pos = r.min + vec2(x, y);
            mesh.colored_vertex(pos, tint(pos));
        }
    }
    let mut quad = |a: u32, b: u32, c: u32, d: u32| {
        mesh.add_triangle(a, b, c);
        mesh.add_triangle(b, c, d);
    };
    for i in 0..xs.len() as u32 - 1 {
        for j in 0..grid.1 {
            let a = i * rows + j;
            quad(a, a + 1, a + rows, a + rows + 1);
        }
    }
    // One soft pixel outside the edge replaces the missing antialiasing.
    let soft = 1. / p.ctx().pixels_per_point();
    let outline: Vec<_> = xs
        .iter()
        .map(|&(x, y)| r.min + vec2(x, y))
        .chain(
            xs.iter()
                .rev()
                .map(|&(x, y)| pos2(r.left() + x, r.bottom() - y)),
        )
        .collect();
    let first = mesh.vertices.len() as u32;
    let inner = r.shrink(radius);
    for &pos in &outline {
        let out = (pos - inner.clamp(pos)).normalized() * soft;
        mesh.colored_vertex(pos, tint(pos));
        mesh.colored_vertex(pos + out, Color32::TRANSPARENT);
    }
    let n = outline.len() as u32;
    for i in 0..n {
        let (a, b) = (first + 2 * i, first + 2 * ((i + 1) % n));
        mesh.add_triangle(a, a + 1, b);
        mesh.add_triangle(a + 1, b, b + 1);
    }
    p.add(mesh);
}

/// Thick line with a free color at every point and soft edges.
fn ribbon(p: &Painter, points: &[Pos2], width: f32, color: impl Fn(Pos2) -> Color32) {
    let soft = 1. / p.ctx().pixels_per_point();
    let mut mesh = Mesh::default();
    mesh.reserve_vertices(4 * points.len());
    mesh.reserve_triangles(6 * points.len().saturating_sub(1));
    for (i, &pos) in points.iter().enumerate() {
        let next = points[(i + 1).min(points.len() - 1)];
        let normal = (next - points[i.saturating_sub(1)]).normalized().rot90();
        let half = width / 2.;
        for (d, solid) in [
            (-half - soft, false),
            (-half, true),
            (half, true),
            (half + soft, false),
        ] {
            let at = pos + normal * d;
            mesh.colored_vertex(
                at,
                if solid {
                    color(at)
                } else {
                    Color32::TRANSPARENT
                },
            );
        }
        if i > 0 {
            let b = 4 * i as u32;
            for k in 0..3 {
                mesh.add_triangle(b - 4 + k, b - 3 + k, b + k);
                mesh.add_triangle(b - 3 + k, b + k, b + 1 + k);
            }
        }
    }
    p.add(mesh);
}

fn arc(p: &Painter, at: Pos2, radius: f32, start: f32, len: f32, width: f32, color: Color32) {
    let steps = 30;
    let points: Vec<_> = (0..=steps)
        .map(|i| at + Vec2::angled(start + len * i as f32 / steps as f32) * radius)
        .collect();
    // Fade towards the tail, like a radar sweep.
    ribbon(p, &points, width, |pos| {
        // The start itself may land just below zero and must not wrap around.
        let turn = (((pos - at).angle() - start + 0.5).rem_euclid(TAU) - 0.5) / len;
        color.gamma_multiply(turn.clamp(0., 1.))
    });
}

fn lock(p: &Painter, at: Pos2, look: Look, tone: Tone, t: f64) {
    let open = fade(p.ctx(), "open lock", tone == Tone::Idle, 0.35);
    let area = center(at, 88., 104.);
    // A bright band travels over a gradient that slowly breathes.
    let sweep = cycle(t, 3.6) * 2.2 - 0.6;
    let drift = wave(t, 5.2) * 0.34;
    let metal = |pos: Pos2| {
        let u = (pos.x - area.left()) / area.width();
        let v = (pos.y - area.top()) / area.height();
        let k = (v * 0.95 + (u - 0.5) * 0.3 + drift - 0.17).clamp(0., 1.);
        let color = if k < 0.5 {
            look.light.lerp_to_gamma(look.mid, k * 2.)
        } else {
            look.mid.lerp_to_gamma(look.deep, k * 2. - 1.)
        };
        color.lerp_to_gamma(WHITE, bell((u + v) / 2. - sweep, 0.13) * 0.75)
    };
    let body = center(at + vec2(0., 18.), 74., 58.);
    p.add(
        Shadow {
            offset: [0, 3],
            blur: 34,
            spread: 3,
            color: look.glow.gamma_multiply(0.42 + 0.2 * wave(t, 2.6)),
        }
        .as_shape(body, 16),
    );
    let lift = -11. * open;
    let (left, right) = (at.x - 23., at.x + 23.);
    let top = at.y - 25. + lift;
    let mut shackle = vec![pos2(left, body.top() + 3.)];
    for i in 0..=24 {
        let a = PI + i as f32 / 24. * PI;
        shackle.push(pos2(at.x, top) + Vec2::angled(a) * 23.);
    }
    shackle.push(pos2(right, body.top() + 3. + lift * 1.35));
    // Lighter than the body, so that the closed shackle stands out on red.
    ribbon(p, &shackle, 11., |pos| {
        metal(pos).lerp_to_gamma(look.light, 0.55)
    });
    gradient(p, body, 15., (12, 10), |u, v| {
        metal(body.min + vec2(u, v) * body.size())
    });
    p.rect_stroke(
        body.shrink(1.),
        14,
        (1., Color32::from_white_alpha(90)),
        StrokeKind::Inside,
    );
    let ink = look.base[0];
    let mid = body.center();
    match tone {
        Tone::Ok => {
            p.add(Shape::line(
                vec![
                    mid + vec2(-14., 0.),
                    mid + vec2(-4., 10.),
                    mid + vec2(15., -10.),
                ],
                (6., ink),
            ));
        }
        Tone::Idle => {
            p.circle_filled(mid - vec2(0., 5.), 7., ink);
            p.rect_filled(center(mid + vec2(0., 7.), 6., 17.), 3, ink);
        }
        Tone::Warn | Tone::Alert => {
            p.rect_filled(center(mid - vec2(0., 6.), 7., 22.), 3, ink);
            p.circle_filled(mid + vec2(0., 14.), 4.2, ink);
        }
    }
}

/// Aurora, traffic lines and the lock. The left part stays calm for the text.
pub fn draw(p: &Painter, r: Rect, look: Look, tone: Tone, t: f64) {
    let alert = tone == Tone::Alert;
    let at = r.right_center() - vec2(132., 0.);
    let beat = if alert { 1.5 } else { 3.6 };
    p.add(
        Shadow {
            offset: [0, 5],
            blur: 26,
            spread: 0,
            color: look.glow.gamma_multiply(0.16 + 0.12 * wave(t, beat)),
        }
        .as_shape(r, 18),
    );
    let (a, b) = (cycle(t, 11.) * TAU, cycle(t, 17.) * TAU);
    let lift = if alert { 0.1 * wave(t, beat) } else { 0. };
    gradient(p, r, 18., (56, 14), |u, v| {
        let near = u * u;
        let first = bell(v - 0.45 - 0.32 * (u * 4.2 + a).sin(), 0.2);
        let second = bell(v - 0.6 - 0.36 * (u * 2.7 - b + 1.7).sin(), 0.15);
        let light = (0.1 + 0.46 * near) * first + (0.05 + 0.34 * near) * second + lift;
        look.base[0]
            .lerp_to_gamma(look.base[1], u)
            .lerp_to_gamma(look.glow, light.min(0.62))
    });
    let p = p.with_clip_rect(p.clip_rect().intersect(r));

    // Dots light up as a ring runs outwards from the lock.
    let ring = cycle(t, beat) * 330.;
    let columns = ((r.width() * 0.62) / 22.) as i32;
    for i in 0..columns {
        for j in 0..(r.height() / 22.) as i32 {
            let pos = pos2(
                r.right() - 13. - 22. * i as f32,
                r.top() + 17. + 22. * j as f32,
            );
            let fade = 1. - i as f32 / columns as f32;
            let light = bell(pos.distance(at) - ring, 26.) * (1. - ring / 330.);
            let alpha = fade * (0.07 + 0.55 * light);
            p.circle_filled(pos, 1.1 + 0.7 * light, look.light.gamma_multiply(alpha));
        }
    }

    // Traffic runs through the lock while authorized and stops at it when blocked.
    let from = r.left() + r.width() * 0.42;
    for i in 0..5 {
        let k = i as f32 - 2.;
        let point = |u: f32| {
            let x = from + (r.right() - from) * u;
            let hub = (at.x - from) / (r.right() - from);
            let spread = ((u - hub).abs() / hub).min(1.);
            let sway = (u * 5. + a + k).sin() * 7.;
            pos2(x, at.y + (k * 27. + sway) * spread * spread.sqrt())
        };
        let strength = |u: f32| (u * 2.2).min(1.) * 0.34;
        let points: Vec<_> = (0..=44).map(|j| point(j as f32 / 44.)).collect();
        ribbon(&p, &points, 1.1, |pos| {
            let u = (pos.x - from) / (r.right() - from);
            let cut = alert && pos.x > at.x;
            look.mid
                .gamma_multiply(strength(u.clamp(0., 1.)) * if cut { 0.25 } else { 1. })
        });
        if tone == Tone::Idle {
            continue;
        }
        for n in 0..2 {
            let mut u = cycle(t + f64::from(i) * 1.37 + f64::from(n) * 2.1, 4.2);
            let mut alpha = (u * 2.5).min(1.) * ((1. - u) * 6.).min(1.);
            if alert {
                let end = (at.x - 92. - from) / (r.right() - from);
                alpha = (u * 2.5).min(1.) * (1. - u).sqrt();
                u = end * (1. - (1. - u) * (1. - u));
            }
            let pos = point(u);
            p.circle_filled(pos, 5.5, look.glow.gamma_multiply(alpha * 0.25));
            p.circle_filled(pos, 2., look.light.gamma_multiply(alpha));
        }
    }

    glow(
        &p,
        at,
        128.,
        look.glow.gamma_multiply(0.34 + 0.2 * wave(t, beat)),
    );
    for i in 0..2 {
        let k = cycle(t + f64::from(i) * beat / 2., beat);
        let opacity = (k * 12.).min(1.) * (1. - k);
        p.circle_stroke(
            at,
            58. + 60. * k,
            (1.4, look.light.gamma_multiply(opacity * 0.4)),
        );
    }
    let turn = cycle(t, if alert { 4. } else { 14. }) * TAU;
    for i in 0..60 {
        let dir = Vec2::angled(i as f32 / 60. * TAU);
        let alpha = 0.16 + 0.6 * tick_light(turn - i as f32 / 60. * TAU);
        let size = if i % 5 == 0 { 6. } else { 3. };
        p.line_segment(
            [at + dir * 81., at + dir * (81. + size)],
            (1.2, look.light.gamma_multiply(alpha)),
        );
    }
    for i in 0..3 {
        let start = i as f32 * TAU / 3. - turn;
        arc(&p, at, 73., start, 1.5, 2.2, look.mid.gamma_multiply(0.75));
    }
    lock(&p, at, look, tone, t);
}

/// Red light along the window border. Drawn below dialogs and never clickable.
pub fn alarm(ctx: &Context, color: Color32, strength: f32) {
    let p = ctx.layer_painter(LayerId::new(Order::Middle, Id::new("alarm")));
    let r = ctx.content_rect();
    let inner = r.shrink(30.);
    let color = color.gamma_multiply(strength);
    let mut mesh = Mesh::default();
    for (out, near) in [
        (r.left_top(), inner.left_top()),
        (r.right_top(), inner.right_top()),
        (r.right_bottom(), inner.right_bottom()),
        (r.left_bottom(), inner.left_bottom()),
    ] {
        mesh.colored_vertex(out, color);
        mesh.colored_vertex(near, Color32::TRANSPARENT);
    }
    for i in 0..4 {
        let (a, b) = (2 * i, 2 * ((i + 1) % 4));
        mesh.add_triangle(a, a + 1, b);
        mesh.add_triangle(a + 1, b, b + 1);
    }
    p.add(mesh);
    p.rect_stroke(r, 0, (1.5, color), StrokeKind::Inside);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clock_keeps_refresh_rate_and_skips_time_spent_paused() {
        let mut clock = Clock::default();
        for frame in 0..=165 {
            let time = frame as f64 / 165.;
            let t = clock.advance(Some(time));
            assert!((t - time).abs() < 1e-9);
            assert_eq!(clock.advance(Some(time)), t);
        }
        let paused = clock.advance(None);
        assert_eq!(clock.advance(Some(300.)), paused);
        assert!(clock.advance(Some(310.)) - paused <= 0.051);
    }

    #[test]
    fn tick_brightness_is_continuous_even_at_wraparound() {
        for seconds in [4., 14.] {
            let frames = (seconds * 60.) as usize;
            for frame in 0..frames {
                let start = TAU * frame as f32 / frames as f32;
                let end = TAU * (frame + 1) as f32 / frames as f32;
                assert!((tick_light(start) - tick_light(end)).abs() < 0.12);
            }
        }
        assert_eq!(tick_light(0.), 1.);
        assert!(tick_light(PI) < 0.1);
    }
}
