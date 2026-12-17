//! Colors shared by everything the CLI draws.

pub type Rgb = (u8, u8, u8);

// App gradient: blue -> pink -> magenta (same stops as the GUI).
const STOPS: [(f32, f32, f32); 3] = [
    (0x4a as f32, 0x8f as f32, 0xe0 as f32),
    (0xf2 as f32, 0xa6 as f32, 0xd2 as f32),
    (0xb1 as f32, 0x3f as f32, 0x7d as f32),
];

pub const EYE: Rgb = (0xf7, 0xf7, 0xf8);
/// Pink from the middle of the gradient: prompt caret, list pointer, selected marks.
pub const ACCENT: ratatui::style::Color = ratatui::style::Color::Rgb(0xf2, 0xa6, 0xd2);

/// Gradient color at `pos`, from 0 (blue) to 1 (magenta).
pub fn color_at(pos: f32) -> Rgb {
    let (a, b, k) = if pos < 0.5 { (STOPS[0], STOPS[1], pos * 2.0) } else { (STOPS[1], STOPS[2], (pos - 0.5) * 2.0) };
    let mix = |x: f32, y: f32| (x + (y - x) * k).round() as u8;
    (mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
}

/// Gradient color at `pos` with a light band sweeping across it at time `t`
/// (seconds), like the shimmer on Claude's "thinking" text.
pub fn shimmer(pos: f32, t: f32) -> Rgb {
    const CYCLE: f32 = 3.0; // seconds between sweeps
    const SWEEP: f32 = 1.2; // seconds a sweep takes
    let head = (t % CYCLE) / SWEEP * 1.6 - 0.3;
    let glow = (1.0 - (pos - head).abs() / 0.15).max(0.0) * 0.45;
    let (r, g, b) = color_at(pos);
    let lift = |c: u8| (c as f32 + (255.0 - c as f32) * glow).round() as u8;
    (lift(r), lift(g), lift(b))
}
