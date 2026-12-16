//! Colors shared by everything the CLI prints.

pub type Rgb = (u8, u8, u8);

// App gradient: blue -> pink -> magenta (same stops as the GUI).
const STOPS: [(f32, f32, f32); 3] = [
    (0x4a as f32, 0x8f as f32, 0xe0 as f32),
    (0xf2 as f32, 0xa6 as f32, 0xd2 as f32),
    (0xb1 as f32, 0x3f as f32, 0x7d as f32),
];

pub const EYE: Rgb = (0xf7, 0xf7, 0xf8);
pub const RESET: &str = "\x1b[0m";

/// Gradient color at `t`, from 0 (blue) to 1 (magenta).
pub fn color_at(t: f32) -> Rgb {
    let (a, b, t) = if t < 0.5 { (STOPS[0], STOPS[1], t * 2.0) } else { (STOPS[1], STOPS[2], (t - 0.5) * 2.0) };
    let mix = |x: f32, y: f32| (x + (y - x) * t).round() as u8;
    (mix(a.0, b.0), mix(a.1, b.1), mix(a.2, b.2))
}

/// ANSI truecolor foreground.
pub fn fg((r, g, b): Rgb) -> String {
    format!("\x1b[38;2;{r};{g};{b}m")
}

/// ANSI truecolor background.
pub fn bg((r, g, b): Rgb) -> String {
    format!("\x1b[48;2;{r};{g};{b}m")
}
