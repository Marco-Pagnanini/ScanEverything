//! Animated pixel ghost logo, shaped like the GUI ghost (dome, two eyes,
//! wavy hem). It floats, blinks, looks around and shimmers.

use ratatui::{buffer::Buffer, layout::Rect, style::Color, widgets::Widget};

use crate::theme::{shimmer, Rgb, EYE};

/// '#' body, 'o' eye, '.' empty. Two rows make one terminal line.
const SPRITE: [&str; 14] = [
    "....####....",
    "..########..",
    ".##########.",
    ".##########.",
    "############",
    "##ooo##ooo##",
    "##ooo##ooo##",
    "##ooo##ooo##",
    "############",
    "############",
    "############",
    "############",
    "############",
    ".##..##..##.",
];

/// Size in terminal cells: the sprite plus one pixel row of float room each side.
pub const WIDTH: u16 = 12;
pub const HEIGHT: u16 = 8;

/// Where the ghost is at time `t`.
struct Pose {
    up: i32,    // 1 while floating up a pixel
    look: i32,  // eye shift: -1 left, 0 ahead, 1 right
    blink: bool,
}

fn pose(t: f32) -> Pose {
    Pose {
        up: (t / 0.8) as i32 % 2,
        look: [0, 1, 0, -1][(t / 2.0) as usize % 4],
        blink: t % 4.0 > 3.85,
    }
}

fn at(x: i32, y: i32) -> u8 {
    SPRITE.get(y as usize).and_then(|row| row.as_bytes().get(x as usize)).copied().filter(|_| x >= 0 && y >= 0).unwrap_or(b'.')
}

/// Color of the canvas pixel (x, y) at time `t`, or None if empty.
fn pixel(x: i32, y: i32, t: f32) -> Option<Rgb> {
    let p = pose(t);
    let y = y - 1 + p.up;
    if at(x, y) == b'.' {
        return None;
    }
    let (ex, span) = (x - p.look, (SPRITE[0].len() + SPRITE.len() - 2) as f32);
    // A blink keeps only the bottom row of each eye: a closed lid.
    let eye = at(ex, y) == b'o' && !(p.blink && at(ex, y + 1) == b'o');
    Some(if eye { EYE } else { shimmer((x + y) as f32 / span, t) })
}

/// The ghost at time `t` (seconds since start).
pub struct Ghost {
    pub t: f32,
}

impl Widget for Ghost {
    fn render(self, area: Rect, buf: &mut Buffer) {
        let rgb = |(r, g, b): Rgb| Color::Rgb(r, g, b);
        for line in 0..HEIGHT.min(area.height) {
            for x in 0..WIDTH.min(area.width) {
                let (px, py) = (x as i32, line as i32 * 2);
                let Some(cell) = buf.cell_mut((area.x + x, area.y + line)) else { continue };
                // Half blocks give two square pixels per cell: top in fg, bottom in bg.
                match (pixel(px, py, self.t), pixel(px, py + 1, self.t)) {
                    (None, None) => {}
                    (Some(top), None) => {
                        cell.set_symbol("▀").set_fg(rgb(top));
                    }
                    (None, Some(bottom)) => {
                        cell.set_symbol("▄").set_fg(rgb(bottom));
                    }
                    (Some(top), Some(bottom)) => {
                        cell.set_symbol("▀").set_fg(rgb(top)).set_bg(rgb(bottom));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sprite_fits_the_canvas() {
        assert!(SPRITE.iter().all(|row| row.len() == WIDTH as usize));
        assert!(SPRITE.len() + 2 <= HEIGHT as usize * 2);
    }

    #[test]
    fn eyes_stay_inside_the_body_when_looking_around() {
        for look in [-1, 1] {
            for (y, row) in SPRITE.iter().enumerate() {
                for (x, c) in row.bytes().enumerate() {
                    if c == b'o' {
                        assert_ne!(at(x as i32 + look, y as i32), b'.', "eye leaves body at ({x},{y}) look {look}");
                    }
                }
            }
        }
    }
}
