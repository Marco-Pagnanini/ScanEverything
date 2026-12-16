//! Pixel ghost logo, shaped like the GUI ghost (dome, two eyes, wavy hem).
//! The sprite is kept apart from the ANSI printer so the ratatui TUI can
//! draw the same pixels later.

use crate::theme::{bg, color_at, fg, Rgb, EYE, RESET};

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

fn pixel(x: usize, y: usize) -> Option<Rgb> {
    let span = (SPRITE[0].len() + SPRITE.len() - 2) as f32;
    match SPRITE[y].as_bytes()[x] {
        b'#' => Some(color_at((x + y) as f32 / span)),
        b'o' => Some(EYE),
        _ => None,
    }
}

/// The ghost as printable lines. Half blocks (▀ ▄) give two square pixels per cell.
pub fn lines() -> Vec<String> {
    (0..SPRITE.len())
        .step_by(2)
        .map(|y| {
            (0..SPRITE[0].len())
                .map(|x| match (pixel(x, y), pixel(x, y + 1)) {
                    (None, None) => " ".to_string(),
                    (Some(t), None) => format!("{}▀{RESET}", fg(t)),
                    (None, Some(b)) => format!("{}▄{RESET}", fg(b)),
                    (Some(t), Some(b)) => format!("{}{}▀{RESET}", fg(t), bg(b)),
                })
                .collect()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sprite_is_a_rectangle_with_even_height() {
        assert_eq!(SPRITE.len() % 2, 0);
        assert!(SPRITE.iter().all(|row| row.len() == SPRITE[0].len()));
        assert_eq!(lines().len(), SPRITE.len() / 2);
    }
}
