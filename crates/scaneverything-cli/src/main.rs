mod ghost;
mod theme;

use theme::{color_at, fg, RESET};

/// `text` in bold, colored letter by letter along the app gradient.
fn gradient(text: &str) -> String {
    let n = text.chars().count().max(2) - 1;
    let mut out = String::from("\x1b[1m");
    for (i, ch) in text.chars().enumerate() {
        out.push_str(&fg(color_at(i as f32 / n as f32)));
        out.push(ch);
    }
    out + RESET
}

fn main() {
    let ghost = ghost::lines();
    let title_row = ghost.len() / 2;
    println!();
    for (i, line) in ghost.iter().enumerate() {
        let side = if i == title_row { format!("   {}", gradient("Scan Everything")) } else { String::new() };
        println!("  {line}{side}");
    }
    println!();
}
