mod ghost;
mod theme;

use std::io::{self, IsTerminal};
use std::time::{Duration, Instant};

use ratatui::{
    crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    DefaultTerminal, Frame, TerminalOptions, Viewport,
};

const TITLE: &str = "Scan Everything";
const FRAME: Duration = Duration::from_millis(40);

fn main() -> io::Result<()> {
    // Piped or redirected output gets plain text, no animation.
    if !io::stdout().is_terminal() {
        println!("{TITLE}");
        return Ok(());
    }
    // Inline viewport: draws below the prompt like Claude Code, no full-screen takeover.
    let mut terminal = ratatui::init_with_options(TerminalOptions { viewport: Viewport::Inline(ghost::HEIGHT + 2) });
    let result = run(&mut terminal);
    ratatui::restore();
    result
}

fn run(terminal: &mut DefaultTerminal) -> io::Result<()> {
    let start = Instant::now();
    loop {
        let t = start.elapsed().as_secs_f32();
        terminal.draw(|frame| draw(frame, t))?;
        if event::poll(FRAME)? {
            if let Event::Key(key) = event::read()? {
                let ctrl_c = key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c');
                if key.kind == KeyEventKind::Press && (ctrl_c || matches!(key.code, KeyCode::Char('q') | KeyCode::Esc)) {
                    return Ok(());
                }
            }
        }
    }
}

fn draw(frame: &mut Frame, t: f32) {
    let area = frame.area();
    let ghost_area = Rect::new(area.x + 2, area.y + 1, ghost::WIDTH, ghost::HEIGHT);
    frame.render_widget(ghost::Ghost { t }, ghost_area.intersection(area));

    let text_x = ghost_area.right() + 3;
    let text_y = ghost_area.y + 3; // level with the eyes
    frame.render_widget(title(t), Rect::new(text_x, text_y, TITLE.len() as u16, 1).intersection(area));
    let hint = Line::styled("q to quit", Style::new().fg(Color::DarkGray));
    frame.render_widget(hint, Rect::new(text_x, text_y + 1, 9, 1).intersection(area));
}

/// Bold title, colored letter by letter along the shimmering gradient.
fn title(t: f32) -> Line<'static> {
    let n = (TITLE.len() - 1) as f32;
    let spans: Vec<Span> = TITLE
        .chars()
        .enumerate()
        .map(|(i, ch)| {
            let (r, g, b) = theme::shimmer(i as f32 / n, t);
            Span::styled(ch.to_string(), Style::new().fg(Color::Rgb(r, g, b)).add_modifier(Modifier::BOLD))
        })
        .collect();
    Line::from(spans)
}
