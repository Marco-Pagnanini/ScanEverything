mod ghost;
mod project;
mod prompt;
mod run;
mod theme;
mod tools;

use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use ratatui::{
    crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    layout::Rect,
    style::{Color, Modifier, Style},
    text::{Line, Span},
    DefaultTerminal, Frame, TerminalOptions, Viewport,
};
use scaneverything_core::porting::tools::app::AppTarget;

use project::Project;
use prompt::{Action, Prompt};
use run::Run;
use theme::ACCENT;
use tools::{Pick, Picker};

const TITLE: &str = "Scan Everything";
const FRAME: Duration = Duration::from_millis(40);
/// Lines under the input for the hint or a command's reply (/help is the longest).
const REPLY_LINES: u16 = 4;
/// Row of the input line: blank + ghost + blank.
const INPUT_ROW: u16 = 1 + ghost::HEIGHT + 1;

/// What the input line is doing.
enum Mode {
    Prompt,
    /// After /scan: the tool list.
    Pick,
    /// The chosen tools attack the running app: its URL first,
    Url(String),
    /// then the command that starts it (empty when it is already running).
    Start { url: String, command: String },
    Scan(Run),
}

struct App {
    project: Project,
    prompt: Prompt,
    picker: Picker,
    mode: Mode,
    /// Why the last answer was refused (e.g. a URL without http://).
    notice: Option<String>,
}

fn main() -> io::Result<()> {
    let project = project::detect(std::env::args().nth(1));
    // Piped or redirected output gets plain text, no animation.
    if !io::stdout().is_terminal() {
        println!("{TITLE}");
        return Ok(());
    }
    // Started now so the tool check runs while the user reads the header.
    let picker = Picker::new();
    // Inline viewport: draws below the shell prompt like Claude Code, no full-screen takeover.
    let body = REPLY_LINES.max(picker.height()).max(picker.max_steps() as u16 + 2);
    // Fails if the terminal never reports the cursor position (some pseudo-terminals).
    let mut terminal = ratatui::try_init_with_options(TerminalOptions { viewport: Viewport::Inline(INPUT_ROW + 1 + body) })?;
    let app = App { project, prompt: Prompt::default(), picker, mode: Mode::Prompt, notice: None };
    let result = run(&mut terminal, app);
    ratatui::restore();
    result
}

fn run(terminal: &mut DefaultTerminal, mut app: App) -> io::Result<()> {
    let start = Instant::now();
    loop {
        app.picker.poll();
        if let Mode::Scan(run) = &mut app.mode {
            run.poll();
        }
        let t = start.elapsed().as_secs_f32();
        terminal.draw(|frame| draw(frame, t, &app))?;
        if !event::poll(FRAME)? {
            continue;
        }
        let Event::Key(key) = event::read()? else { continue };
        if key.kind != KeyEventKind::Press {
            continue;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && matches!(key.code, KeyCode::Char('c' | 'd')) {
            // During a scan the first ctrl+c stops it; the next one quits.
            match &app.mode {
                Mode::Scan(run) if run.outcome.is_none() && !run.stopping() => run.stop(),
                _ => return Ok(()),
            }
            continue;
        }
        if let Action::Exit = handle(&mut app, key, t) {
            return Ok(());
        }
    }
}

fn handle(app: &mut App, key: KeyEvent, t: f32) -> Action {
    app.notice = None;
    let mode = std::mem::replace(&mut app.mode, Mode::Prompt);
    app.mode = match mode {
        Mode::Prompt => match app.prompt.key(key) {
            Action::Scan => match target(&app.project) {
                Some(_) => Mode::Pick,
                None => {
                    app.prompt.reply = vec![Line::styled("No project here: run scaneverything in a Maven project, or pass its path or jar.", Style::new().fg(Color::Yellow))];
                    Mode::Prompt
                }
            },
            Action::Exit => return Action::Exit,
            Action::Continue => Mode::Prompt,
        },
        Mode::Pick => match app.picker.key(key) {
            Pick::Continue => Mode::Pick,
            Pick::Back => Mode::Prompt,
            Pick::Done if app.picker.needs_app() => Mode::Url(String::new()),
            Pick::Done => start_scan(app, None),
        },
        Mode::Url(mut url) => match edit(&mut url, key) {
            Some(KeyCode::Esc) => Mode::Pick,
            Some(KeyCode::Enter) if is_app_url(&url) => Mode::Start { url: url.trim().to_string(), command: String::new() },
            Some(KeyCode::Enter) => {
                app.notice = Some("The URL must start with http:// or https://".into());
                Mode::Url(url)
            }
            _ => Mode::Url(url),
        },
        Mode::Start { url, mut command } => match edit(&mut command, key) {
            Some(KeyCode::Esc) => Mode::Url(url),
            Some(KeyCode::Enter) => start_scan(app, Some(AppTarget { url, start: command.trim().to_string() })),
            _ => Mode::Start { url, command },
        },
        // A finished scan stays on screen until a key; then it becomes the reply under the prompt.
        Mode::Scan(run) if run.outcome.is_some() => {
            app.prompt.reply = run.lines(t);
            Mode::Prompt
        }
        scanning @ Mode::Scan(_) => scanning,
    };
    Action::Continue
}

/// Typing into a one-line answer; returns Enter or Esc for the caller to act on.
fn edit(text: &mut String, key: KeyEvent) -> Option<KeyCode> {
    match key.code {
        KeyCode::Char(c) => text.push(c),
        KeyCode::Backspace => {
            text.pop();
        }
        KeyCode::Enter | KeyCode::Esc => return Some(key.code),
        _ => {}
    }
    None
}

/// Same rule as isAppUrl in the GUI (src/lib/tools.ts).
fn is_app_url(url: &str) -> bool {
    let url = url.trim();
    (url.starts_with("http://") || url.starts_with("https://")) && url.len() > "https://".len() && !url.contains(char::is_whitespace)
}

/// What the pipeline scans and where the report goes: the project folder, or a jar and its folder.
fn target(project: &Project) -> Option<(PathBuf, PathBuf)> {
    match project {
        Project::Maven(root) => Some((root.clone(), root.join(run::REPORT_DIR))),
        Project::Jar(jar) => Some((jar.clone(), jar.parent()?.join(run::REPORT_DIR))),
        Project::NotFound(_) => None,
    }
}

fn start_scan(app: &App, target_app: Option<AppTarget>) -> Mode {
    match target(&app.project) {
        Some((input, out_dir)) => Mode::Scan(Run::start(input, out_dir, app.picker.chosen_ids(), target_app)),
        None => Mode::Prompt,
    }
}

fn draw(frame: &mut Frame, t: f32, app: &App) {
    let area = frame.area();
    let x = area.x + 2;

    // Header: ghost on the left, title and project level with the eyes.
    let ghost_area = Rect::new(x, area.y + 1, ghost::WIDTH, ghost::HEIGHT).intersection(area);
    frame.render_widget(ghost::Ghost { t }, ghost_area);
    let mut put = |line: Line, col: u16, row: u16| {
        frame.render_widget(line, Rect::new(col, area.y + row, area.right().saturating_sub(col), 1).intersection(area));
    };
    let text_x = x + ghost::WIDTH + 3;
    put(title(t), text_x, 4);
    put(project_line(&app.project), text_x, 5);

    // Input line, then what goes under it in each mode.
    let dim = Style::new().fg(Color::DarkGray);
    let caret = Span::styled("> ", Style::new().fg(ACCENT).add_modifier(Modifier::BOLD));
    let ask = |label: &str, hint: &str| {
        let mut lines = vec![Line::styled(label.to_string(), dim), Line::styled(hint.to_string(), dim)];
        if let Some(notice) = &app.notice {
            lines.push(Line::styled(notice.clone(), Style::new().fg(Color::LightRed)));
        }
        lines
    };
    let (typed, below): (Option<&str>, Vec<Line>) = match &app.mode {
        Mode::Prompt if app.prompt.reply.is_empty() => (Some(&app.prompt.input), vec![Line::styled("esc to clear · ctrl+c to exit", dim)]),
        Mode::Prompt => (Some(&app.prompt.input), app.prompt.reply.clone()),
        Mode::Pick => (None, app.picker.lines()),
        Mode::Url(url) => (Some(url), ask("App URL: where the dynamic tools find the running app, e.g. http://localhost:8080", "enter confirm · esc back")),
        Mode::Start { command, .. } => (Some(command), ask("Start command: starts the app; leave empty if it is already running", "enter start the scan · esc back")),
        Mode::Scan(run) => {
            let mut lines = run.lines(t);
            if run.outcome.is_some() {
                lines.push(Line::styled("press any key to continue", dim));
            }
            (None, lines)
        }
    };
    let input = match (&app.mode, typed) {
        (Mode::Prompt, Some("")) => Span::styled("Type /help for commands", dim),
        (_, Some(text)) => Span::raw(text.to_string()),
        (_, None) => Span::raw("/scan"),
    };
    put(Line::from(vec![caret, input]), x, INPUT_ROW);
    for (i, line) in below.into_iter().enumerate() {
        put(line, x + 2, INPUT_ROW + 1 + i as u16);
    }

    // The text cursor only while typing; ratatui hides it otherwise.
    if let Some(text) = typed {
        // shortcut: counts chars, so wide (CJK, emoji) input puts the cursor too far left; use unicode-width if it matters.
        let cursor_x = (x + 2 + text.chars().count() as u16).min(area.right().saturating_sub(1));
        frame.set_cursor_position((cursor_x, area.y + INPUT_ROW));
    }
}

/// Bold title, colored letter by letter along the shimmering gradient, then the version.
fn title(t: f32) -> Line<'static> {
    let n = (TITLE.len() - 1) as f32;
    let mut spans: Vec<Span> = TITLE
        .chars()
        .enumerate()
        .map(|(i, ch)| {
            let (r, g, b) = theme::shimmer(i as f32 / n, t);
            Span::styled(ch.to_string(), Style::new().fg(Color::Rgb(r, g, b)).add_modifier(Modifier::BOLD))
        })
        .collect();
    spans.push(Span::styled(concat!(" v", env!("CARGO_PKG_VERSION")), Style::new().fg(Color::DarkGray)));
    Line::from(spans)
}

fn project_line(project: &Project) -> Line<'static> {
    let dim = Style::new().fg(Color::DarkGray);
    match project {
        Project::Maven(root) => Line::styled(project::tilde(root), dim),
        Project::Jar(jar) => Line::styled(project::tilde(jar), dim),
        Project::NotFound(at) => Line::styled(format!("No pom.xml in {} or above", project::tilde(at)), Style::new().fg(Color::Yellow)),
    }
}
