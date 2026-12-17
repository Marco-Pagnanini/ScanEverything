//! `/scan`, step 1: pick the tools. Same rules as the GUI (src/lib/tools.ts):
//! tools that need the running app start off, and nothing runs while Maven
//! or a selected tool is not ready.

use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::thread;

use ratatui::{
    crossterm::event::{KeyCode, KeyEvent},
    style::{Color, Modifier, Style},
    text::{Line, Span},
};
use scaneverything_core::porting::{
    manifest::{Need, ToolKind},
    pipeline::{self, ToolInfo},
    process::ToolCheck,
};

use crate::theme::ACCENT;

const MAVEN: &str = "maven";

pub enum Pick {
    Continue,
    Back,
    Done,
}

enum Status {
    Checking,
    Ready,
    Blocked(String),
}

pub struct Picker {
    tools: Vec<ToolInfo>,
    /// Tool files in ~/.scaneverything/tools that could not be read.
    errors: Vec<String>,
    on: Vec<bool>,
    cursor: usize,
    checks: Option<Vec<ToolCheck>>,
    pending: Option<Receiver<Vec<ToolCheck>>>,
    /// Why Enter was refused.
    notice: Option<String>,
}

impl Picker {
    /// Lists the tools and starts checking them on a thread: the check runs each tool, which is slow.
    pub fn new() -> Self {
        let catalog = pipeline::list_tools();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let _ = tx.send(pipeline::check_tools());
        });
        let on = catalog.tools.iter().map(|t| !t.needs.contains(&Need::App)).collect();
        Picker { tools: catalog.tools, errors: catalog.errors, on, cursor: 0, checks: None, pending: Some(rx), notice: None }
    }

    /// Takes the check results once the thread is done.
    pub fn poll(&mut self) {
        let Some(rx) = &self.pending else { return };
        match rx.try_recv() {
            Ok(checks) => self.checks = Some(checks),
            // The thread panicked: same as a check that did not finish.
            Err(TryRecvError::Disconnected) => self.checks = Some(Vec::new()),
            Err(TryRecvError::Empty) => return,
        }
        self.pending = None;
    }

    pub fn key(&mut self, key: KeyEvent) -> Pick {
        self.notice = None;
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.cursor = (self.cursor + 1).min(self.tools.len().saturating_sub(1)),
            KeyCode::Char(' ') => {
                if let Some(on) = self.on.get_mut(self.cursor) {
                    *on = !*on;
                }
            }
            KeyCode::Esc => return Pick::Back,
            KeyCode::Enter => match self.blocker() {
                Some(why) => self.notice = Some(why),
                None => return Pick::Done,
            },
            _ => {}
        }
        Pick::Continue
    }

    fn chosen(&self) -> impl Iterator<Item = &ToolInfo> {
        self.tools.iter().zip(&self.on).filter(|(_, on)| **on).map(|(tool, _)| tool)
    }

    pub fn chosen_ids(&self) -> Vec<String> {
        self.chosen().map(|tool| tool.id.clone()).collect()
    }

    /// A chosen tool attacks the running app, so the scan needs its URL.
    pub fn needs_app(&self) -> bool {
        self.chosen().any(|tool| tool.needs.contains(&Need::App))
    }

    /// Steps the scan can show: Build, Copy dependencies, Start app, then one per tool.
    pub fn max_steps(&self) -> usize {
        self.tools.len() + 3
    }

    fn status(&self, id: &str) -> Status {
        match &self.checks {
            None => Status::Checking,
            Some(checks) if checks.is_empty() => Status::Blocked("the tool check did not finish".into()),
            Some(checks) => match checks.iter().find(|c| c.tool == id && !c.ok) {
                Some(failed) => Status::Blocked(format!("{}: {}", failed.name, failed.detail)),
                None => Status::Ready,
            },
        }
    }

    /// Why the scan cannot start, like runBlocker in the GUI.
    fn blocker(&self) -> Option<String> {
        if self.chosen().next().is_none() {
            return Some("Select at least one tool".into());
        }
        if self.checks.is_none() {
            return Some("Still checking the tools…".into());
        }
        if let Status::Blocked(why) = self.status(MAVEN) {
            return Some(format!("Maven is not ready ({why})"));
        }
        self.chosen()
            .find(|tool| matches!(self.status(&tool.id), Status::Blocked(_)))
            .map(|tool| format!("{} is not ready", tool.name))
    }

    /// Screen lines: hint, one row per tool, Maven or notice, manifest errors.
    pub fn height(&self) -> u16 {
        (self.tools.len() + 2 + usize::from(!self.errors.is_empty())) as u16
    }

    pub fn lines(&self) -> Vec<Line<'static>> {
        let dim = Style::new().fg(Color::DarkGray);
        let warn = Style::new().fg(Color::Yellow);
        let accent = Style::new().fg(ACCENT);
        let width = self.tools.iter().map(|t| t.name.chars().count()).max().unwrap_or(0);

        let mut lines = vec![Line::styled("↑↓ move · space select · enter confirm · esc back", dim)];
        for (i, (tool, on)) in self.tools.iter().zip(&self.on).enumerate() {
            let here = i == self.cursor;
            let (status, style) = match self.status(&tool.id) {
                Status::Checking => ("checking…".to_string(), dim),
                Status::Ready => ("ready".to_string(), Style::new().fg(Color::Green)),
                Status::Blocked(why) => (why, warn),
            };
            lines.push(Line::from(vec![
                Span::styled(if here { "❯ " } else { "  " }, accent),
                Span::styled(if *on { "◉ " } else { "◯ " }, if *on { accent } else { dim }),
                Span::styled(format!("{:<width$}  ", tool.name), if here { Style::new().add_modifier(Modifier::BOLD) } else { Style::new() }),
                Span::styled(format!("{:<9}", kind(tool.kind)), dim),
                Span::styled(status, style),
            ]));
        }
        lines.push(match (&self.notice, self.status(MAVEN)) {
            (Some(notice), _) => Line::styled(notice.clone(), Style::new().fg(Color::LightRed)),
            (None, Status::Checking) => Line::styled("Checking Maven and the tools…", dim),
            (None, Status::Ready) => Line::styled("Maven ready", dim),
            (None, Status::Blocked(why)) => Line::styled(format!("Maven is not ready: {why}"), warn),
        });
        if let Some(first) = self.errors.first() {
            lines.push(Line::styled(format!("{} tool file(s) with errors: {first}", self.errors.len()), warn));
        }
        lines
    }
}

fn kind(kind: ToolKind) -> &'static str {
    match kind {
        ToolKind::Static => "static",
        ToolKind::Dynamic => "dynamic",
        ToolKind::Agent => "AI agent",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn picker(checks: Option<Vec<ToolCheck>>) -> Picker {
        let tools = pipeline::list_tools().tools;
        let on = tools.iter().map(|t| !t.needs.contains(&Need::App)).collect();
        Picker { tools, errors: Vec::new(), on, cursor: 0, checks, pending: None, notice: None }
    }

    #[test]
    fn tools_that_need_the_app_start_off() {
        let p = picker(None);
        for (tool, on) in p.tools.iter().zip(&p.on) {
            assert_eq!(*on, !tool.needs.contains(&Need::App), "{}", tool.id);
        }
    }

    #[test]
    fn enter_is_refused_while_a_selected_tool_is_blocked() {
        let mut p = picker(None);
        let first = p.chosen().next().unwrap().id.clone();
        p.checks = Some(vec![ToolCheck::new(MAVEN, "Maven", true, "ok"), ToolCheck::new(&first, "x", false, "missing")]);
        assert!(matches!(p.key(KeyEvent::from(KeyCode::Enter)), Pick::Continue));
        assert!(p.notice.is_some());

        p.checks = Some(vec![ToolCheck::new(MAVEN, "Maven", true, "ok")]);
        assert!(matches!(p.key(KeyEvent::from(KeyCode::Enter)), Pick::Done));
    }
}
