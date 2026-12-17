//! The input line under the ghost: what the user types and the reply to the last command.

use ratatui::{
    crossterm::event::{KeyCode, KeyEvent, KeyModifiers},
    style::{Color, Style},
    text::Line,
};

pub enum Action {
    Continue,
    Exit,
    /// `/scan`: open the tool picker.
    Scan,
}

#[derive(Default)]
pub struct Prompt {
    pub input: String,
    /// Lines shown under the input after Enter.
    pub reply: Vec<Line<'static>>,
}

impl Prompt {
    pub fn key(&mut self, key: KeyEvent) -> Action {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char(c) if !ctrl => self.input.push(c),
            KeyCode::Backspace => {
                self.input.pop();
            }
            KeyCode::Esc => self.input.clear(),
            KeyCode::Enter => return self.submit(),
            _ => {}
        }
        Action::Continue
    }

    fn submit(&mut self) -> Action {
        let command = std::mem::take(&mut self.input);
        let dim = Style::new().fg(Color::DarkGray);
        self.reply = match command.trim() {
            "" => return Action::Continue,
            "/exit" | "/quit" => return Action::Exit,
            "/scan" => {
                self.reply.clear();
                return Action::Scan;
            }
            "/help" => vec![
                Line::styled("/scan   pick the tools and scan", dim),
                Line::styled("/help   show this list", dim),
                Line::styled("/exit   quit (or ctrl+c)", dim),
                Line::styled("esc     clear the input", dim),
            ],
            other => vec![Line::styled(format!("Unknown command \"{other}\". Type /help."), Style::new().fg(Color::LightRed))],
        };
        Action::Continue
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(prompt: &mut Prompt, text: &str) -> Action {
        for c in text.chars() {
            prompt.key(KeyEvent::from(KeyCode::Char(c)));
        }
        prompt.key(KeyEvent::from(KeyCode::Enter))
    }

    #[test]
    fn scan_command_opens_the_picker() {
        assert!(matches!(typed(&mut Prompt::default(), "/scan"), Action::Scan));
    }

    #[test]
    fn exit_command_quits() {
        assert!(matches!(typed(&mut Prompt::default(), "/exit"), Action::Exit));
    }

    #[test]
    fn unknown_command_replies_and_clears_input() {
        let mut prompt = Prompt::default();
        assert!(matches!(typed(&mut prompt, "scan"), Action::Continue));
        assert!(prompt.input.is_empty());
        assert_eq!(prompt.reply.len(), 1);
    }
}
