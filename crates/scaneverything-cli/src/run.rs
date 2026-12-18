//! `/scan`, last step: runs pipeline::scan on a thread and shows each step live.
//! Ctrl-C asks the pipeline to stop (StopSignal), like Stop in the GUI.

use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver};
use std::thread;

use ratatui::{
    style::{Color, Style},
    text::{Line, Span},
};
use scaneverything_core::porting::{
    pdf,
    pipeline::{self, ScanEvent, ScanReport, StepResult, StepStatus},
    process::StopSignal,
    report::{self, ReportData},
    tools::app::AppTarget,
};

use crate::theme::ACCENT;

/// Next to the project, like the ADR's ./scaneverything-report/.
pub const REPORT_DIR: &str = "scaneverything-report";
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

enum Msg {
    Event(ScanEvent),
    Saving,
    Done(usize, Result<String, String>),
}

pub struct Run {
    /// Steps in order; None while the step is running.
    steps: Vec<(String, Option<StepResult>)>,
    rx: Receiver<Msg>,
    stop: StopSignal,
    saving: bool,
    /// Set when the scan is over: total findings and what was saved (or why it was not).
    pub outcome: Option<(usize, Result<String, String>)>,
}

impl Run {
    /// `input` is the project folder or a jar; the report goes in `out_dir`.
    pub fn start(input: PathBuf, out_dir: PathBuf, tools: Vec<String>, app: Option<AppTarget>) -> Self {
        let (tx, rx) = mpsc::channel();
        let stop = StopSignal::default();
        let signal = stop.clone();
        thread::spawn(move || {
            let events = tx.clone();
            let report = pipeline::scan(&input, &tools, app.as_ref(), &signal, &move |event| {
                let _ = events.send(Msg::Event(event));
            });
            // Saved here, not in poll: printing the PDF takes seconds and would freeze the screen.
            let _ = tx.send(Msg::Saving);
            let _ = tx.send(Msg::Done(report.findings.len(), save(&input, &out_dir, &report)));
        });
        Run { steps: Vec::new(), rx, stop, saving: false, outcome: None }
    }

    pub fn stop(&self) {
        self.stop.stop();
    }

    pub fn stopping(&self) -> bool {
        self.stop.is_stopped()
    }

    pub fn poll(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Msg::Event(ScanEvent::Started { name }) => self.steps.push((name, None)),
                Msg::Event(ScanEvent::Finished { step }) => {
                    match self.steps.iter_mut().find(|(name, done)| *name == step.name && done.is_none()) {
                        Some(row) => row.1 = Some(step),
                        None => self.steps.push((step.name.clone(), Some(step))), // skipped steps never start
                    }
                }
                Msg::Saving => self.saving = true,
                Msg::Done(findings, saved) => self.outcome = Some((findings, saved)),
            }
        }
    }

    pub fn lines(&self, t: f32) -> Vec<Line<'static>> {
        let dim = Style::new().fg(Color::DarkGray);
        let width = self.steps.iter().map(|(name, _)| name.chars().count()).max().unwrap_or(0);
        let mut lines: Vec<Line> = self
            .steps
            .iter()
            .map(|(name, done)| {
                let (mark, style, note) = match done {
                    None => (SPINNER[(t * 12.0) as usize % SPINNER.len()], Style::new().fg(ACCENT), String::new()),
                    Some(step) => match step.status {
                        StepStatus::Ok => ("✓", Style::new().fg(Color::Green), ok_note(step)),
                        StepStatus::Failed => ("✗", Style::new().fg(Color::LightRed), first_line(&step.detail)),
                        StepStatus::Skipped => ("–", dim, first_line(&step.detail)),
                    },
                };
                Line::from(vec![Span::styled(format!("{mark} "), style), Span::raw(format!("{name:<width$}  ")), Span::styled(note, dim)])
            })
            .collect();
        lines.push(match &self.outcome {
            None if self.saving => Line::styled("Writing the report…", dim),
            None if self.stopping() => Line::styled("Stopping…", Style::new().fg(Color::Yellow)),
            None => Line::styled("ctrl+c to stop the scan", dim),
            Some((findings, Ok(saved))) => Line::from(format!("{findings} findings · {saved}")),
            Some((_, Err(e))) => Line::styled(e.clone(), Style::new().fg(Color::LightRed)),
        });
        lines
    }
}

fn ok_note(step: &StepResult) -> String {
    match &step.metric {
        Some(metric) => format!("{} findings · {metric}", step.findings),
        None => format!("{} findings", step.findings),
    }
}

fn first_line(text: &Option<String>) -> String {
    text.as_deref().and_then(|t| t.lines().next()).unwrap_or_default().to_string()
}

/// report.json, then the course report: report.html, and report.pdf when a Chromium browser is installed.
fn save(input: &Path, dir: &Path, scan: &ScanReport) -> Result<String, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    let write = |name: &str, text: &str| {
        let path = dir.join(name);
        std::fs::write(&path, text).map_err(|e| format!("Cannot write {}: {e}", path.display()))
    };
    write("report.json", &serde_json::to_string_pretty(scan).map_err(|e| format!("Cannot write the report: {e}"))?)?;
    let root = if input.is_file() { input.parent().unwrap_or(input) } else { input };
    let data = ReportData {
        project: root.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
        report: scan,
        tools: pipeline::list_tools().tools,
        student: String::new(),
        sources: report::sources(root, scan),
        mutation: None,
    };
    let html = report::render_html(&data)?;
    write("report.html", &html)?;
    let where_ = crate::project::tilde(dir);
    match pdf::export_pdf(&html, &dir.join("report.pdf"))? {
        pdf::PdfExport { browser: Some(_), .. } => Ok(format!("report.pdf, report.html and report.json in {where_}")),
        pdf::PdfExport { reason, .. } => Ok(format!("report.html and report.json in {where_} (no PDF: {})", reason.unwrap_or_default())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skipped_step_without_start_is_listed() {
        let (tx, rx) = mpsc::channel();
        let mut run = Run { steps: Vec::new(), rx, stop: StopSignal::default(), saving: false, outcome: None };
        let step = StepResult { name: "ZAP".into(), status: StepStatus::Skipped, findings: 0, metric: None, detail: Some("Stopped".into()), coverage: Vec::new(), lines: Vec::new(), urls: Vec::new() };
        tx.send(Msg::Event(ScanEvent::Started { name: "Build".into() })).unwrap();
        tx.send(Msg::Event(ScanEvent::Finished { step: step.clone() })).unwrap();
        tx.send(Msg::Done(0, Ok("saved".into()))).unwrap();
        run.poll();
        assert_eq!(run.steps.len(), 2);
        assert!(run.steps[0].1.is_none(), "Build is still running");
        assert_eq!(run.outcome, Some((0, Ok("saved".into()))));
    }

    #[test]
    fn save_writes_json_and_html_next_to_the_project() {
        let out_dir = std::env::temp_dir().join(format!("se-run-test-{}", std::process::id()));
        let scan = ScanReport { steps: Vec::new(), findings: Vec::new(), endpoints: Vec::new(), methods: Vec::new() };
        let saved = save(Path::new(env!("CARGO_MANIFEST_DIR")), &out_dir, &scan);
        assert!(saved.is_ok(), "{saved:?}");
        assert!(out_dir.join("report.json").is_file() && out_dir.join("report.html").is_file());
        let _ = std::fs::remove_dir_all(out_dir);
    }
}
