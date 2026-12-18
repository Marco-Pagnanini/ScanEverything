//! The course report outside the app: the same builder as the GUI (src/lib/report.ts), bundled by
//! `npm run build:report` into assets/report.js and run by the browser that opens the page
//! (headless Chromium in pdf::export_pdf). See docs/adr/0001-terminal-mode-core-split.md.

use std::path::Path;

use serde::Serialize;

use super::parsers::pit::MutationReport;
use super::pipeline::{ScanReport, ToolInfo};
use super::source::{read_lines, SourceLines};

const REPORT_JS: &str = include_str!("../../assets/report.js");

/// The JSON form of ReportInput that src/report-entry.ts reads back.
#[derive(Serialize)]
pub struct ReportData<'a> {
    pub project: String,
    pub report: &'a ScanReport,
    pub tools: Vec<ToolInfo>,
    pub student: String,
    /// Source around a finding's line, by index in report.findings
    pub sources: Vec<(usize, SourceLines)>,
    /// PIT results, when mutation testing ran
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mutation: Option<&'a MutationReport>,
}

/// Nine lines around each finding's line, like readSources in ReportPage.tsx; unreadable files get none.
pub fn sources(root: &Path, report: &ScanReport) -> Vec<(usize, SourceLines)> {
    report
        .findings
        .iter()
        .enumerate()
        .filter(|(_, f)| f.package.is_none())
        .filter_map(|(i, f)| {
            let line = f.line?;
            let lines = read_lines(root, f.file.as_deref()?, line.saturating_sub(4), line + 4).ok()?;
            Some((i, lines))
        })
        .collect()
}

/// A self-contained page that builds the report when a browser opens it.
pub fn render_html(data: &ReportData) -> Result<String, String> {
    let json = serde_json::to_string(data).map_err(|e| format!("Cannot write the report data: {e}"))?;
    // "</script" closes the tag early and "<!--" then "<script" (a JSP page's source) keeps it open:
    // "<" only occurs inside JSON strings, where \u003c means the same.
    let json = json.replace('<', "\\u003c");
    let js = REPORT_JS.replace("</script", "<\\/script");
    Ok(format!(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\"><title>Security testing report</title></head><body>\n\
         <script>window.__SE_DATA__ = {json};</script>\n<script>{js}</script>\n</body></html>\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_cannot_close_the_script_tag() {
        let report = ScanReport { steps: Vec::new(), findings: Vec::new(), endpoints: Vec::new(), methods: Vec::new() };
        let data = ReportData { project: "</script><b>x".into(), report: &report, tools: Vec::new(), student: String::new(), sources: Vec::new(), mutation: None };
        let html = render_html(&data).unwrap();
        assert_eq!(html.matches("</script>").count(), 2, "only the two tags we open");
        let data = ReportData { project: "<!-- <script>".into(), report: &report, tools: Vec::new(), student: String::new(), sources: Vec::new(), mutation: None };
        let html = render_html(&data).unwrap();
        assert!(!html.contains("<!--") && html.contains("\\u003c!-- \\u003cscript>"), "a comment opener in the data cannot swallow the closing tag");
        assert!(html.contains("__SE_DATA__;") || html.contains(".__SE_DATA__"), "the bundle that reads the data is embedded");
    }
}
