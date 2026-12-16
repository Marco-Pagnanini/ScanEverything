use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::porting::manifest::ToolKind;

// Deserialize -> take JSON
// Serialize -> create JSON for React app

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, TS)]
#[ts(export)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

/// One step of a taint flow: where tainted data goes, from the source to the sink.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, TS)]
#[ts(export)]
pub struct FlowStep {
    pub file: Option<String>,
    pub line: Option<u32>,
    /// The code at that line, when the tool reports it
    pub code: Option<String>,
    /// What happens there, e.g. "Source: request.getParameter(...)"
    pub message: Option<String>,
}

#[derive(Debug, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Finding {
    pub tool: String,
    #[serde(default)] // se manca nel JSON: stringa vuota
    pub rule: String,
    pub title: String,
    pub severity: Severity,
    #[serde(default)] // se manca nel JSON: false
    pub security: bool,
    pub cwe: Option<String>,
    pub file: Option<String>,
    pub line: Option<u32>,
    pub cve: Option<String>,
    pub package: Option<String>,
    pub description: Option<String>,
    /// The kind of tool that found it: static reads the code, dynamic and agent run it
    #[serde(default)]
    pub kind: ToolKind,
    /// Taint flow from source to sink (SARIF codeFlows); empty when the tool gives none
    #[serde(default)]
    pub flow: Vec<FlowStep>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_json() {
        let json =
            r#"{ "tool": "dependency-check", "title": "Log4Shell", "severity": "critical" }"#;
        let finding: Finding = serde_json::from_str(json).unwrap();
        assert_eq!(finding.severity, Severity::Critical);
        assert!(!finding.security);
    }
}
