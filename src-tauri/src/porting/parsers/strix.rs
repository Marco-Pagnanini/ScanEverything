use serde::Deserialize;

use crate::porting::finding::{Finding, Severity};
use crate::porting::manifest::ToolKind;

/*
    vulnerabilities.json of a Strix run: one entry per vulnerability the agent proved
*/

#[derive(Debug, Deserialize)]
struct Vulnerability {
    #[serde(default)]
    id: String,
    title: String,
    severity: String,
    cwe: Option<String>,
    cve: Option<String>,
    target: Option<String>,
    endpoint: Option<String>,
    method: Option<String>,
    description: Option<String>,
    impact: Option<String>,
    poc_description: Option<String>,
    remediation_steps: Option<String>,
    #[serde(default)]
    code_locations: Vec<CodeLocation>,
}

#[derive(Debug, Deserialize)]
struct CodeLocation {
    file: String,
    start_line: Option<u32>,
}

pub fn parse_strix_findings(text: &str) -> Result<Vec<Finding>, String> {
    let vulnerabilities: Vec<Vulnerability> =
        serde_json::from_str(text).map_err(|e| format!("Invalid Strix results: {e}"))?;
    Ok(vulnerabilities.into_iter().map(finding_of).collect())
}

fn finding_of(v: Vulnerability) -> Finding {
    // The code the agent pointed at, otherwise the page it attacked
    let code = v.code_locations.first();
    let url = v.endpoint.as_ref().map(|endpoint| match &v.target {
        Some(target) if !endpoint.starts_with("http") => format!("{}{endpoint}", target.trim_end_matches('/')),
        _ => endpoint.clone(),
    });

    let sections = [
        (None, v.description),
        (Some("Request"), v.method.zip(url.clone()).map(|(m, u)| format!("{m} {u}"))),
        (Some("Impact"), v.impact),
        (Some("Proof"), v.poc_description),
        (Some("Fix"), v.remediation_steps),
    ];
    let description: Vec<String> = sections
        .into_iter()
        .filter_map(|(label, text)| {
            let text = text?;
            Some(match label {
                Some(label) => format!("{label}: {text}"),
                None => text,
            })
        })
        .collect();

    Finding {
        tool: "Strix".to_string(),
        rule: v.cwe.clone().unwrap_or(v.id),
        title: v.title,
        severity: match v.severity.as_str() {
            "critical" => Severity::Critical,
            "high" => Severity::High,
            "medium" => Severity::Medium,
            _ => Severity::Low,
        },
        security: true,
        cwe: v.cwe,
        file: code.map(|c| c.file.clone()).or(url),
        line: code.and_then(|c| c.start_line),
        cve: v.cve,
        package: None,
        description: (!description.is_empty()).then(|| description.join("\n\n")),
        kind: ToolKind::Agent,
        flow: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUN: &str = include_str!("../../../fixtures/strix_vulnerabilities.json");

    #[test]
    fn vulnerabilita_di_strix() {
        let findings = parse_strix_findings(RUN).unwrap();
        assert_eq!(findings.len(), 2);

        let sql = &findings[0];
        assert_eq!(sql.title, "SQL injection in the user lookup");
        assert_eq!((sql.severity, sql.cwe.as_deref()), (Severity::High, Some("CWE-89")));
        assert_eq!(
            (sql.file.as_deref(), sql.line),
            (Some("src/main/java/com/example/vulnapp/VulnerableService.java"), Some(23))
        );
        assert!(sql.description.as_deref().unwrap().contains("Request: GET http://localhost:8099/user"));
        assert_eq!(sql.kind, ToolKind::Agent);

        let headers = &findings[1];
        assert_eq!(headers.severity, Severity::Low);
        assert_eq!((headers.file.as_deref(), headers.line), (Some("http://localhost:8099/"), None));
        assert_eq!(headers.rule, "vuln-0002");
    }

    #[test]
    fn nessuna_vulnerabilita() {
        assert!(parse_strix_findings("[]").unwrap().is_empty());
        assert!(parse_strix_findings("{").is_err());
    }
}
