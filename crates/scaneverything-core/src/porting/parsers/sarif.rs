use crate::porting::finding::{Finding, FlowStep, Severity};
use crate::porting::manifest::ToolKind;
use serde::Deserialize;

/*
    Structur of SARIF file
*/

#[derive(Debug, Deserialize)]
struct SarifLog {
    runs: Vec<Run>,
}

#[derive(Debug, Deserialize)]
struct Run {
    tool: Tool,
    #[serde(default)]
    results: Vec<SarifResult>,
}

#[derive(Debug, Deserialize)]
struct Tool {
    driver: Driver,
    /// Query packs, e.g. CodeQL's codeql/java-queries: their rules live here, not in the driver
    #[serde(default)]
    extensions: Vec<Driver>,
}

#[derive(Debug, Deserialize)]
struct Driver {
    name: String,
    #[serde(default)]
    rules: Vec<Rule>,
}

#[derive(Debug, Deserialize)]
struct Rule {
    id: String,
    name: Option<String>,
    #[serde(rename = "shortDescription")]
    short_description: Option<Message>,
    properties: Option<serde_json::Value>,
    relationships: Option<Vec<Relationship>>,
}

#[derive(Debug, Deserialize)]
struct Relationship {
    target: RelationshipTarget,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")] // nel JSON: "toolComponent"
struct RelationshipTarget {
    id: String,
    tool_component: Option<ToolComponentRef>,
}

#[derive(Debug, Deserialize)]
struct ToolComponentRef {
    name: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")] // nel JSON: "ruleId", "ruleIndex"
struct SarifResult {
    rule_id: Option<String>,
    rule_index: Option<usize>,
    /// SARIF 2.1 reference to a rule in a tool extension (CodeQL)
    rule: Option<RuleRef>,
    level: Option<String>,
    message: Message,
    #[serde(default)]
    locations: Vec<Location>,
    #[serde(default)]
    code_flows: Vec<CodeFlow>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RuleRef {
    index: Option<usize>,
    tool_component: Option<ComponentIndex>,
}

#[derive(Debug, Deserialize)]
struct ComponentIndex {
    index: Option<usize>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct CodeFlow {
    #[serde(default)]
    thread_flows: Vec<ThreadFlow>,
}

#[derive(Debug, Deserialize)]
struct ThreadFlow {
    #[serde(default)]
    locations: Vec<ThreadFlowLocation>,
}

#[derive(Debug, Deserialize)]
struct ThreadFlowLocation {
    location: Option<FlowLocation>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FlowLocation {
    physical_location: Option<PhysicalLocation>,
    message: Option<Message>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    physical_location: Option<PhysicalLocation>,
    #[serde(default)]
    logical_locations: Vec<LogicalLocation>,
}

#[derive(Debug, Deserialize)]
struct Message {
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PhysicalLocation {
    artifact_location: Option<ArtifactLocation>,
    region: Option<Region>,
    /// Lines around the region; CodeQL puts its snippet here
    context_region: Option<Region>,
}

#[derive(Debug, Deserialize)]
struct ArtifactLocation {
    uri: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Region {
    start_line: Option<u32>,
    snippet: Option<Snippet>,
}

#[derive(Debug, Deserialize)]
struct Snippet {
    text: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct LogicalLocation {
    fully_qualified_name: Option<String>,
}


/*
    Convert SARIF to Finding
*/

pub fn parse_sarif_to_finding(text: &str) -> Result<Vec<Finding>, String> {
    let log: SarifLog = serde_json::from_str(text).map_err(|e| format!("SARIF non valido: {e}"))?;

    let mut findings: Vec<Finding> = Vec::new();

    for run in log.runs {
        let tool = run.tool.driver.name.to_lowercase();

        for result in &run.results {
            let rule = find_rule(&run, result);

            let rule_id = result
                .rule_id
                .clone()
                .or_else(|| rule.map(|r| r.id.clone()))
                .unwrap_or_else(|| "UNKNOWN".to_string());

            let place = result
                .locations
                .first()
                .and_then(|l| l.physical_location.as_ref());

            let file = place
                .and_then(|p| p.artifact_location.as_ref())
                .and_then(|a| a.uri.as_deref())
                .map(clean_uri);

            // In a URL (a web scanner such as ZAP) the line is in the HTTP response, not in the code
            let line = place
                .and_then(|p| p.region.as_ref())
                .and_then(|r| r.start_line)
                .filter(|_| !file.as_deref().is_some_and(is_web_address));

            let package = result
                .locations
                .first()
                .and_then(|l| l.logical_locations.first())
                .and_then(|l| l.fully_qualified_name.clone())
                .filter(|name| name.starts_with("pkg:"));

            let cve = rule_id.starts_with("CVE-").then(|| rule_id.clone());

            let message = result.message.text.clone().unwrap_or_else(|| rule_id.clone());
            let title = rule
                .and_then(rule_title)
                .unwrap_or_else(|| short_title(&message));
            let description = (message.trim() != title).then_some(message);

            findings.push(Finding {
                tool: tool.clone(),
                rule: rule_id.clone(),
                title,
                severity: match rule.and_then(security_score) {
                    Some(score) => severity_from_score(score),
                    None => severity_from_level(result.level.as_deref()),
                },
                security: rule.map(is_security).unwrap_or(false),
                cwe: rule.and_then(cwe_of),
                file,
                line,
                cve,
                package,
                description,
                kind: ToolKind::Static,
                flow: flow_of(result),
            });
        }
    }
    Ok(findings)
}

/// The first thread flow of the first code flow: source first, sink last.
fn flow_of(result: &SarifResult) -> Vec<FlowStep> {
    let Some(thread) = result.code_flows.first().and_then(|c| c.thread_flows.first()) else {
        return Vec::new();
    };
    thread
        .locations
        .iter()
        .filter_map(|l| l.location.as_ref())
        .map(|l| {
            let place = l.physical_location.as_ref();
            let region = place.and_then(|p| p.region.as_ref());
            FlowStep {
                file: place
                    .and_then(|p| p.artifact_location.as_ref())
                    .and_then(|a| a.uri.as_deref())
                    .map(clean_uri),
                line: region.and_then(|r| r.start_line),
                code: region
                    .and_then(|r| r.snippet.as_ref())
                    .and_then(|s| s.text.as_deref())
                    .map(|t| t.trim().to_string())
                    .or_else(|| context_line(place?))
                    .filter(|t| !t.is_empty()),
                message: l.message.as_ref().and_then(|m| m.text.clone()),
            }
        })
        .collect()
}

/// The flagged line, cut out of the context snippet that surrounds it.
fn context_line(place: &PhysicalLocation) -> Option<String> {
    let line = place.region.as_ref()?.start_line?;
    let context = place.context_region.as_ref()?;
    let text = context.snippet.as_ref()?.text.as_deref()?;
    let skip = line.checked_sub(context.start_line?)? as usize;
    text.lines().nth(skip).map(|l| l.trim().to_string())
}

/// The rule's name, or its short description when the name only repeats the id (CodeQL).
fn rule_title(rule: &Rule) -> Option<String> {
    let name = rule.name.clone()?;
    if name != rule.id {
        return Some(name);
    }
    rule.short_description.as_ref().and_then(|d| d.text.clone()).or(Some(name))
}

fn find_rule<'a>(run: &'a Run, result: &SarifResult) -> Option<&'a Rule> {
    let reference = result.rule.as_ref();
    if let (Some(component), Some(index)) = (reference.and_then(|r| r.tool_component.as_ref()).and_then(|c| c.index), reference.and_then(|r| r.index)) {
        return run.tool.extensions.get(component).and_then(|e| e.rules.get(index));
    }
    let rules = &run.tool.driver.rules;
    if let Some(rule) = result.rule_index.and_then(|i| rules.get(i)) {
        return Some(rule);
    }
    let id = result.rule_id.as_deref()?;
    rules
        .iter()
        .chain(run.tool.extensions.iter().flat_map(|e| &e.rules))
        .find(|r| r.id == id)
}

fn severity_from_score(score: f64) -> Severity {
    if score >= 9.0 {
        Severity::Critical
    } else if score >= 7.0 {
        Severity::High
    } else if score >= 4.0 {
        Severity::Medium
    } else {
        Severity::Low
    }
}

fn security_score(rule: &Rule) -> Option<f64> {
    match rule.properties.as_ref()?.get("security-severity")? {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn severity_from_level(level: Option<&str>) -> Severity {
    match level {
        Some("error") => Severity::High,
        None | Some("warning") => Severity::Medium,
        _ => Severity::Low,
    }
}

fn is_security(rule: &Rule) -> bool {
    let has_tag = rule
        .properties
        .as_ref()
        .and_then(|p| p.get("tags"))
        .and_then(|t| t.as_array())
        .is_some_and(|tags| tags.iter().any(|t| t.as_str() == Some("SECURITY")));

    has_tag || security_score(rule).is_some()
}

fn cwe_of(rule: &Rule) -> Option<String> {
    cwe_from_relationships(rule).or_else(|| cwe_from_tags(rule))
}

/// CodeQL tags: "external/cwe/cwe-089" -> "CWE-89"
fn cwe_from_tags(rule: &Rule) -> Option<String> {
    let tags = rule.properties.as_ref()?.get("tags")?.as_array()?;
    tags.iter().filter_map(|t| t.as_str()).find_map(|t| {
        let id = t.strip_prefix("external/cwe/cwe-")?.trim_start_matches('0');
        (!id.is_empty() && id.chars().all(|c| c.is_ascii_digit())).then(|| format!("CWE-{id}"))
    })
}

fn cwe_from_relationships(rule: &Rule) -> Option<String> {
    rule.relationships
        .as_ref()?
        .iter()
        .find(|r| {
            r.target
                .tool_component
                .as_ref()
                .map(|t| t.name == "CWE")
                .unwrap_or(false)
        })
        .map(|r| format!("CWE-{}", r.target.id))
}

fn short_title(message: &str) -> String {
    let first = message.lines().next().unwrap_or("").trim();
    if first.chars().count() <= 140 {
        first.to_string()
    } else {
        let cut: String = first.chars().take(139).collect();
        format!("{cut}…").to_string()
    }
}

fn is_web_address(uri: &str) -> bool {
    uri.starts_with("http://") || uri.starts_with("https://")
}

fn clean_uri(uri: &str) -> String {
    uri.strip_prefix("file://").unwrap_or(uri).to_string()
}
/*
    Tests
*/
#[cfg(test)]
mod tests {
    use super::*;

    const ZAP: &str = r#"{"runs":[{"tool":{"driver":{"name":"ZAP","rules":[
        {"id":"40018","name":"SQL Injection",
         "relationships":[{"target":{"id":"89","toolComponent":{"name":"CWE"}}}]}]}},
      "results":[{"ruleId":"40018","level":"error",
        "message":{"text":"The page results were successfully manipulated."},
        "locations":[{"physicalLocation":{"artifactLocation":{"uri":"http://localhost:8099/user?name=x"},
                                          "region":{"startLine":3}}}]}]}]}"#;

    #[test]
    fn titolo_dalla_regola_e_niente_riga_negli_url() {
        let f = &parse_sarif_to_finding(ZAP).unwrap()[0];
        assert_eq!(f.title, "SQL Injection");
        assert_eq!(f.description.as_deref(), Some("The page results were successfully manipulated."));
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert_eq!((f.file.as_deref(), f.line), (Some("http://localhost:8099/user?name=x"), None));
    }

    // Il file viene incluso nel programma di test al momento della compilazione.
    const VULNAPP: &str = include_str!("../../../fixtures/spotbugs_vulnapp.sarif");

    #[test]
    fn legge_tutti_i_risultati() {
        let findings = parse_sarif_to_finding(VULNAPP).unwrap();
        assert_eq!(findings.len(), 10);
        assert_eq!(findings.iter().filter(|f| f.security).count(), 5);
    }

    #[test]
    fn trova_la_sql_injection_con_cwe() {
        let findings = parse_sarif_to_finding(VULNAPP).unwrap();
        let sqli = findings
            .iter()
            .find(|f| f.rule == "SQL_INJECTION_JDBC")
            .expect("SQL injection non trovata");
        assert_eq!(sqli.tool, "spotbugs");
        assert_eq!(sqli.line, Some(23));
        assert_eq!(sqli.severity, Severity::Medium);
        assert!(sqli.security);
        assert_eq!(sqli.cwe.as_deref(), Some("CWE-89"));
    }

    #[test]
    fn legge_il_flusso_di_taint() {
        let text = r#"{"runs":[{"tool":{"driver":{"name":"Semgrep OSS","rules":[{"id":"sqli"}]}},
          "results":[{"ruleId":"sqli","message":{"text":"SQL injection"},
            "locations":[{"physicalLocation":{"artifactLocation":{"uri":"src/A.java"},"region":{"startLine":30}}}],
            "codeFlows":[{"threadFlows":[{"locations":[
              {"location":{"message":{"text":"Source: request.getParameter(\"id\")"},
                "physicalLocation":{"artifactLocation":{"uri":"src/A.java"},"region":{"startLine":12,"snippet":{"text":"  String id = request.getParameter(\"id\");"}}}}},
              {"location":{"physicalLocation":{"artifactLocation":{"uri":"src/A.java"},"region":{"startLine":20}}}},
              {"location":{"message":{"text":"Sink: stmt.executeQuery(q)"},
                "physicalLocation":{"artifactLocation":{"uri":"src/A.java"},"region":{"startLine":30}}}}
            ]}]}]}]}]}"#;
        let f = &parse_sarif_to_finding(text).unwrap()[0];
        assert_eq!(f.flow.len(), 3);
        assert_eq!(f.flow[0].line, Some(12));
        assert_eq!(f.flow[0].code.as_deref(), Some("String id = request.getParameter(\"id\");"));
        assert_eq!(f.flow[0].message.as_deref(), Some("Source: request.getParameter(\"id\")"));
        assert_eq!((f.flow[1].message.as_deref(), f.flow[1].code.as_deref()), (None, None));
        assert_eq!(f.flow[2].file.as_deref(), Some("src/A.java"));
        assert!(parse_sarif_to_finding(ZAP).unwrap()[0].flow.is_empty());
    }

    // Trimmed from a real CodeQL 2.27.7 run on onlinebookstore (java-security-extended)
    const CODEQL: &str = include_str!("../../../fixtures/codeql_onlinebookstore.sarif");

    #[test]
    fn codeql_percorso_cwe_e_snippet() {
        let findings = parse_sarif_to_finding(CODEQL).unwrap();
        assert_eq!(findings.len(), 2);
        let f = &findings[0];
        assert_eq!((f.tool.as_str(), f.rule.as_str()), ("codeql", "java/trust-boundary-violation"));
        assert_eq!(f.title, "Trust boundary violation");
        assert_eq!(f.cwe.as_deref(), Some("CWE-501"));
        assert!(f.security);
        assert_eq!(f.severity, Severity::High);
        assert_eq!(f.flow.len(), 14);
        let (source, sink) = (&f.flow[0], &f.flow[13]);
        assert_eq!((source.line, source.message.as_deref()), (Some(26), Some("getParameter(...) : String")));
        assert!(source.code.as_deref().unwrap().contains("req.getParameter(UsersDBConstants.COLUMN_USERNAME)"));
        assert_eq!(sink.line, f.line);
        assert!(findings[1].flow.is_empty());
    }

    #[test]
    fn regola_in_un_estensione() {
        let text = r#"{"runs":[{"tool":{"driver":{"name":"CodeQL","rules":[{"id":"other"}]},
            "extensions":[{"name":"codeql/java-queries","rules":[{"id":"java/sql-injection","name":"SQL query built from user-controlled sources",
              "properties":{"tags":["security","external/cwe/cwe-089"],"security-severity":"8.8"}}]}]},
          "results":[{"ruleId":"java/sql-injection","rule":{"id":"java/sql-injection","index":0,"toolComponent":{"index":0}},
            "message":{"text":"This query depends on a user-provided value."}}]}]}"#;
        let f = &parse_sarif_to_finding(text).unwrap()[0];
        assert_eq!(f.title, "SQL query built from user-controlled sources");
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert_eq!(f.severity, Severity::High);
    }

    #[test]
    fn rifiuta_un_file_non_sarif() {
        assert!(parse_sarif_to_finding("[1, 2, 3]").is_err());
    }

    const DEPCHECK: &str = include_str!("../../../fixtures/dependency_check_vulnapp.sarif");

    #[test]
    fn legge_dependency_check() {
        let findings = parse_sarif_to_finding(DEPCHECK).unwrap();
        assert_eq!(findings.len(), 14);
    }

    #[test]
    fn dependency_check_tutti_di_sicurezza() {
        let findings = parse_sarif_to_finding(DEPCHECK).unwrap();
        assert!(findings.iter().all(|f| f.security));
    }

    #[test]
    fn log4shell_critica() {
        let findings = parse_sarif_to_finding(DEPCHECK).unwrap();
        let log4shell = findings
            .iter()
            .find(|f| f.rule == "CVE-2021-44228")
            .expect("Log4Shell non trovata");
        assert_eq!(log4shell.severity, Severity::Critical);

        let critiche = findings
            .iter()
            .filter(|f| f.severity == Severity::Critical)
            .count();
        assert_eq!(critiche, 3);
    }

    #[test]
    fn log4shell_cve_e_libreria() {
        let findings = parse_sarif_to_finding(DEPCHECK).unwrap();
        let log4shell = findings
            .iter()
            .find(|f| f.cve.as_deref() == Some("CVE-2021-44228"))
            .expect("Log4Shell non trovata");
        assert_eq!(
            log4shell.package.as_deref(),
            Some("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
        );
        assert!(log4shell.line.is_none());
    }

     #[test]
    fn titoli_brevi() {
        let depcheck = parse_sarif_to_finding(DEPCHECK).unwrap();
        assert!(depcheck.iter().all(|f| f.title.chars().count() <= 140));
        assert!(depcheck.iter().all(|f| f.description.is_some()));

        let spotbugs = parse_sarif_to_finding(VULNAPP).unwrap();
        assert!(spotbugs.iter().all(|f| f.description.is_none()));
    }

    #[test]
    fn percorsi_senza_prefisso_file() {
        let findings = parse_sarif_to_finding(DEPCHECK).unwrap();
        assert!(findings
            .iter()
            .all(|f| f.file.as_deref().is_some_and(|p| p.starts_with('/'))));
    }

    #[test]
    fn regole_generiche_dello_standard() {
        let text = r#"{"runs": [{
            "tool": {"driver": {"name": "x", "rules": [{
                "id": "r1",
                "defaultConfiguration": {"level": "error"},
                "properties": {"tags": ["security", "CWE-89: SQL Injection"]}
            }]}},
            "results": [{"ruleId": "r1", "message": {"text": "Bad query. Use a prepared statement."}}]
        }]}"#;

        let f = &parse_sarif_to_finding(text).unwrap()[0];
        assert_eq!(f.severity, Severity::High);
        assert!(f.security);
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert_eq!(f.title, "Bad query");
    }

}
