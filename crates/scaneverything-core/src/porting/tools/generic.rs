use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::porting::finding::Finding;
use crate::porting::manifest::{OutputFormat, ToolKind, ToolManifest, expand, expand_all};
use crate::porting::parsers::jacoco::{FileCoverage, PackageCoverage, parse_jacoco_coverage, parse_jacoco_lines, parse_jacoco_packages};
use crate::porting::parsers::jazzer::parse_jazzer_findings;
use crate::porting::parsers::sarif::parse_sarif_to_finding;
use crate::porting::parsers::strix::parse_strix_findings;
use crate::porting::process::{StopSignal, ToolCheck, check_tool, last_lines, run_until_stopped};
use crate::porting::settings::{load_settings, settings_path};

/// {home}, and every variable saved in Settings as {env:NAME}.
pub fn base_vars() -> HashMap<String, String> {
    let home = std::env::var("HOME").unwrap_or_default();
    let mut vars = HashMap::from([("home".to_string(), home)]);
    for (name, value) in load_settings(&settings_path()).env {
        vars.insert(format!("env:{name}"), value);
    }
    vars
}

pub fn check(manifest: &ToolManifest, vars: &HashMap<String, String>) -> Vec<ToolCheck> {
    let id = manifest.id.as_str();
    let args: Vec<&str> = manifest.check.args.iter().map(String::as_str).collect();
    let mut checks = vec![check_tool(id, &manifest.name, &manifest.check.program, &args)];

    for name in &manifest.check.env {
        let saved = vars.contains_key(&format!("env:{name}"));
        let ok = saved || std::env::var(name).is_ok_and(|value| !value.trim().is_empty());
        let detail = match (saved, ok) {
            (true, _) => format!("{name} is set in Settings"),
            (false, true) => format!("{name} is set"),
            (false, false) => format!("{name} is not set: add it in Settings"),
        };
        checks.push(ToolCheck::new(id, name, ok, detail));
    }

    for template in &manifest.check.files {
        let label = template.rsplit('/').next().unwrap_or(template);
        checks.push(match expand(template, vars) {
            Ok(path) if Path::new(&path).is_file() => ToolCheck::new(id, label, true, path),
            Ok(path) => ToolCheck::new(id, label, false, format!("{path} not found")),
            Err(e) => ToolCheck::new(id, label, false, e),
        });
    }

    checks
}

/// What a tool gives back: findings, or a measure such as coverage.
#[derive(Debug, Default)]
pub struct Analysis {
    pub findings: Vec<Finding>,
    pub metric: Option<String>,
    /// JaCoCo only: coverage by package
    pub coverage: Vec<PackageCoverage>,
    /// Coverage by source line, from the tool's jacoco.xml
    pub lines: Vec<FileCoverage>,
    /// URLs the tool visited (ZAP)
    pub urls: Vec<String>,
}

pub fn analyze(
    manifest: &ToolManifest,
    vars: &HashMap<String, String>,
    out_dir: &Path,
    stop: &StopSignal,
) -> Result<Analysis, String> {
    std::fs::create_dir_all(out_dir)
        .map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let output = out_dir.join(&manifest.output.file);
    let extra = |file: &Option<String>| file.as_ref().map(|f| out_dir.join(f));
    let (coverage_file, urls_file) = (extra(&manifest.output.coverage), extra(&manifest.output.urls));
    // An old result must not pass for a new one
    for old in std::iter::once(&output).chain(coverage_file.iter()).chain(urls_file.iter()) {
        let _ = if old.is_dir() { std::fs::remove_dir_all(old) } else { std::fs::remove_file(old) };
    }

    let args = expand_all(&manifest.run.args, vars)?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // The tool gets only the saved variables it declares, an API key reaches no other tool
    let env: Vec<(String, String)> = manifest
        .check
        .env
        .iter()
        .filter_map(|name| vars.get(&format!("env:{name}")).map(|value| (name.clone(), value.clone())))
        .collect();
    let out = run_until_stopped(&manifest.run.program, &args, &env, out_dir, stop)?;

    let text = read_output(&output).map_err(|_| {
        format!(
            "{} did not write {} (exit code {:?}):\n{}",
            manifest.name,
            output.display(),
            out.code,
            last_lines(&format!("{}{}", out.stdout, out.stderr), 25)
        )
    })?;

    let mut analysis = match manifest.output.format {
        OutputFormat::Sarif => Analysis { findings: parse_sarif_to_finding(&text)?, ..Default::default() },
        OutputFormat::Strix => Analysis { findings: parse_strix_findings(&text)?, ..Default::default() },
        OutputFormat::JacocoXml => Analysis {
            findings: Vec::new(),
            metric: Some(parse_jacoco_coverage(&text)?),
            coverage: parse_jacoco_packages(&text)?,
            lines: parse_jacoco_lines(&text)?,
            ..Default::default()
        },
        OutputFormat::Jazzer => Analysis { findings: parse_jazzer_findings(&text)?, ..Default::default() },
    };
    // The extra outputs are optional: a run that did not write them still has its findings
    if let Some(text) = coverage_file.and_then(|f| std::fs::read_to_string(f).ok()) {
        analysis.coverage = parse_jacoco_packages(&text)?;
        analysis.lines = parse_jacoco_lines(&text)?;
    }
    if let Some(text) = urls_file.and_then(|f| std::fs::read_to_string(f).ok()) {
        analysis.urls = text.lines().map(str::trim).filter(|l| l.starts_with("http")).map(String::from).collect();
    }
    for finding in &mut analysis.findings {
        finding.kind = manifest.kind;
        // What a tool proves on the running app is a security problem, even when its SARIF has no SECURITY tag (ZAP)
        if manifest.kind != ToolKind::Static && manifest.output.format == OutputFormat::Sarif {
            finding.security = true;
        }
    }
    Ok(analysis)
}

/// The output file, or every .xml report in the output folder, one after the other.
fn read_output(path: &Path) -> std::io::Result<String> {
    if !path.is_dir() {
        return std::fs::read_to_string(path);
    }
    let mut reports: Vec<PathBuf> = std::fs::read_dir(path)?
        .filter_map(|entry| entry.ok().map(|e| e.path()))
        .filter(|report| report.extension().is_some_and(|e| e == "xml"))
        .collect();
    if reports.is_empty() {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    reports.sort();

    let mut text = String::new();
    for report in reports {
        text.push_str(&std::fs::read_to_string(report)?);
    }
    Ok(text)
}

/*
    Tests
*/

#[cfg(test)]
mod tests {
    use super::*;
    use crate::porting::manifest::parse_manifest;

    const COPY: &str = r#"
id = "copy"
name = "Copy"
kind = "static"

[check]
program = "cp"

[run]
program = "cp"
args = ["{fixture}", "{out}/result.sarif"]

[output]
file = "result.sarif"
format = "sarif"
"#;

    fn test_vars(out: &Path) -> HashMap<String, String> {
        let fixture = format!("{}/fixtures/spotbugs_vulnapp.sarif", env!("CARGO_MANIFEST_DIR"));
        HashMap::from([
            ("fixture".to_string(), fixture),
            ("out".to_string(), out.display().to_string()),
        ])
    }

    #[test]
    fn analizza_con_un_manifest() {
        let out = std::env::temp_dir().join("se-test-generic-ok");
        let manifest = parse_manifest(COPY).unwrap();
        let analysis = analyze(&manifest, &test_vars(&out), &out, &StopSignal::default()).unwrap();
        assert_eq!(analysis.findings.len(), 10);
        assert!(analysis.metric.is_none());
    }

    #[test]
    fn errore_se_manca_il_risultato() {
        let out = std::env::temp_dir().join("se-test-generic-missing");
        let text = COPY.replace("program = \"cp\"\nargs", "program = \"true\"\nargs");
        let manifest = parse_manifest(&text).unwrap();
        let err = analyze(&manifest, &test_vars(&out), &out, &StopSignal::default()).unwrap_err();
        assert!(err.contains("did not write"), "{err}");
    }

    const REPORTS: &str = r#"
id = "reports"
name = "Reports"
kind = "dynamic"

[check]
program = "sh"

[run]
program = "sh"
args = ["-c", "mkdir -p {out}/reports && cp {fixture} {out}/reports/TEST-new.xml"]

[output]
file = "reports"
format = "jazzer"
"#;

    #[test]
    fn legge_solo_i_report_nuovi_della_cartella() {
        let out = std::env::temp_dir().join("se-test-generic-folder");
        let fixture = format!("{}/fixtures/jazzer_vulnapp.xml", env!("CARGO_MANIFEST_DIR"));
        std::fs::create_dir_all(out.join("reports")).unwrap();
        std::fs::copy(&fixture, out.join("reports/TEST-old.xml")).unwrap();

        let mut vars = test_vars(&out);
        vars.insert("fixture".to_string(), fixture);
        let manifest = parse_manifest(REPORTS).unwrap();
        let analysis = analyze(&manifest, &vars, &out, &StopSignal::default()).unwrap();
        assert_eq!(analysis.findings.len(), 1);
        assert_eq!(analysis.findings[0].kind, ToolKind::Dynamic);
    }

    const FAKE: &str = r#"
id = "fake"
name = "Fake"
kind = "static"

[check]
program = "programma-che-non-esiste-123"
args = ["--version"]
env = ["SCAN_EVERYTHING_NON_ESISTE"]
files = ["{home}/non-esiste.jar"]

[run]
program = "fake"

[output]
file = "out.sarif"
format = "sarif"
"#;

    #[test]
    fn controlla_programma_variabili_e_file() {
        let manifest = parse_manifest(FAKE).unwrap();
        let checks = check(&manifest, &base_vars());

        let names: Vec<&str> = checks.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["Fake", "SCAN_EVERYTHING_NON_ESISTE", "non-esiste.jar"]);
        assert!(checks.iter().all(|c| !c.ok && c.tool == "fake"));
    }
}
