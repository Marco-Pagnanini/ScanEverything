use std::path::Path;

use serde::Serialize;
use ts_rs::TS;

use crate::porting::cfg::{self, MethodCfg};
use crate::porting::finding::Finding;
use crate::porting::routes::{self, Endpoint};
use crate::porting::manifest::{
    Need, OutputFormat, ToolKind, ToolManifest, load_user_manifests, save_manifest, user_tools_dir, validate_manifest,
};
use crate::porting::process::{StopSignal, ToolCheck};
use crate::porting::tools::app::{self, AppTarget};
use crate::porting::tools::generic::Analysis;
use crate::porting::parsers::jacoco::{FileCoverage, PackageCoverage};
use crate::porting::tools::{generic, maven};

/*
    Report of a scan
*/

#[derive(Debug, Clone, Serialize, PartialEq, TS)]
#[ts(export)]
#[serde(rename_all = "lowercase")]
pub enum StepStatus {
    Ok,
    Failed,
    Skipped,
}

#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
pub struct StepResult {
    pub name: String,
    pub status: StepStatus,
    pub findings: usize,
    pub metric: Option<String>,
    pub detail: Option<String>,
    /// Line and branch coverage by package, from JaCoCo; empty for other steps
    pub coverage: Vec<PackageCoverage>,
    /// Coverage by source line, from JaCoCo or from the coverage of the Jazzer run; empty for other steps
    pub lines: Vec<FileCoverage>,
    /// URLs the tool visited (ZAP); empty for other steps
    pub urls: Vec<String>,
}

#[derive(Debug, Serialize, TS)]
#[ts(export)]
pub struct ScanReport {
    pub steps: Vec<StepResult>,
    pub findings: Vec<Finding>,
    /// Routes the app answers, read from the source; empty for a jar
    pub endpoints: Vec<Endpoint>,
    /// Control flow graph and calls of every method, from the compiled classes
    pub methods: Vec<MethodCfg>,
}

impl ScanReport {
    fn new() -> Self {
        ScanReport {
            steps: Vec::new(),
            findings: Vec::new(),
            endpoints: Vec::new(),
            methods: Vec::new(),
        }
    }

    fn ok(&mut self, name: &str, analysis: Analysis) {
        self.steps.push(StepResult {
            name: name.to_string(),
            status: StepStatus::Ok,
            findings: analysis.findings.len(),
            metric: analysis.metric,
            detail: None,
            coverage: analysis.coverage,
            lines: analysis.lines,
            urls: analysis.urls,
        });
        self.findings.extend(analysis.findings);
    }

    fn failed(&mut self, name: &str, error: String) {
        self.steps.push(StepResult {
            name: name.to_string(),
            status: StepStatus::Failed,
            findings: 0,
            metric: None,
            detail: Some(error),
            coverage: Vec::new(),
            lines: Vec::new(),
            urls: Vec::new(),
        });
    }

    fn skipped(&mut self, name: &str, reason: &str) {
        self.steps.push(StepResult {
            name: name.to_string(),
            status: StepStatus::Skipped,
            findings: 0,
            metric: None,
            detail: Some(reason.to_string()),
            coverage: Vec::new(),
            lines: Vec::new(),
            urls: Vec::new(),
        });
    }
}

/*
    Steps: each one is announced while the scan runs and recorded in the report
*/

const STOPPED: &str = "Stopped by the user";

#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ScanEvent {
    Started { name: String },
    Finished { step: StepResult },
}

struct Steps<'a> {
    report: ScanReport,
    stop: &'a StopSignal,
    on_event: &'a dyn Fn(ScanEvent),
}

impl Steps<'_> {
    fn run<T>(&mut self, name: &str, work: impl FnOnce() -> Result<(T, Analysis), String>) -> Option<T> {
        if self.stop.is_stopped() {
            self.skip(name, STOPPED);
            return None;
        }
        (self.on_event)(ScanEvent::Started { name: name.to_string() });
        let value = match work() {
            Ok((value, analysis)) => {
                self.report.ok(name, analysis);
                Some(value)
            }
            Err(_) if self.stop.is_stopped() => {
                self.report.skipped(name, STOPPED);
                None
            }
            Err(e) => {
                self.report.failed(name, e);
                None
            }
        };
        self.finished();
        value
    }

    fn skip(&mut self, name: &str, reason: &str) {
        self.report.skipped(name, reason);
        self.finished();
    }

    fn finished(&self) {
        if let Some(step) = self.report.steps.last() {
            (self.on_event)(ScanEvent::Finished { step: step.clone() });
        }
    }
}

/*
    Tools
*/

#[derive(Debug, Serialize, TS)]
#[ts(export)]
pub struct ToolInfo {
    pub id: String,
    pub name: String,
    pub kind: ToolKind,
    pub description: String,
    pub needs: Vec<Need>,
    pub output: OutputFormat,
    /// Variables the tool needs, such as an API key, that Settings can hold
    pub env: Vec<String>,
    pub source: Option<String>,
    /// The command the manifest runs, placeholders such as {out} left as written
    pub command: String,
}
#[derive(Debug, Serialize, TS)]
#[ts(export)]
pub struct ToolCatalog {
    pub folder: String,
    pub tools: Vec<ToolInfo>,
    pub errors: Vec<String>,
}

fn manifests() -> Vec<ToolManifest> {
    load_user_manifests(&user_tools_dir()).manifests
}

pub fn list_tools() -> ToolCatalog {
    let folder = user_tools_dir();
    let loaded = load_user_manifests(&folder);

    let tools = loaded
        .manifests
        .into_iter()
        .map(|m| ToolInfo {
            id: m.id,
            name: m.name,
            kind: m.kind,
            description: m.description,
            needs: m.run.needs,
            output: m.output.format,
            env: m.check.env,
            source: m.source.map(|path| path.display().to_string()),
            command: command_line(&m.run.program, &m.run.args),
        })
        .collect();

         ToolCatalog {
        folder: folder.display().to_string(),
        tools,
        errors: loaded.errors,

    }
}

/// "semgrep scan --config p/java ...": arguments with spaces in quotes.
fn command_line(program: &str, args: &[String]) -> String {
    std::iter::once(program)
        .chain(args.iter().map(String::as_str))
        .map(|a| if a.contains(' ') { format!("\"{a}\"") } else { a.to_string() })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn validate_tool(text: &str) -> Result<Vec<String>, String> {
    let (_, warnings) = validate_manifest(text, &manifests())?;
    Ok(warnings)
}

pub fn save_tool(text: &str) -> Result<String, String> {
    save_manifest(&user_tools_dir(), text, &manifests()).map(|path| path.display().to_string())
}

pub fn check_tools() -> Vec<ToolCheck> {
    let vars = generic::base_vars();
    let mut checks = vec![maven::check()];
    for manifest in manifests() {
        checks.extend(generic::check(&manifest, &vars));
    }
    checks
}

/*
    Pipeline
*/

pub fn scan(
    input: &Path,
    tools: &[String],
    app: Option<&AppTarget>,
    stop: &StopSignal,
    on_event: &dyn Fn(ScanEvent),
) -> ScanReport {
    let mut steps = Steps { report: ScanReport::new(), stop, on_event };
    let jar = is_jar(input);

    let chosen: Vec<ToolManifest> = manifests()
        .into_iter()
        .filter(|m| tools.contains(&m.id))
        .collect();
    let needs = |need: Need| chosen.iter().any(|m| m.run.needs.contains(&need));

    let out_dir = if jar {
        std::env::temp_dir().join("scaneverything")
    } else {
        input.join("target")
    };

    let classes = if !needs(Need::Classes) {
        None
    } else if jar {
        steps.skip("Build", "the input is a jar");
        Some(input.to_path_buf())
    } else {
        steps.run("Build", || maven::build(input, stop).map(|classes| (classes, Analysis::default())))
    };

    let deps = if !needs(Need::Dependencies) {
        None
    } else if jar {
        steps.skip("Copy dependencies", "the input is a jar");
        None
    } else {
        steps.run("Copy dependencies", || {
            maven::copy_dependencies(input, stop).map(|deps| (deps, Analysis::default()))
        })
    };

    // Kept until the end of the scan: dropping it ends the app
    let running_app = if !needs(Need::App) {
        None
    } else if let Some(target) = app.filter(|t| !t.url.trim().is_empty()) {
        let dir = if jar { input.parent().unwrap_or(input) } else { input };
        steps.run("Start app", || {
            app::start(target, dir, &out_dir, stop).map(|running| (running, Analysis::default()))
        })
    } else {
        steps.skip("Start app", "no app URL: add it in Pipeline");
        None
    };

    let mut vars = generic::base_vars();
    vars.insert("out".to_string(), out_dir.display().to_string());
    vars.insert("name".to_string(), project_name(input));
    vars.insert("project".to_string(), input.display().to_string());
    if let Some(classes) = &classes {
        vars.insert("classes".to_string(), classes.display().to_string());
    }
    if let Some(deps) = &deps {
        vars.insert("dependencies".to_string(), deps.display().to_string());
    }
    if let (Some(_), Some(target)) = (&running_app, app) {
        vars.insert("url".to_string(), target.url.trim().to_string());
    }

    for manifest in &chosen {
        let missing = manifest.run.needs.iter().find(|need| match need {
            Need::Classes => classes.is_none(),
            Need::Dependencies => deps.is_none(),
            Need::App => running_app.is_none(),
        });

        if stop.is_stopped() {
            steps.skip(&manifest.name, STOPPED);
        } else if let Some(reason) = not_ready(generic::check(manifest, &vars)) {
            steps.skip(&manifest.name, &reason);
        } else if let Some(need) = missing {
            steps.skip(&manifest.name, need_label(*need));
        } else {
            steps.run(&manifest.name, || {
                generic::analyze(manifest, &vars, &out_dir, stop).map(|analysis| ((), analysis))
            });
        }
    }

    drop(running_app);
    let mut report = steps.report;
    if !jar {
        report.endpoints = routes::find(input);
        // compiled by the build or by the tests; javap missing leaves the list empty
        let classes = input.join("target").join("classes");
        if classes.is_dir() {
            report.methods = cfg::methods(&classes, input);
        }
    }
    report.findings.sort_by_key(|f| (!f.security, f.severity));
    report
}

fn need_label(need: Need) -> &'static str {
    match need {
        Need::Classes => "no compiled classes",
        Need::Dependencies => "no libraries to analyze",
        Need::App => "the app is not running",
    }
}

fn not_ready(checks: Vec<ToolCheck>) -> Option<String> {
    checks
        .into_iter()
        .find(|check| !check.ok)
        .map(|check| format!("{}: {}", check.name, check.detail))
}

fn is_jar(path: &Path) -> bool {
    path.is_file() && path.extension().is_some_and(|e| e == "jar")
}

fn project_name(input: &Path) -> String {
    input
        .file_stem()
        .and_then(|name| name.to_str())
        .unwrap_or("project")
        .to_string()
}

/*
    Tests
*/

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_scambia_cartelle_per_jar() {
        assert!(!is_jar(Path::new("libreria.jar")));
        assert!(!is_jar(Path::new(".")));
    }

    #[test]
    fn nome_del_progetto() {
        assert_eq!(project_name(Path::new("/tmp/vulnapp")), "vulnapp");
        assert_eq!(project_name(Path::new("/tmp/app-1.0.jar")), "app-1.0");
    }

    #[test]
    fn primo_strumento_non_pronto() {
        let checks = vec![
            ToolCheck::new("x", "A", true, "1.0"),
            ToolCheck::new("x", "B", false, "not found"),
        ];
        assert_eq!(not_ready(checks), Some("B: not found".to_string()));
        assert_eq!(not_ready(Vec::new()), None);
    }

    #[test]
    fn lista_degli_strumenti() {
         let catalog = list_tools();
        let ids: Vec<&str> = catalog.tools.iter().map(|t| t.id.as_str()).collect();
        assert!(ids.contains(&"spotbugs"));
        assert!(ids.contains(&"dependency-check"));
    }

    fn scan_quietly(input: &Path, tools: &[String]) -> ScanReport {
        scan(input, tools, None, &StopSignal::default(), &|_| {})
    }

    #[test]
    fn un_evento_per_ogni_step() {
        let all = ["spotbugs".to_string(), "dependency-check".to_string()];
        let events = std::cell::RefCell::new(Vec::new());
        let report = scan(Path::new("."), &all, None, &StopSignal::default(), &|e| {
            events.borrow_mut().push(match e {
                ScanEvent::Started { name } => format!("started {name}"),
                ScanEvent::Finished { step } => format!("finished {}", step.name),
            })
        });
        let events = events.into_inner();
        assert_eq!(
            events[..4],
            ["started Build", "finished Build", "started Copy dependencies", "finished Copy dependencies"]
        );
        let tools: Vec<String> = report.steps[2..].iter().map(|s| format!("finished {}", s.name)).collect();
        assert_eq!(events[4..], tools);
    }

    #[test]
    fn dopo_lo_stop_salta_tutti_gli_step() {
        let all = ["spotbugs".to_string(), "dependency-check".to_string()];
        let stop = StopSignal::default();
        stop.stop();
        let started = std::cell::Cell::new(0);
        let report = scan(Path::new("."), &all, None, &stop, &|e| {
            if let ScanEvent::Started { .. } = e {
                started.set(started.get() + 1);
            }
        });
        assert_eq!(started.get(), 0);
        assert_eq!(report.steps.len(), 4);
        assert!(report.steps.iter().all(|s| s.status == StepStatus::Skipped && s.detail.as_deref() == Some(STOPPED)));
    }

    #[test]
    fn build_fallita_non_blocca_il_report() {
        let all = ["spotbugs".to_string(), "dependency-check".to_string()];
        let report = scan_quietly(Path::new("."), &all);
        let status: Vec<&StepStatus> = report.steps.iter().map(|s| &s.status).collect();
        assert_eq!(
            status,
            [
                &StepStatus::Failed,
                &StepStatus::Failed,
                &StepStatus::Skipped,
                &StepStatus::Skipped
            ]
        );
        assert!(report.findings.is_empty());
    }

    #[test]
    fn nessuno_strumento_scelto() {
        let report = scan_quietly(Path::new("."), &[]);
        assert!(report.steps.is_empty());
    }

    #[test]
    fn solo_dependency_check_non_compila() {
        let only = ["dependency-check".to_string()];
        let report = scan_quietly(Path::new("."), &only);
        let names: Vec<&str> = report.steps.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Copy dependencies", "Dependency-Check"]);
    }

    #[test]
    #[ignore = "runs Maven and the tests of samples/vulnapp"]
    fn jacoco_misura_vulnapp() {
        let vulnapp = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/vulnapp");
        let report = scan_quietly(&vulnapp, &["jacoco".to_string()]);
        let step = &report.steps[0];
        assert_eq!(step.status, StepStatus::Ok, "{:?}", step.detail);
        // The unit tests cover VulnerableService, not the WebApp that ZAP attacks
        assert_eq!(step.metric.as_deref(), Some("14% lines"));
    }

    #[test]
    #[ignore = "starts the vulnapp WebApp and attacks it with ZAP for a few minutes"]
    fn zap_attacca_la_webapp_di_vulnapp() {
        let vulnapp = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/vulnapp");
        let app = AppTarget {
            url: "http://localhost:8099".to_string(),
            start: "mvn -q compile exec:java -Dexec.mainClass=com.example.vulnapp.WebApp".to_string(),
        };
        let report = scan(&vulnapp, &["zap".to_string()], Some(&app), &StopSignal::default(), &|_| {});
        for step in &report.steps {
            assert_eq!(step.status, StepStatus::Ok, "{}: {:?}", step.name, step.detail);
        }
        let mut found: Vec<String> = report.findings.iter().map(|f| format!("{:?} {} {:?}", f.severity, f.title, f.cwe)).collect();
        found.sort();
        println!("{}", found.join("\n"));
        let cwes: Vec<&str> = report.findings.iter().filter_map(|f| f.cwe.as_deref()).collect();
        assert!(cwes.contains(&"CWE-89") && cwes.contains(&"CWE-22"), "{cwes:?}");
        assert!(report.findings.iter().all(|f| f.kind == ToolKind::Dynamic && f.security));
        assert!(std::net::TcpStream::connect("127.0.0.1:8099").is_err(), "the app must be stopped after the scan");
    }

    #[test]
    #[ignore = "runs Maven and fuzzes samples/vulnapp"]
    fn jazzer_fa_scattare_la_sql_injection() {
        let vulnapp = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/vulnapp");
        let report = scan_quietly(&vulnapp, &["jazzer".to_string()]);
        assert_eq!(report.steps[0].status, StepStatus::Ok, "{:?}", report.steps[0].detail);
        let f = &report.findings[0];
        assert_eq!((f.title.as_str(), f.line, f.kind), ("SQL Injection", Some(23), ToolKind::Dynamic));
    }
}
