use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use ts_rs::TS;

use crate::porting::parsers::pit::{MutationReport, parse_pit_mutations};
use crate::porting::process::{StopSignal, last_lines, run_until_stopped};
use crate::porting::tools::maven::mvn;

/*
    PIT from the command line, so the user's pom stays untouched.
    pitest-maven cannot take pitest-junit5-plugin from the mvn command line (a plugin dependency
    needs the pom), so the PIT jars come from a small pom of ours in target/pit-tools.
*/

const PIT: &str = "1.30.2";
const PIT_JUNIT5: &str = "1.2.3";

#[derive(Debug, Deserialize, TS)]
#[ts(export)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum MutationScope {
    /// Every class of the project
    Project,
    /// Only these classes, e.g. the ones where the last scan found something
    Findings { classes: Vec<String> },
}

pub fn run(project: &Path, scope: &MutationScope, stop: &StopSignal) -> Result<MutationReport, String> {
    if project.is_file() {
        return Err("Mutation testing needs the Maven project folder with its tests, not a jar.".to_string());
    }
    let target = project.join("target");

    mvn(project, &["-B", "-q", "test-compile"], stop)?;
    let classpath_file = target.join("pit-classpath.txt");
    let out_arg = format!("-Dmdep.outputFile={}", classpath_file.display());
    mvn(project, &["-B", "-q", "dependency:build-classpath", "-Dmdep.includeScope=test", &out_arg], stop)?;
    let text = std::fs::read_to_string(&classpath_file).map_err(|e| format!("Cannot read {}: {e}", classpath_file.display()))?;
    let deps: Vec<PathBuf> = std::env::split_paths(text.trim()).collect();

    let targets = match scope {
        MutationScope::Project => packages(&target.join("classes")),
        MutationScope::Findings { classes } => classes.clone(),
    };
    if targets.is_empty() {
        return Err("Nothing to mutate: no compiled classes in target/classes.".to_string());
    }
    let tests = packages(&target.join("test-classes"));
    if tests.is_empty() {
        return Err("PIT needs unit tests, and this project has none in src/test/java.".to_string());
    }

    let tools = fetch_pit(project, &deps, stop)?;
    let reports = target.join("pit-reports");
    let _ = std::fs::remove_file(reports.join("mutations.xml"));

    let mut class_path = vec![target.join("classes"), target.join("test-classes")];
    class_path.extend(deps);
    // The JUnit launcher has to reach the forked test runner too, not only PIT
    class_path.extend(tools.launcher);
    let class_path = class_path.iter().map(|p| p.display().to_string()).collect::<Vec<_>>().join(",");

    let tool_cp = tools.lib.join("*").display().to_string();
    let report_dir = reports.display().to_string();
    let target_classes = targets.join(",");
    let target_tests = tests.join(",");
    let out = run_until_stopped(
        "java",
        &[
            "-cp", &tool_cp,
            "org.pitest.mutationtest.commandline.MutationCoverageReport",
            "--reportDir", &report_dir,
            "--targetClasses", &target_classes,
            "--targetTests", &target_tests,
            "--sourceDirs", "src/main/java",
            "--classPath", &class_path,
            "--outputFormats", "XML",
            "--timestampedReports=false",
        ],
        &[],
        project,
        stop,
    )?;
    if stop.is_stopped() {
        return Err("Stopped.".to_string());
    }
    if out.code != Some(0) {
        return Err(format!(
            "PIT failed (exit code {:?}):\n{}",
            out.code,
            last_lines(&format!("{}{}", out.stdout, out.stderr), 25)
        ));
    }

    let xml = reports.join("mutations.xml");
    let text = std::fs::read_to_string(&xml).map_err(|e| format!("PIT ended but {} is missing: {e}", xml.display()))?;
    let mut report = parse_pit_mutations(&text)?;
    attach_lines(&mut report, &project.join("src").join("main").join("java"));
    Ok(report)
}

/// "com/example/vulnapp/A.class" -> "com.example.vulnapp.*", once per package.
fn packages(classes: &Path) -> Vec<String> {
    fn walk(dir: &Path, root: &Path, found: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(dir) else { return };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, root, found);
            } else if path.extension().is_some_and(|e| e == "class") {
                let package = dir.strip_prefix(root).unwrap_or(dir).to_string_lossy().replace(['/', '\\'], ".");
                let glob = if package.is_empty() { "*".to_string() } else { format!("{package}.*") };
                if !found.contains(&glob) {
                    found.push(glob);
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(classes, classes, &mut found);
    found.sort();
    found
}

struct PitTools {
    lib: PathBuf,
    launcher: Option<PathBuf>,
}

/// Downloads PIT, its JUnit 5 plugin and, when the project lacks it, the JUnit launcher of the same version.
fn fetch_pit(project: &Path, deps: &[PathBuf], stop: &StopSignal) -> Result<PitTools, String> {
    let dir = project.join("target").join("pit-tools");
    let lib = dir.join("lib");
    let jar = |prefix: &str| {
        deps.iter()
            .filter_map(|p| p.file_name()?.to_str())
            .find_map(|name| name.strip_prefix(prefix)?.strip_suffix(".jar").map(str::to_string))
    };
    let junit5 = jar("junit-platform-engine-");
    let has_launcher = jar("junit-platform-launcher-").is_some();

    let mut dependencies = format!(
        "<dependency><groupId>org.pitest</groupId><artifactId>pitest-command-line</artifactId><version>{PIT}</version></dependency>"
    );
    if let Some(version) = &junit5 {
        dependencies += &format!(
            "<dependency><groupId>org.pitest</groupId><artifactId>pitest-junit5-plugin</artifactId><version>{PIT_JUNIT5}</version></dependency>"
        );
        if !has_launcher {
            dependencies += &format!(
                "<dependency><groupId>org.junit.platform</groupId><artifactId>junit-platform-launcher</artifactId><version>{version}</version></dependency>"
            );
        }
    }
    let pom = format!(
        "<project xmlns=\"http://maven.apache.org/POM/4.0.0\"><modelVersion>4.0.0</modelVersion>\
         <groupId>scaneverything</groupId><artifactId>pit-tools</artifactId><version>1</version><packaging>pom</packaging>\
         <dependencies>{dependencies}</dependencies></project>"
    );
    std::fs::create_dir_all(&dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    let _ = std::fs::remove_dir_all(&lib);
    std::fs::write(dir.join("pom.xml"), pom).map_err(|e| format!("Cannot write the PIT pom: {e}"))?;
    mvn(project, &["-B", "-q", "-f", "target/pit-tools/pom.xml", "dependency:copy-dependencies", "-DoutputDirectory=lib"], stop)?;

    let launcher = match (&junit5, has_launcher) {
        (Some(version), false) => Some(lib.join(format!("junit-platform-launcher-{version}.jar"))),
        _ => None,
    };
    Ok(PitTools { lib, launcher })
}

/*
    Source lines: PIT mutates bytecode, so the mutated line is rebuilt from its description.
    The project's files are only read.
*/

fn attach_lines(report: &mut MutationReport, sources: &Path) {
    let mut files: HashMap<PathBuf, Vec<String>> = HashMap::new();
    for m in &mut report.list {
        let package = m.class.rsplit_once('.').map_or("", |(p, _)| p);
        let path = sources.join(package.replace('.', "/")).join(&m.source_file);
        let lines = files
            .entry(path.clone())
            .or_insert_with(|| std::fs::read_to_string(&path).map(|t| t.lines().map(str::to_string).collect()).unwrap_or_default());
        let Some(line) = (m.line as usize).checked_sub(1).and_then(|i| lines.get(i)) else { continue };
        let line = line.trim();
        m.mutated_line = mutate_line(line, &m.mutator, &m.description);
        m.original_line = Some(line.to_string());
    }
}

/// The line as PIT changed it; None when the line has no single clear place for the change.
// shortcut: rewrites text, not code; a line with two candidate operators stays without a diff
fn mutate_line(line: &str, mutator: &str, description: &str) -> Option<String> {
    let swap = |pairs: &[(&str, &str)]| replace_single(line, pairs);
    match mutator {
        "Conditionals boundary" => swap(&[("<", "<="), ("<=", "<"), (">", ">="), (">=", ">")]),
        "Negate conditionals" => swap(&[("==", "!="), ("!=", "=="), ("<", ">="), ("<=", ">"), (">", "<="), (">=", "<")]),
        "Increments" => replace_token(line, &[("++", "--"), ("--", "++")]),
        "Math" => {
            // "Replaced integer addition with subtraction"
            let words: Vec<&str> = description.split_whitespace().collect();
            let op = |word: &str| match word {
                "addition" => Some("+"),
                "subtraction" => Some("-"),
                "multiplication" => Some("*"),
                "division" => Some("/"),
                "modulus" => Some("%"),
                _ => None,
            };
            let with = words.iter().position(|w| *w == "with")?;
            let (from, to) = (op(words.get(with.checked_sub(1)?)?)?, op(words.get(with + 1)?)?);
            swap(&[(from, to)])
        }
        "Void method call" => {
            // "removed call to com/example/vulnapp/WebApp::send"
            let method = description.rsplit("::").next()?;
            (line.matches(&format!("{method}(")).count() == 1 && line.ends_with(';')).then(String::new)
        }
        _ if description.starts_with("replaced ") && description.contains(" with ") && description.contains("return") => {
            // "replaced boolean return with false for …", "replaced return value with null for …"
            let value = description.split(" with ").nth(1)?.split(" for ").next()?;
            let value = if value.starts_with("Collections.") { format!("{value}()") } else { value.to_string() };
            if line.matches("return ").count() != 1 || !line.ends_with(';') {
                return None;
            }
            let start = line.find("return ")? + "return ".len();
            Some(format!("{}{value};", &line[..start]))
        }
        _ => None,
    }
}

/// Swaps the one operator between spaces, e.g. " >= ". Text in quotes does not count.
fn replace_single(line: &str, pairs: &[(&str, &str)]) -> Option<String> {
    let code = mask_strings(line);
    let found: Vec<(usize, &str, &str)> = pairs
        .iter()
        .flat_map(|(from, to)| {
            let key = format!(" {from} ");
            code.match_indices(&key).map(move |(i, _)| (i + 1, *from, *to)).collect::<Vec<_>>()
        })
        .collect();
    let [(at, from, to)] = found[..] else { return None };
    Some(format!("{}{to}{}", &line[..at], &line[at + from.len()..]))
}

/// Like replace_single, for operators glued to a name such as i++.
fn replace_token(line: &str, pairs: &[(&str, &str)]) -> Option<String> {
    let code = mask_strings(line);
    let found: Vec<(usize, &str, &str)> = pairs
        .iter()
        .flat_map(|(from, to)| code.match_indices(*from).map(move |(i, _)| (i, *from, *to)).collect::<Vec<_>>())
        .collect();
    let [(at, from, to)] = found[..] else { return None };
    Some(format!("{}{to}{}", &line[..at], &line[at + from.len()..]))
}

/// Same length as the line, with the text inside quotes blanked.
fn mask_strings(line: &str) -> String {
    let mut quoted = false;
    let mut escaped = false;
    line.chars()
        .map(|c| {
            let blank = quoted && c != '"';
            if c == '"' && !escaped {
                quoted = !quoted;
            }
            escaped = c == '\\' && !escaped;
            if blank { " ".repeat(c.len_utf8()) } else { c.to_string() }
        })
        .collect()
}

/*
    Tests
*/

#[cfg(test)]
mod tests {
    use super::*;
    use crate::porting::parsers::pit::MutantStatus;

    #[test]
    fn un_jar_non_basta() {
        let jar = std::env::temp_dir().join("se-test-app.jar");
        std::fs::write(&jar, b"").unwrap();
        let err = run(&jar, &MutationScope::Project, &StopSignal::default()).unwrap_err();
        assert!(err.contains("not a jar"));
    }

    #[test]
    fn cartella_senza_pom() {
        let err = run(Path::new("."), &MutationScope::Project, &StopSignal::default()).unwrap_err();
        assert!(err.contains("pom.xml"));
    }

    #[test]
    fn pacchetti_delle_classi_compilate() {
        let root = std::env::temp_dir().join("se-test-packages");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("com/a/b")).unwrap();
        std::fs::write(root.join("com/a/b/X.class"), b"").unwrap();
        std::fs::write(root.join("com/a/b/Y.class"), b"").unwrap();
        std::fs::write(root.join("com/a/Z.class"), b"").unwrap();
        std::fs::write(root.join("com/a/readme.txt"), b"").unwrap();
        assert_eq!(packages(&root), ["com.a.*", "com.a.b.*"]);
        assert!(packages(&root.join("nessuna")).is_empty());
    }

    #[test]
    fn riga_mutata_per_ogni_mutatore() {
        let m = |line, mutator, description| mutate_line(line, mutator, description);
        assert_eq!(m("return attempts >= 5;", "Conditionals boundary", "changed conditional boundary").as_deref(), Some("return attempts > 5;"));
        assert_eq!(m("return attempts >= 5;", "Negate conditionals", "negated conditional").as_deref(), Some("return attempts < 5;"));
        assert_eq!(m("if (a == null) {", "Negate conditionals", "negated conditional").as_deref(), Some("if (a != null) {"));
        assert_eq!(m("return a + b;", "Math", "Replaced integer addition with subtraction").as_deref(), Some("return a - b;"));
        assert_eq!(m("i++;", "Increments", "Changed increment from 1 to -1").as_deref(), Some("i--;"));
        assert_eq!(
            m("return rs.next();", "Boolean false return vals", "replaced boolean return with false for a/B::c").as_deref(),
            Some("return false;")
        );
        assert_eq!(
            m("return new File(\"/x/\" + f);", "Null return vals", "replaced return value with null for a/B::c").as_deref(),
            Some("return null;")
        );
        assert_eq!(m("return s;", "Empty object return vals", "replaced return value with \"\" for a/B::c").as_deref(), Some("return \"\";"));
        assert_eq!(m("send(ex, 200, \"ok\");", "Void method call", "removed call to a/B::send").as_deref(), Some(""));
    }

    #[test]
    fn nessuna_riga_mutata_se_ambigua() {
        let m = |line, mutator, description| mutate_line(line, mutator, description);
        // Two operators: PIT changed one of them, the description does not say which
        assert_eq!(m("if (a < b && c < d) {", "Conditionals boundary", "changed conditional boundary"), None);
        // No operator between spaces: a boolean condition, or a layout we do not read
        assert_eq!(m("if (ok) {", "Negate conditionals", "negated conditional"), None);
        // An operator inside a string is text, not code
        assert_eq!(m("log(\"a < b\");", "Conditionals boundary", "changed conditional boundary"), None);
        assert_eq!(m("x = 1;", "Some new mutator", "did something"), None);
    }

    #[test]
    fn righe_lette_dai_sorgenti_senza_toccarli() {
        let root = std::env::temp_dir().join("se-test-sources");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("com/a")).unwrap();
        std::fs::write(root.join("com/a/Shop.java"), "class Shop {\n    boolean pay(int n) {\n        return n >= 5;\n    }\n}\n").unwrap();
        let xml = "<mutations><mutation detected='false' status='SURVIVED'><sourceFile>Shop.java</sourceFile><mutatedClass>com.a.Shop</mutatedClass><mutatedMethod>pay</mutatedMethod><lineNumber>3</lineNumber><mutator>org.pitest.x.ConditionalsBoundaryMutator</mutator><killingTest/><description>changed conditional boundary</description></mutation></mutations>";
        let mut report = parse_pit_mutations(xml).unwrap();
        attach_lines(&mut report, &root);
        let m = &report.list[0];
        assert_eq!(m.original_line.as_deref(), Some("return n >= 5;"));
        assert_eq!(m.mutated_line.as_deref(), Some("return n > 5;"));
        assert!(std::fs::read_to_string(root.join("com/a/Shop.java")).unwrap().contains("n >= 5"));
    }

    // Needs Maven, Java and the network: cargo test -- --ignored pit_su_vulnapp
    #[test]
    #[ignore]
    fn pit_su_vulnapp() {
        let vulnapp = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/vulnapp");
        let report = run(&vulnapp, &MutationScope::Project, &StopSignal::default()).unwrap();
        println!(
            "mutants {} killed {} survived {} no coverage {} score {:?} strength {:?}",
            report.mutants, report.killed, report.survived, report.no_coverage, report.score, report.test_strength
        );
        assert!(report.list.iter().any(|m| m.status == MutantStatus::Killed));
        let survived = report.list.iter().find(|m| m.status == MutantStatus::Survived).unwrap();
        assert_eq!(survived.method, "tooManyAttempts");
        assert_eq!(survived.original_line.as_deref(), Some("return attempts >= 5;"));
        assert_eq!(survived.mutated_line.as_deref(), Some("return attempts > 5;"));

        let only = MutationScope::Findings { classes: vec!["com.example.vulnapp.VulnerableService".to_string()] };
        let report = run(&vulnapp, &only, &StopSignal::default()).unwrap();
        assert!(report.classes.iter().all(|c| c.class == "com.example.vulnapp.VulnerableService"));
    }
}
