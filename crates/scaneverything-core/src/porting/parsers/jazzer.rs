use crate::porting::finding::{Finding, Severity};
use crate::porting::manifest::ToolKind;

/// Findings of Jazzer in the JUnit reports that surefire writes (one or more files, one after the other).
// shortcut: reads the reports by text search, not with an XML parser; switch to quick-xml if they get more complex
pub fn parse_jazzer_findings(text: &str) -> Result<Vec<Finding>, String> {
    if !text.contains("com.code_intelligence.jazzer") {
        return Err("No fuzz test ran: add a @FuzzTest (jazzer-junit) to the project's tests".to_string());
    }
    Ok(text
        .split("<![CDATA[")
        .skip(1)
        .filter_map(|block| block.split("]]>").next())
        .filter(|block| block.starts_with("com.code_intelligence.jazzer.junit.FuzzTestFindingException"))
        .filter_map(finding_of)
        .collect())
}

fn finding_of(trace: &str) -> Option<Finding> {
    let cause = &trace[trace.find("Caused by: ")? + "Caused by: ".len()..];
    let mut lines = cause.lines();
    let head = lines.next()?;
    let (class, message) = head.split_once(": ").unwrap_or((head, ""));

    let rest: Vec<&str> = lines
        .map(str::trim)
        .take_while(|line| !line.starts_with("Caused by:"))
        .collect();
    let mut details: Vec<&str> = rest
        .iter()
        .take_while(|line| !line.starts_with("at "))
        .filter(|line| !line.is_empty())
        .copied()
        .collect();
    let frames: Vec<(&str, &str)> = rest
        .iter()
        .filter_map(|line| line.strip_prefix("at "))
        .filter_map(split_frame)
        .collect();

    let level = class.strip_prefix("com.code_intelligence.jazzer.api.FuzzerSecurityIssue");
    let security = level.is_some();
    let simple = class.rsplit('.').next().unwrap_or(class);
    if !security && !message.is_empty() {
        details.insert(0, message);
    }

    let sanitizer = frames
        .iter()
        .find_map(|(method, _)| method.strip_prefix("com.code_intelligence.jazzer.sanitizers."))
        .and_then(|rest| rest.split(['.', '$']).next());
    let (file, line) = frames
        .iter()
        .find(|(method, _)| is_project(method))
        .and_then(|(method, place)| location(method, place))
        .unzip();

    Some(Finding {
        tool: "Jazzer".to_string(),
        rule: sanitizer.unwrap_or(simple).to_string(),
        title: if security && !message.is_empty() { message } else { simple }.to_string(),
        severity: match level {
            Some("Critical") => Severity::Critical,
            Some("High") => Severity::High,
            Some("Medium") => Severity::Medium,
            _ => Severity::Low,
        },
        security,
        cwe: sanitizer.and_then(cwe_of).map(str::to_string),
        file,
        line,
        cve: None,
        package: None,
        description: (!details.is_empty()).then(|| details.join("\n")),
        kind: ToolKind::Dynamic,
        flow: Vec::new(),
    })
}

/// "java.base/java.lang.Foo.bar(Foo.java:7)" -> ("java.lang.Foo.bar", "Foo.java:7")
fn split_frame(frame: &str) -> Option<(&str, &str)> {
    let (method, place) = frame.split_once('(')?;
    let method = method.rsplit('/').next().unwrap_or(method);
    Some((method, place.strip_suffix(')')?))
}

fn is_project(method: &str) -> bool {
    const LIBRARIES: [&str; 7] = ["com.code_intelligence.", "java.", "javax.", "jdk.", "sun.", "org.junit.", "kotlin."];
    !LIBRARIES.iter().any(|prefix| method.starts_with(prefix))
}

/// ("com.example.Foo.bar", "Foo.java:7") -> ("com/example/Foo.java", 7), the way SpotBugs names files
fn location(method: &str, place: &str) -> Option<(String, u32)> {
    let (file, line) = place.split_once(':')?;
    let class = method.rsplit_once('.')?.0;
    let path = match class.rsplit_once('.') {
        Some((package, _)) => format!("{}/{file}", package.replace('.', "/")),
        None => file.to_string(),
    };
    Some((path, line.parse().ok()?))
}

fn cwe_of(sanitizer: &str) -> Option<&'static str> {
    Some(match sanitizer {
        "SqlInjection" => "CWE-89",
        "OsCommandInjection" => "CWE-78",
        "FilePathTraversal" => "CWE-22",
        "Deserialization" => "CWE-502",
        "ExpressionLanguageInjection" => "CWE-917",
        "LdapInjection" => "CWE-90",
        "ReflectiveCall" => "CWE-470",
        "ScriptEngineInjection" => "CWE-94",
        "ServerSideRequestForgery" => "CWE-918",
        "TemplateInjection" => "CWE-1336",
        "XPathInjection" => "CWE-643",
        _ => return None,
    })
}

/*
    Tests
*/

#[cfg(test)]
mod tests {
    use super::*;

    const VULNAPP: &str = include_str!("../../../fixtures/jazzer_vulnapp.xml");

    #[test]
    fn sql_injection_in_vulnapp() {
        let findings = parse_jazzer_findings(VULNAPP).unwrap();
        assert_eq!(findings.len(), 1);
        let f = &findings[0];
        assert_eq!(f.title, "SQL Injection");
        assert_eq!(f.rule, "SqlInjection");
        assert_eq!(f.severity, Severity::High);
        assert!(f.security && f.kind == ToolKind::Dynamic);
        assert_eq!(f.cwe.as_deref(), Some("CWE-89"));
        assert_eq!(f.file.as_deref(), Some("com/example/vulnapp/VulnerableService.java"));
        assert_eq!(f.line, Some(23));
        assert!(f.description.as_deref().unwrap().starts_with("Injected query:"));
    }

    #[test]
    fn eccezione_qualsiasi() {
        let text = "INFO: Loaded hooks from com.code_intelligence.jazzer.sanitizers\n<error><![CDATA[com.code_intelligence.jazzer.junit.FuzzTestFindingException: \n\tat com.code_intelligence.jazzer.junit.FuzzTestExecutor.execute(FuzzTestExecutor.java:342)\nCaused by: java.lang.NullPointerException: boom\n\tat app//com.example.Foo.bar(Foo.java:7)\n]]></error>";
        let f = &parse_jazzer_findings(text).unwrap()[0];
        assert_eq!(f.title, "NullPointerException");
        assert_eq!((f.severity, f.security, f.cwe.as_deref()), (Severity::Low, false, None));
        assert_eq!(f.file.as_deref(), Some("com/example/Foo.java"));
        assert_eq!(f.line, Some(7));
        assert_eq!(f.description.as_deref(), Some("boom"));
    }

    #[test]
    fn fuzz_test_senza_problemi() {
        let text = "<system-err><![CDATA[INFO: Loaded 37 hooks from com.code_intelligence.jazzer.sanitizers.SqlInjection\n]]></system-err>";
        assert!(parse_jazzer_findings(text).unwrap().is_empty());
    }

    #[test]
    fn nessun_fuzz_test() {
        let text = r#"<testsuite name="com.example.FooTest"><testcase name="ok"/></testsuite>"#;
        assert!(parse_jazzer_findings(text).unwrap_err().contains("@FuzzTest"));
    }
}
