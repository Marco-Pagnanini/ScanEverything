use serde::Serialize;
use ts_rs::TS;

#[derive(Debug, Clone, Serialize, PartialEq, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct PackageCoverage {
    /// "com.example.app"
    pub name: String,
    #[ts(type = "number")]
    pub lines_covered: u64,
    #[ts(type = "number")]
    pub lines_missed: u64,
    #[ts(type = "number")]
    pub branches_covered: u64,
    #[ts(type = "number")]
    pub branches_missed: u64,
}

/// Line and branch counters of each package: the last ones inside its element, after its classes.
pub fn parse_jacoco_packages(text: &str) -> Result<Vec<PackageCoverage>, String> {
    let mut packages = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<package name=\"") {
        let tail = &rest[start + "<package name=\"".len()..];
        let name = &tail[..tail.find('"').ok_or("jacoco.xml is cut short")?];
        let end = tail.find("</package>").ok_or("jacoco.xml: a package is not closed")?;
        let body = &tail[..end];
        let (lines_missed, lines_covered) = last_counter(body, "LINE")?;
        let (branches_missed, branches_covered) = last_counter(body, "BRANCH")?;
        packages.push(PackageCoverage {
            name: name.replace('/', "."),
            lines_covered,
            lines_missed,
            branches_covered,
            branches_missed,
        });
        rest = &tail[end..];
    }
    Ok(packages)
}

/// (missed, covered) of the last counter of this type; (0, 0) when there is none, e.g. no branches.
fn last_counter(body: &str, kind: &str) -> Result<(u64, u64), String> {
    let Some(start) = body.rfind(&format!("<counter type=\"{kind}\"")) else {
        return Ok((0, 0));
    };
    let tag = &body[start..];
    let tag = &tag[..tag.find("/>").ok_or("jacoco.xml is cut short")?];
    Ok((attribute(tag, "missed")?, attribute(tag, "covered")?))
}

/// Line coverage of the whole project, e.g. "88% lines".
// shortcut: reads the totals by text search, not with an XML parser; switch to quick-xml for per-class coverage
pub fn parse_jacoco_coverage(text: &str) -> Result<String, String> {
    // The project totals are the last counters of the report, after every package
    let start = text
        .rfind("<counter type=\"LINE\"")
        .ok_or("jacoco.xml has no line counter")?;
    let tag = &text[start..];
    let tag = &tag[..tag.find("/>").ok_or("jacoco.xml is cut short")?];

    let missed = attribute(tag, "missed")?;
    let covered = attribute(tag, "covered")?;
    let total = missed + covered;
    if total == 0 {
        return Ok("No lines to cover".to_string());
    }
    Ok(format!("{}% lines", covered * 100 / total))
}

fn attribute(tag: &str, name: &str) -> Result<u64, String> {
    let key = format!(" {name}=\"");
    let start = tag.find(&key).ok_or_else(|| format!("jacoco.xml: no {name} in {tag}"))? + key.len();
    let value = &tag[start..];
    let value = &value[..value.find('"').unwrap_or(value.len())];
    value
        .parse()
        .map_err(|_| format!("jacoco.xml: {name}=\"{value}\" is not a number"))
}

/*
    Tests
*/

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?><!DOCTYPE report PUBLIC "-//JACOCO//DTD Report 1.1//EN" "report.dtd"><report name="vulnapp"><package name="com/example/vulnapp"><counter type="LINE" missed="5" covered="5"/></package><counter type="INSTRUCTION" missed="5" covered="30"/><counter type="LINE" missed="1" covered="8"/><counter type="METHOD" missed="1" covered="4"/></report>"#;

    #[test]
    fn copertura_del_progetto() {
        assert_eq!(parse_jacoco_coverage(REPORT).unwrap(), "88% lines");
    }

    #[test]
    fn copertura_per_package() {
        let text = r#"<report name="x"><package name="com/a"><class name="com/a/B"><counter type="LINE" missed="9" covered="1"/></class><counter type="LINE" missed="2" covered="6"/><counter type="BRANCH" missed="1" covered="3"/></package><package name="com/b"><counter type="LINE" missed="0" covered="4"/></package><counter type="LINE" missed="2" covered="10"/></report>"#;
        let got = parse_jacoco_packages(text).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0], PackageCoverage { name: "com.a".into(), lines_covered: 6, lines_missed: 2, branches_covered: 3, branches_missed: 1 });
        assert_eq!((got[1].name.as_str(), got[1].lines_covered, got[1].branches_covered), ("com.b", 4, 0));
        assert_eq!(parse_jacoco_packages(REPORT).unwrap()[0].lines_covered, 5);
    }

    #[test]
    fn progetto_senza_righe() {
        let text = r#"<report><counter type="LINE" missed="0" covered="0"/></report>"#;
        assert_eq!(parse_jacoco_coverage(text).unwrap(), "No lines to cover");
    }

    #[test]
    fn report_non_valido() {
        assert!(parse_jacoco_coverage("<report></report>").is_err());
        assert!(parse_jacoco_coverage(r#"<counter type="LINE" missed="x" covered="1"/>"#).is_err());
        assert!(parse_jacoco_coverage(r#"<counter type="LINE" missed="1""#).is_err());
    }
}
