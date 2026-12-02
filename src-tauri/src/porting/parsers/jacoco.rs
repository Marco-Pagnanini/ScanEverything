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
