use serde::Serialize;
use ts_rs::TS;

/*
    Report
*/

#[derive(Debug, Clone, Copy, PartialEq, Serialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub enum MutantStatus {
    /// A test failed: the tests noticed the change
    Killed,
    /// Every test passed: the change went unnoticed
    Survived,
    /// No test runs this line
    NoCoverage,
    /// Timed out, ran out of memory or crashed: PIT counts these as detected
    Other,
}

#[derive(Debug, Clone, Serialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct Mutant {
    pub class: String,
    pub method: String,
    pub line: u32,
    /// Short name, e.g. "Negate conditionals"
    pub mutator: String,
    pub description: String,
    pub status: MutantStatus,
    pub detected: bool,
    /// e.g. "VulnerableServiceTest.trovaUnUtenteEsistente()"
    pub killing_test: Option<String>,
    /// e.g. "VulnerableService.java", to find the source
    #[serde(skip)]
    pub source_file: String,
    /// The line as written in the project, trimmed
    pub original_line: Option<String>,
    /// The same line as PIT changed it, rebuilt from the description; null when that would be a guess
    pub mutated_line: Option<String>,
}

#[derive(Debug, Serialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct ClassScore {
    pub class: String,
    pub mutants: u32,
    pub killed: u32,
    pub survived: u32,
    pub no_coverage: u32,
    /// Percent, null without mutants
    pub score: Option<u32>,
}

#[derive(Debug, Serialize, TS)]
#[ts(export)]
#[serde(rename_all = "camelCase")]
pub struct MutationReport {
    pub mutants: u32,
    pub killed: u32,
    pub survived: u32,
    pub no_coverage: u32,
    /// Timed out, memory and run errors
    pub other: u32,
    /// PIT's mutation score: detected / all mutants, in percent
    pub score: Option<u32>,
    /// Detected / mutants that some test runs, in percent
    pub test_strength: Option<u32>,
    pub classes: Vec<ClassScore>,
    /// Survived first, then no coverage, then the rest
    pub list: Vec<Mutant>,
}

fn percent(part: u32, whole: u32) -> Option<u32> {
    (whole > 0).then(|| part * 100 / whole)
}

/*
    Parse target/pit-reports/mutations.xml
*/

// shortcut: reads PIT's fixed XML layout by text search, not with an XML parser; switch to quick-xml if PIT changes it
pub fn parse_pit_mutations(text: &str) -> Result<MutationReport, String> {
    if !text.contains("<mutations") {
        return Err("mutations.xml is not a PIT report".to_string());
    }
    // "<mutation " with the space, so the root <mutations> does not match
    let mut list = text
        .split("<mutation ")
        .skip(1)
        .map(parse_mutant)
        .collect::<Result<Vec<_>, _>>()?;

    let order = |m: &Mutant| match m.status {
        MutantStatus::Survived => 0,
        MutantStatus::NoCoverage => 1,
        _ => 2,
    };
    list.sort_by(|a, b| (order(a), &a.class, a.line).cmp(&(order(b), &b.class, b.line)));

    let count = |items: &[&Mutant], status: MutantStatus| items.iter().filter(|m| m.status == status).count() as u32;
    let all: Vec<&Mutant> = list.iter().collect();
    let detected = all.iter().filter(|m| m.detected).count() as u32;
    let mutants = all.len() as u32;
    let no_coverage = count(&all, MutantStatus::NoCoverage);

    let mut names: Vec<&str> = list.iter().map(|m| m.class.as_str()).collect();
    names.sort();
    names.dedup();
    let mut classes: Vec<ClassScore> = names
        .into_iter()
        .map(|name| {
            let items: Vec<&Mutant> = list.iter().filter(|m| m.class == name).collect();
            ClassScore {
                class: name.to_string(),
                mutants: items.len() as u32,
                killed: count(&items, MutantStatus::Killed),
                survived: count(&items, MutantStatus::Survived),
                no_coverage: count(&items, MutantStatus::NoCoverage),
                score: percent(items.iter().filter(|m| m.detected).count() as u32, items.len() as u32),
            }
        })
        .collect();
    // Weakest class first
    classes.sort_by_key(|c| c.score);

    Ok(MutationReport {
        mutants,
        killed: count(&all, MutantStatus::Killed),
        survived: count(&all, MutantStatus::Survived),
        no_coverage,
        other: count(&all, MutantStatus::Other),
        score: percent(detected, mutants),
        test_strength: percent(detected, mutants - no_coverage),
        classes,
        list,
    })
}

fn parse_mutant(chunk: &str) -> Result<Mutant, String> {
    let body = &chunk[..chunk.find("</mutation>").ok_or("mutations.xml is cut short")?];
    // The split ate "<mutation ": put the space back so every attribute starts with one
    let open = format!(" {}", &body[..body.find('>').unwrap_or(body.len())]);

    let status = match attribute(&open, "status")? {
        "KILLED" => MutantStatus::Killed,
        "SURVIVED" => MutantStatus::Survived,
        "NO_COVERAGE" => MutantStatus::NoCoverage,
        _ => MutantStatus::Other,
    };
    let line = element(body, "lineNumber")
        .unwrap_or_default()
        .parse()
        .map_err(|_| "mutations.xml: a lineNumber is not a number".to_string())?;

    Ok(Mutant {
        class: element(body, "mutatedClass").ok_or("mutations.xml: a mutation has no mutatedClass")?,
        method: element(body, "mutatedMethod").unwrap_or_default(),
        line,
        mutator: mutator_name(&element(body, "mutator").unwrap_or_default()),
        description: element(body, "description").unwrap_or_default(),
        status,
        detected: attribute(&open, "detected")? == "true",
        killing_test: element(body, "killingTest").filter(|t| !t.is_empty()).map(|t| test_name(&t)),
        source_file: element(body, "sourceFile").unwrap_or_default(),
        original_line: None,
        mutated_line: None,
    })
}

fn attribute<'a>(tag: &'a str, name: &str) -> Result<&'a str, String> {
    for quote in ['\'', '"'] {
        let key = format!(" {name}={quote}");
        if let Some(start) = tag.find(&key) {
            let value = &tag[start + key.len()..];
            return Ok(&value[..value.find(quote).unwrap_or(value.len())]);
        }
    }
    Err(format!("mutations.xml: a mutation has no {name}"))
}

/// Text of <name>…</name>; None when missing, "" for <name/>.
fn element(body: &str, name: &str) -> Option<String> {
    if body.contains(&format!("<{name}/>")) {
        return Some(String::new());
    }
    let open = format!("<{name}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&format!("</{name}>"))? + start;
    Some(unescape(&body[start..end]))
}

fn unescape(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

/// "org.pitest….NegateConditionalsMutator" -> "Negate conditionals"
fn mutator_name(full: &str) -> String {
    let short = full.rsplit('.').next().unwrap_or(full);
    let short = short.find("Mutator").map_or(short, |i| &short[..i]);
    let mut name = String::new();
    for (i, c) in short.chars().enumerate() {
        if c.is_uppercase() && i > 0 {
            name.push(' ');
            name.extend(c.to_lowercase());
        } else {
            name.push(c);
        }
    }
    if name.is_empty() { full.to_string() } else { name }
}

/// "a.FooTest.[engine:junit-jupiter]/[class:a.FooTest]/[method:bar()]" -> "FooTest.bar()"
fn test_name(full: &str) -> String {
    let Some(start) = full.find(".[") else { return full.to_string() };
    let class = full[..start].rsplit('.').next().unwrap_or(&full[..start]);
    let method = full.rsplit('/').find_map(|part| {
        let part = part.strip_prefix('[')?.strip_suffix(']')?;
        let (kind, name) = part.split_once(':')?;
        matches!(kind, "method" | "test-template" | "test-factory").then_some(name)
    });
    match method {
        Some(method) => format!("{class}.{method}"),
        None => class.to_string(),
    }
}

/*
    Tests
*/

#[cfg(test)]
mod tests {
    use super::*;

    const REPORT: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<mutations partial="true">
<mutation detected='true' status='KILLED' numberOfTestsRun='1'><sourceFile>Shop.java</sourceFile><mutatedClass>com.shop.Shop</mutatedClass><mutatedMethod>pay</mutatedMethod><methodDescription>(I)Z</methodDescription><lineNumber>12</lineNumber><mutator>org.pitest.mutationtest.engine.gregor.mutators.NegateConditionalsMutator</mutator><indexes><index>5</index></indexes><blocks><block>0</block></blocks><killingTest>com.shop.ShopTest.[engine:junit-jupiter]/[class:com.shop.ShopTest]/[method:paga()]</killingTest><description>negated conditional</description></mutation>
<mutation detected='false' status='SURVIVED' numberOfTestsRun='1'><sourceFile>Shop.java</sourceFile><mutatedClass>com.shop.Shop</mutatedClass><mutatedMethod>pay</mutatedMethod><methodDescription>(I)Z</methodDescription><lineNumber>12</lineNumber><mutator>org.pitest.mutationtest.engine.gregor.mutators.ConditionalsBoundaryMutator</mutator><indexes><index>5</index></indexes><blocks><block>0</block></blocks><killingTest/><description>changed conditional boundary</description></mutation>
<mutation detected='false' status='NO_COVERAGE' numberOfTestsRun='0'><sourceFile>Web.java</sourceFile><mutatedClass>com.shop.Web</mutatedClass><mutatedMethod>&lt;init&gt;</mutatedMethod><methodDescription>()V</methodDescription><lineNumber>3</lineNumber><mutator>org.pitest.mutationtest.engine.gregor.mutators.VoidMethodCallMutator</mutator><indexes><index>1</index></indexes><blocks><block>0</block></blocks><killingTest/><description>removed call to a &amp; b</description></mutation>
<mutation detected='true' status='TIMED_OUT' numberOfTestsRun='1'><sourceFile>Web.java</sourceFile><mutatedClass>com.shop.Web</mutatedClass><mutatedMethod>loop</mutatedMethod><methodDescription>()V</methodDescription><lineNumber>9</lineNumber><mutator>org.pitest.mutationtest.engine.gregor.mutators.IncrementsMutator</mutator><indexes><index>1</index></indexes><blocks><block>0</block></blocks><killingTest/><description>Changed increment from 1 to -1</description></mutation>
</mutations>"#;

    #[test]
    fn totali_e_punteggio() {
        let r = parse_pit_mutations(REPORT).unwrap();
        assert_eq!((r.mutants, r.killed, r.survived, r.no_coverage, r.other), (4, 1, 1, 1, 1));
        // Killed and timed out are detected: 2 of 4, and 2 of the 3 that some test runs
        assert_eq!(r.score, Some(50));
        assert_eq!(r.test_strength, Some(66));
    }

    #[test]
    fn sopravvissuti_per_primi() {
        let r = parse_pit_mutations(REPORT).unwrap();
        assert_eq!(r.list[0].status, MutantStatus::Survived);
        assert_eq!(r.list[1].status, MutantStatus::NoCoverage);
        let first = &r.list[0];
        assert_eq!((first.class.as_str(), first.method.as_str(), first.line), ("com.shop.Shop", "pay", 12));
        assert_eq!(first.mutator, "Conditionals boundary");
        assert_eq!(first.killing_test, None);
    }

    #[test]
    fn nomi_leggibili_e_testo_decodificato() {
        let r = parse_pit_mutations(REPORT).unwrap();
        let killed = r.list.iter().find(|m| m.status == MutantStatus::Killed).unwrap();
        assert_eq!(killed.mutator, "Negate conditionals");
        assert_eq!(killed.killing_test.as_deref(), Some("ShopTest.paga()"));
        let web = &r.list[1];
        assert_eq!(web.method, "<init>");
        assert_eq!(web.description, "removed call to a & b");
    }

    #[test]
    fn punteggio_per_classe() {
        let r = parse_pit_mutations(REPORT).unwrap();
        let shop = r.classes.iter().find(|c| c.class == "com.shop.Shop").unwrap();
        assert_eq!((shop.mutants, shop.killed, shop.survived, shop.score), (2, 1, 1, Some(50)));
        let web = r.classes.iter().find(|c| c.class == "com.shop.Web").unwrap();
        assert_eq!((web.no_coverage, web.score), (1, Some(50)));
    }

    #[test]
    fn report_vuoto_e_non_valido() {
        let r = parse_pit_mutations("<mutations partial=\"false\"></mutations>").unwrap();
        assert_eq!((r.mutants, r.score, r.test_strength), (0, None, None));
        assert!(parse_pit_mutations("<html></html>").is_err());
        assert!(parse_pit_mutations("<mutations><mutation detected='true' status='KILLED'><mutatedClass>A</mutatedClass>").is_err());
    }

    #[test]
    fn nomi_dei_mutatori_e_dei_test() {
        assert_eq!(mutator_name("org.pitest.x.VoidMethodCallMutator"), "Void method call");
        assert_eq!(mutator_name("org.pitest.x.RemoveConditionalMutator_EQUAL_ELSE"), "Remove conditional");
        assert_eq!(
            test_name("a.FooTest.[engine:junit-jupiter]/[class:a.FooTest]/[test-template:f(java.lang.String)]/[test-template-invocation:#1]"),
            "FooTest.f(java.lang.String)"
        );
        assert_eq!(test_name("a.FooTest.bar"), "a.FooTest.bar");
    }
}
