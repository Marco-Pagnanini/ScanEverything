use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Serialize;
use ts_rs::TS;

/*
    Control flow graph of each method, from the bytecode (javap), the same code JaCoCo measures.
    Blocks carry their source lines, so the report can colour them with line coverage.
*/

#[derive(Debug, Clone, Serialize, PartialEq, TS)]
#[ts(export)]
pub struct CfgBlock {
    pub id: u32,
    /// Source lines of the block's instructions, in order
    pub lines: Vec<u32>,
    /// The block ends with a condition or a switch
    pub decision: bool,
    /// The source text of the block's first line, trimmed; empty when the source is not found
    pub code: String,
    /// For a decision, the source text of its last line: the condition
    pub condition: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, TS)]
#[ts(export)]
pub struct CfgEdge {
    pub from: u32,
    pub to: u32,
    /// "next" (falls through), "jump" (goto), "branch" (a condition or switch case), "exception" (to a catch)
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, PartialEq, TS)]
#[ts(export)]
pub struct MethodCfg {
    /// "com.example.app.Service"
    pub class: String,
    /// Source path from the source root, as JaCoCo writes it: "com/example/app/Service.java"
    pub file: String,
    /// "userExists(java.lang.String)"
    pub method: String,
    pub blocks: Vec<CfgBlock>,
    pub edges: Vec<CfgEdge>,
    /// Methods it calls, "com.example.app.Dao.find", for the call graph behind the attack surface map
    pub calls: Vec<String>,
}

/// Every method of every class under `classes`; empty when javap is missing or fails.
pub fn methods(classes: &Path, project: &Path) -> Vec<MethodCfg> {
    let mut names = Vec::new();
    class_names(classes, classes, &mut names);
    let mut out = Vec::new();
    for chunk in names.chunks(200) {
        let Ok(result) = Command::new("javap").args(["-c", "-l", "-p", "-cp"]).arg(classes).args(chunk).output() else {
            return Vec::new();
        };
        out.extend(parse_javap(&String::from_utf8_lossy(&result.stdout)));
    }
    for method in &mut out {
        let Some(source) = source_of(project, &method.file) else { continue };
        for block in &mut method.blocks {
            let text = |line: u32| source.get(line as usize - 1).map(|l| l.trim().to_string()).unwrap_or_default();
            if let Some(&line) = block.lines.first() {
                block.code = text(line);
            }
            if let (true, Some(&line)) = (block.decision, block.lines.last()) {
                block.condition = text(line);
            }
        }
    }
    out
}

fn class_names(root: &Path, dir: &Path, out: &mut Vec<String>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for path in entries.flatten().map(|e| e.path()) {
        if path.is_dir() {
            class_names(root, &path, out);
        } else if path.extension().is_some_and(|e| e == "class") {
            let rel = path.strip_prefix(root).unwrap_or(&path).with_extension("");
            out.push(rel.to_string_lossy().replace(['/', '\\'], "."));
        }
    }
}

fn source_of(project: &Path, file: &str) -> Option<Vec<String>> {
    let roots: [PathBuf; 3] = [project.join("src/main/java"), project.join("src"), project.to_path_buf()];
    roots
        .iter()
        .find_map(|root| std::fs::read_to_string(root.join(file)).ok())
        .map(|text| text.lines().map(String::from).collect())
}

struct Insn {
    offset: u32,
    op: String,
    /// Jump targets: a branch or goto target, or every switch case
    targets: Vec<u32>,
}

#[derive(Default)]
struct Method {
    name: String,
    insns: Vec<Insn>,
    calls: Vec<String>,
    lines: Vec<(u32, u32)>,
    handlers: Vec<(u32, u32, u32)>,
}

fn number(s: &str) -> Option<u32> {
    s.trim().parse().ok()
}

/// Parses `javap -c -l -p` output into the CFG of each method with code.
pub fn parse_javap(text: &str) -> Vec<MethodCfg> {
    let mut out = Vec::new();
    let (mut class, mut file) = (String::new(), String::new());
    let mut method: Option<Method> = None;
    let mut section = "";
    let mut switch: Option<usize> = None;
    let finish = |m: Option<Method>, class: &str, file: &str, out: &mut Vec<MethodCfg>| {
        if let Some(cfg) = m.and_then(|m| build(m, class, file)) {
            out.push(cfg);
        }
    };

    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(rest) = line.strip_prefix("Compiled from \"") {
            // the last method of the previous class ends here, before `file` changes
            finish(method.take(), &class, &file, &mut out);
            file = rest.trim_end_matches('"').to_string();
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        let words: Vec<&str> = trimmed.split_whitespace().collect();
        if indent == 0 && trimmed.ends_with('{') && words.iter().any(|w| *w == "class" || *w == "interface" || *w == "enum") {
            finish(method.take(), &class, &file, &mut out);
            let name = words.iter().skip_while(|w| !["class", "interface", "enum"].contains(w)).nth(1).unwrap_or(&"");
            class = name.split('<').next().unwrap_or(name).to_string();
            let source = file.rsplit('/').next().unwrap_or(&file).to_string();
            file = match class.rsplit_once('.') {
                Some((package, _)) => format!("{}/{source}", package.replace('.', "/")),
                None => source,
            };
            continue;
        }
        if indent == 2 && trimmed.ends_with(';') {
            finish(method.take(), &class, &file, &mut out);
            let head = trimmed.split(" throws ").next().unwrap_or(trimmed).trim_end_matches(';');
            let (before, args) = head.split_once('(').unwrap_or((head, ")"));
            let name = before.rsplit(' ').next().unwrap_or(before);
            method = Some(Method { name: format!("{}({args}", name.rsplit('.').next().unwrap_or(name)), ..Default::default() });
            section = "";
            continue;
        }
        let Some(m) = method.as_mut() else { continue };
        match trimmed {
            "Code:" => section = "code",
            "LineNumberTable:" => section = "lines",
            "Exception table:" => section = "handlers",
            "LocalVariableTable:" | "LocalVariableTypeTable:" | "StackMapTable:" => section = "",
            _ => {}
        }
        match section {
            "code" if switch.is_some() => {
                if trimmed == "}" {
                    switch = None;
                } else if let Some(target) = trimmed.split(':').nth(1).and_then(number) {
                    m.insns[switch.unwrap()].targets.push(target);
                }
            }
            "code" => {
                let Some((offset, rest)) = trimmed.split_once(": ") else { continue };
                let Some(offset) = number(offset) else { continue };
                let mut words = rest.split_whitespace();
                let op = words.next().unwrap_or("").to_string();
                let mut targets = Vec::new();
                if op.starts_with("if") || op.starts_with("goto") || op == "jsr" {
                    targets.extend(words.next().and_then(number));
                }
                // "// Method com/a/Dao.find:(I)V", or "// Method helper:()V" for this class
                if let Some(target) = rest.split("// Method ").nth(1).or_else(|| rest.split("// InterfaceMethod ").nth(1)) {
                    let name = target.split(':').next().unwrap_or("").replace('/', ".").replace('"', "");
                    let name = if name.contains('.') { name } else { format!("{class}.{name}") };
                    if !m.calls.contains(&name) {
                        m.calls.push(name);
                    }
                }
                if op == "tableswitch" || op == "lookupswitch" {
                    switch = Some(m.insns.len());
                }
                m.insns.push(Insn { offset, op, targets });
            }
            "lines" => {
                if let Some((l, o)) = trimmed.strip_prefix("line ").and_then(|r| r.split_once(':')) {
                    if let (Some(l), Some(o)) = (number(l), number(o)) {
                        m.lines.push((o, l));
                    }
                }
            }
            "handlers" => {
                let n: Vec<u32> = trimmed.split_whitespace().take(3).filter_map(number).collect();
                if n.len() == 3 {
                    m.handlers.push((n[0], n[1], n[2]));
                }
            }
            _ => {}
        }
    }
    finish(method, &class, &file, &mut out);
    out
}

fn is_conditional(op: &str) -> bool {
    op.starts_with("if") || op.ends_with("switch")
}

fn ends_flow(op: &str) -> bool {
    op.ends_with("return") || op == "athrow" || op.starts_with("goto")
}

fn build(m: Method, class: &str, file: &str) -> Option<MethodCfg> {
    if m.insns.is_empty() {
        return None;
    }
    // Leaders: the first instruction, every target, every catch, and what follows a jump or an exit
    let mut leaders = BTreeSet::from([m.insns[0].offset]);
    for (k, insn) in m.insns.iter().enumerate() {
        leaders.extend(&insn.targets);
        if (is_conditional(&insn.op) || ends_flow(&insn.op)) && k + 1 < m.insns.len() {
            leaders.insert(m.insns[k + 1].offset);
        }
    }
    leaders.extend(m.handlers.iter().map(|h| h.2));
    let block_of = |offset: u32| leaders.range(..=offset).count() as u32 - 1;
    let line_of = |offset: u32| m.lines.iter().filter(|(o, _)| *o <= offset).max_by_key(|(o, _)| *o).map(|(_, l)| *l);

    let mut blocks: Vec<CfgBlock> = (0..leaders.len() as u32)
        .map(|id| CfgBlock { id, lines: Vec::new(), decision: false, code: String::new(), condition: String::new() })
        .collect();
    let mut edges = Vec::new();
    for (k, insn) in m.insns.iter().enumerate() {
        let b = block_of(insn.offset);
        let block = &mut blocks[b as usize];
        if let Some(line) = line_of(insn.offset) {
            if !block.lines.contains(&line) {
                block.lines.push(line);
            }
        }
        let last = m.insns.get(k + 1).is_none_or(|next| leaders.contains(&next.offset));
        if !last {
            continue;
        }
        block.decision = is_conditional(&insn.op);
        let kind = if insn.op.starts_with("goto") { "jump" } else { "branch" };
        for &t in &insn.targets {
            edges.push(CfgEdge { from: b, to: block_of(t), kind: kind.into() });
        }
        if !ends_flow(&insn.op) && !insn.op.ends_with("switch") {
            if let Some(next) = m.insns.get(k + 1) {
                edges.push(CfgEdge { from: b, to: block_of(next.offset), kind: "next".into() });
            }
        }
    }
    for &(from, to, target) in &m.handlers {
        let tried: BTreeSet<u32> = m.insns.iter().filter(|i| i.offset >= from && i.offset < to).map(|i| block_of(i.offset)).collect();
        for b in tried {
            edges.push(CfgEdge { from: b, to: block_of(target), kind: "exception".into() });
        }
    }
    edges.dedup();
    Some(MethodCfg { class: class.to_string(), file: file.to_string(), method: m.name, blocks, edges, calls: m.calls })
}

/*
    Tests
*/

#[cfg(test)]
mod tests {
    use super::*;

    const JAVAP: &str = r#"Compiled from "Shop.java"
public class com.shop.Shop {
  public com.shop.Shop();
    Code:
         0: aload_0
         1: invokespecial #1                  // Method java/lang/Object."<init>":()V
         4: aload_0
         5: invokevirtual #2                  // Method helper:()V
         8: return
      LineNumberTable:
        line 3: 0

  public int price(int, boolean) throws java.io.IOException;
    Code:
         0: iload_2
         1: ifeq          9
         4: iload_1
         5: iconst_2
         6: idiv
         7: istore_1
         8: nop
         9: iload_1
        10: tableswitch   { // 0 to 1
                       0: 32
                       1: 34
                 default: 36
            }
        32: iconst_0
        33: ireturn
        34: iconst_1
        35: ireturn
        36: iload_1
        37: ireturn
      Exception table:
         from    to  target type
             4     8    36   Class java/lang/ArithmeticException
      LineNumberTable:
        line 6: 0
        line 7: 4
        line 9: 9
        line 10: 32
        line 11: 34
        line 12: 36
      LocalVariableTable:
        Start  Length  Slot  Name   Signature
            0      38     0  this   Lcom/shop/Shop;
}
"#;

    #[test]
    fn cfg_da_javap() {
        let got = parse_javap(JAVAP);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].calls, ["java.lang.Object.<init>", "com.shop.Shop.helper"]);
        assert_eq!((got[0].blocks.len(), got[0].edges.len()), (1, 0));
        let m = &got[1];
        assert_eq!((m.class.as_str(), m.file.as_str(), m.method.as_str()), ("com.shop.Shop", "com/shop/Shop.java", "price(int, boolean)"));
        let lines: Vec<Vec<u32>> = m.blocks.iter().map(|b| b.lines.clone()).collect();
        assert_eq!(lines, [vec![6], vec![7], vec![9], vec![10], vec![11], vec![12]]);
        assert!(m.blocks[0].decision && m.blocks[2].decision && !m.blocks[1].decision);
        let e = |from, to, kind: &str| CfgEdge { from, to, kind: kind.into() };
        for edge in [e(0, 2, "branch"), e(0, 1, "next"), e(1, 2, "next"), e(2, 3, "branch"), e(2, 4, "branch"), e(2, 5, "branch"), e(1, 5, "exception")] {
            assert!(m.edges.contains(&edge), "missing {edge:?} in {:?}", m.edges);
        }
        // returns end the flow
        assert!(!m.edges.iter().any(|x| x.from == 3 || x.from == 4));
    }

    #[test]
    fn last_method_keeps_its_own_file() {
        let next = "Compiled from \"Other.java\"\npublic class com.web.Other {\n}\n";
        let got = parse_javap(&format!("{JAVAP}{next}"));
        assert!(got.iter().all(|m| m.file == "com/shop/Shop.java"), "{:?}", got.iter().map(|m| &m.file).collect::<Vec<_>>());
    }
}
