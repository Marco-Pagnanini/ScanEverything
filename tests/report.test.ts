import assert from "node:assert/strict";
import { test } from "node:test";
import { academicYear, buildReport, codeListing, defaultExploits, esc, lineCoverage, taintGraph } from "../src/lib/report.ts";

const finding = (over: object) => ({
    tool: "spotbugs",
    rule: "RULE",
    title: "Title",
    severity: "medium",
    security: true,
    cwe: null,
    file: null,
    line: null,
    cve: null,
    package: null,
    description: null,
    kind: "static",
    flow: [],
    ...over,
});

const step = (name: string, over: object = {}) => ({ name, status: "ok", findings: 0, metric: null, detail: null, ...over });

const input = (over: object = {}) =>
    ({
        project: "vulnapp",
        report: { steps: [step("Build"), step("SpotBugs", { findings: 1 })], findings: [finding({ severity: "high", cwe: "CWE-89" })] },
        mutation: null,
        tools: [],
        exploits: [],
        student: "",
        date: new Date(2026, 11, 15),
        ...over,
    }) as Parameters<typeof buildReport>[0];

const sections = (html: string) => [...html.matchAll(/<section class="flow" data-n="([^"]+)"/g)].map((m) => m[1]);

test("sections without data are left out", () => {
    assert.deepEqual(sections(buildReport(input())), ["2", "3", "A"]);
    const full = buildReport(
        input({
            report: { steps: [step("JaCoCo", { metric: "88% lines" })], findings: [finding({ severity: "high" })] },
            exploits: [finding({ severity: "high" })],
        }),
    );
    assert.deepEqual(sections(full), ["2", "3", "4", "6", "A"]);
    assert.ok(!buildReport(input()).includes("Static and dynamic overlap"), "no Venn without dynamic findings");
});

test("finding text is escaped everywhere it appears", () => {
    const evil = finding({ title: '<img src=x onerror="alert(1)">', description: "<script>x</script>", rule: "a&b", severity: "high" });
    const html = buildReport(input({ report: { steps: [], findings: [evil] }, exploits: [evil], student: "<b>me</b>" }));
    assert.ok(!html.includes("<img src=x"));
    assert.ok(!html.includes("<script>x</script>"));
    assert.ok(!html.includes("<b>me</b>"));
    assert.ok(html.includes("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;"));
    assert.equal(esc(`a"b'<`), "a&quot;b&#39;&lt;");
});

test("every page gets the footer: the pager adds one to the cover and to each page it builds", () => {
    const html = buildReport(input());
    assert.match(html, /pages\.forEach\(function \(p, i\) \{[\s\S]*var rf = el\("div", "rf"\)[\s\S]*p\.page\.appendChild\(rf\)/);
    assert.match(html, /<div class="page cover">/);
    assert.equal((html.match(/<section class="flow"/g) ?? []).length, 3);
    assert.ok(html.includes("Security Testing 2026/2027 · vulnapp"));
});

test("default exploitations are the worst security findings, confirmed ones first", () => {
    const a = finding({ severity: "high", cwe: "CWE-89", file: "A.java", line: 3 });
    const b = finding({ severity: "high", cwe: "CWE-79", file: "B.java", line: 9 });
    const proof = finding({ kind: "dynamic", tool: "zap", severity: "high", cwe: "CWE-79", file: "B.java", line: 9 });
    const low = finding({ severity: "low" });
    const crit = finding({ severity: "critical", security: false });
    assert.deepEqual(defaultExploits([a, low, b, proof, crit] as never).slice(0, 2), [b, a]);
});

test("the report covers only the chosen severities and says so", () => {
    const hi = finding({ severity: "high", title: "Kept high" });
    const lo = finding({ severity: "low", title: "Dropped low" });
    const html = buildReport(input({ report: { steps: [], findings: [hi, lo] }, severities: ["critical", "high"] }));
    assert.ok(html.includes("Severities included in this report: Critical, High."));
    assert.ok(!html.includes("Dropped low"));
    assert.ok(!html.includes('class="sv sv-low"'));
    assert.ok(buildReport(input({ report: { steps: [], findings: [hi, lo] } })).includes('class="sv sv-low"'));
});

test("coverage and academic year", () => {
    assert.equal(lineCoverage([step("JaCoCo", { metric: "72% lines" })] as never), 72);
    assert.equal(lineCoverage([step("JaCoCo", { metric: "72% lines", status: "failed" })] as never), null);
    assert.equal(academicYear(new Date(2026, 11, 15)), "2026/2027");
    assert.equal(academicYear(new Date(2027, 1, 1)), "2026/2027");
});

test("a finding with a taint flow gets the graph, sink in red, and the step table", () => {
    const flow = [
        { file: "A.java", line: 12, code: 'String id = req.getParameter("id");', message: "Source" },
        { file: "A.java", line: 20, code: null, message: "<b>propagates</b>" },
        { file: "A.java", line: 30, code: "st.executeQuery(q);", message: "Sink" },
    ];
    const svg = taintGraph(flow);
    assert.equal((svg.match(/<rect /g) ?? []).length, 3);
    assert.match(svg, /stroke="#cf2d4c"[^>]*\/><text[^>]*>Sink · line 30/);
    const f = finding({ severity: "high", flow });
    const html = buildReport(input({ report: { steps: [], findings: [f] }, exploits: [f] }));
    assert.ok(html.includes('<svg class="tg"'));
    assert.ok(html.includes("&lt;b&gt;propagates&lt;/b&gt;"));
    assert.ok(!buildReport(input({ exploits: [finding({ severity: "high" })] })).includes('<svg class="tg"'), "no graph without a flow");
});

test("the code listing marks the vulnerable line", () => {
    const html = codeListing({ from: 21, lines: ["a();", "<x>", "c();"] }, 22);
    assert.match(html, /<div class="cl vuln"><span class="ln">22<\/span><span>&lt;x&gt;<\/span>/);
    assert.equal(codeListing(undefined, 3), "");
});

test("tools show their command and JaCoCo its packages", () => {
    const tools = [{ id: "s", name: "Semgrep", kind: "static", description: "d", needs: [], output: "sarif", env: [], source: null, command: "semgrep scan --dataflow-traces {project}" }];
    const steps = [
        step("Semgrep", { findings: 0 }),
        step("JaCoCo", { metric: "50% lines", coverage: [{ name: "com.a", linesCovered: 3, linesMissed: 1, branchesCovered: 0, branchesMissed: 0 }] }),
    ];
    const html = buildReport(input({ tools, report: { steps, findings: [finding({})] } }));
    assert.ok(html.includes("semgrep scan --dataflow-traces {project}"));
    assert.match(html, /<td>com\.a<\/td>[\s\S]*?75%[\s\S]*?3 \/ 4[\s\S]*?n\/a/);
});
