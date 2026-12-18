import assert from "node:assert/strict";
import { test } from "node:test";
import { blindSpots, classRisks, frontierCallout, frontierOf, frontierTable, liveMarks, surfaceRows, treemap } from "../src/lib/figures.ts";
import { buildReport, onePerPath } from "../src/lib/report.ts";

const finding = (over: object) => ({
    tool: "CodeQL",
    rule: "java/sql-injection",
    title: "SQL injection",
    severity: "high",
    security: true,
    cwe: "CWE-89",
    file: null,
    line: null,
    cve: null,
    package: null,
    description: null,
    kind: "static",
    flow: [],
    ...over,
});
const hit = (nr: number, ci: number, mb = 0, cb = 0) => ({ nr, mi: ci ? 0 : 3, ci, mb, cb });
const step = (name: string, over: object = {}) => ({ name, status: "ok", findings: 0, metric: null, detail: null, coverage: [], lines: [], urls: [], ...over });

const flow = [
    { file: "src/main/java/app/Web.java", line: 10, code: "param(ex)", message: "Source" },
    { file: "src/main/java/app/Service.java", line: 22, code: "executeQuery(q)", message: "Sink" },
];
const tests = { files: [{ file: "app/Web.java", lines: [hit(10, 4)] }, { file: "app/Service.java", lines: [hit(22, 0)] }] };

test("taint nodes take the colour of their line and the badges of the other tools", () => {
    const mutation = { list: [{ class: "app.Service", line: 22, status: "survived" }] } as never;
    const marks = liveMarks(flow, { tests, fuzz: { files: [{ file: "app/Service.java", lines: [hit(22, 2)] }] }, mutation, confirmed: "Jazzer" })!;
    assert.equal(marks[0].fill, "#e3f4ea");
    // the tests never run the sink, the fuzzer does: executed
    assert.equal(marks[1].dash, undefined);
    assert.equal(liveMarks(flow, { tests, fuzz: null, mutation: null, confirmed: null })![1].dash, true);
    assert.deepEqual(marks[1].badges.map((b) => b.text), ["fuzzer", "1 mutant alive", "Jazzer confirmed"]);
    assert.equal(liveMarks(flow, { tests: null, fuzz: null, mutation: null, confirmed: null }), null);
});

test("treemap areas follow the sizes and fill the box", () => {
    const rects = treemap([6, 3, 1], { x: 0, y: 0, w: 100, h: 50 });
    const areas = rects.map((r) => Math.round(r.w * r.h));
    assert.deepEqual(areas, [3000, 1500, 500]);
    for (const r of rects) assert.ok(r.x >= 0 && r.y >= 0 && r.x + r.w <= 100.001 && r.y + r.h <= 50.001);
});

test("class risk weighs security warnings by severity, coverage and mutation score", () => {
    const report = {
        steps: [step("JaCoCo", { lines: [{ file: "app/Service.java", lines: [hit(1, 3), hit(2, 0)] }, { file: "app/Other.java", lines: [hit(1, 1)] }] })],
        findings: [finding({ file: "src/main/java/app/Service.java", severity: "critical" }), finding({ file: "src/main/java/app/sub/Service.java" })],
    } as never;
    const mutation = { classes: [{ class: "app.Service", mutants: 4, killed: 2 }] } as never;
    const [c, other] = classRisks(report, mutation);
    // only the critical one is in app/Service.java, all the weight: 100 x 10/10 x (1 - 0.5) x (1 - 0.5)
    assert.deepEqual([c.file, c.weight, c.risk], ["app/Service.java", 10, 25]);
    assert.equal(other.risk, 0);
});

test("endpoints get the warnings whose flow starts in their handler, and ZAP's visits", () => {
    const endpoint = (route: string, line: number) => ({ route, verb: null, handler: "app.Web", file: "src/main/java/app/Web.java", line, via: "createContext" });
    const report = {
        steps: [step("ZAP", { urls: ["http://localhost:8099/user?name=a", "http://localhost:8099/"] })],
        findings: [finding({ flow })],
        endpoints: [endpoint("/", 5), endpoint("/user", 9), endpoint("/cover", 30)],
    } as never;
    const rows = surfaceRows(report);
    assert.deepEqual(rows.map((r) => [r.endpoint.route, r.attacked, r.findings.length]), [["/", true, 0], ["/user", true, 1], ["/cover", false, 0]]);
});

test("the frontier is the edges from code that ran to code that never did", () => {
    const method = {
        class: "app.Service",
        file: "app/Service.java",
        method: "check(int)",
        blocks: [0, 1, 2].map((id) => ({ id, lines: [20 + id], decision: id === 0, code: "", condition: id === 0 ? "if (!rs.next()) return null;" : "" })),
        edges: [{ from: 0, to: 1, kind: "next" }, { from: 0, to: 2, kind: "branch" }],
        calls: [],
    };
    const cov = { files: [{ file: "app/Service.java", lines: [hit(20, 3, 1, 1), hit(21, 2), hit(22, 0)] }] };
    const f = frontierOf(method, cov);
    // the condition ran but always went the same way
    assert.deepEqual(f.states, ["partial", "run", "never"]);
    assert.deepEqual(f.untaken, [{ from: 0, to: 2, kind: "branch" }]);
    assert.ok(frontierTable(f).includes("depends on data stored in the database"));
    assert.ok(frontierCallout(f).includes("Coverage frontier · L20"));
    const report = { steps: [], findings: [finding({ file: "src/main/java/app/Service.java", line: 22 }), finding({ file: "src/main/java/app/Service.java", line: 21 })] } as never;
    assert.equal(blindSpots(report, cov).length, 1);
});

test("parts switched off in the Export dialog leave the report", () => {
    const report = {
        steps: [step("JaCoCo", { metric: "50% lines", lines: [{ file: "app/Service.java", lines: [hit(22, 1)] }] })],
        findings: [finding({ file: "src/main/java/app/Service.java", line: 22 })],
        endpoints: [{ route: "/user", verb: null, handler: "app.Web", file: "src/main/java/app/Web.java", line: 1, via: "web.xml" }],
        methods: [],
    } as never;
    const input = { project: "p", report, mutation: null, tools: [], exploits: [], student: "", date: new Date(2026, 11, 18) };
    const all = buildReport(input);
    assert.ok(all.includes("Attack surface") && all.includes("Risk heatmap") && all.includes('class="theory"') && all.includes("All warnings"));
    const none = buildReport({ ...input, include: { surface: false, heatmap: false, theory: false, appendix: false } });
    assert.ok(!none.includes("Attack surface") && !none.includes("Risk heatmap") && !none.includes('class="theory"') && !none.includes("All warnings"));
});

test("an endpoint reaches the warnings in the methods its handler calls", () => {
    const method = (cls: string, file: string, name: string, lines: number[], calls: string[]) => ({
        class: cls,
        file,
        method: `${name}()`,
        blocks: [{ id: 0, lines, decision: false, code: "", condition: "" }],
        edges: [],
        calls,
    });
    const report = {
        steps: [],
        findings: [finding({ file: "src/main/java/app/Service.java", line: 23 })],
        endpoints: [
            { route: "/user", verb: null, handler: "app.Web", file: "src/main/java/app/Web.java", line: 44, via: "createContext" },
            { route: "/cover", verb: null, handler: "app.Web", file: "src/main/java/app/Web.java", line: 53, via: "createContext" },
        ],
        methods: [
            method("app.Web", "app/Web.java", "lambda$main$1", [45, 46], ["app.Service.userExists"]),
            method("app.Web", "app/Web.java", "lambda$main$2", [54], ["app.Service.openCover"]),
            method("app.Service", "app/Service.java", "userExists", [22, 23, 24], []),
            method("app.Service", "app/Service.java", "openCover", [29], []),
        ],
    } as never;
    assert.deepEqual(surfaceRows(report).map((r) => [r.endpoint.route, r.findings.length]), [["/user", 1], ["/cover", 0]]);
});

test("a dynamic alert counts once per path, whatever the query", () => {
    const a = finding({ tool: "zap", title: "XSS", file: "http://localhost:8080/book?id=1" });
    const b = finding({ tool: "zap", title: "XSS", file: "http://localhost:8080/book?id=2" });
    const c = finding({ tool: "zap", title: "XSS", file: "http://localhost:8080/cart" });
    const d = finding({ file: "src/main/java/app/A.java" });
    assert.deepEqual(onePerPath([a, b, c, d, d]), [a, c, d, d]);
});
