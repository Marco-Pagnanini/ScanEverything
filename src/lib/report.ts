import type { Finding } from "../bindings/Finding";
import type { FlowStep } from "../bindings/FlowStep";
import type { SourceLines } from "../bindings/SourceLines";
import type { MutationReport } from "../bindings/MutationReport";
import type { ScanReport } from "../bindings/ScanReport";
import type { Severity } from "../bindings/Severity";
import type { StepResult } from "../bindings/StepResult";
import type { ToolInfo } from "../bindings/ToolInfo";
import { SEVERITIES, confirmed, cweUrl, inSeverities, severityCounts, whereOf } from "./findings.ts";
import {
    LIVE_LEGEND,
    type Coverage,
    type NodeMark,
    attackSurface,
    blindSpots,
    cfgGraph,
    cfgLegend,
    coverageOf,
    FRONTIER_THEORY,
    RISK_THEORY,
    frontierCallout,
    frontierMethods,
    frontierStats,
    frontierTable,
    liveMarks,
    livePills,
    liveTable,
    liveVerdict,
    provenBy,
    riskHeatmap,
    surfaceRows,
    type SurfaceRow,
} from "./figures.ts";

/*
    Course report: one self-contained HTML file of A4 pages.
    The builder writes the cover and one <section class="flow"> per chapter; the script inside the
    file pours each section into fixed 794x1123 pages, splits long tables and numbers the pages.
*/

export type ReportInput = {
    project: string;
    report: ScanReport;
    mutation: MutationReport | null;
    tools: ToolInfo[];
    /** The findings that get an exploitation block */
    exploits: Finding[];
    student: string;
    date: Date;
    /** Severities the report covers, as chosen on the Report page; empty or missing means all */
    severities?: Severity[];
    /** Source around the line of each exploited finding, when the file could be read */
    sources?: Map<Finding, SourceLines>;
    /** Parts the user switched off in the Export dialog; missing means included */
    include?: Partial<Record<ReportPart, boolean>>;
};

/** Kinds of content the Export dialog can leave out of the whole report. */
export const REPORT_PARTS = {
    taint: "Taint flow graphs, coloured with coverage, mutants and confirmations",
    surface: "Attack surface map: endpoints, what they reach, what ZAP attacked",
    heatmap: "Risk heatmap by package",
    frontier: "Fuzzer coverage frontier: control flow of the key methods",
    theory: "Theory asides and the theory appendix",
    appendix: "Appendix with every warning",
} as const;
export type ReportPart = keyof typeof REPORT_PARTS;

/** Default exploitation blocks: the worst security findings, those a dynamic tool confirmed first. */
export function defaultExploits(findings: Finding[], max = 5): Finding[] {
    const proven = confirmed(findings);
    return findings
        .filter((f) => f.security && (f.severity === "critical" || f.severity === "high"))
        .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || Number(proven.has(b)) - Number(proven.has(a)))
        .slice(0, max);
}

/* Text */
export function esc(value: string | number | null | undefined): string {
    return String(value ?? "")
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const ph = (text: string) => `<div class="ph-text">${esc(text)}</div>`;
const theory = (c: Ctx, html: string) => (on(c, "theory") ? `<div class="theory">${html}</div>` : "");
const on = (c: Ctx, part: ReportPart) => c.include?.[part] !== false;
const SEV_LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

export function academicYear(date: Date): string {
    const y = date.getFullYear();
    return date.getMonth() >= 8 ? `${y}/${y + 1}` : `${y - 1}/${y}`;
}

/** Line coverage from the JaCoCo step, e.g. "88% lines" -> 88. */
export function lineCoverage(steps: StepResult[]): number | null {
    for (const s of steps) {
        const m = s.status === "ok" ? s.metric?.match(/(\d+(?:\.\d+)?)% lines/) : null;
        if (m) return Number(m[1]);
    }
    return null;
}

/* Steps: the pipeline the run actually took */
const SUPPORT = ["Build", "Copy dependencies"];

type Lane = "build" | "static" | "dynamic";

function laneOf(step: StepResult, tools: ToolInfo[]): Lane {
    if (SUPPORT.includes(step.name)) return "build";
    if (step.name === "Start app") return "dynamic";
    const tool = tools.find((t) => t.name.toLowerCase() === step.name.toLowerCase());
    return tool && tool.kind !== "static" ? "dynamic" : "static";
}

function stepNote(step: StepResult): string {
    if (step.status === "failed") return "failed";
    if (step.status === "skipped") return "skipped";
    if (step.metric) return step.metric;
    if (SUPPORT.includes(step.name) || step.name === "Start app") return "done";
    return plural(step.findings, "finding");
}

/* Logo: the ghost, with a gradient id unique in the file */
export function logo(id: string, width: number, height: number): string {
    return `<svg width="${width}" height="${height}" viewBox="0 0 100 128" aria-hidden="true"><defs><linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4a8fe0"/><stop offset=".55" stop-color="#f2a6d2"/><stop offset="1" stop-color="#b13f7d"/></linearGradient></defs><path d="M0 50A50 50 0 0 1 100 50V112C100 121.5 92.5 128 83.5 128C76 128 71.5 122 66.7 122C61.5 122 57 128 50 128C43 128 38.5 122 33.3 122C28.5 122 24 128 16.5 128C7.5 128 0 121.5 0 112Z" fill="url(#${id})"/><ellipse cx="34" cy="52" rx="9" ry="12" fill="#fff"/><ellipse cx="66" cy="52" rx="9" ry="12" fill="#fff"/></svg>`;
}

/* Sections */
type Ctx = ReportInput & { proven: Set<Finding>; coverage: number | null; tests: Coverage | null; fuzz: Coverage | null };

function section(n: string, title: string, blocks: string[]): string {
    return `<section class="flow" data-n="${esc(n)}" data-title="${esc(title)}"><h2><span class="n">${esc(n)}</span>${esc(title)}</h2>${blocks.join("")}</section>`;
}

function chip(name: string, kind: string): string {
    return `<span class="chip ${kind === "static" ? "st" : "dy"}">${esc(name)}</span>`;
}

function toolsRan(c: Ctx): { name: string; kind: string }[] {
    return c.report.steps
        .filter((s) => s.status === "ok" && laneOf(s, c.tools) !== "build" && s.name !== "Start app")
        .map((s) => ({ name: s.name, kind: laneOf(s, c.tools) }));
}

function cover(c: Ctx): string {
    const findings = c.report.findings;
    const kpis = [
        [findings.length, "warnings"],
        [c.proven.size, "exploited (confirmed by a dynamic tool)"],
        [findings.filter((f) => f.security).length, "security warnings"],
        c.coverage !== null
            ? [`${c.coverage}%`, "line coverage"]
            : c.mutation?.score != null
              ? [`${c.mutation.score}%`, "mutation score"]
              : null,
    ].filter((k): k is [string | number, string] => k !== null);
    const ran = toolsRan(c);
    const day = c.date.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric" });
    const lead = `Results of ${plural(ran.length, "tool")} run on ${c.project}: static analysis of the code and its dependencies${
        ran.some((t) => t.kind !== "static") ? ", dynamic analysis of the running program" : ""
    }.`;
    return `<div class="page cover"><div class="pb">
<div class="cv-logo">${logo("lg-cover", 56, 72)}<div><div class="cv-word">Scan <b>Everything</b></div><div class="cv-sub">Security testing report · generated ${esc(day)}</div></div></div>
<div class="cv-main"><div class="cv-kicker">Vulnerabilities identification and exploitation</div><h1>${esc(c.project)}</h1><p class="cv-lead">${esc(lead)}</p>
<div class="cv-kpis">${kpis.map(([v, l]) => `<div><b>${esc(v)}</b><span>${esc(l)}</span></div>`).join("")}</div></div>
<table class="kv">
<tr><th>Student</th><td>${c.student.trim() ? esc(c.student.trim()) : '<span class="ph-inline">Name, surname, student ID</span>'}</td></tr>
<tr><th>Project material</th><td>${esc(c.project)} · <span class="ph-inline">XLS file name</span></td></tr>
<tr><th>Submission date</th><td><span class="ph-inline">dd/mm/yyyy</span></td></tr>
<tr><th>Use of generative AI</th><td><span class="ph-inline">Declare where and how generative AI was used</span></td></tr>
<tr><th>Tools</th><td>${ran.map((t) => chip(t.name, t.kind)).join("")}</td></tr>
</table></div></div>`;
}

function processSection(c: Ctx): string {
    const steps = c.report.steps;
    const box = (s: StepResult) =>
        `<div class="fl-step${s.status === "ok" ? "" : " off"}"><b>${esc(s.name)}</b><br>${esc(stepNote(s))}</div>`;
    const build = steps.filter((s) => laneOf(s, c.tools) === "build");
    const lane = (kind: "static" | "dynamic", label: string) => {
        const items = steps.filter((s) => laneOf(s, c.tools) === kind);
        return items.length ? `<div class="fl-lane ${kind === "static" ? "st" : "dy"}"><span class="fl-tag">${label}</span>${items.map(box).join('<span class="fl-arrow">→</span>')}</div>` : "";
    };
    const flow = `<figure><div class="flow">${build.length ? `<div class="fl-build">${build.map(box).join("")}</div><span class="fl-arrow">→</span>` : ""}<div class="fl-col">${lane("static", "Static")}${lane("dynamic", "Dynamic")}</div></div><figcaption>Figure 1. Steps of this run and what each produced.</figcaption></figure>`;

    const rows = steps
        .filter((s) => laneOf(s, c.tools) !== "build" && s.name !== "Start app")
        .map((s) => {
            const tool = c.tools.find((t) => t.name.toLowerCase() === s.name.toLowerCase());
            return `<tr><td class="nw"><b>${esc(s.name)}</b><div class="src">${esc(tool?.source ? "user manifest" : "built in")}</div></td><td>${chip(laneOf(s, c.tools), laneOf(s, c.tools))}</td><td>${esc(tool?.description ?? "")}${tool?.command ? `<div class="cmd">${esc(tool.command)}</div>` : ""}</td><td>${esc(stepNote(s))}</td></tr>`;
        });
    const table = rows.length
        ? `<h3>2.2 Tools</h3><table class="tb"><thead><tr><th>Tool</th><th>Type</th><th>What it does · command</th><th>Result</th></tr></thead><tbody>${rows.join("")}</tbody></table>`
        : "";

    return section("2", "Explanation of the adopted process", [
        `<h3>2.1 Process</h3>`,
        ph("Describe the process you followed: how you chose the tools, how you configured them and how you checked their warnings."),
        flow,
        table,
        theory(
            c,
            "<b>Static and dynamic analysis.</b> Static tools read the source code, the bytecode or the dependency list without running the program, so they can reach every path but report possible problems. Dynamic tools run the program with real inputs, so what they report did happen, but only on the paths those inputs reached.",
        ),
    ]);
}

function summarySection(c: Ctx): string {
    const findings = c.report.findings;
    const counts = severityCounts(findings);
    const tiles = `<div class="sev">${SEVERITIES.filter((s) => !c.severities?.length || c.severities.includes(s)).map((s) => `<div class="sv sv-${s}"><b>${counts[s]}</b><span>${SEV_LABEL[s]}</span></div>`).join("")}</div>`;

    const byCwe = new Map<string, number>();
    for (const f of findings) if (f.cwe) byCwe.set(f.cwe, (byCwe.get(f.cwe) ?? 0) + 1);
    const top = [...byCwe.entries()].sort((a, b) => b[1] - a[1]).slice(0, 10);
    const max = top[0]?.[1] ?? 1;
    const bars = top.length
        ? `<figure><div class="bars">${top
              .map(([cwe, n]) => `<div class="br"><span>${esc(cwe)}</span><div class="bt"><i style="width:${((n / max) * 100).toFixed(1)}%"></i></div><b>${n}</b></div>`)
              .join("")}</div><figcaption>Figure 2. Warnings by CWE${byCwe.size > top.length ? `, the ${top.length} most frequent of ${byCwe.size}` : ""}.</figcaption></figure>`
        : "";

    const tools = [...new Set(findings.map((f) => f.tool))];
    const toolRows = tools
        .map((tool) => {
            const items = findings.filter((f) => f.tool === tool);
            const n = severityCounts(items);
            return { tool, kind: items[0].kind, items, n };
        })
        .sort((a, b) => b.items.length - a.items.length)
        .map(
            (t) =>
                `<tr><td class="nw"><b>${esc(t.tool)}</b></td><td>${chip(t.kind, t.kind)}</td><td class="r">${t.items.length}</td><td class="r">${t.items.filter((f) => f.security).length}</td>${SEVERITIES.map((s) => `<td class="r">${t.n[s]}</td>`).join("")}</tr>`,
        );
    const perTool = toolRows.length
        ? `<h3>3.2 Warnings by tool</h3><table class="tb"><thead><tr><th>Tool</th><th>Type</th><th class="r">Warnings</th><th class="r">Security</th>${SEVERITIES.map((s) => `<th class="r">${SEV_LABEL[s]}</th>`).join("")}</tr></thead><tbody>${toolRows.join("")}</tbody></table>`
        : "";

    const statics = findings.filter((f) => f.kind === "static").length;
    const dynamics = findings.length - statics;
    const venn =
        statics > 0 && dynamics > 0
            ? `<h3>3.3 Static and dynamic overlap</h3><div class="two"><figure><div class="venn"><div class="vc vs"><b>${statics}</b><span>static</span></div><div class="vc vd"><b>${dynamics}</b><span>dynamic</span></div><div class="vx"><b>${c.proven.size}</b></div></div><figcaption>Figure 3. Static and dynamic warnings; the middle number is the static warnings a dynamic tool also reported.</figcaption></figure><p>A static warning counts as shared when a dynamic tool reported the same CWE at the same file and line. Shared warnings are the ones the dynamic part confirmed.</p></div>`
            : "";

    return section("3", "Summary of warnings", [
        `<h3>3.1 Warnings by severity</h3>`,
        tiles,
        `<p class="note">${plural(findings.length, "warning")} in total, ${findings.filter((f) => f.security).length} about security.${
            c.severities?.length ? ` Severities included in this report: ${c.severities.map((s) => SEV_LABEL[s]).join(", ")}.` : ""
        }</p>`,
        bars,
        perTool,
        venn,
        ph("Comment the numbers: which tools agree, which warnings you expect to be false positives and why."),
    ]);
}

function exploitBlock(f: Finding, i: number, c: Ctx): string {
    const where = whereOf(f);
    const cweLink = f.cwe ? cweUrl(f.cwe) : null;
    const meta = [
        `<span class="tag sev-${f.severity}">${SEV_LABEL[f.severity]}</span>`,
        chip(f.tool, f.kind),
        f.cwe ? (cweLink ? `<a href="${esc(cweLink)}">${esc(f.cwe)}</a>` : esc(f.cwe)) : "",
        f.cve ? esc(f.cve) : "",
        where ? `<code>${esc(where.full)}</code>` : "",
    ].filter(Boolean);
    const rows = surfaceRows(c.report).filter((r) => r.findings.includes(f));
    const by = provenBy(f, c.report, rows) ?? (c.proven.has(f) ? "a dynamic tool" : null);
    const verdict = by
        ? `<div class="verdict"><span class="tp">Confirmed by ${esc(by)}</span><span>${esc(by === "ZAP" ? "ZAP reported the same CWE on an endpoint that reaches this line." : "A dynamic tool reported the same CWE at this line.")}</span></div>`
        : `<div class="verdict"><span class="tbd">Verdict to fill in</span><span>True positive or false positive, with the reason.</span></div>`;
    const code = codeListing(c.sources?.get(f), f.line);
    const flow = f.flow.length > 0 ? taintBlocks(f, i, c, rows, by) : "";
    // separate blocks, so a long tool message moves to the next page instead of being cut
    return `<div class="keep ex-head"><h3>4.${i + 1} ${esc(f.title)}</h3><div class="ex-meta">${meta.join(" · ")}</div></div>
<table class="kv"><tbody><tr><th>Rule</th><td>${esc(f.rule)}</td></tr>${f.description ? `<tr><th>Tool message</th><td>${esc(f.description)}</td></tr>` : ""}</tbody></table>
${code}${flow}${verdict}${ph("Attack vector: the input you sent, the request or the test, and what happened.")}${ph("Fix: the change that removes the problem, and how you checked it.")}<div class="ex-end"></div>`;
}

export function codeListing(source: SourceLines | undefined, line: number | null): string {
    if (!source || source.lines.length === 0) return "";
    const rows = source.lines
        .map((text, k) => {
            const n = source.from + k;
            return `<div class="cl${n === line ? " vuln" : ""}"><span class="ln">${n}</span><span>${esc(text) || " "}</span></div>`;
        })
        .join("");
    return `<div class="code">${rows}</div>`;
}

const role = (k: number, n: number) => (k === 0 ? "Source" : k === n - 1 ? "Sink" : `Step ${k}`);

/** Source, steps and sink as a vertical chain; the sink is red. */
export function taintGraph(flow: FlowStep[], marks: NodeMark[] | null = null): string {
    // long flows (CodeQL gives 10+ steps) get one-line nodes, so the graph still fits on a page
    const compact = flow.length > 8;
    const W = compact ? 420 : marks ? 340 : 250, H = compact ? 24 : 46, GAP = compact ? 10 : 22;
    const nodes = flow
        .map((s, k) => {
            const y = k * (H + GAP);
            const sink = k === flow.length - 1;
            const mark = marks?.[k];
            const fill = mark?.fill ?? (sink ? "#fde8ec" : k === 0 ? "#e8effc" : "#fff");
            const stroke = mark?.stroke ?? (sink ? "#cf2d4c" : k === 0 ? "#2563d9" : "#c9ccca");
            let bx = W - 6;
            const badges = (mark?.badges ?? [])
                .map((b) => {
                    const w = b.text.length * 5.4 + 12;
                    bx -= w + 4;
                    return `<rect x="${bx}" y="${y + 6}" width="${w}" height="15" rx="7.5" fill="${b.color}"/><text x="${bx + w / 2}" y="${y + 16.5}" font-size="9" font-weight="700" fill="#fff" text-anchor="middle">${esc(b.text)}</text>`;
                })
                .join("");
            const label = s.code ?? s.message ?? "";
            const max = compact ? 44 : 36;
            const short = label.length > max ? `${label.slice(0, max - 1)}…` : label;
            const arrow =
                k < flow.length - 1
                    ? `<line x1="${W / 2}" y1="${y + H}" x2="${W / 2}" y2="${y + H + GAP - 4}" stroke="#8a918d" stroke-width="1.5"/><path d="M${W / 2 - 4} ${y + H + GAP - 8}L${W / 2} ${y + H + GAP - 2}L${W / 2 + 4} ${y + H + GAP - 8}" fill="none" stroke="#8a918d" stroke-width="1.5"/>`
                    : "";
            return `<rect x="1" y="${y + 1}" width="${W - 2}" height="${H - 2}" rx="9" fill="${fill}" stroke="${stroke}" stroke-width="1.5"${mark?.dash ? ' stroke-dasharray="4 3"' : ""}/>${badges}<text x="12" y="${y + (compact ? 16 : 18)}" font-size="10.5" font-weight="700" fill="${sink ? "#a3122f" : "#141816"}">${role(k, flow.length)}${s.line !== null ? ` · line ${s.line}` : ""}</text><text x="${compact ? 128 : 12}" y="${y + (compact ? 16 : 34)}" font-size="10" font-family="ui-monospace,Menlo,monospace" fill="#3d4440">${esc(short)}</text>${arrow}`;
        })
        .join("");
    const height = flow.length * (H + GAP) - GAP;
    return `<svg class="tg" width="${W}" height="${height}" viewBox="0 0 ${W} ${height}" role="img" aria-label="Taint flow">${nodes}</svg>`;
}

function taintBlocks(f: Finding, i: number, c: Ctx, rows: SurfaceRow[], by: string | null): string {
    const flow = f.flow;
    const live = { tests: c.tests, fuzz: c.fuzz, mutation: c.mutation, confirmed: by, visited: rows.some((r) => r.attacked) };
    const marks = liveMarks(flow, live);
    if (!on(c, "taint") || !marks) {
        const plain = flow
            .map(
                (s, k) =>
                    `<tr${k === flow.length - 1 ? ' class="hit"' : ""}><td class="nw">${role(k, flow.length)}</td><td class="r">${s.line ?? ""}</td><td><code>${esc(s.code ?? "")}</code></td><td>${esc(s.message ?? "")}</td></tr>`,
            )
            .join("");
        const graph = on(c, "taint")
            ? `<figure><div class="taint-g">${taintGraph(flow)}</div><figcaption>Figure 4.${i + 1}. Taint flow reported by the tool, from the source to the sink.</figcaption></figure>`
            : "";
        return `${graph}<table class="tb"><thead><tr><th>Node</th><th class="r">Line</th><th>Code</th><th>What happens</th></tr></thead><tbody>${plain}</tbody></table>`;
    }
    return `${livePills(flow, live)}<figure><div class="taint-g">${taintGraph(flow, marks)}</div>${LIVE_LEGEND}<figcaption>Figure 4.${i + 1}. Live taint graph: the flow the tool reported, from the source to the sink, coloured with what the tests, the fuzzer, PIT and the dynamic tools saw on each line.</figcaption></figure>${liveVerdict(flow, live)}${liveTable(flow, live)}`;
}

function exploitSection(c: Ctx): string {
    if (c.exploits.length === 0) return "";
    return section("4", "Exploitations", [
        `<p>One block for each warning chosen for exploitation. The tag says whether a dynamic tool already reproduced it.</p>`,
        ...c.exploits.map((f, i) => exploitBlock(f, i, c)),
    ]);
}

function surfaceSection(c: Ctx): string {
    const map = on(c, "surface") ? attackSurface(c.report) : "";
    if (!map) return "";
    return section("5", "Attack surface", [
        `<h3>5.1 Endpoints and what they reach</h3>`,
        map,
        `<div class="legend"><span><i style="background:#e3f4ea;border-color:#1d7a4b"></i>ZAP attacked it</span><span><i style="background:#fff6e5;border-color:#b86200"></i>ZAP never reached it</span><span><i class="dash" style="border-top-style:solid"></i>static path from an untested endpoint</span></div>`,
        theory(
            c,
            "<b>Attack surface.</b> Every URL the program answers is a way in. The routes come from web.xml, @WebServlet, Spring mappings or createContext; a warning belongs to a route when its taint flow starts in that route's handler, or when it sits in a method the handler calls (up to four calls deep, read from the bytecode). A route with warnings that the dynamic scanner never visited is a gap in the dynamic testing, not a proof that the route is safe.",
        ),
        ph("Comment the map: which routes you attacked by hand, and why the routes ZAP missed were not reachable from the pages it crawled."),
    ]);
}

function stopSection(c: Ctx): string {
    const m = c.mutation;
    const heat = on(c, "heatmap") ? riskHeatmap(c.report, m) : "";
    const cov = c.fuzz ?? c.tests;
    const who = c.fuzz ? "the fuzzer" : "the unit tests";
    const graphs = on(c, "frontier") ? frontierMethods(c.report, cov, c.exploits) : [];
    const blind = on(c, "frontier") ? blindSpots(c.report, c.fuzz) : [];
    if (c.coverage === null && !m && heat === null && !graphs.length && !blind.length) return "";
    const blocks: string[] = [];
    let n = 0;
    const h = (title: string) => `<h3>6.${++n} ${title}</h3>`;
    if (c.coverage !== null) {
        const pct = (covered: number, missed: number) => (covered + missed === 0 ? null : Math.floor((covered * 100) / (covered + missed)));
        const packages = c.report.steps.filter((s) => s.name !== "Jazzer").flatMap((s) => s.coverage ?? []);
        const rows = packages.map((p) => {
            const lines = pct(p.linesCovered, p.linesMissed);
            const branches = pct(p.branchesCovered, p.branchesMissed);
            return `<tr><td>${esc(p.name)}</td><td><div class="cov"><i style="width:${lines ?? 0}%"></i></div></td><td class="r">${lines === null ? "n/a" : `${lines}%`}</td><td class="r">${p.linesCovered} / ${p.linesCovered + p.linesMissed}</td><td class="r">${branches === null ? "n/a" : `${branches}%`}</td></tr>`;
        });
        blocks.push(
            `${h("Line coverage")}<div class="covrow"><span>JaCoCo, whole project</span><div class="cov"><i style="width:${Math.min(c.coverage, 100)}%"></i></div><b>${c.coverage}%</b></div>`,
        );
        if (rows.length)
            blocks.push(
                `<table class="tb pkg"><thead><tr><th>Package</th><th>Lines</th><th class="r"></th><th class="r">Covered</th><th class="r">Branches</th></tr></thead><tbody>${rows.join("")}</tbody></table>`,
            );
    }
    if (m) {
        const pct = (v: number | null) => (v === null ? "n/a" : `${v}%`);
        blocks.push(
            `${h("Mutation testing (PIT)")}<div class="mbox"><span class="mb-k">Mutation score</span><b class="mb-score">${pct(m.score)}</b><span>${m.killed} killed · ${m.survived} survived · ${m.noCoverage} no coverage${m.other ? ` · ${m.other} timed out or errors` : ""} · ${m.mutants} mutants</span><span>Test strength ${pct(m.testStrength)}</span></div>`,
        );
        if (m.classes.length) {
            blocks.push(
                `<table class="tb"><thead><tr><th>Class</th><th class="r">Mutants</th><th class="r">Killed</th><th class="r">Survived</th><th class="r">No coverage</th><th class="r">Score</th></tr></thead><tbody>${m.classes
                    .map((k) => `<tr><td>${esc(k.class)}</td><td class="r">${k.mutants}</td><td class="r">${k.killed}</td><td class="r">${k.survived}</td><td class="r">${k.noCoverage}</td><td class="r">${pct(k.score)}</td></tr>`)
                    .join("")}</tbody></table>`,
            );
        }
    }
    if (heat) blocks.push(h("Where the risk is"), heat.figure, theory(c, RISK_THEORY), heat.table);
    if (graphs.length || blind.length) {
        blocks.push(
            `${h(c.fuzz ? "What the fuzzer did not reach" : "What the tests did not reach")}<p>${
                !graphs.length
                    ? "No method with a decision holds a warning or a branch left untaken, so no control flow graph is drawn."
                    : c.fuzz
                    ? "Control flow of the key methods, from the bytecode, coloured with the coverage of the fuzzing run alone (Jazzer under the JaCoCo agent)."
                    : "Jazzer measured no coverage of its own, so the graphs use the coverage of the unit tests."
            }${graphs.length ? " A dashed red edge leaves a block that ran and enters one that never did: a condition always decided the same way." : ""}</p>`,
            ...graphs.flatMap((g, k) => [
                `<figure class="keep"><div class="cfg-row"><div class="taint-g">${cfgGraph(g)}</div>${frontierCallout(g)}</div>${cfgLegend(who)}<figcaption>Figure 6.${k + 1}. <code>${esc(g.method.class.split(".").pop() ?? "")}.${esc(g.method.method)}</code>: ${esc(frontierStats(g, cov))}, as executed by ${esc(who)}.</figcaption></figure>`,
                frontierTable(g),
            ]),
            graphs.length ? theory(c, FRONTIER_THEORY) : "",
        );
        if (blind.length)
            blocks.push(
                `<p class="note"><b>${blind.length} security warning${blind.length > 1 ? "s" : ""} in code the fuzzer never executed</b>: a new @FuzzTest that reaches them is the next step.</p><table class="tb"><thead><tr><th>Severity</th><th>Warning</th><th>Location</th></tr></thead><tbody>${blind
                    .map((f) => `<tr><td><span class="tag sev-${f.severity}">${SEV_LABEL[f.severity]}</span></td><td>${esc(f.title)}</td><td class="loc">${esc(whereOf(f)?.short ?? "")}</td></tr>`)
                    .join("")}</tbody></table>`,
            );
    }
    blocks.push(
        theory(
            c,
            "<b>Stop criterion.</b> Coverage says which lines the tests execute; it does not say whether the tests would notice a wrong result. Mutation testing measures that: PIT changes one small piece of the code at a time and checks whether some test fails. The coverage frontier shows the conditions a fuzzer never managed to flip: the input that flips them is what the next fuzz test needs.",
        ),
        ph("Explain when you stopped testing and why these numbers are enough, or what is still missing."),
    );
    return section("6", "Stop criterion", blocks);
}

function appendix(c: Ctx): string {
    const cards = [
        `<div class="card"><h3>Taint analysis</h3><p>Data from a source (a request parameter, a file) is tainted. Each statement generates taint when it reads a source or copies a tainted value, and kills it when it sanitizes or overwrites the value. A warning is raised when tainted data reaches a sink such as a SQL query or a shell command.</p><div class="formula">OUT[s] = GEN[s] ∪ (IN[s] − KILL[s])</div></div>`,
        `<div class="card"><h3>Coverage criteria</h3><p>Statement coverage asks that every statement runs once; branch coverage that every branch outcome is taken; path coverage that every path runs. Each criterion is stronger than the one before.</p><div class="formula">line coverage = covered lines / all lines</div></div>`,
        `<div class="card"><h3>Mutation score</h3><p>A mutant is killed when at least one test fails on it. Mutants no test executes cannot be killed.</p><div class="formula">score = killed / all mutants</div><div class="formula">test strength = killed / mutants some test executes</div></div>`,
        `<div class="card"><h3>Warnings</h3><p>A true positive is a warning that points at a real vulnerability; a false positive does not. A dynamic tool that reproduces a static warning turns it into a confirmed one.</p><div class="formula">precision = true positives / warnings</div></div>`,
    ];
    const rows = c.report.findings.map((f, i) => {
        const where = whereOf(f);
        return `<tr><td class="r">${i + 1}</td><td><span class="tag sev-${f.severity}">${SEV_LABEL[f.severity]}</span></td><td class="nw">${esc(f.tool)}</td><td>${esc(f.title)}</td><td class="nw">${esc(f.cwe ?? f.cve ?? "")}</td><td class="loc">${esc(where?.short ?? "")}</td></tr>`;
    });
    const theoryPart = on(c, "theory") ? [`<h3>A.1 Theory</h3>`, `<div class="apx">${cards.join("")}</div>`] : [];
    const all = on(c, "appendix") && rows.length > 0;
    if (!theoryPart.length && !all) return "";
    return section("A", "Appendix", [
        ...theoryPart,
        ...(all
            ? [`<h3>A.${theoryPart.length ? 2 : 1} All warnings</h3>`, `<table class="tb"><thead><tr><th class="r">#</th><th>Severity</th><th>Tool</th><th>Warning</th><th>CWE</th><th>Location</th></tr></thead><tbody>${rows.join("")}</tbody></table>`]
            : []),
    ]);
}

/* Document */
/** A dynamic scanner reports one alert per URL: the same alert on /book?id=1 and /book?id=2 is one problem. */
export function onePerPath(findings: Finding[]): Finding[] {
    const seen = new Set<string>();
    return findings.filter((f) => {
        if (!f.file || !/^https?:\/\//.test(f.file)) return true;
        const key = `${f.tool}\u0000${f.title}\u0000${new URL(f.file).pathname}`;
        if (seen.has(key)) return false;
        seen.add(key);
        return true;
    });
}

export function buildReport(input: ReportInput): string {
    const severities = input.severities ?? [];
    // confirmations come from every finding: a high ZAP alert can confirm a medium SpotBugs one that is shown
    const report = { ...input.report, findings: onePerPath(input.report.findings).filter((f) => inSeverities(f, severities)) };
    const c: Ctx = { ...input, report, severities, proven: new Set([...confirmed(input.report.findings)].filter((f) => inSeverities(f, severities))), coverage: lineCoverage(input.report.steps), tests: coverageOf(input.report, false), fuzz: coverageOf(input.report, true) };
    const head = `Security Testing ${academicYear(input.date)} · ${input.project}`;
    const body = [cover(c), processSection(c), summarySection(c), exploitSection(c), surfaceSection(c), stopSection(c), appendix(c)].join("\n");
    return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>${esc(input.project)} · Security testing report</title>
<style>${CSS}</style></head>
<body><div class="doc" data-head="${esc(head)}" data-logo="${esc(logo("ID", 17, 22))}">
${body}
</div><script>${PAGINATE}</script></body></html>`;
}

/* Pagination: runs inside the exported file, in the app's WebView and in any browser */
const PAGINATE = `(function () {
  function run() {
    var doc = document.querySelector(".doc");
    if (!doc || doc.getAttribute("data-paged")) return;
    doc.setAttribute("data-paged", "1");
    var pages = [];
    function el(tag, cls, html) { var e = document.createElement(tag); if (cls) e.className = cls; if (html != null) e.innerHTML = html; return e; }
    function newPage(sec) {
      var p = el("div", "page");
      var rh = el("div", "rh", "<span></span><span></span>");
      rh.children[0].textContent = doc.getAttribute("data-head");
      rh.children[1].textContent = sec.n + " · " + sec.title;
      p.appendChild(rh);
      var b = el("div", "pb");
      p.appendChild(b);
      doc.appendChild(p);
      pages.push({ page: p, sec: sec });
      return b;
    }
    function over(b) { return b.scrollHeight > b.clientHeight + 1; }
    function isHead(e) { return e && (/^H[23]$/.test(e.tagName) || e.classList.contains("keep")); }
    function carryHead(b) { var last = b.lastElementChild; if (isHead(last) && b.children.length > 1) { b.removeChild(last); return last; } return null; }
    function place(block, b, sec) {
      b.appendChild(block);
      if (!over(b)) return b;
      b.removeChild(block);
      if (block.tagName === "TABLE" && block.tBodies.length) return split(block, b, sec);
      if (b.children.length === 0) { b.appendChild(block); return b; }
      var head = carryHead(b);
      var next = newPage(sec);
      if (head) next.appendChild(head);
      return place(block, next, sec);
    }
    function split(table, b, sec) {
      var rows = [].slice.call(table.tBodies[0].rows);
      var part = table.cloneNode(false);
      if (table.tHead) part.appendChild(table.tHead.cloneNode(true));
      var tb = document.createElement("tbody");
      part.appendChild(tb);
      b.appendChild(part);
      var i = 0;
      for (; i < rows.length; i++) {
        tb.appendChild(rows[i]);
        if (over(b)) { tb.removeChild(rows[i]); break; }
      }
      if (i === rows.length) return b;
      if (i === 0) {
        b.removeChild(part);
        var head = carryHead(b);
        if (b.children.length === 0) { b.appendChild(part); tb.appendChild(rows[0]); i = 1; }
        else { var n0 = newPage(sec); if (head) n0.appendChild(head); return split(rest(table, rows, 0), n0, sec); }
      }
      return split(rest(table, rows, i), newPage(sec), sec);
    }
    function rest(table, rows, from) {
      var t = table.cloneNode(false);
      if (table.tHead) t.appendChild(table.tHead.cloneNode(true));
      var tb = document.createElement("tbody");
      for (var k = from; k < rows.length; k++) tb.appendChild(rows[k]);
      t.appendChild(tb);
      return t;
    }
    var cover = doc.querySelector(".page.cover");
    if (cover) pages.push({ page: cover, sec: { n: "", title: "Cover" } });
    [].slice.call(doc.querySelectorAll("section.flow")).forEach(function (s) {
      var sec = { n: s.getAttribute("data-n"), title: s.getAttribute("data-title") };
      var blocks = [].slice.call(s.children);
      doc.removeChild(s);
      var b = newPage(sec);
      blocks.forEach(function (block) { b = place(block, b, sec); });
    });
    var mark = doc.getAttribute("data-logo");
    pages.forEach(function (p, i) {
      var rf = el("div", "rf");
      rf.innerHTML = '<span class="rf-brand">' + mark.replace(/ID/g, "lg-" + (i + 1)) + "<span>Scan <b>Everything</b></span></span>" +
        '<span class="rf-sec"></span><span class="rf-num">' + (i + 1) + " / " + pages.length + "</span>";
      rf.querySelector(".rf-sec").textContent = p.sec.title;
      p.page.appendChild(rf);
    });
  }
  if (document.readyState === "complete") run(); else window.addEventListener("load", run);
})();`;

const CSS = `
body{margin:0;background:#e9ebea}
.doc{display:flex;flex-direction:column;align-items:center;gap:28px;padding:32px 0 48px;font-family:'Plus Jakarta Sans',ui-sans-serif,system-ui,sans-serif;color:#141816}
.doc>section.flow{width:666px}
.page{position:relative;display:flex;flex-direction:column;width:794px;height:1123px;box-sizing:border-box;padding:56px 64px 92px;background:#fff;box-shadow:0 1px 3px rgba(20,28,24,.12),0 8px 28px rgba(20,28,24,.08);overflow:hidden;font-size:12.5px;line-height:1.55}
.pb{flex:1 1 auto;min-height:0;overflow:hidden}
.rh{display:flex;justify-content:space-between;margin-bottom:26px;padding-bottom:10px;border-bottom:1px solid #e3e5e4;font-size:10.5px;letter-spacing:.04em;text-transform:uppercase;color:#646b67}
.rf{position:absolute;left:64px;right:64px;bottom:32px;display:flex;align-items:center;gap:14px;padding-top:12px;border-top:1px solid #e3e5e4;font-size:10.5px;color:#646b67}
.rf-brand{display:flex;align-items:center;gap:8px;font:600 13px 'Plus Jakarta Sans',system-ui,sans-serif;color:#141816;letter-spacing:-.02em}
.rf-brand b,.cv-word b{color:#b13f7d;font-weight:600}
.rf-sec{flex:1;text-align:center}
.rf-num{font-variant-numeric:tabular-nums}
h1{margin:0;font:700 46px/1.05 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:-.035em}
h2{display:flex;align-items:center;gap:12px;margin:0 0 16px;font:700 21px/1.2 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:-.02em}
h2 .n{display:grid;place-items:center;width:30px;height:30px;border-radius:9px;background:#fbe9f3;color:#b13f7d;font-size:15px}
h3{margin:18px 0 8px;font:700 13.5px 'Plus Jakarta Sans',system-ui,sans-serif}
p{margin:0 0 10px}
a{color:#2563d9;text-decoration:none}
code{font:11px ui-monospace,SFMono-Regular,Menlo,monospace;word-break:break-all}
figure{margin:14px 0} figcaption{margin-top:6px;font-size:10.5px;color:#646b67}
.note{margin-top:8px;font-size:11.5px;color:#646b67}
.ph-text{margin-top:14px;padding:10px 12px;border:1.5px dashed #c9ccca;border-radius:10px;color:#646b67;font-style:italic}
.ph-inline{color:#8a918d;font-style:italic;border-bottom:1px dashed #c9ccca}
.chip{display:inline-block;margin:0 4px 4px 0;padding:1px 8px;border-radius:999px;font:600 10.5px/1.7 'Plus Jakarta Sans',system-ui,sans-serif}
.chip.st{color:#2563d9;background:#e8effc}.chip.dy{color:#c24d14;background:#fbeee6}
.cover{padding-top:64px}
.cv-logo{display:flex;align-items:center;gap:16px}
.cv-word{font:600 24px 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:-.03em}
.cv-sub{font-size:11.5px;color:#646b67}
.cv-main{margin:150px 0 70px;padding:34px 0;border-top:3px solid #141816}
.cv-kicker{margin-bottom:10px;font:600 11px 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:.08em;text-transform:uppercase;color:#b13f7d}
.cv-lead{max-width:520px;margin-top:14px;font-size:14px;color:#3d4440}
.cv-kpis{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-top:30px}
.cv-kpis div{padding:14px 16px;border-radius:12px;background:#f4f5f4}
.cv-kpis b{display:block;font:700 26px/1 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:-.02em;margin-bottom:6px}
.cv-kpis span{font-size:11px;color:#646b67}
.kv{width:100%;border-collapse:collapse}
.kv th{width:150px;padding:9px 0;text-align:left;font-weight:600;color:#646b67;vertical-align:top;border-bottom:1px solid #eceeec}
.kv td{padding:9px 0;border-bottom:1px solid #eceeec;overflow-wrap:anywhere}
.tb{width:100%;border-collapse:collapse;font-size:11.5px}
.tb th{padding:7px 10px;text-align:left;font:600 10px 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:.05em;text-transform:uppercase;color:#646b67;background:#f4f5f4;border-bottom:1px solid #e3e5e4}
.tb td{padding:7px 10px;border-bottom:1px solid #eceeec;vertical-align:middle;overflow-wrap:anywhere}
.tb .nw,.tb .r,.chip,.tag{white-space:nowrap;overflow-wrap:normal}
.tb .r{text-align:right;font-variant-numeric:tabular-nums}
.tb .loc{font:10.5px ui-monospace,SFMono-Regular,Menlo,monospace}
.theory{margin-top:14px;padding:12px 14px;border-left:3px solid #b13f7d;border-radius:0 10px 10px 0;background:#fbf4f8;font-size:11.5px}
.flow{display:flex;align-items:center;gap:8px;padding:16px;border-radius:12px;background:#f7f8f7}
.fl-build{display:flex;flex-direction:column;gap:6px;width:110px}
.fl-col{flex:1;display:flex;flex-direction:column;gap:8px;min-width:0}
.fl-lane{display:flex;flex-wrap:wrap;align-items:center;gap:6px;padding:8px;border-radius:10px;border:1px dashed}
.fl-lane.st{border-color:#9db8ee;background:#f1f5fd}
.fl-lane.dy{border-color:#eab89c;background:#fdf5f0}
.fl-tag{width:100%;font:600 10px 'Plus Jakarta Sans',system-ui,sans-serif;letter-spacing:.05em;text-transform:uppercase;color:#646b67}
.fl-step{flex:1;min-width:80px;padding:6px 8px;border-radius:8px;background:#fff;border:1px solid #e3e5e4;font-size:10.5px;line-height:1.3}
.fl-step.off{color:#8a918d;border-style:dashed}
.fl-arrow{color:#8a918d}
.sev{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:10px}
.sv{padding:12px 14px;border-radius:12px;border:1px solid #e3e5e4}
.sv b{display:block;font:700 24px/1.1 'Plus Jakarta Sans',system-ui,sans-serif}
.sv span{font-size:11px;color:#646b67}
.sv-critical b{color:#cf2d4c}.sv-high b{color:#b86200}.sv-medium b{color:#957a00}.sv-low b{color:#5b6b80}
.tag{display:inline-block;padding:1px 7px;border-radius:6px;font:600 10px/1.6 'Plus Jakarta Sans',system-ui,sans-serif;color:#fff}
.tag.sev-critical{background:#cf2d4c}.tag.sev-high{background:#b86200}.tag.sev-medium{background:#957a00}.tag.sev-low{background:#5b6b80}
.bars{display:flex;flex-direction:column;gap:7px;padding:14px 16px;border-radius:12px;background:#f7f8f7}
.br{display:grid;grid-template-columns:150px 1fr 30px;align-items:center;gap:10px;font-size:11px}
.br b{text-align:right;font-variant-numeric:tabular-nums}
.bt{height:12px;border-radius:4px;background:#e9ebea;overflow:hidden}
.bt i,.cov i{display:block;height:100%}
.bt i{background:#b13f7d}
.two{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:16px;align-items:start}
.venn{position:relative;height:130px;width:220px}
.vc{position:absolute;top:10px;width:110px;height:110px;border-radius:50%;box-sizing:border-box;display:flex;flex-direction:column;justify-content:center;font-size:10.5px;color:#646b67}
.vc b{font-size:18px;color:#141816}
.vs{left:0;background:rgba(37,99,217,.14);border:1.5px solid #2563d9;align-items:flex-start;padding-left:22px}
.vd{left:90px;background:rgba(212,86,26,.12);border:1.5px solid #d4561a;align-items:flex-end;padding-right:22px}
.vx{position:absolute;left:90px;top:10px;width:20px;height:110px;display:flex;flex-direction:column;align-items:center;justify-content:center;font-size:9px;color:#646b67}
.vx b{font-size:14px;color:#141816}
.ex-head{margin-top:6px}
.ex-end{height:16px}
.ex-meta{margin-bottom:8px;color:#646b67;font-size:11.5px}
.verdict{display:flex;flex-direction:column;gap:4px;margin-top:10px;padding:10px 12px;border-radius:10px;border:1px solid #e3e5e4;font-size:11.5px}
.verdict .tp,.verdict .tbd{align-self:flex-start;padding:1px 8px;border-radius:6px;font:600 10.5px/1.6 'Plus Jakarta Sans',system-ui,sans-serif}
.verdict .tp{color:#fff;background:#1d7a4b}
.verdict .tbd{color:#646b67;border:1.5px dashed #c9ccca}
.covrow{display:grid;grid-template-columns:170px 1fr 44px;align-items:center;gap:10px;font-size:11.5px}
.covrow b{text-align:right}
.cov{height:9px;border-radius:4px;background:#e9ebea;overflow:hidden}
.cov i{background:#d4561a}
.mbox{display:flex;flex-direction:column;gap:2px;padding:16px;border-radius:12px;background:#2b2442;color:#fff;margin:14px 0}
.mb-k{font-size:11px;opacity:.75;text-transform:uppercase;letter-spacing:.05em}
.mb-score{font:700 32px/1.1 'Plus Jakarta Sans',system-ui,sans-serif}
.apx{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.apx .card{padding:14px;border-radius:12px;border:1px solid #e3e5e4;font-size:11.5px}
.apx h3{margin-top:0}
.src{font-weight:400;font-size:10px;color:#8a918d}
.cmd{margin-top:4px;padding:4px 6px;border-radius:6px;background:#f6f7f6;font:10px/1.45 ui-monospace,SFMono-Regular,Menlo,monospace;color:#3d4440;overflow-wrap:anywhere}
.code{margin-top:10px;padding:10px 0;border-radius:10px;background:#f6f7f6;border:1px solid #e3e5e4}
.cl{display:flex;gap:10px;padding:0 12px;font:10.5px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:pre-wrap;overflow-wrap:anywhere}
.cl .ln{flex:none;width:30px;text-align:right;color:#8a918d}
.cl.vuln{background:#fde8ec;box-shadow:inset 3px 0 0 #cf2d4c}
.taint-g{padding:14px;border-radius:12px;background:#f7f8f7;display:flex;justify-content:center}
.tb tr.hit td{background:#fde8ec;color:#a3122f;font-weight:600}
.tb.pkg .cov{width:140px}
.covrow+.tb{margin-top:12px}
.formula{margin-top:8px;padding:7px 10px;border-radius:8px;background:#f6f7f6;font:11px ui-monospace,SFMono-Regular,Menlo,monospace}
.pills{display:flex;gap:8px;margin:10px 0 4px;flex-wrap:wrap}
.pill{padding:3px 10px;border-radius:999px;font:600 11px/1.4 inherit}
.pill.ok{background:#e3f4ea;color:#1d7a4b}.pill.bad{background:#fde8ec;color:#a3122f}.pill.warn{background:#fdf1dc;color:#9a5a00}.pill.info{background:#e8effc;color:#2563d9}
.tb tr.gap td{background:#fff6e5}
.tb.xs td,.tb.xs th{padding:4px 6px;font-size:10px}
.tb .c{text-align:center}.tb .mono{font:10px ui-monospace,SFMono-Regular,Menlo,monospace}
svg.fig{display:block;width:100%;height:auto}
.scale{display:flex;align-items:center;gap:8px;margin-top:6px;font-size:10px;color:#646b67}
.scale i{display:inline-block;width:120px;height:8px;border-radius:4px;background:linear-gradient(90deg,#e3f4ea,#fdd99b,#cf2d4c)}
.scale .right{margin-left:auto}
.cfg-row{display:flex;gap:14px;align-items:flex-start}
.cfg-row .taint-g{flex:1;min-width:0}
.frontier-box{flex:0 0 190px;padding:10px 12px;border:1.5px solid #cf2d4c;border-radius:10px;background:#fde8ec;font-size:10.5px}
.frontier-box b{color:#a3122f}.frontier-box p{margin:6px 0 0}
.legend{display:flex;flex-wrap:wrap;gap:6px 14px;margin-top:8px;font-size:10px;color:#646b67}
.legend span{display:inline-flex;align-items:center;gap:5px}
.legend i{display:inline-block;width:12px;height:10px;border-radius:3px;border:1px solid #c9ccca}
.legend i.dash{width:18px;height:0;border:0;border-top:2px dashed #cf2d4c;border-radius:0}
.legend i.ep-on{background:#e6f4ec;border-color:#1d7a4b}.legend i.ep-gap{background:#fde8ec;border:1.5px solid #cf2d4c}.legend i.ep-off{background:#f4f5f4}
.ep{display:inline-block;padding:2px 9px;border-radius:8px;background:#f4f5f4;border:1px solid #e3e5e4;font:10.5px/1.6 ui-monospace,SFMono-Regular,Menlo,monospace;white-space:nowrap}
.ep.on{background:#e6f4ec;border-color:#1d7a4b}.ep.gap{background:#fde8ec;border:1.5px solid #cf2d4c}
.tb .arr{padding:7px 2px;color:#8a918d;text-align:center}
.sk{margin:1px 0}.ok{color:#1d7a4b;font-weight:600}.no{color:#a3122f;font-weight:600}
.live-v{margin-top:4px}
@media print{
  @page{size:A4;margin:0}
  body{background:#fff}
  .doc{display:block;padding:0}
  .page{width:210mm;height:297mm;box-shadow:none;break-after:page;page-break-after:always}
  .page:last-child{break-after:auto;page-break-after:auto}
  *{-webkit-print-color-adjust:exact;print-color-adjust:exact}
}`;
