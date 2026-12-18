import type { Endpoint } from "../bindings/Endpoint";
import type { FileCoverage } from "../bindings/FileCoverage";
import type { Finding } from "../bindings/Finding";
import type { FlowStep } from "../bindings/FlowStep";
import type { LineHit } from "../bindings/LineHit";
import type { MethodCfg } from "../bindings/MethodCfg";
import type { Mutant } from "../bindings/Mutant";
import type { MutationReport } from "../bindings/MutationReport";
import type { ScanReport } from "../bindings/ScanReport";
import type { Severity } from "../bindings/Severity";
import { esc } from "./report.ts";

/*
    The four figures that put the tools side by side:
    A live taint graph, B attack surface map, C risk heatmap, D fuzzer coverage frontier.
    Each one takes the scan data and returns HTML, or "" when the data is not there.
*/

export function sameFile(a: string, b: string): boolean {
    return a === b || a.endsWith(`/${b}`) || b.endsWith(`/${a}`);
}

/* Coverage: per line, from the unit tests (JaCoCo) and from the fuzzing run (Jazzer) */

export type Coverage = { files: FileCoverage[] };

export function coverageOf(report: ScanReport, fuzz: boolean): Coverage | null {
    const step = report.steps.find((s) => s.status === "ok" && (s.lines ?? []).length > 0 && (s.name === "Jazzer") === fuzz);
    return step ? { files: step.lines } : null;
}

export function hitAt(cov: Coverage | null, file: string | null, line: number | null): LineHit | undefined {
    if (!cov || !file || line === null) return undefined;
    return cov.files.find((f) => sameFile(f.file, file))?.lines.find((l) => l.nr === line);
}

/** "com.a.B$Inner" -> "com/a/B.java" */
export function fileOfClass(cls: string): string {
    return `${cls.split("$")[0].replace(/\./g, "/")}.java`;
}

const survivors = (m: MutationReport | null, file: string | null, line: number | null): Mutant[] =>
    !m || !file || line === null ? [] : m.list.filter((x) => x.status === "survived" && x.line === line && sameFile(fileOfClass(x.class), file));

/* A. Live taint graph */

export type NodeMark = { fill: string; stroke?: string; dash?: boolean; badges: { text: string; color: string }[] };

export type Live = { tests: Coverage | null; fuzz: Coverage | null; mutation: MutationReport | null; confirmed: boolean };

/** Colour and badges of each flow step; null when no coverage, mutant or confirmation is known. */
export function liveMarks(flow: FlowStep[], live: Live): NodeMark[] | null {
    if (!live.tests && !live.fuzz && !live.mutation && !live.confirmed) return null;
    return flow.map((s, k) => {
        const t = hitAt(live.tests, s.file, s.line);
        const f = hitAt(live.fuzz, s.file, s.line);
        const badges: NodeMark["badges"] = [];
        if (f && f.ci > 0) badges.push({ text: "fuzzer", color: "#7a4fd0" });
        const alive = survivors(live.mutation, s.file, s.line).length;
        if (alive) badges.push({ text: `${alive} mutant${alive > 1 ? "s" : ""} alive`, color: "#b86200" });
        if (k === flow.length - 1 && live.confirmed) badges.push({ text: "confirmed", color: "#1d7a4b" });
        if (!t) return { fill: "#fff", badges };
        if (t.ci === 0) return { fill: "#eef0ef", stroke: "#a7ada9", dash: true, badges };
        if (t.mb > 0) return { fill: "#fdf3dc", badges };
        return { fill: "#e6f4ec", badges };
    });
}

/** One line under the graph: is the flow executed, tested, confirmed? */
export function liveVerdict(flow: FlowStep[], live: Live): string {
    const ran = (cov: Coverage | null) => flow.length > 0 && flow.every((s) => (hitAt(cov, s.file, s.line)?.ci ?? 0) > 0);
    const sink = flow[flow.length - 1];
    const alive = flow.reduce((n, s) => n + survivors(live.mutation, s.file, s.line).length, 0);
    const parts = [
        live.tests ? (ran(live.tests) ? "the unit tests execute every step" : "the unit tests do not execute every step") : null,
        live.fuzz ? ((hitAt(live.fuzz, sink?.file ?? null, sink?.line ?? null)?.ci ?? 0) > 0 ? "the fuzzer reaches the sink" : "the fuzzer never reaches the sink") : null,
        live.mutation ? (alive ? `${alive} mutant${alive > 1 ? "s" : ""} on the path survive the tests` : "no mutant on the path survives") : null,
        live.confirmed ? "a dynamic tool confirmed it" : "no dynamic tool confirmed it",
    ].filter(Boolean);
    return parts.length ? `<p class="note live-v">On this path: ${esc(parts.join("; "))}.</p>` : "";
}

export const LIVE_LEGEND = `<div class="legend"><span><i style="background:#e6f4ec"></i>executed by the tests</span><span><i style="background:#fdf3dc"></i>executed, a branch never taken</span><span><i style="background:#eef0ef;border:1px dashed #a7ada9"></i>never executed</span><span><i style="background:#fff"></i>no coverage data</span></div>`;

/* B. Attack surface map */

function routeMatches(route: string, path: string): boolean {
    if (route === "/*") return true;
    if (route === "/") return /^\/[^/]*\/?$/.test(path);
    const pattern = route
        .split(/(\*|\{[^}]+\})/)
        .map((part) => (part === "*" ? ".*" : part.startsWith("{") ? "[^/]+" : part.replace(/[.+?^$()[\]\\|]/g, "\\$&")))
        .join("");
    return new RegExp(`${pattern}/?$`).test(path);
}

function pathOf(url: string): string {
    try {
        return new URL(url).pathname;
    } catch {
        return url;
    }
}

/** The endpoint whose handler holds this location: same file, the nearest route declared above it. */
function endpointAt(endpoints: Endpoint[], file: string | null, line: number | null): Endpoint | undefined {
    if (!file) return undefined;
    return endpoints
        .filter((e) => sameFile(e.file, file) && (line === null || e.line <= line))
        .sort((a, b) => b.line - a.line)[0];
}

export type SurfaceRow = { endpoint: Endpoint; attacked: boolean | null; findings: Finding[] };

const linesOf = (m: MethodCfg) => m.blocks.flatMap((b) => b.lines);
const nameOf = (m: MethodCfg) => `${m.class}.${m.method.split("(")[0]}`;

/** Methods an endpoint runs: its handler's methods (the code after its route, up to the next route), and what they call. */
function reachedMethods(endpoint: Endpoint, endpoints: Endpoint[], methods: MethodCfg[]): MethodCfg[] {
    const next = endpoints
        .filter((e) => e.file === endpoint.file && e.line > endpoint.line)
        .reduce((min, e) => Math.min(min, e.line), Infinity);
    const handler = methods.filter((m) => {
        const first = Math.min(...linesOf(m));
        return sameFile(m.file, endpoint.file) && first >= endpoint.line && first < next;
    });
    const byName = new Map<string, MethodCfg[]>();
    for (const m of methods) byName.set(nameOf(m), [...(byName.get(nameOf(m)) ?? []), m]);
    const seen = new Set(handler);
    let frontier = handler;
    // shortcut: four calls deep, enough for servlet -> service -> dao; a real call graph would follow every path
    for (let depth = 0; depth < 4 && frontier.length; depth++) {
        frontier = frontier.flatMap((m) => m.calls.flatMap((c) => byName.get(c) ?? [])).filter((m) => !seen.has(m));
        for (const m of frontier) seen.add(m);
    }
    return [...seen];
}

export function surfaceRows(report: ScanReport): SurfaceRow[] {
    const endpoints = report.endpoints ?? [];
    const methods = report.methods ?? [];
    const zap = report.steps.find((s) => s.name === "ZAP" && s.status === "ok");
    const paths = (zap?.urls ?? []).map(pathOf);
    const linked = new Map<Endpoint, Set<Finding>>();
    const link = (e: Endpoint, f: Finding) => linked.set(e, (linked.get(e) ?? new Set()).add(f));
    for (const f of report.findings) {
        const source = f.flow[0];
        const at = source ? endpointAt(endpoints, source.file, source.line) : endpointAt(endpoints, f.file, f.line);
        // every route of the same handler and line (one servlet, many patterns) gets it
        if (at) for (const e of endpoints.filter((x) => x.file === at.file && x.line === at.line)) link(e, f);
    }
    // and the warnings inside the methods each endpoint calls
    for (const e of endpoints) {
        for (const m of reachedMethods(e, endpoints, methods)) {
            const lines = linesOf(m);
            const [lo, hi] = [Math.min(...lines), Math.max(...lines)];
            for (const f of report.findings) {
                const last = f.flow[f.flow.length - 1];
                const file = last?.file ?? f.file;
                const line = last?.line ?? f.line;
                if (file && line !== null && sameFile(m.file, file) && line >= lo && line <= hi) link(e, f);
            }
        }
    }
    return endpoints.map((endpoint) => ({
        endpoint,
        attacked: zap && paths.length ? paths.some((p) => routeMatches(endpoint.route, p)) : null,
        findings: [...(linked.get(endpoint) ?? [])],
    }));
}

const SEV_ORDER: Severity[] = ["critical", "high", "medium", "low"];
const short = (cls: string) => cls.split(".").pop() ?? cls;
const sinkOf = (f: Finding) => {
    const last = f.flow[f.flow.length - 1];
    const file = last?.file ?? f.file;
    const line = last?.line ?? f.line;
    return file ? `${file.split("/").pop()}${line !== null ? `:${line}` : ""}` : "";
};

export function attackSurface(report: ScanReport): string {
    const rows = surfaceRows(report);
    if (!rows.length) return "";
    const zapRan = rows.some((r) => r.attacked !== null);
    const security = (r: SurfaceRow) => r.findings.filter((f) => f.security);
    const blind = rows.filter((r) => security(r).length && r.attacked === false);
    const body = rows
        .map((r) => {
            const sec = security(r).sort((a, b) => SEV_ORDER.indexOf(a.severity) - SEV_ORDER.indexOf(b.severity));
            const sinks = [...new Map(sec.map((f) => [`${f.title}@${sinkOf(f)}`, f])).values()].slice(0, 4);
            const cls = r.attacked === true ? "ep on" : sec.length && r.attacked === false ? "ep gap" : "ep";
            const zap = r.attacked === null ? '<span class="src">ZAP did not run</span>' : r.attacked ? '<span class="ok">attacked</span>' : `<span class="${sec.length ? "no" : "src"}">not reached</span>`;
            const reach = sinks.length
                ? sinks.map((f) => `<div class="sk"><span class="tag sev-${f.severity}">${esc(f.cwe ?? f.severity)}</span> ${esc(f.title)} <span class="src">${esc(sinkOf(f))}</span></div>`).join("")
                : `<span class="src">no security warning</span>`;
            return `<tr><td><span class="${cls}">${r.endpoint.verb ? `<b>${esc(r.endpoint.verb)}</b> ` : ""}${esc(r.endpoint.route)}</span></td><td class="arr">→</td><td class="nw"><code>${esc(short(r.endpoint.handler))}</code><div class="src">${esc(r.endpoint.via)}</div></td><td class="arr">→</td><td>${reach}</td><td class="nw">${zap}</td></tr>`;
        })
        .join("");
    const lead = `${rows.length} endpoint${rows.length > 1 ? "s" : ""} found in the source${zapRan ? `; ZAP reached ${rows.filter((r) => r.attacked).length}` : ""}${
        blind.length ? `; <b>${blind.length} with security warnings that ZAP never reached</b>` : ""
    }.`;
    return `<p>${lead}</p><table class="tb surf"><thead><tr><th>Endpoint</th><th></th><th>Handler</th><th></th><th>What the input reaches</th><th>ZAP</th></tr></thead><tbody>${body}</tbody></table>`;
}

/* C. Risk heatmap */

const WEIGHT: Record<Severity, number> = { critical: 10, high: 5, medium: 2, low: 1 };

export type ClassRisk = { file: string; lines: number; coverage: number; mutation: number | null; weight: number; risk: number };

/** Risk of each source file (one top-level class), from the unit tests' line coverage. */
export function classRisks(report: ScanReport, mutation: MutationReport | null): ClassRisk[] {
    const tests = coverageOf(report, false);
    return (tests?.files ?? [])
        .map((f) => {
            const lines = f.lines.length;
            const coverage = lines ? f.lines.filter((l) => l.ci > 0).length / lines : 0;
            const weight = report.findings
                .filter((x) => x.security && !x.package && x.file && sameFile(x.file, f.file))
                .reduce((n, x) => n + WEIGHT[x.severity], 0);
            const classes = (mutation?.classes ?? []).filter((k) => sameFile(fileOfClass(k.class), f.file));
            const mutants = classes.reduce((n, k) => n + k.mutants, 0);
            const killed = classes.reduce((n, k) => n + k.killed, 0);
            const ms = mutants ? killed / mutants : null;
            return { file: f.file, lines, coverage, mutation: ms, weight, risk: weight * (1 - coverage) * (1 - (ms ?? 0)) };
        })
        .filter((c) => c.lines > 0)
        .sort((a, b) => b.risk - a.risk || b.lines - a.lines);
}

const className = (file: string) => file.split("/").pop()?.replace(/\.java$/, "") ?? file;

type Rect = { x: number; y: number; w: number; h: number };

/** Squarified treemap: rectangles with areas proportional to `sizes`, which must be sorted large to small. */
export function treemap(sizes: number[], box: Rect): Rect[] {
    const total = sizes.reduce((a, b) => a + b, 0);
    if (!total) return [];
    const areas = sizes.map((s) => (s * box.w * box.h) / total);
    const out: Rect[] = [];
    let rest = { ...box };
    let row: number[] = [];
    const worst = (r: number[], side: number) => {
        const sum = r.reduce((a, b) => a + b, 0);
        return Math.max(...r.map((a) => Math.max((side * side * a) / (sum * sum), (sum * sum) / (side * side * a))));
    };
    const layout = (r: number[]) => {
        const sum = r.reduce((a, b) => a + b, 0);
        const horizontal = rest.w >= rest.h;
        const thick = sum / (horizontal ? rest.h : rest.w);
        let pos = horizontal ? rest.y : rest.x;
        for (const a of r) {
            const len = a / thick;
            out.push(horizontal ? { x: rest.x, y: pos, w: thick, h: len } : { x: pos, y: rest.y, w: len, h: thick });
            pos += len;
        }
        rest = horizontal ? { x: rest.x + thick, y: rest.y, w: rest.w - thick, h: rest.h } : { x: rest.x, y: rest.y + thick, w: rest.w, h: rest.h - thick };
    };
    for (const a of areas) {
        const side = Math.min(rest.w, rest.h);
        if (row.length && worst([...row, a], side) > worst(row, side)) {
            layout(row);
            row = [];
        }
        row.push(a);
    }
    if (row.length) layout(row);
    return out;
}

/** From a neutral grey (0) to the report's red (1). */
function heat(t: number): string {
    const mix = (a: number, b: number) => Math.round(a + (b - a) * t);
    return `rgb(${mix(241, 207)},${mix(243, 45)},${mix(242, 76)})`;
}

export function riskHeatmap(report: ScanReport, mutation: MutationReport | null): string {
    const risks = classRisks(report, mutation);
    if (!risks.length) return "";
    const W = 640, H = 300;
    const bySize = [...risks].sort((a, b) => b.lines - a.lines);
    const rects = treemap(bySize.map((p) => p.lines), { x: 0, y: 0, w: W, h: H });
    const max = Math.max(...risks.map((p) => p.risk));
    const pct = (v: number | null) => (v === null ? "n/a" : `${Math.round(v * 100)}%`);
    const tiles = bySize
        .map((p, i) => {
            const r = rects[i];
            const t = max > 0 ? p.risk / max : 0;
            const dark = t > 0.55;
            const label = r.w > 70 && r.h > 34;
            return `<rect x="${r.x + 1}" y="${r.y + 1}" width="${Math.max(r.w - 2, 0)}" height="${Math.max(r.h - 2, 0)}" rx="6" fill="${heat(t)}" stroke="#fff" stroke-width="2"/>${
                label
                    ? `<text x="${r.x + 8}" y="${r.y + 18}" font-size="10.5" font-weight="700" fill="${dark ? "#fff" : "#141816"}">${esc(className(p.file))}</text><text x="${r.x + 8}" y="${r.y + 31}" font-size="9.5" fill="${dark ? "#fff" : "#3d4440"}">risk ${p.risk.toFixed(1)} · ${p.lines} lines</text>`
                    : ""
            }`;
        })
        .join("");
    const rows = risks
        .map((p) => `<tr><td>${esc(p.file.replace(/\.java$/, "").replace(/\//g, "."))}</td><td class="r">${p.lines}</td><td class="r">${p.weight}</td><td class="r">${pct(p.coverage)}</td><td class="r">${pct(p.mutation)}</td><td class="r"><b>${p.risk.toFixed(1)}</b></td></tr>`)
        .join("");
    return `<figure><div class="taint-g"><svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}" role="img" aria-label="Risk heatmap">${tiles}</svg></div><figcaption>Risk by class: the area is the number of lines, the colour the risk. Risk = W × (1 − line coverage) × (1 − mutation score), where W adds 10 for each critical security warning, 5 high, 2 medium, 1 low.</figcaption></figure><table class="tb"><thead><tr><th>Class</th><th class="r">Lines</th><th class="r">W</th><th class="r">Coverage</th><th class="r">Mutation score</th><th class="r">Risk</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/* D. Fuzzer coverage frontier */

type BlockState = "run" | "never" | "unknown";

function blockState(cov: Coverage | null, file: string, lines: number[]): BlockState {
    const hits = lines.map((l) => hitAt(cov, file, l)).filter((h): h is LineHit => !!h);
    if (!hits.length) return "unknown";
    return hits.some((h) => h.ci > 0) ? "run" : "never";
}

export type Frontier = { method: MethodCfg; states: BlockState[]; untaken: { from: number; to: number }[] };

export function frontierOf(method: MethodCfg, cov: Coverage | null): Frontier {
    const states = method.blocks.map((b) => blockState(cov, method.file, b.lines));
    const untaken = method.edges.filter((e) => e.kind !== "exception" && states[e.from] === "run" && states[e.to] === "never");
    return { method, states, untaken };
}

/** Methods to draw: holding a sink of the chosen findings, then most untaken branches, then holding any security warning. */
export function frontierMethods(report: ScanReport, cov: Coverage | null, sinks: Finding[], max = 3): Frontier[] {
    const holds = (m: MethodCfg, f: Finding) => {
        const last = f.flow[f.flow.length - 1];
        const file = last?.file ?? f.file;
        const line = last?.line ?? f.line;
        return !!file && line !== null && sameFile(m.file, file) && m.blocks.some((b) => b.lines.includes(line));
    };
    const security = report.findings.filter((f) => f.security);
    const score = (f: Frontier) =>
        (sinks.some((s) => holds(f.method, s)) ? 1000 : 0) + f.untaken.length * 10 + (security.some((s) => holds(f.method, s)) ? 5 : 0);
    return (report.methods ?? [])
        .filter((m) => m.blocks.some((b) => b.decision))
        .map((m) => frontierOf(m, cov))
        .filter((f) => f.states.some((s) => s !== "unknown") && score(f) > 0)
        .sort((a, b) => score(b) - score(a))
        .slice(0, max);
}

const STATE_FILL: Record<BlockState, string> = { run: "#e6f4ec", never: "#fde8ec", unknown: "#fff" };
const STATE_STROKE: Record<BlockState, string> = { run: "#1d7a4b", never: "#cf2d4c", unknown: "#c9ccca" };

export function cfgGraph(f: Frontier): string {
    const { method, states } = f;
    const W = 360, H = 26, GAP = 14, X = 70;
    const y = (id: number) => id * (H + GAP);
    const nodes = method.blocks
        .map((b) => {
            const where = b.lines.length ? `L${b.lines[0]}${b.lines.length > 1 ? `–${b.lines[b.lines.length - 1]}` : ""}` : "·";
            const label = `${where}  ${b.code}`;
            const text = label.length > 52 ? `${label.slice(0, 51)}…` : label;
            const s = states[b.id];
            return `<rect x="${X}" y="${y(b.id) + 1}" width="${W}" height="${H - 2}" rx="${b.decision ? 12 : 6}" fill="${STATE_FILL[s]}" stroke="${STATE_STROKE[s]}" stroke-width="${b.decision ? 2 : 1.2}"/><text x="${X + 10}" y="${y(b.id) + 17}" font-size="9.5" font-family="ui-monospace,Menlo,monospace" fill="#141816">${esc(text)}</text>`;
        })
        .join("");
    let lane = 0;
    const edges = method.edges
        .map((e) => {
            const never = e.kind !== "exception" && states[e.from] === "run" && states[e.to] === "never";
            const color = e.kind === "exception" ? "#a7ada9" : never ? "#cf2d4c" : states[e.from] === "run" && states[e.to] === "run" ? "#1d7a4b" : "#8a918d";
            const dash = e.kind === "exception" ? ' stroke-dasharray="2 3"' : never ? ' stroke-dasharray="5 4"' : "";
            if (e.to === e.from + 1 && e.kind === "next") {
                const x = X + W / 2;
                return `<line x1="${x}" y1="${y(e.from) + H - 1}" x2="${x}" y2="${y(e.to) - 1}" stroke="${color}" stroke-width="1.5"${dash}/><path d="M${x - 4} ${y(e.to) - 5}L${x} ${y(e.to) - 1}L${x + 4} ${y(e.to) - 5}" fill="none" stroke="${color}" stroke-width="1.5"/>`;
            }
            // the other edges go round the side: forward on the right, back edges (loops) on the left
            lane += 1;
            const back = e.to <= e.from;
            const off = 10 + (lane % 6) * 8;
            const x0 = back ? X : X + W;
            const xs = back ? X - off : X + W + off;
            const y0 = y(e.from) + H / 2 + (back ? -4 : 4);
            const y1 = y(e.to) + H / 2;
            const dir = back ? 1 : -1;
            return `<path d="M${x0} ${y0}H${xs}V${y1}H${x0}" fill="none" stroke="${color}" stroke-width="1.5"${dash}/><path d="M${x0 - 4 * dir} ${y1 - 4}L${x0} ${y1}L${x0 - 4 * dir} ${y1 + 4}" fill="none" stroke="${color}" stroke-width="1.5"/>`;
        })
        .join("");
    const height = method.blocks.length * (H + GAP) - GAP;
    const width = X + W + 70;
    return `<svg class="tg" width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" role="img" aria-label="Control flow graph">${edges}${nodes}</svg>`;
}

export const cfgLegend = (who: string) =>
    `<div class="legend"><span><i style="background:#e6f4ec;border:1px solid #1d7a4b"></i>executed by ${esc(who)}</span><span><i style="background:#fde8ec;border:1px solid #cf2d4c"></i>never executed</span><span><i style="border:2px solid #8a918d;border-radius:8px"></i>decision</span><span><i class="dash"></i>branch never taken</span></div>`;

export function frontierTable(f: Frontier): string {
    if (!f.untaken.length) return "";
    const block = (id: number) => f.method.blocks[id];
    const rows = f.untaken
        .map((e) => {
            const from = block(e.from), to = block(e.to);
            return `<tr><td class="r">${from.lines[from.lines.length - 1] ?? ""}</td><td><code>${esc(from.code)}</code></td><td>line ${to.lines[0] ?? "?"}: <code>${esc(to.code)}</code></td></tr>`;
        })
        .join("");
    return `<table class="tb"><thead><tr><th class="r">Line</th><th>Block that always went the same way</th><th>Side never taken</th></tr></thead><tbody>${rows}</tbody></table>`;
}

/** Static security warnings in code the fuzzer never executed: where a new @FuzzTest would pay off. */
export function blindSpots(report: ScanReport, fuzz: Coverage | null): Finding[] {
    if (!fuzz) return [];
    return report.findings.filter((f) => {
        if (!f.security || f.kind !== "static") return false;
        const last = f.flow[f.flow.length - 1];
        const hit = hitAt(fuzz, last?.file ?? f.file, last?.line ?? f.line);
        return hit !== undefined && hit.ci === 0;
    });
}
