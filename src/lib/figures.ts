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

const pct = (v: number | null) => (v === null ? "–" : `${Math.round(v * 100)}%`);
const pill = (cls: string, text: string) => `<span class="pill ${cls}">${esc(text)}</span>`;
const isUrl = (file: string | null): file is string => !!file && /^https?:\/\//.test(file);
const baseName = (file: string | null) => (file ?? "").split("/").pop()?.replace(/\.java$/, "") ?? "";
const clip = (text: string, max: number) => (text.length > max ? `${text.slice(0, max - 1)}…` : text);
const short = (cls: string) => cls.split(".").pop() ?? cls;
const sinkAt = (f: Finding) => {
    const last = f.flow[f.flow.length - 1];
    return { file: last?.file ?? f.file, line: last?.line ?? f.line };
};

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

const mutantsAt = (m: MutationReport | null, file: string | null, line: number | null): Mutant[] =>
    !m || !file || line === null ? [] : m.list.filter((x) => x.line === line && sameFile(fileOfClass(x.class), file));
const survivors = (m: MutationReport | null, file: string | null, line: number | null): Mutant[] =>
    mutantsAt(m, file, line).filter((x) => x.status === "survived");

/* Routes */

function routeMatches(route: string, path: string): boolean {
    if (route === "/*") return true;
    if (route === "/") return /^\/[^/]*\/?$/.test(path);
    const pattern = route
        .split(/(\*|\{[^}]+\})/)
        .map((part) => (part === "*" ? ".*" : part.startsWith("{") ? "[^/]+" : part.replace(/[.+?^$()[\]\\|]/g, "\\$&")))
        .join("");
    return new RegExp(`${pattern}/?$`).test(path);
}

function urlOf(url: string): URL | null {
    try {
        return new URL(url);
    } catch {
        return null;
    }
}
const pathOf = (url: string) => urlOf(url)?.pathname ?? url;

/** The endpoint whose handler holds this location: same file, the nearest route declared above it. */
function endpointAt(endpoints: Endpoint[], file: string | null, line: number | null): Endpoint | undefined {
    if (!file) return undefined;
    return endpoints
        .filter((e) => sameFile(e.file, file) && (line === null || e.line <= line))
        .sort((a, b) => b.line - a.line)[0];
}

/* A. Live taint graph */

export type NodeMark = { fill: string; stroke?: string; dash?: boolean; badges: { text: string; color: string }[] };

/** confirmed: the dynamic tool that reproduced the warning; visited: the dynamic scanner requested the source's route. */
export type Live = { tests: Coverage | null; fuzz: Coverage | null; mutation: MutationReport | null; confirmed: string | null; visited?: boolean };

const toolName = (tool: string) => (tool.toLowerCase() === "zap" ? "ZAP" : tool);

/** Who reproduced a static warning at run time: a dynamic finding with its CWE at the sink line, or a ZAP alert with its CWE on a route that reaches it. */
export function provenBy(f: Finding, report: ScanReport, rows: SurfaceRow[]): string | null {
    if (!f.cwe || f.kind !== "static") return null;
    const sink = sinkAt(f);
    const dynamic = report.findings.filter((p) => p.kind !== "static" && p.cwe === f.cwe);
    const atLine = dynamic.find((p) => !isUrl(p.file) && p.file && sink.file && p.line !== null && p.line === sink.line && sameFile(p.file, sink.file));
    if (atLine) return toolName(atLine.tool);
    const paths = dynamic.filter((p) => isUrl(p.file)).map((p) => ({ tool: p.tool, path: pathOf(p.file!) }));
    for (const r of rows) {
        if (!r.findings.includes(f)) continue;
        const hit = paths.find((p) => routeMatches(r.endpoint.route, p.path));
        if (hit) return toolName(hit.tool);
    }
    return null;
}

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
        if (k === flow.length - 1 && live.confirmed) badges.push({ text: `${live.confirmed} confirmed`, color: "#cf2d4c" });
        const h = t ?? f;
        if (!h) return { fill: "#fff", badges };
        if (h.ci === 0 && !(f && f.ci > 0)) return { fill: "#eef0ef", stroke: "#a7ada9", dash: true, badges };
        if (h.mb > 0) return { fill: "#fff6e5", stroke: "#b86200", badges };
        return { fill: "#e3f4ea", stroke: "#1d7a4b", badges };
    });
}

/** One line under the graph: is the flow executed, tested, confirmed? */
export function liveVerdict(flow: FlowStep[], live: Live): string {
    const ranAll = (cov: Coverage | null) => flow.length > 0 && flow.every((s) => (hitAt(cov, s.file, s.line)?.ci ?? 0) > 0);
    const sink = flow[flow.length - 1];
    const alive = flow.reduce((n, s) => n + survivors(live.mutation, s.file, s.line).length, 0);
    const parts = [
        live.tests ? (ranAll(live.tests) ? "the unit tests execute every step" : "the unit tests do not execute every step") : null,
        live.fuzz ? ((hitAt(live.fuzz, sink?.file ?? null, sink?.line ?? null)?.ci ?? 0) > 0 ? "the fuzzer reaches the sink" : "the fuzzer never reaches the sink") : null,
        live.mutation ? (alive ? `${alive} mutant${alive > 1 ? "s" : ""} on the path survive the tests` : "no mutant on the path survives") : null,
        live.confirmed ? `${live.confirmed} reproduced it at run time` : "no dynamic tool reproduced it",
    ].filter(Boolean);
    return parts.length ? `<p class="note live-v">On this path: ${esc(parts.join("; "))}.</p>` : "";
}

/** Did a run reach this step? null when no coverage covers its line. */
function stepRan(s: FlowStep | undefined, live: Live): boolean | null {
    const hits = [hitAt(live.tests, s?.file ?? null, s?.line ?? null), hitAt(live.fuzz, s?.file ?? null, s?.line ?? null)].filter((h): h is LineHit => !!h);
    return hits.length ? hits.some((h) => h.ci > 0) : null;
}

/** The pills over the live graph: reachable, sink executed, confirmed, weakly tested sanitizer. */
export function livePills(flow: FlowStep[], live: Live): string {
    const src = stepRan(flow[0], live);
    const sink = stepRan(flow[flow.length - 1], live);
    const weak = flow.slice(1, -1).some((s) => survivors(live.mutation, s.file, s.line).length > 0);
    return `<div class="pills">${[
        src === null ? pill("info", "Source: no coverage data") : src ? pill("ok", "Reachable · source executed") : pill("warn", "Source never executed"),
        sink === null ? "" : sink ? pill("ok", "Sink executed") : pill("warn", "Sink never executed"),
        live.confirmed ? pill("bad", `Confirmed by ${live.confirmed}`) : pill("info", "Not reproduced at run time"),
        weak ? pill("warn", "Sanitizer weakly tested") : "",
    ].join("")}</div>`;
}

/** One row per step: which run executed it, PIT mutants on its line, dynamic evidence. */
export function liveTable(flow: FlowStep[], live: Live): string {
    const rows = flow
        .map((s, k) => {
            const t = hitAt(live.tests, s.file, s.line);
            const f = hitAt(live.fuzz, s.file, s.line);
            const runs = [t && t.ci > 0 ? "tests" : "", f && f.ci > 0 ? "fuzzer" : ""].filter(Boolean);
            const h = t && t.ci > 0 ? t : f;
            const exec = !t && !f ? "–" : !runs.length ? "never" : h && h.mb > 0 ? `${runs.join(" + ")} · ${h.cb}/${h.cb + h.mb} branches` : runs.join(" + ");
            const ms = mutantsAt(live.mutation, s.file, s.line);
            const alive = ms.filter((x) => x.status === "survived").length;
            const killed = ms.filter((x) => x.status === "killed").length;
            const pit = !ms.length ? "–" : alive ? `${alive} survived` : killed ? `${killed}/${ms.length} killed` : "no coverage";
            const last = k === flow.length - 1;
            const dyn = last && live.confirmed ? `${live.confirmed} alert` : k === 0 && live.visited ? "ZAP visited" : "";
            const cls = last ? "hit" : exec === "never" || alive ? "gap" : "";
            return `<tr${cls ? ` class="${cls}"` : ""}><td class="r">${k + 1}</td><td class="nw">${esc(baseName(s.file))}${s.line !== null ? `:${s.line}` : ""}</td><td><code>${esc(s.code ?? s.message ?? "")}</code></td><td class="c">${esc(exec)}</td><td class="c">${esc(pit)}</td><td>${esc(dyn)}</td></tr>`;
        })
        .join("");
    return `<table class="tb xs"><thead><tr><th class="r">#</th><th>Location</th><th>Code</th><th class="c">Executed</th><th class="c">PIT</th><th>Dynamic</th></tr></thead><tbody>${rows}</tbody></table>`;
}

export const LIVE_LEGEND = `<div class="legend"><span><i style="background:#e3f4ea;border-color:#1d7a4b"></i>executed</span><span><i style="background:#fff6e5;border-color:#b86200"></i>executed, a branch never taken</span><span><i style="background:#eef0ef;border:1px dashed #a7ada9"></i>never executed</span><span><i style="background:#fff"></i>no coverage data</span><span><i style="background:#cf2d4c;border-color:#cf2d4c"></i>reproduced by a dynamic tool</span></div>`;

/* B. Attack surface map */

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
    const statics = report.findings.filter((f) => !isUrl(f.file));
    for (const f of statics) {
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
            for (const f of statics) {
                const { file, line } = sinkAt(f);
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

const SINK_KIND: Record<string, string> = {
    "CWE-89": "SQL query",
    "CWE-564": "SQL query",
    "CWE-78": "OS command",
    "CWE-77": "OS command",
    "CWE-22": "File path",
    "CWE-23": "File path",
    "CWE-36": "File path",
    "CWE-79": "HTML response",
    "CWE-80": "HTML response",
    "CWE-501": "Session",
    "CWE-90": "LDAP query",
    "CWE-611": "XML parser",
    "CWE-643": "XPath query",
    "CWE-918": "Outgoing request",
    "CWE-601": "Redirect",
    "CWE-117": "Log",
    "CWE-327": "Weak crypto",
    "CWE-328": "Weak crypto",
    "CWE-502": "Deserialization",
    "CWE-209": "Error message",
    "CWE-20": "Input validation",
    "CWE-176": "Unicode handling",
    "CWE-614": "Cookie",
    "CWE-1004": "Cookie",
    "CWE-352": "CSRF check",
    "CWE-311": "Cleartext data",
    "CWE-319": "Cleartext data",
    "CWE-412": "Lock",
};
const sinkKind = (f: Finding) => (f.cwe ? SINK_KIND[f.cwe] ?? f.cwe : clip(f.title, 22));

/** Request parameters of a route: from the taint sources in its handler and from the URLs the dynamic scanner sent. */
function paramsOf(r: SurfaceRow, urls: string[]): string[] {
    const names = new Set<string>();
    for (const f of r.findings) for (const s of f.flow) for (const m of (s.code ?? "").matchAll(/getParameter\(\s*"([^"]+)"/g)) names.add(m[1]);
    for (const u of urls) {
        const url = urlOf(u);
        if (url && routeMatches(r.endpoint.route, url.pathname)) for (const k of url.searchParams.keys()) names.add(k);
    }
    return [...names];
}

function surfaceGraph(rows: SurfaceRow[]): string {
    const sec = (r: SurfaceRow) => r.findings.filter((f) => f.security);
    const counts = new Map<string, number>();
    for (const r of rows) for (const k of new Set(sec(r).map(sinkKind))) counts.set(k, (counts.get(k) ?? 0) + 1);
    const top = [...counts.entries()].sort((a, b) => b[1] - a[1]).map(([k]) => k);
    // shortcut: six sink boxes at most, the rest share "Other"; enough for course projects
    const kinds = top.length > 6 ? [...top.slice(0, 5), "Other"] : top;
    const kindOf = (f: Finding) => (kinds.includes(sinkKind(f)) ? sinkKind(f) : "Other");
    const reaching = (k: string) => rows.filter((r) => sec(r).some((f) => kindOf(f) === k)).length;
    const ROW = 29, TOP = 28;
    const height = Math.max(TOP + rows.length * ROW + 8, TOP + kinds.length * 44 + 8);
    const sinkY = (i: number) => TOP + ((height - TOP - 8) / kinds.length) * (i + 0.5);
    const head = `<g font-size="9.5" font-weight="700" fill="#646b67" letter-spacing=".06em"><text x="16" y="18">ENDPOINT</text><text x="250" y="18">HANDLER</text><text x="500" y="18">SINK</text></g>`;
    const body = rows
        .map((r, i) => {
            const y = TOP + i * ROW;
            const cy = y + 11.5;
            const n = sec(r).length;
            const [fill, stroke, tag, tagColor] =
                r.attacked === true ? ["#e3f4ea", "#1d7a4b", "ZAP ✓", "#1d7a4b"] : r.attacked === false ? ["#fff6e5", "#b86200", "not tested", "#b86200"] : ["#f4f5f4", "#c9ccca", "ZAP off", "#646b67"];
            const label = `${r.endpoint.verb ? `${r.endpoint.verb} ` : ""}${r.endpoint.route}`;
            const links = [...new Set(sec(r).map(kindOf))]
                .map((k) => {
                    const ty = sinkY(kinds.indexOf(k));
                    const red = r.attacked === false;
                    return `<path d="M416 ${cy} C455 ${cy} 455 ${ty} 494 ${ty}" fill="none" stroke="${red ? "#cf2d4c" : "#b8bdba"}" stroke-width="${red ? 1.6 : 1}" opacity=".8"/>`;
                })
                .join("");
            const bubble = n
                ? `<circle cx="400" cy="${cy}" r="8" fill="${n >= 3 ? "#cf2d4c" : "#e8a3b1"}"/><text x="400" y="${cy + 3.5}" font-size="9" text-anchor="middle" fill="#fff" font-weight="700">${n}</text>`
                : "";
            return `<rect x="14" y="${y}" width="200" height="23" rx="7" fill="${fill}" stroke="${stroke}"/><text x="22" y="${y + 15}" font-size="10" font-weight="700" fill="#141816">${esc(clip(label, 24))}</text><text x="206" y="${y + 15}" font-size="9" text-anchor="end" fill="${tagColor}" font-weight="700">${tag}</text><line x1="214" y1="${cy}" x2="246" y2="${cy}" stroke="#c9ccca"/><rect x="246" y="${y}" width="170" height="23" rx="7" fill="#fff" stroke="#e3e5e4"/><text x="254" y="${y + 15}" font-size="9.5" fill="#141816">${esc(clip(short(r.endpoint.handler), 22))}</text>${bubble}${links}`;
        })
        .join("");
    const sinks = kinds
        .map((k, i) => {
            const y = sinkY(i) - 15;
            const n = reaching(k);
            return `<rect x="494" y="${y}" width="158" height="30" rx="8" fill="#fde8ec" stroke="#cf2d4c"/><text x="502" y="${y + 13}" font-size="10" font-weight="700" fill="#a3122f">${esc(k)}</text><text x="502" y="${y + 25}" font-size="8.5" fill="#646b67">reached from ${n} endpoint${n === 1 ? "" : "s"}</text>`;
        })
        .join("");
    return `<svg class="fig" viewBox="0 0 666 ${height}" role="img" aria-label="Attack surface map">${head}${body}${sinks}</svg>`;
}

export function attackSurface(report: ScanReport): string {
    const all = surfaceRows(report);
    if (!all.length) return "";
    const security = (r: SurfaceRow) => r.findings.filter((f) => f.security);
    const zap = report.steps.find((s) => s.name === "ZAP" && s.status === "ok");
    const urls = zap?.urls ?? [];
    const alerts = report.findings.filter((f) => isUrl(f.file));
    // shortcut: the graph shows 18 routes at most, those with warnings first; the table lists them all
    const shown = all.length > 18 ? [...all].sort((a, b) => security(b).length - security(a).length).slice(0, 18) : all;
    const untested = all.filter((r) => r.attacked === false);
    const blindWarnings = new Set(untested.flatMap(security)).size;
    const pills = `<div class="pills">${pill("info", `${all.length} endpoint${all.length > 1 ? "s" : ""}`)}${
        zap
            ? pill("ok", `${all.filter((r) => r.attacked).length} attacked by ZAP`) + pill(untested.length ? "warn" : "ok", `${untested.length} never tested · ${blindWarnings} warning${blindWarnings === 1 ? "" : "s"}`)
            : pill("info", "ZAP did not run")
    }</div>`;
    const body = all
        .map((r) => {
            const n = security(r).length;
            const za = new Set(alerts.filter((a) => routeMatches(r.endpoint.route, pathOf(a.file!))).map((a) => a.title)).size;
            const params = paramsOf(r, urls);
            const cov = r.attacked === null ? "ZAP did not run" : r.attacked ? "visited" : "<b>never tested</b>";
            return `<tr${r.attacked === false && n ? ' class="gap"' : ""}><td class="mono">${r.endpoint.verb ? `${esc(r.endpoint.verb)} ` : ""}${esc(r.endpoint.route)}</td><td>${esc(short(r.endpoint.handler))}</td><td>${params.length ? esc(clip(params.join(", "), 34)) : "–"}</td><td class="r">${n}</td><td class="r">${zap ? za : "–"}</td><td>${cov}</td></tr>`;
        })
        .join("");
    return `<figure><div class="taint-g">${surfaceGraph(shown)}</div><figcaption>Red links: a static path to a sink from an endpoint that no dynamic tool tested. Number = security warnings the endpoint's handler reaches.${
        shown.length < all.length ? ` The graph shows the ${shown.length} endpoints with the most warnings; the table lists all ${all.length}.` : ""
    }</figcaption></figure>${pills}<table class="tb xs"><thead><tr><th>Endpoint</th><th>Handler</th><th>Parameters</th><th class="r">Static</th><th class="r">ZAP alerts</th><th>Dynamic coverage</th></tr></thead><tbody>${body}</tbody></table>`;
}

/* C. Risk heatmap */

const WEIGHT: Record<Severity, number> = { critical: 10, high: 5, medium: 2, low: 1 };

export type ClassRisk = { file: string; lines: number; covered: number; coverage: number; mutants: number; killed: number; mutation: number | null; weight: number; warnings: number; risk: number };

/** Risk 0–100 of each source file (one top-level class): its share of the project's warning weight, times what the tests leave unexecuted and unchecked. */
export function classRisks(report: ScanReport, mutation: MutationReport | null): ClassRisk[] {
    const tests = coverageOf(report, false);
    const raw = (tests?.files ?? [])
        .map((f) => {
            const lines = f.lines.length;
            const covered = f.lines.filter((l) => l.ci > 0).length;
            const mine = report.findings.filter((x) => x.security && !x.package && x.file && !isUrl(x.file) && sameFile(x.file, f.file));
            const classes = (mutation?.classes ?? []).filter((k) => sameFile(fileOfClass(k.class), f.file));
            const mutants = classes.reduce((n, k) => n + k.mutants, 0);
            const killed = classes.reduce((n, k) => n + k.killed, 0);
            return {
                file: f.file,
                lines,
                covered,
                coverage: lines ? covered / lines : 0,
                mutants,
                killed,
                mutation: mutants ? killed / mutants : null,
                weight: mine.reduce((n, x) => n + WEIGHT[x.severity], 0),
                warnings: mine.length,
                risk: 0,
            };
        })
        .filter((c) => c.lines > 0);
    const total = raw.reduce((n, c) => n + c.weight, 0);
    for (const c of raw) c.risk = total ? (100 * c.weight * (1 - c.coverage) * (1 - (c.mutation ?? 0))) / total : 0;
    return raw.sort((a, b) => b.risk - a.risk || b.lines - a.lines);
}

export type PackageRisk = Omit<ClassRisk, "file"> & { name: string; classes: ClassRisk[] };

/** The same score per package, from the sums of its classes. */
export function packageRisks(classes: ClassRisk[]): PackageRisk[] {
    const total = classes.reduce((n, c) => n + c.weight, 0);
    const groups = new Map<string, ClassRisk[]>();
    for (const c of classes) {
        const name = c.file.split("/").slice(0, -1).join(".") || "(default)";
        groups.set(name, [...(groups.get(name) ?? []), c]);
    }
    return [...groups.entries()]
        .map(([name, cs]) => {
            const sum = (k: "lines" | "covered" | "mutants" | "killed" | "weight" | "warnings") => cs.reduce((n, c) => n + c[k], 0);
            const lines = sum("lines"), covered = sum("covered"), mutants = sum("mutants"), killed = sum("killed"), weight = sum("weight");
            const coverage = lines ? covered / lines : 0;
            const ms = mutants ? killed / mutants : null;
            return { name, classes: cs, lines, covered, coverage, mutants, killed, mutation: ms, weight, warnings: sum("warnings"), risk: total ? (100 * weight * (1 - coverage) * (1 - (ms ?? 0))) / total : 0 };
        })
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

/** Green (0), amber, red (1): the design's low-to-high risk scale. */
function heat(t: number): string {
    const stops = [
        [227, 244, 234],
        [253, 217, 155],
        [207, 45, 76],
    ];
    const u = Math.max(0, Math.min(1, t)) * 2;
    const [a, b] = u <= 1 ? [stops[0], stops[1]] : [stops[1], stops[2]];
    const f = u <= 1 ? u : u - 1;
    return `rgb(${a.map((v, i) => Math.round(v + (b[i] - v) * f)).join(",")})`;
}

type Tile = { label: string; detail: string; risk: number; lines: number };

function tiles(items: Tile[], box: Rect, max: number, big: boolean): string {
    const rects = treemap(
        items.map((t) => t.lines),
        box,
    );
    return items
        .map((t, i) => {
            const r = rects[i];
            const s = max > 0 ? t.risk / max : 0;
            const ink = big ? (s > 0.6 ? "#fff" : "#141816") : "#fff";
            const name = r.w > 50 && r.h > 24 ? `<text x="${r.x + 8}" y="${r.y + (big ? 20 : 15)}" font-size="${big ? 12.5 : 8.5}" font-weight="700" fill="${ink}">${esc(clip(t.label, Math.floor(r.w / (big ? 7.5 : 5.4))))}</text>` : "";
            const detail = big && t.detail && r.w > 190 && r.h > 50 ? `<text x="${r.x + 8}" y="${r.y + 36}" font-size="9.5" fill="${ink}">${esc(t.detail)}</text>` : "";
            const score = r.w > 30 && r.h > (big ? 70 : 34) ? `<text x="${r.x + 8}" y="${r.y + r.h - (big ? 12 : 7)}" font-size="${big ? 22 : 10}" font-weight="700" fill="${ink}">${Math.round(t.risk)}</text>` : "";
            const rect = big
                ? `<rect x="${r.x + 1}" y="${r.y + 1}" width="${Math.max(r.w - 2, 0)}" height="${Math.max(r.h - 2, 0)}" rx="8" fill="${heat(s)}" stroke="#fff" stroke-width="2"/>`
                : `<rect x="${r.x + 2}" y="${r.y + 2}" width="${Math.max(r.w - 4, 0)}" height="${Math.max(r.h - 4, 0)}" rx="6" fill="#fff" fill-opacity=".18" stroke="#fff" stroke-opacity=".6"/>`;
            return `${rect}${name}${detail}${score}`;
        })
        .join("");
}

const detailOf = (p: { lines: number; warnings: number; coverage: number; mutation: number | null }) =>
    `${p.lines} lines · ${p.warnings} warning${p.warnings === 1 ? "" : "s"} · cov ${pct(p.coverage)}${p.mutation === null ? "" : ` · PIT ${pct(p.mutation)}`}`;

/** Treemap (packages, the riskiest one split into its classes) and the riskiest classes; the formula box is RISK_THEORY. */
export function riskHeatmap(report: ScanReport, mutation: MutationReport | null): { figure: string; table: string } | null {
    const classes = classRisks(report, mutation);
    if (!classes.length) return null;
    const packages = packageRisks(classes);
    const W = 666, H = 300;
    let svg: string;
    let caption: string;
    if (packages.length === 1) {
        // one package: the tiles are its classes
        const bySize = [...classes].sort((a, b) => b.lines - a.lines);
        svg = tiles(
            bySize.map((c) => ({ label: className(c.file), detail: detailOf(c), risk: c.risk, lines: c.lines })),
            { x: 0, y: 0, w: W, h: H },
            Math.max(...classes.map((c) => c.risk)),
            true,
        );
        caption = `Risk score 0–100 per class of ${packages[0].name} (the project has one package).`;
    } else {
        const bySize = [...packages].sort((a, b) => b.lines - a.lines);
        const rects = treemap(
            bySize.map((p) => p.lines),
            { x: 0, y: 0, w: W, h: H },
        );
        svg = tiles(
            bySize.map((p) => ({ label: p.name.split(".").slice(-2).join("."), detail: detailOf(p), risk: p.risk, lines: p.lines })),
            { x: 0, y: 0, w: W, h: H },
            Math.max(...packages.map((p) => p.risk)),
            true,
        );
        // the classes of the riskiest package, drawn inside its tile
        const worst = packages[0];
        const r = rects[bySize.indexOf(worst)];
        const split = worst.classes.length > 1 && r.w > 150 && r.h > 130;
        if (split) {
            const cs = [...worst.classes].sort((a, b) => b.lines - a.lines);
            svg += tiles(
                cs.map((c) => ({ label: className(c.file), detail: "", risk: c.risk, lines: c.lines })),
                { x: r.x + 8, y: r.y + 44, w: r.w - 16, h: r.h - 84 },
                Math.max(...cs.map((c) => c.risk)),
                false,
            );
        }
        const common = packages.map((p) => p.name.split(".")).reduce((a, b) => a.filter((x, i) => b[i] === x));
        caption = `Risk score 0–100 per package${common.length ? ` of ${common.join(".")}` : ""}${split ? `, with the classes of ${worst.name.split(".").pop()} inside its tile` : ""}.`;
    }
    const rows = classes
        .slice(0, 6)
        .map(
            (c, i) =>
                `<tr${i === 0 && c.risk > 0 ? ' class="hit"' : ""}><td>${esc(c.file.replace(/\.java$/, "").split("/").slice(-2).join("."))}</td><td class="r">${c.warnings}</td><td class="r">${pct(c.coverage)}</td><td class="r">${pct(c.mutation)}</td><td class="r">${Math.round(c.risk)}</td></tr>`,
        )
        .join("");
    const scale = `<div class="scale"><span>low risk</span><i></i><span>high risk</span><span class="right">area = lines of code</span></div>`;
    return {
        figure: `<figure><svg class="fig" viewBox="0 0 ${W} ${H}" role="img" aria-label="Risk heatmap">${svg}</svg>${scale}<figcaption>${esc(caption)}</figcaption></figure>`,
        table: `<table class="tb xs"><thead><tr><th>Class</th><th class="r">Warnings</th><th class="r">Line cov.</th><th class="r">PIT</th><th class="r">Risk</th></tr></thead><tbody>${rows}</tbody></table>`,
    };
}

export const RISK_THEORY = `<b>How the score is computed.</b><div class="formula">risk = W × (1 − line coverage) × (1 − mutation score)</div><div style="margin-top:6px">W weighs each security warning by severity (critical 10, high 5, medium 2, low 1) and is normalised on the project, so the scores of all classes add up to at most 100. Many warnings in code that strong tests execute score low; one critical warning in code no test runs scores high.</div>`;

/* D. Fuzzer coverage frontier */

type BlockState = "run" | "partial" | "never" | "unknown";

function blockState(cov: Coverage | null, file: string, lines: number[]): BlockState {
    const hits = lines.map((l) => hitAt(cov, file, l)).filter((h): h is LineHit => !!h);
    if (!hits.length) return "unknown";
    return hits.some((h) => h.ci > 0) ? "run" : "never";
}

export type Frontier = { method: MethodCfg; states: BlockState[]; untaken: { from: number; to: number; kind: string }[] };

const ran = (s: BlockState) => s === "run" || s === "partial";

export function frontierOf(method: MethodCfg, cov: Coverage | null): Frontier {
    const states = method.blocks.map((b) => blockState(cov, method.file, b.lines));
    const untaken = method.edges.filter((e) => e.kind !== "exception" && ran(states[e.from]) && states[e.to] === "never");
    // a condition that ran but always went the same way
    for (const e of untaken) if (method.blocks[e.from].decision) states[e.from] = "partial";
    return { method, states, untaken };
}

const holds = (m: MethodCfg, f: Finding) => {
    const { file, line } = sinkAt(f);
    return !!file && !isUrl(file) && line !== null && sameFile(m.file, file) && m.blocks.some((b) => b.lines.includes(line));
};

/** Methods to draw: holding a sink of the chosen findings, then most untaken branches, then holding a security warning. */
export function frontierMethods(report: ScanReport, cov: Coverage | null, sinks: Finding[], max = 3): Frontier[] {
    const security = report.findings.filter((f) => f.security && f.kind === "static");
    // where the fuzzer ran and stopped comes first; then methods holding a chosen sink, then any security warning
    const score = (f: Frontier) =>
        (f.untaken.length ? 10000 : 0) + (sinks.some((s) => holds(f.method, s)) ? 1000 : 0) + f.untaken.length * 10 + (security.some((s) => holds(f.method, s)) ? 5 : 0);
    const entered = (f: Frontier) => f.states.some(ran);
    const ranked = (report.methods ?? [])
        .filter((m) => m.blocks.length > 1 || security.some((s) => holds(m, s)))
        .map((m) => frontierOf(m, cov))
        .filter((f) => f.states.some((s) => s !== "unknown") && score(f) > 0)
        .sort((a, b) => score(b) - score(a));
    // one never-entered method is enough: the blind-spots table lists the others
    const firstUnentered = ranked.find((f) => !entered(f));
    return ranked.filter((f) => entered(f) || f === firstUnentered).slice(0, max);
}

const STATE_FILL: Record<BlockState, string> = { run: "#e3f4ea", partial: "#fff6e5", never: "#fde8ec", unknown: "#fff" };
const STATE_STROKE: Record<BlockState, string> = { run: "#1d7a4b", partial: "#b86200", never: "#cf2d4c", unknown: "#c9ccca" };

export function cfgGraph(f: Frontier): string {
    const { method, states } = f;
    const W = 360, H = 26, GAP = 14, X = 70;
    const y = (id: number) => id * (H + GAP);
    const nodes = method.blocks
        .map((b) => {
            const where = b.lines.length ? `L${b.lines[0]}${b.lines.length > 1 ? `–${b.lines[b.lines.length - 1]}` : ""}` : "·";
            const text = clip(`${where}  ${b.decision && b.condition ? b.condition : b.code}`, 52);
            const s = states[b.id];
            return `<rect x="${X}" y="${y(b.id) + 1}" width="${W}" height="${H - 2}" rx="${b.decision ? 12 : 6}" fill="${STATE_FILL[s]}" stroke="${STATE_STROKE[s]}" stroke-width="${b.decision ? 2 : 1.2}"/><text x="${X + 10}" y="${y(b.id) + 17}" font-size="9.5" font-family="ui-monospace,Menlo,monospace" fill="#141816">${esc(text)}</text>`;
        })
        .join("");
    let lane = 0;
    const edges = method.edges
        .map((e) => {
            const never = e.kind !== "exception" && ran(states[e.from]) && states[e.to] === "never";
            const color = e.kind === "exception" ? "#a7ada9" : never ? "#cf2d4c" : ran(states[e.from]) && ran(states[e.to]) ? "#1d7a4b" : "#8a918d";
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
    `<div class="legend"><span><i style="background:#e3f4ea;border:1px solid #1d7a4b"></i>executed by ${esc(who)}</span><span><i style="background:#fff6e5;border:1px solid #b86200"></i>one branch only</span><span><i style="background:#fde8ec;border:1px solid #cf2d4c"></i>never executed</span><span><i class="dash"></i>branch never taken</span></div>`;

type Advice = { why: string; how: string };

/** Why a fuzzer does not get past a condition, guessed from its text. */
function adviceFor(condition: string): Advice {
    const c = condition;
    if (/\bnext\(\)|executeQuery|getResultSet|\brs\.|find|lookup|load|exists/i.test(c))
        return { why: "depends on data stored in the database", how: "seed the database, or mock the data access in the harness" };
    if (/equals(IgnoreCase)?\(|"\s*==|==\s*"|startsWith|endsWith|matches\(|contains\(|hashCode/.test(c))
        return { why: "compares the input with a fixed value", how: "add the value to a Jazzer dictionary or seed the corpus with it" };
    if (/role|admin|isAuth|logged|session/i.test(c)) return { why: "needs a state the harness never sets up", how: "set the state up in the @FuzzTest before calling the method" };
    if (/null|isEmpty|isBlank/.test(c)) return { why: "needs a missing or empty input", how: "add a seed with the empty value" };
    if (/length|size\(\)|[<>]=?\s*\d/.test(c)) return { why: "needs an input of a given size or range", how: "add seeds near the bound" };
    return { why: "no generated input satisfied it", how: "add seed inputs or a dictionary for this condition" };
}

/** The first condition the fuzzer never flipped, or the method itself when the fuzzer never entered it. */
function frontierPoint(f: Frontier): { line: number | null; code: string; advice: Advice; whole: boolean } | null {
    const e = f.untaken[0];
    if (e) {
        const b = f.method.blocks[e.from];
        const code = b.condition || b.code;
        return { line: b.lines[b.lines.length - 1] ?? null, code, advice: adviceFor(code), whole: false };
    }
    if (f.states.every((s) => s === "never" || s === "unknown")) {
        const name = `${short(f.method.class)}.${f.method.method.split("(")[0]}`;
        return { line: f.method.blocks[0]?.lines[0] ?? null, code: name, advice: { why: "no fuzz test calls this method", how: `write a @FuzzTest that calls ${name}` }, whole: true };
    }
    return null;
}

/** The callout beside the graph: where the fuzzer stopped and why. */
export function frontierCallout(f: Frontier): string {
    const p = frontierPoint(f);
    if (!p) return "";
    const title = p.whole ? "Never entered" : `Coverage frontier${p.line !== null ? ` · L${p.line}` : ""}`;
    const what = p.whole ? `The fuzzer never called <code>${esc(p.code)}</code>.` : `<code>${esc(clip(p.code, 48))}</code> always went the same way: it ${esc(p.advice.why)}.`;
    return `<div class="frontier-box"><b>${title}</b><p>${what}</p><p class="src">Next: ${esc(p.advice.how)}.</p></div>`;
}

export function frontierTable(f: Frontier): string {
    const block = (id: number) => f.method.blocks[id];
    const rows = f.untaken.map((e) => {
        const from = block(e.from), to = block(e.to);
        const code = from.condition || from.code;
        const a = adviceFor(code);
        return `<tr class="gap"><td class="r">${from.lines[from.lines.length - 1] ?? ""}</td><td><code>${esc(clip(code, 40))}</code></td><td>to line ${to.lines[0] ?? "?"}</td><td>${esc(a.why)}</td><td>${esc(a.how)}</td></tr>`;
    });
    // conditions where the fuzzer took both sides: the frontier moved past them
    const seen = new Set<number>();
    for (const b of f.method.blocks) {
        if (!b.decision || f.states[b.id] !== "run") continue;
        // one row per source line: `a || b` compiles to two decisions on the same line
        const line = b.lines[b.lines.length - 1] ?? -1;
        if (seen.has(line)) continue;
        seen.add(line);
        const outs = f.method.edges.filter((e) => e.from === b.id && e.kind !== "exception");
        if (outs.length > 1 && outs.every((e) => ran(f.states[e.to])))
            rows.push(`<tr><td class="r">${b.lines[b.lines.length - 1] ?? ""}</td><td><code>${esc(clip(b.condition || b.code, 40))}</code></td><td>–</td><td>both sides covered</td><td></td></tr>`);
    }
    const p = frontierPoint(f);
    if (p?.whole) rows.push(`<tr class="gap"><td class="r">${p.line ?? ""}</td><td>method entry</td><td>whole method</td><td>${esc(p.advice.why)}</td><td>${esc(p.advice.how)}</td></tr>`);
    if (!rows.length) return "";
    return `<table class="tb xs"><thead><tr><th class="r">Line</th><th>Condition</th><th>Never taken</th><th>Why the fuzzer cannot pass</th><th>How to go further</th></tr></thead><tbody>${rows.join("")}</tbody></table>`;
}

/** Lines and branches of the method the run executed, for the caption. */
export function frontierStats(f: Frontier, cov: Coverage | null): string {
    const lines = [...new Set(f.method.blocks.flatMap((b) => b.lines))];
    const hits = lines.map((l) => hitAt(cov, f.method.file, l)).filter((h): h is LineHit => !!h);
    const branches = hits.reduce((n, h) => n + h.cb + h.mb, 0);
    const taken = hits.reduce((n, h) => n + h.cb, 0);
    return `${hits.filter((h) => h.ci > 0).length}/${hits.length} lines${branches ? `, ${taken}/${branches} branches` : ""} in this method`;
}

/** Static security warnings in code the fuzzer never executed: where a new @FuzzTest would pay off. */
export function blindSpots(report: ScanReport, fuzz: Coverage | null): Finding[] {
    if (!fuzz) return [];
    return report.findings.filter((f) => {
        if (!f.security || f.kind !== "static") return false;
        const { file, line } = sinkAt(f);
        const hit = hitAt(fuzz, file, line);
        return hit !== undefined && hit.ci === 0;
    });
}

export const FRONTIER_THEORY = `<b>Theory.</b> A coverage-guided fuzzer keeps the inputs that reach new branches, but it cannot guess values checked against stored state or fixed constants: passwords, checksums, ids in a database. Those comparisons form the frontier. Seed inputs, dictionaries, mocks or symbolic execution are the usual ways past it. When the frontier stops moving, the coverage curve flattens: that is a stop criterion.`;
