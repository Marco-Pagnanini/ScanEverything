import type { Need } from "../bindings/Need";
import type { OutputFormat } from "../bindings/OutputFormat";
import type { ToolCheck } from "../bindings/ToolCheck";
import type { ToolInfo } from "../bindings/ToolInfo";
import type { AppTarget } from "../bindings/AppTarget";
import type { ToolKind } from "../bindings/ToolKind";

export const MAVEN = "maven";

export type Readiness = "checking" | "ready" | "blocked";

export type SupportStep = { name: string; need: Need; by: string; ins: string; makes: string };

export const KINDS: { kind: ToolKind; label: string; part: string; hint: string }[] = [
    { kind: "static", label: "Static analysis", part: "Static part", hint: "reads code and dependencies, runs nothing" },
    { kind: "dynamic", label: "Dynamic analysis", part: "Dynamic part", hint: "runs the program and watches it" },
    { kind: "agent", label: "AI agent", part: "AI agent part", hint: "an AI pentester attacks the running app" },
];

export const NEED_LABEL: Record<Need, string> = {
    classes: "compiled classes",
    dependencies: "dependency jars",
    app: "running app",
};

export const OUTPUT_LABEL: Record<OutputFormat, string> = {
    sarif: "findings · SARIF",
    "jacoco-xml": "line coverage",
    jazzer: "findings · JUnit reports",
    strix: "proven vulnerabilities",
};

const SUPPORT_STEPS: SupportStep[] = [
    { name: "Build", need: "classes", by: "Maven", ins: "project sources", makes: "compiled classes" },
    { name: "Copy dependencies", need: "dependencies", by: "Maven", ins: "project sources", makes: "dependency jars" },
    { name: "Start app", need: "app", by: "your command", ins: "start command · URL", makes: "running app" },
];

/** Tools that attack the running app wait for the user to give its URL, so they start off. */
export const onByDefault = (tool: ToolInfo) => !tool.needs.includes("app");

export const isAppUrl = (url: string) => /^https?:\/\/\S+$/.test(url.trim());

export const needsApp = (tools: ToolInfo[], selected: string[]) =>
    tools.some((t) => selected.includes(t.id) && t.needs.includes("app"));

/* Readiness */
export function failedChecks(checks: ToolCheck[] | null, tool: string): ToolCheck[] {
    return (checks ?? []).filter((c) => c.tool === tool && !c.ok);
}

export function readiness(checks: ToolCheck[] | null, tool: string): Readiness {
    if (checks === null) return "checking";
    if (checks.length === 0) return "blocked";
    return failedChecks(checks, tool).length === 0 ? "ready" : "blocked";
}

export function runBlocker(state: {
    input: string | null;
    selected: string[];
    tools: ToolInfo[];
    checks: ToolCheck[] | null;
    app: AppTarget;
}): string | null {
    const { input, selected, tools, checks, app } = state;
    if (!input) return "Choose a project first";
    if (selected.length === 0) return "Turn on at least one tool";
    if (checks === null) return "Checking the tools…";
    if (checks.length === 0) return "The tool check did not finish";
    if (readiness(checks, MAVEN) === "blocked") return "Maven is not ready";
    const blocked = tools.find((t) => selected.includes(t.id) && readiness(checks, t.id) === "blocked");
    if (blocked) return `${blocked.name} is not ready`;
    if (needsApp(tools, selected) && !isAppUrl(app.url)) return "Add the app URL in Pipeline";
    return null;
}

/* Pipeline shape */
export function isJar(input: string | null): boolean {
    return !!input && input.toLowerCase().endsWith(".jar");
}

export function supportSteps(tools: ToolInfo[], selected: string[]): SupportStep[] {
    const chosen = tools.filter((t) => selected.includes(t.id));
    return SUPPORT_STEPS.filter((s) => chosen.some((t) => t.needs.includes(s.need)));
}

export function isToolStep(name: string, tools: ToolInfo[]): boolean {
    return tools.some((t) => t.name === name);
}

/* Paths */
export function baseName(path: string): string {
    return path.split(/[\\/]/).filter(Boolean).pop() ?? path;
}

export function shortPath(path: string, max = 34): string {
    if (path.length <= max) return path;
    const tail = path.slice(path.length - max + 1);
    const cut = tail.search(/[\\/]/);
    return "…" + (cut > 0 ? tail.slice(cut) : tail);
}
