import { useCallback, useEffect, useState } from "react";
import type { AppTarget } from "./bindings/AppTarget";
import type { MutationReport } from "./bindings/MutationReport";
import type { MutationScope } from "./bindings/MutationScope";
import type { ScanReport } from "./bindings/ScanReport";
import type { ToolCatalog } from "./bindings/ToolCatalog";
import type { ToolCheck } from "./bindings/ToolCheck";
import {
    cancelScan,
    checkTools,
    getSettings,
    listTools,
    manifestTemplate,
    openExternal,
    pickJar,
    pickProject,
    readLines,
    runMutation,
    savePdfAs,
    saveTextAs,
    writeText,
    saveSettings,
    saveTool,
    scanProject,
    validateTool,
} from "./api";
import { Button } from "./components/base";
import { AppShell, ToolEditorModal, type NavItem } from "./components/composite";
import { DEFAULT_FILTERS, type Filters } from "./lib/findings";
import { classesCsv, findingClasses, mutantsCsv } from "./lib/mutation";
import { applyEvent, type StepProgress } from "./lib/progress";
import { MAVEN, baseName, needsApp, onByDefault, readiness, runBlocker } from "./lib/tools";
import { MutationPage } from "./pages/MutationPage";
import { PipelinePage } from "./pages/PipelinePage";
import { ReportPage } from "./pages/ReportPage";
import { RunPage } from "./pages/RunPage";
import { SettingsPage } from "./pages/SettingsPage";
import { SplashPage } from "./pages/SplashPage";
import { ToolsPage } from "./pages/ToolsPage";

type ShellPage = "pipeline" | "mutation" | "tools" | "run" | "report" | "settings";
type Page = "splash" | ShellPage;

const TITLES: Record<ShellPage, string> = {
    pipeline: "Pipeline",
    mutation: "Mutation testing",
    tools: "Tools",
    run: "Run",
    report: "Report",
    settings: "Settings",
};

function App() {
    const [page, setPage] = useState<Page>("splash");
    const [catalog, setCatalog] = useState<ToolCatalog | null>(null);
    const [checks, setChecks] = useState<ToolCheck[] | null>(null);
    const [loadError, setLoadError] = useState<string | null>(null);
    const [selected, setSelected] = useState<string[]>([]);
    const [input, setInput] = useState<string | null>(null);
    const [report, setReport] = useState<ScanReport | null>(null);
    const [error, setError] = useState<string | null>(null);
    const [running, setRunning] = useState(false);
    const [startedAt, setStartedAt] = useState<number | null>(null);
    const [progress, setProgress] = useState<StepProgress[]>([]);
    const [stopRequested, setStopRequested] = useState(false);
    const [editorOpen, setEditorOpen] = useState(false);
    const [app, setApp] = useState<AppTarget>({ url: "", start: "" });
    const [mutation, setMutation] = useState<MutationReport | null>(null);
    const [mutationError, setMutationError] = useState<string | null>(null);
    const [mutating, setMutating] = useState(false);
    const [reportFilters, setReportFilters] = useState<Filters>(DEFAULT_FILTERS);

    /* Tools */
    const loadTools = useCallback(() => {
        setChecks(null);
        setLoadError(null);
        listTools()
            .then((c) => {
                setCatalog(c);
                setSelected(c.tools.filter(onByDefault).map((t) => t.id));
            })
            .catch((e) => setLoadError(String(e)));
        checkTools()
            .then(setChecks)
            .catch((e) => {
                setChecks([]);
                setLoadError(String(e));
            });
    }, []);

    useEffect(loadTools, [loadTools]);

    const tools = catalog?.tools ?? [];
    const blocker = runBlocker({ input, selected, tools, checks, app });

    function toggle(id: string) {
        setSelected((s) => (s.includes(id) ? s.filter((x) => x !== id) : [...s, id]));
    }

    /* Input */
    function pick(path: string | null) {
        if (!path) return;
        setInput(path);
        setReport(null);
        setProgress([]);
        setError(null);
        setMutation(null);
        setMutationError(null);
        if (page === "splash") setPage("pipeline");
    }

    const chooseProject = () => pickProject().then(pick);
    const chooseJar = () => pickJar().then(pick);

    /* Scan */
    async function scan() {
        if (!input || blocker || running || mutating) return;
        setError(null);
        setReport(null);
        setProgress([]);
        setStopRequested(false);
        setRunning(true);
        setStartedAt(Date.now());
        setPage("run");
        try {
            setReport(await scanProject(input, selected, needsApp(tools, selected) ? app : null, (event) => setProgress((p) => applyEvent(p, event, Date.now()))));
        } catch (e) {
            setError(String(e));
        } finally {
            setRunning(false);
        }
    }

    /* Mutation testing */
    async function mutate(scope: MutationScope) {
        if (!input || running || mutating) return;
        setMutationError(null);
        setStopRequested(false);
        setMutating(true);
        try {
            setMutation(await runMutation(input, scope));
        } catch (e) {
            setMutationError(String(e));
        } finally {
            setMutating(false);
        }
    }

    /** Mutants in one CSV, class scores in a second one next to it. */
    async function exportMutation(): Promise<string | null> {
        if (!mutation || !input) return null;
        const path = await saveTextAs(`mutation-${baseName(input)}.csv`, mutantsCsv(mutation));
        if (path) await writeText(path.replace(/\.csv$/i, "") + "-classes.csv", classesCsv(mutation));
        return path;
    }

    function stop() {
        setStopRequested(true);
        cancelScan().catch((e) => setError(String(e)));
    }

    if (page === "splash") {
        return (
            <SplashPage
                tools={tools}
                current={input && baseName(input)}
                onOpenProject={chooseProject}
                onOpenJar={chooseJar}
                onContinue={() => setPage("pipeline")}
            />
        );
    }

    /* Shell */
    const project = input ? baseName(input) : "your project";
    const blocked = [MAVEN, ...tools.map((t) => t.id)].filter((id) => readiness(checks, id) === "blocked").length;
    const toolsAlert = loadError || (catalog?.errors.length ?? 0) > 0 ? "!" : blocked > 0 ? String(blocked) : null;

    const nav: (NavItem<ShellPage> | "divider")[] = [
        { id: "pipeline", label: "Pipeline", icon: "pipeline" },
        "divider",
        { id: "mutation", label: "Mutation testing", icon: "mutation" },
        "divider",
        { id: "run", label: "Run", icon: "run" },
        {
            id: "report",
            label: "Report",
            icon: "report",
            badge: report && report.findings.length > 0 ? { text: String(report.findings.length) } : undefined,
        },
        "divider",
        { id: "tools", label: "Tools", icon: "tools", badge: toolsAlert ? { text: toolsAlert, alert: true } : undefined },
        { id: "settings", label: "Settings", icon: "shield" },
    ];

    const subtitles: Record<ShellPage, string> = {
        pipeline: `Choose what runs on ${project}. Click a tool to turn it on or off.`,
        mutation: "PIT changes the code one small piece at a time and checks whether the tests notice.",
        tools: "What is installed on this machine, and what each tool still needs before it can run.",
        run: `Start the analysis of ${project} and see how each step ended.`,
        report: "Everything the tools found, merged into one list.",
        settings: "Keys and values the tools need, saved only on this Mac.",
    };

    const runAction = (
        <>
            {blocker && !running && <span className="se-main__hint">{blocker}</span>}
            <Button variant="primary" size="lg" pill icon="play" loading={running} disabled={!!blocker || mutating} onClick={scan}>
                {running ? "Analysis running…" : report ? "Run again" : "Run pipeline"}
            </Button>
        </>
    );

    const toolsAction = (
        <>
            <Button icon="refresh" disabled={running} onClick={loadTools}>
                Reload
            </Button>
            <Button variant="primary" icon="plus" disabled={running || !catalog} onClick={() => setEditorOpen(true)}>
                Add tool
            </Button>
        </>
    );

    return (
        <>
            <AppShell
                nav={nav}
                page={page}
                onNavigate={setPage}
                onHome={() => setPage("splash")}
                input={input}
                busy={running || mutating}
                onOpenProject={chooseProject}
                onOpenJar={chooseJar}
                title={TITLES[page]}
                subtitle={subtitles[page]}
                actions={page === "tools" ? toolsAction : page === "settings" || page === "mutation" ? undefined : runAction}
            >
                {page === "pipeline" && (
                    <PipelinePage
                        tools={tools}
                        loading={!catalog && !loadError}
                        selected={selected}
                        checks={checks}
                        input={input}
                        running={running}
                        app={app}
                        onAppChange={setApp}
                        onToggle={toggle}
                        onGoTools={() => setPage("tools")}
                    />
                )}
                {page === "mutation" && (
                    <MutationPage
                        input={input}
                        findingClasses={report ? findingClasses(report.findings) : []}
                        running={mutating}
                        busy={running}
                        stopRequested={stopRequested}
                        result={mutation}
                        error={mutationError}
                        onRun={mutate}
                        onStop={stop}
                        onExport={exportMutation}
                    />
                )}
                {page === "tools" && <ToolsPage catalog={catalog} checks={checks} loadError={loadError} />}
                {page === "settings" && (
                    <SettingsPage
                        tools={tools}
                        load={getSettings}
                        save={saveSettings}
                        onSaved={() => {
                            setChecks(null);
                            checkTools()
                                .then(setChecks)
                                .catch(() => setChecks([]));
                        }}
                    />
                )}
                {page === "run" && (
                    <RunPage
                        tools={tools}
                        selected={selected}
                        input={input}
                        running={running}
                        stopRequested={stopRequested}
                        startedAt={startedAt}
                        progress={progress}
                        report={report}
                        error={error}
                        onRetry={scan}
                        onStop={stop}
                        onOpenReport={() => setPage("report")}
                    />
                )}
                {page === "report" && (
                    <ReportPage
                        report={report}
                        mutation={mutation}
                        running={running}
                        filters={reportFilters}
                        onFilters={setReportFilters}
                        project={project}
                        tools={tools}
                        onReadLines={(file, from, to) => (input ? readLines(input, file, from, to) : Promise.reject(new Error("No project")))}
                        onSaveReport={(html) => saveTextAs(`report-${project}.html`, html, { name: "HTML", extensions: ["html"] })}
                        onSavePdf={(html) => savePdfAs(`report-${project}.pdf`, html)}
                        onGoRun={() => setPage("run")}
                        onGoMutation={() => setPage("mutation")}
                        onOpenUrl={openExternal}
                    />
                )}
            </AppShell>

            <ToolEditorModal
                open={editorOpen}
                folder={catalog?.folder ?? ""}
                loadTemplate={manifestTemplate}
                validate={validateTool}
                save={saveTool}
                onClose={() => setEditorOpen(false)}
                onSaved={() => {
                    setEditorOpen(false);
                    loadTools();
                }}
            />
        </>
    );
}

export default App;
