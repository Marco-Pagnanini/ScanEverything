import { useEffect, useState } from "react";
import type { ScanReport } from "../bindings/ScanReport";
import type { ToolInfo } from "../bindings/ToolInfo";
import { Button, Card, Icon, Notice, Spinner, cx } from "../components/base";
import { PipelineGraph, StepResults, stepOutcome, type GraphNode, type NodeStatus } from "../components/composite";
import { clock, type StepProgress } from "../lib/progress";
import { baseName, isToolStep } from "../lib/tools";
import "./pages.css";

type Props = {
    tools: ToolInfo[];
    selected: string[];
    input: string | null;
    running: boolean;
    stopRequested: boolean;
    startedAt: number | null;
    progress: StepProgress[];
    report: ScanReport | null;
    error: string | null;
    onRetry: () => void;
    onStop: () => void;
    onOpenReport: () => void;
};

function useNow(running: boolean): number {
    const [now, setNow] = useState(Date.now());

    useEffect(() => {
        if (!running) return;
        setNow(Date.now());
        const timer = setInterval(() => setNow(Date.now()), 1000);
        return () => clearInterval(timer);
    }, [running]);

    return now;
}

export function RunPage(props: Props) {
    const { tools, selected, input, running, stopRequested, startedAt, progress, report, error, onRetry, onStop, onOpenReport } = props;
    const now = useNow(running);
    const elapsed = clock(startedAt ? now - startedAt : 0);
    const chosen = tools.filter((t) => selected.includes(t.id));
    const slow = chosen.some((t) => t.id === "dependency-check");
    const current = progress.find((p) => !p.result);

    function statusOf(node: GraphNode): NodeStatus {
        if (node.type === "report") {
            if (running) return { state: "busy", text: "Waiting for the tools" };
            if (!report) return { state: "idle", text: "Not run yet" };
            return { state: "ok", text: report.findings.length === 1 ? "1 finding" : `${report.findings.length} findings` };
        }
        const name = node.type === "tool" ? node.tool.name : node.step.name;
        const entry = progress.find((p) => p.name === name);
        if (!entry) return { state: "idle", text: running ? "Waiting" : "Not run yet" };
        if (!entry.result) return { state: "busy", text: stopRequested ? "Stopping…" : "Running", note: clock(now - entry.startedAt) };

        const step = entry.result;
        const text = stepOutcome(step, node.type === "tool");
        const note = step.status === "skipped" ? undefined : clock((entry.endedAt ?? now) - entry.startedAt);
        if (step.status === "ok") return { state: "ok", text, note };
        return { state: step.status === "failed" ? "error" : "idle", text, note, hint: step.detail ?? undefined };
    }

    const security = report?.findings.filter((f) => f.security).length ?? 0;
    const failed = report?.steps.filter((s) => s.status === "failed").length ?? 0;

    return (
        <div className="se-page">
            {error && (
                <Notice
                    tone="danger"
                    title="The analysis could not run"
                    mono
                    action={
                        <Button size="sm" onClick={onRetry}>
                            Try again
                        </Button>
                    }
                >
                    {error}
                </Notice>
            )}

            {!error && (
                <div className={cx("se-runbar", running && "is-running", report && !stopRequested && "is-done")}>
                    <span className="se-runbar__mark">
                        {running ? (
                            <Spinner size={16} />
                        ) : (
                            <Icon name={!report ? "play" : stopRequested ? "stop" : "check"} size={16} strokeWidth={2.4} />
                        )}
                    </span>
                    {running && (
                        <>
                            <div className="se-runbar__text">
                                <h2>{stopRequested ? "Stopping the analysis…" : current ? `Running ${current.name}` : "Analysis running"}</h2>
                                <p>
                                    Each step shows its result as soon as it ends.
                                    {slow && " Dependency-Check can take a few minutes."}
                                </p>
                            </div>
                            <span className="se-runbar__time" aria-label={`Elapsed time ${elapsed}`}>
                                <Icon name="clock" size={16} />
                                {elapsed}
                            </span>
                            <Button icon="stop" disabled={stopRequested} onClick={onStop}>
                                {stopRequested ? "Stopping…" : "Stop"}
                            </Button>
                        </>
                    )}
                    {!running && report && (
                        <>
                            <div className="se-runbar__text">
                                <h2>{stopRequested ? "Run stopped" : "Run finished"}</h2>
                                <p>
                                    {report.findings.length === 1 ? "1 finding" : `${report.findings.length} findings`}, {security} of them
                                    security.
                                    {stopRequested
                                        ? " Stopped before the end: the report covers only the steps that finished."
                                        : failed > 0 && ` ${failed === 1 ? "1 step" : `${failed} steps`} failed, so the report is incomplete.`}
                                </p>
                            </div>
                            <Button variant="primary" iconEnd="arrow" onClick={onOpenReport}>
                                Open report
                            </Button>
                        </>
                    )}
                    {!running && !report && (
                        <div className="se-runbar__text">
                            <h2>No run yet</h2>
                            <p>
                                Run the pipeline to analyse {input ? baseName(input) : "your project"}. Each step shows here how it ended.
                            </p>
                        </div>
                    )}
                </div>
            )}

            <div className="se-canvas">
                <PipelineGraph tools={chosen} selected={selected} statusOf={statusOf} />
            </div>

            {report && !running && (
                <Card title="Steps" subtitle="Open a step to read why it failed or was skipped" flush>
                    <StepResults steps={report.steps} isTool={(name) => isToolStep(name, tools)} />
                </Card>
            )}
        </div>
    );
}
