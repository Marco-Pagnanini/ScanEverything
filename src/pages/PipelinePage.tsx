import type { AppTarget } from "../bindings/AppTarget";
import type { ToolCheck } from "../bindings/ToolCheck";
import type { ToolInfo } from "../bindings/ToolInfo";
import { Button, Card, EmptyState, Spinner, TextInput } from "../components/base";
import { PipelineGraph, type GraphNode, type NodeStatus } from "../components/composite";
import { MAVEN, failedChecks, isAppUrl, isJar, needsApp, readiness } from "../lib/tools";
import "./pages.css";

type Props = {
    tools: ToolInfo[];
    loading: boolean;
    selected: string[];
    checks: ToolCheck[] | null;
    input: string | null;
    running: boolean;
    app: AppTarget;
    onAppChange: (app: AppTarget) => void;
    onToggle: (id: string) => void;
    onGoTools: () => void;
};

function readyStatus(checks: ToolCheck[] | null, tool: string): NodeStatus {
    const state = readiness(checks, tool);
    if (state === "checking") return { state: "busy", text: "Checking…" };
    if (state === "ready") return { state: "ok", text: "Ready" };
    const failed = failedChecks(checks, tool);
    if (failed.length === 0) return { state: "error", text: "Could not be checked" };
    return {
        state: "error",
        text: `Not ready: ${failed[0].name}`,
        hint: failed.map((c) => `${c.name} — ${c.detail}`).join("\n"),
    };
}

export function PipelinePage({ tools, loading, selected, checks, input, running, app, onAppChange, onToggle, onGoTools }: Props) {
    if (loading) {
        return (
            <div className="se-page__loading">
                <Spinner /> Loading the tool catalog…
            </div>
        );
    }

    if (tools.length === 0) {
        return (
            <EmptyState
                title="No tools in the catalog"
                actions={
                    <Button variant="primary" onClick={onGoTools}>
                        Go to Tools
                    </Button>
                }
            >
                A pipeline needs at least one tool. Add a manifest and it shows up here.
            </EmptyState>
        );
    }

    function statusOf(node: GraphNode): NodeStatus {
        if (node.type === "support" && node.step.need === "app") {
            if (!isAppUrl(app.url)) return { state: "error", text: "Needs the app URL" };
            return { state: "ok", text: app.start.trim() ? "Starts with your command" : "Uses the app you started" };
        }
        if (node.type === "support") {
            return isJar(input) ? { state: "idle", text: "Skipped for a jar" } : readyStatus(checks, MAVEN);
        }
        if (node.type === "tool") {
            return selected.includes(node.tool.id) ? readyStatus(checks, node.tool.id) : { state: "idle", text: "Off" };
        }
        return { state: "idle", text: selected.length > 0 ? "Waits for the tools" : "Nothing to merge" };
    }

    return (
        <div className="se-page">
            <div className="se-canvas">
                <PipelineGraph tools={tools} selected={selected} statusOf={statusOf} onToggle={onToggle} disabled={running} />
            </div>

            {needsApp(tools, selected) && (
                <Card
                    title="Running app"
                    subtitle="The tools that attack the app need it running. Leave the command empty if you start the app yourself: an app started here is stopped when the scan ends."
                >
                    <div className="se-app-form">
                        <label className="se-field">
                            <span>URL</span>
                            <TextInput
                                icon="external"
                                placeholder="http://localhost:8080"
                                value={app.url}
                                disabled={running}
                                onChange={(e) => onAppChange({ ...app, url: e.target.value })}
                            />
                        </label>
                        <label className="se-field">
                            <span>Start command, run in the project folder</span>
                            <TextInput
                                icon="terminal"
                                className="se-mono"
                                placeholder="mvn -q compile exec:java"
                                value={app.start}
                                disabled={running}
                                onChange={(e) => onAppChange({ ...app, start: e.target.value })}
                            />
                        </label>
                    </div>
                </Card>
            )}
        </div>
    );
}
