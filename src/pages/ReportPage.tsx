import { useState, type CSSProperties } from "react";
import type { MutationReport } from "../bindings/MutationReport";
import type { PdfExport } from "../bindings/PdfExport";
import type { Finding } from "../bindings/Finding";
import type { ScanReport } from "../bindings/ScanReport";
import type { SourceLines } from "../bindings/SourceLines";
import type { ToolInfo } from "../bindings/ToolInfo";
import { Button, Card, EmptyState, Modal, Notice, Spinner, Switch, TextInput, toneColor } from "../components/base";
import { FindingFilters, FindingList, SEVERITY_LABEL, SeveritySummary } from "../components/composite";
import {
    DEFAULT_FILTERS,
    applyFilters,
    confirmed,
    groupFindings,
    isFiltered,
    severityCounts,
    toolsIn,
    whereOf,
    inSeverities,
    SEVERITIES,
    type Filters,
    type GroupBy,
} from "../lib/findings";
import { protectionOf } from "../lib/mutation";
import { REPORT_PARTS, type ReportPart, buildReport, defaultExploits } from "../lib/report";
import { KINDS } from "../lib/tools";
import "./pages.css";

type Props = {
    report: ScanReport | null;
    /** Last PIT run: each finding shows how well the tests guard its class */
    mutation: MutationReport | null;
    running: boolean;
    /** Kept by the app, so the choice survives a visit to another page */
    filters: Filters;
    onFilters: (filters: Filters) => void;
    project: string;
    tools: ToolInfo[];
    /** Asks where to save the HTML report; null when the user cancels */
    onSaveReport: (html: string) => Promise<string | null>;
    onSavePdf: (html: string) => Promise<PdfExport | null>;
    /** Lines of a project file, for the code listings of the exploitation blocks */
    onReadLines: (file: string, from: number, to: number) => Promise<SourceLines>;
    onGoRun: () => void;
    onGoMutation: () => void;
    onOpenUrl: (url: string) => void;
};

export function ReportPage({ report, mutation, running, filters, onFilters: setFilters, project, tools, onSaveReport, onSavePdf, onReadLines, onGoRun, onGoMutation, onOpenUrl }: Props) {
    const [groupBy, setGroupBy] = useState<GroupBy>("none");
    const [exporting, setExporting] = useState(false);

    if (running) {
        return (
            <div className="se-page__loading">
                <Spinner /> The analysis is still running. The report appears when it ends.
            </div>
        );
    }

    const seeRun = (
        <Button variant="primary" iconEnd="arrow" onClick={onGoRun}>
            Go to Run
        </Button>
    );

    if (!report) {
        return (
            <EmptyState title="No report yet" actions={seeRun}>
                Run the pipeline and everything the tools find lands here, in one list.
            </EmptyState>
        );
    }

    const incomplete = report.steps.filter((s) => s.status !== "ok");
    const measured = report.steps.filter((s) => s.metric);
    const measures = measured.length > 0 && (
        <Card title="Measures" subtitle="Taken while the project's tests ran">
            <div className="se-measures">
                {measured.map((s) => (
                    <div key={s.name} className="se-measure">
                        <span>{s.name}</span>
                        <strong className="se-num">{s.metric}</strong>
                    </div>
                ))}
            </div>
        </Card>
    );

    if (report.findings.length === 0) {
        const empty = incomplete.length === 0 ? (
            <EmptyState title="No problems found by the tools you ran">
                That covers only what these tools look for. A different tool may still find something.
            </EmptyState>
        ) : (
            <EmptyState title="No findings, but the run was incomplete" actions={seeRun}>
                {incomplete.map((s) => s.name).join(", ")} did not finish, so this result says little.
            </EmptyState>
        );
        return measures ? (
            <div className="se-page">
                {measures}
                {empty}
            </div>
        ) : (
            empty
        );
    }

    const shown = applyFilters(report.findings, filters);
    const counts = severityCounts(applyFilters(report.findings, filters, true));
    const quality = report.findings.filter((f) => !f.security).length;
    const onlyQuality = shown.length === 0 && filters.securityOnly && !isFiltered(filters);
    const proven = confirmed(report.findings);
    const parts = KINDS.map((k) => ({ ...k, items: shown.filter((f) => f.kind === k.kind) })).filter((p) => p.items.length > 0);

    return (
        <div className="se-page">
            <div className="se-report__bar">
                <Button variant="primary" icon="report" onClick={() => setExporting(true)}>
                    Export report
                </Button>
            </div>
            {exporting && (
                <ExportModal
                    onClose={() => setExporting(false)}
                    build={async (exploits, student, include) =>
                        buildReport({
                            project,
                            report,
                            mutation,
                            tools,
                            exploits,
                            include,
                            student,
                            date: new Date(),
                            severities: filters.severities,
                            sources: await readSources(exploits, onReadLines),
                        })
                    }
                    findings={report.findings.filter((f) => inSeverities(f, filters.severities))}
                    onSave={onSaveReport}
                    onSavePdf={onSavePdf}
                />
            )}

            {incomplete.length > 0 && (
                <Notice
                    tone="warning"
                    title="This report is incomplete"
                    action={
                        <Button size="sm" onClick={onGoRun}>
                            See the run
                        </Button>
                    }
                >
                    {incomplete.map((s) => `${s.name} ${s.status === "failed" ? "failed" : "was skipped"}`).join(" · ")}
                </Notice>
            )}

            <SeveritySummary
                counts={counts}
                scope={filters.securityOnly ? "security findings" : "findings, security and quality"}
                active={filters.severities}
                onPick={(severities) => setFilters({ ...filters, severities })}
            />

            {measures}

            {!mutation && (
                <p className="se-page__note">
                    Run PIT to see, next to each finding, how well the tests guard its class.{" "}
                    <Button variant="link" size="sm" onClick={onGoMutation}>
                        Go to Mutation testing
                    </Button>
                </p>
            )}

            <Card flush>
                <FindingFilters
                    filters={filters}
                    onChange={setFilters}
                    tools={toolsIn(report.findings)}
                    groupBy={groupBy}
                    onGroupBy={setGroupBy}
                    shown={shown.length}
                    total={report.findings.length}
                />
                {shown.length === 0 && onlyQuality && (
                    <div className="se-report__empty">
                        No security findings. {quality === 1 ? "1 quality finding is" : `${quality} quality findings are`} hidden.
                        <Button onClick={() => setFilters({ ...filters, securityOnly: false })}>Show all findings</Button>
                    </div>
                )}
                {shown.length === 0 && !onlyQuality && (
                    <div className="se-report__empty">
                        No findings match these filters.
                        <Button onClick={() => setFilters({ ...DEFAULT_FILTERS, securityOnly: filters.securityOnly })}>Clear filters</Button>
                    </div>
                )}
            </Card>

            {parts.map((part) => (
                <div
                    key={part.kind}
                    className={`se-part se-part--${part.kind}`}
                    style={{ "--tone": toneColor(part.kind) } as CSSProperties}
                >
                    <Card
                        title={part.part}
                        subtitle={`${toolsIn(part.items).join(" · ")} · ${part.items.length} ${part.items.length === 1 ? "finding" : "findings"}`}
                        flush
                    >
                        <FindingList
                            groups={groupFindings(part.items, groupBy)}
                            grouped={groupBy !== "none"}
                            confirmed={proven}
                            protection={mutation ? (f) => protectionOf(mutation, f.file, f.line) : undefined}
                            dimQuality={!filters.securityOnly}
                            onOpenUrl={onOpenUrl}
                        />
                    </Card>
                </div>
            ))}
        </div>
    );
}

/*
    Export: the course report, with the findings that get an exploitation block
*/

/** Nine lines around each finding's line; a file that cannot be read just gets no listing. */
async function readSources(findings: Finding[], read: Props["onReadLines"]): Promise<Map<Finding, SourceLines>> {
    const sources = new Map<Finding, SourceLines>();
    await Promise.all(
        findings.map(async (f) => {
            if (!f.file || f.line === null || f.package) return;
            try {
                sources.set(f, await read(f.file, f.line - 4, f.line + 4));
            } catch {
                // outside the project or gone: the block shows the location only
            }
        }),
    );
    return sources;
}

type ExportProps = {
    findings: Finding[];
    build: (exploits: Finding[], student: string, include: Partial<Record<ReportPart, boolean>>) => Promise<string>;
    onSave: (html: string) => Promise<string | null>;
    onSavePdf: (html: string) => Promise<PdfExport | null>;
    onClose: () => void;
};

function ExportModal({ findings, build, onSave, onSavePdf, onClose }: ExportProps) {
    const candidates = findings
        .filter((f) => f.security)
        .sort((a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity));
    const [picked, setPicked] = useState<Set<Finding>>(() => new Set(defaultExploits(findings)));
    const [student, setStudent] = useState("");
    const [status, setStatus] = useState<{ path?: string; error?: string; fallback?: PdfExport } | null>(null);
    const [busy, setBusy] = useState(false);
    const [include, setInclude] = useState<Partial<Record<ReportPart, boolean>>>({});
    const chosen = () => candidates.filter((f) => picked.has(f));

    function toggle(f: Finding, on: boolean) {
        const next = new Set(picked);
        if (on) next.add(f);
        else next.delete(f);
        setPicked(next);
    }

    function save() {
        setStatus(null);
        build(chosen(), student, include)
            .then(onSave)
            .then((path) => path && setStatus({ path }))
            .catch((e) => setStatus({ error: String(e) }));
    }

    /** PDF through a local browser; without one the HTML opens in the default browser to print. */
    function savePdf() {
        setStatus(null);
        setBusy(true);
        build(chosen(), student, include)
            .then(onSavePdf)
            .then((r) => r && setStatus(r.browser ? { path: r.path } : { fallback: r }))
            .catch((e) => setStatus({ error: String(e) }))
            .finally(() => setBusy(false));
    }

    return (
        <Modal
            open
            onClose={onClose}
            title="Export report"
            subtitle="A4 pages for the course report. Dashed boxes are where your own analysis goes."
            footer={
                <div className="se-export__foot">
                    <Button onClick={save} disabled={busy}>
                        Save HTML
                    </Button>
                    <Button variant="primary" onClick={savePdf} loading={busy}>
                        Save PDF
                    </Button>
                </div>
            }
        >
            <div className="se-export">
                <TextInput placeholder="Student: name, surname, student ID" value={student} onChange={(e) => setStudent(e.target.value)} />
                <p className="se-export__hint">Include in the report</p>
                <div className="se-export__parts">
                    {(Object.keys(REPORT_PARTS) as ReportPart[]).map((part) => (
                        <Switch
                            key={part}
                            checked={include[part] !== false}
                            onChange={(on) => setInclude({ ...include, [part]: on })}
                            label={REPORT_PARTS[part]}
                        />
                    ))}
                </div>
                <p className="se-export__hint">
                    Warnings that get an exploitation block · {chosen().length} of {candidates.length} security warnings
                </p>
                <div className="se-export__list">
                    {candidates.map((f, i) => (
                        <Switch
                            key={i}
                            checked={picked.has(f)}
                            onChange={(on) => toggle(f, on)}
                            label={
                                <>
                                    <b>{SEVERITY_LABEL[f.severity]}</b> {f.title}{" "}
                                    <span className="se-export__where">
                                        {f.tool}
                                        {whereOf(f) ? ` · ${whereOf(f)!.short}` : ""}
                                    </span>
                                </>
                            }
                        />
                    ))}
                </div>
                {status?.path && <Notice tone="success" title="Report saved">{status.path}</Notice>}
                {status?.fallback && (
                    <Notice tone="warning" title="PDF not created: the report opened in your browser">
                        {status.fallback.reason}. Saved as {status.fallback.path}; print it from the browser and choose Save as PDF.
                    </Notice>
                )}
                {status?.error && <Notice tone="danger" title="The report was not saved">{status.error}</Notice>}
            </div>
        </Modal>
    );
}
