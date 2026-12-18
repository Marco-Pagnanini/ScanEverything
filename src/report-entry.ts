/*
    The course report outside the app: core::report embeds this bundle next to window.__SE_DATA__
    (ReportData, built by the CLI) and headless Chromium runs it before printing the PDF.
*/
import type { Finding } from "./bindings/Finding";
import type { MutationReport } from "./bindings/MutationReport";
import type { ScanReport } from "./bindings/ScanReport";
import type { SourceLines } from "./bindings/SourceLines";
import type { ToolInfo } from "./bindings/ToolInfo";
import { buildReport, defaultExploits } from "./lib/report.ts";

type ReportData = {
    project: string;
    report: ScanReport;
    tools: ToolInfo[];
    student: string;
    /** Source around a finding's line, by index in report.findings */
    sources: [number, SourceLines][];
    mutation?: MutationReport;
};

const data = (window as unknown as { __SE_DATA__: ReportData }).__SE_DATA__;
const sources = new Map<Finding, SourceLines>(data.sources.map(([i, lines]) => [data.report.findings[i], lines]));
const html = buildReport({
    project: data.project,
    report: data.report,
    mutation: data.mutation ?? null,
    tools: data.tools,
    exploits: defaultExploits(data.report.findings),
    student: data.student,
    date: new Date(),
    sources,
});
document.open();
document.write(html);
document.close();
