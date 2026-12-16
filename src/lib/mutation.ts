import type { Finding } from "../bindings/Finding";
import type { MutantStatus } from "../bindings/MutantStatus";
import type { MutationReport } from "../bindings/MutationReport";
import type { Tone } from "../components/base";

export const MUTANT_STATUS: Record<MutantStatus, { label: string; tone: Tone }> = {
    survived: { label: "Survived", tone: "danger" },
    noCoverage: { label: "No coverage", tone: "neutral" },
    killed: { label: "Killed", tone: "success" },
    other: { label: "Timed out", tone: "warning" },
};

/** "src/main/java/com/a/B.java" or "com/a/B.java" -> "com.a.B"; null for anything that is not main Java code. */
export function classOf(file: string): string | null {
    const path = file.replace(/\\/g, "/");
    if (!path.endsWith(".java") || path.includes("src/test/")) return null;
    const main = path.lastIndexOf("src/main/java/");
    const relative = main >= 0 ? path.slice(main + "src/main/java/".length) : path;
    if (relative.startsWith("/")) return null;
    return relative.slice(0, -".java".length).replace(/\//g, ".");
}

/** The classes where the scan found something, the targets of "Classes with findings". */
export function findingClasses(findings: Finding[]): string[] {
    const classes = findings.map((f) => (f.file ? classOf(f.file) : null)).filter((c): c is string => c !== null);
    return [...new Set(classes)].sort();
}

export const simpleName = (name: string) => name.slice(name.lastIndexOf(".") + 1);

export const packageOf = (name: string) => name.slice(0, Math.max(name.lastIndexOf("."), 0));

/*
    Report: how well the tests guard the class and the line of a finding
*/

export type Protection = {
    class: string;
    score: number | null;
    killed: number;
    mutants: number;
    /** weak: PIT changed this line and no test noticed (or none runs it); none: PIT changed nothing here */
    line: "guarded" | "weak" | "none";
};

export function protectionOf(result: MutationReport, file: string | null, line: number | null): Protection | null {
    const name = file ? classOf(file) : null;
    const cls = result.classes.find((c) => c.class === name);
    if (!cls) return null;
    const here = result.list.filter((m) => m.class === cls.class && m.line === line);
    const weak = here.some((m) => m.status === "survived" || m.status === "noCoverage");
    return {
        class: cls.class,
        score: cls.score,
        killed: cls.killed,
        mutants: cls.mutants,
        line: here.length === 0 ? "none" : weak ? "weak" : "guarded",
    };
}

export const scoreTone = (score: number | null): Tone =>
    score === null ? "neutral" : score < 50 ? "danger" : score < 80 ? "warning" : "success";

/*
    Export: CSV for Excel
*/

// ";" and a BOM: Excel with the Italian locale splits on ";" and reads the BOM as UTF-8
const SEP = ";";

/** One CSV field: quoted when needed; a leading = + - @ gets a ' so Excel does not run it as a formula. */
export function csvField(value: string | number | null): string {
    if (value === null) return "";
    let text = String(value);
    if (typeof value === "string" && /^[=+\-@\t\r]/.test(text)) text = `'${text}`;
    return /[";\n\r]|^\s|\s$/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

const csv = (rows: (string | number | null)[][]) => "﻿" + rows.map((r) => r.map(csvField).join(SEP)).join("\r\n") + "\r\n";

export function mutantsCsv(result: MutationReport): string {
    return csv([
        ["Class", "Method", "Line", "Mutator", "Status", "Killing test", "Description", "Original line", "Mutated line"],
        ...result.list.map((m) => [
            m.class,
            m.method,
            m.line,
            m.mutator,
            MUTANT_STATUS[m.status].label,
            m.killingTest,
            m.description,
            m.originalLine,
            m.mutatedLine === "" ? "(call removed)" : m.mutatedLine,
        ]),
    ]);
}

export function classesCsv(result: MutationReport): string {
    return csv([
        ["Class", "Mutants", "Killed", "Survived", "No coverage", "Score %"],
        ...result.classes.map((c) => [c.class, c.mutants, c.killed, c.survived, c.noCoverage, c.score]),
        ["Total", result.mutants, result.killed, result.survived, result.noCoverage, result.score],
    ]);
}
