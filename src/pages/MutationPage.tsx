import { useState, type CSSProperties } from "react";
import type { MutationReport } from "../bindings/MutationReport";
import type { MutationScope } from "../bindings/MutationScope";
import { Button, Card, EmptyState, Notice, Segmented, Spinner, Tag, toneColor } from "../components/base";
import { MUTANT_STATUS, packageOf, simpleName } from "../lib/mutation";
import { isJar } from "../lib/tools";
import "./pages.css";

type Scope = MutationScope["kind"];

type Props = {
    input: string | null;
    /** Classes where the last scan found something */
    findingClasses: string[];
    running: boolean;
    /** The security scan is running: PIT waits */
    busy: boolean;
    stopRequested: boolean;
    result: MutationReport | null;
    error: string | null;
    onRun: (scope: MutationScope) => void;
    onStop: () => void;
    /** Saves the CSV; the path, or null when the user cancels */
    onExport: () => Promise<string | null>;
};

const pct = (value: number | null) => (value === null ? "—" : `${value}%`);

export function MutationPage({ input, findingClasses, running, busy, stopRequested, result, error, onRun, onStop, onExport }: Props) {
    const [scope, setScope] = useState<Scope>("project");
    const [saved, setSaved] = useState<{ path?: string; error?: string } | null>(null);

    function exportCsv() {
        setSaved(null);
        onExport()
            .then((path) => path && setSaved({ path }))
            .catch((e) => setSaved({ error: String(e) }));
    }
    const chosen: Scope = findingClasses.length === 0 ? "project" : scope;
    const blocker = !input
        ? "Open a Maven project first."
        : isJar(input)
          ? "PIT needs the project folder with its tests, not a jar."
          : busy
            ? "Wait for the analysis to end."
            : null;

    const target =
        chosen === "project" ? (
            "Every class of the project, tested with its own unit tests."
        ) : (
            <>
                {findingClasses.length === 1 ? "1 class" : `${findingClasses.length} classes`} where the last scan found something:{" "}
                <code title={findingClasses.join("\n")}>{findingClasses.map(simpleName).join(", ")}</code>
            </>
        );

    return (
        <div className="se-page">
            <Card title="Run PIT" subtitle="Mutates the compiled code and runs your unit tests against each change.">
                <div className="se-mutation__run">
                    <Segmented<Scope>
                        label="What PIT mutates"
                        value={chosen}
                        onChange={setScope}
                        options={[
                            { value: "project", label: "Whole project" },
                            { value: "findings", label: "Classes with findings", disabled: findingClasses.length === 0 },
                        ]}
                    />
                    <p className="se-page__note">
                        {target}
                        {findingClasses.length === 0 && " Run the pipeline first to mutate only the classes with findings."}
                    </p>
                    <div className="se-mutation__actions">
                        <Button
                            variant="primary"
                            icon="play"
                            loading={running}
                            disabled={!!blocker}
                            onClick={() => onRun(chosen === "project" ? { kind: "project" } : { kind: "findings", classes: findingClasses })}
                        >
                            {running ? "PIT is running…" : result ? "Run PIT again" : "Run PIT"}
                        </Button>
                        {running && (
                            <Button icon="stop" disabled={stopRequested} onClick={onStop}>
                                {stopRequested ? "Stopping…" : "Stop"}
                            </Button>
                        )}
                        {result && !running && result.mutants > 0 && (
                            <Button icon="file" onClick={exportCsv}>
                                Export CSV
                            </Button>
                        )}
                        {blocker && !running && <span className="se-main__hint">{blocker}</span>}
                    </div>
                    {saved?.path && (
                        <p className="se-page__note">
                            Saved <code>{saved.path}</code> (one row per mutant) and <code>{saved.path.replace(/\.csv$/i, "")}-classes.csv</code> (score per class). Separator ";", opens in Excel.
                        </p>
                    )}
                    {saved?.error && <Notice title="The CSV was not saved">{saved.error}</Notice>}
                </div>
            </Card>

            {error && (
                <Notice title="PIT did not finish" mono>
                    {error}
                </Notice>
            )}

            {running && !result && (
                <div className="se-page__loading">
                    <Spinner /> Compiling, then mutating. A small project takes under a minute.
                </div>
            )}

            {!running && !result && !error && (
                <EmptyState title="No mutation run yet">
                    Run PIT and every change it made shows up here: the ones your tests caught and the ones they missed.
                </EmptyState>
            )}

            {result && <MutationResult result={result} />}
        </div>
    );
}

function MutationResult({ result }: { result: MutationReport }) {
    if (result.mutants === 0) {
        return (
            <EmptyState title="PIT made no mutants">
                The chosen classes have no code PIT can change, or none of them was compiled.
            </EmptyState>
        );
    }

    const tiles = [
        { label: "Mutants", value: result.mutants, tone: "neutral" as const },
        { label: "Killed", value: result.killed, tone: "success" as const },
        { label: "Survived", value: result.survived, tone: "danger" as const },
        { label: "No coverage", value: result.noCoverage, tone: "neutral" as const },
    ];

    return (
        <>
            <div className="se-kpis">
                <div className="se-kpis__score">
                    <span className="se-kpis__big se-num">{pct(result.score)}</span>
                    <span>mutation score</span>
                    <span className="se-kpis__sub">Test strength {pct(result.testStrength)}, counting only the code the tests run</span>
                </div>
                {tiles.map((t) => (
                    <div key={t.label} className="se-kpis__tile" style={{ "--tone": toneColor(t.tone) } as CSSProperties}>
                        <span className="se-kpis__count se-num">{t.value}</span>
                        <span className="se-kpis__label">{t.label}</span>
                    </div>
                ))}
            </div>

            <Card title="By class" subtitle="Weakest first" flush>
                <ul className="se-mutation__list">
                    {result.classes.map((c) => (
                        <li key={c.class} className="se-mutation__class">
                            <span className="se-mutation__name" title={c.class}>
                                <b>{simpleName(c.class)}</b>
                                <small>{packageOf(c.class)}</small>
                            </span>
                            <span className="se-mutation__bar" aria-hidden="true">
                                <span style={{ flexGrow: c.killed, background: "var(--success)" }} />
                                <span style={{ flexGrow: c.survived, background: "var(--danger)" }} />
                                <span style={{ flexGrow: c.noCoverage, background: "var(--hover)" }} />
                                <span style={{ flexGrow: c.mutants - c.killed - c.survived - c.noCoverage, background: "var(--warning)" }} />
                            </span>
                            <span className="se-mutation__counts se-num">
                                {c.killed} killed · {c.survived} survived · {c.noCoverage} not covered
                            </span>
                            <strong className="se-num">{pct(c.score)}</strong>
                        </li>
                    ))}
                </ul>
            </Card>

            <Card title="Mutants" subtitle="Survived first. The changed line is rebuilt from PIT's description; your code is only read." flush>
                <ul className="se-mutation__list">
                    {result.list.map((m, i) => (
                        <li key={i} className="se-mutation__mutant">
                            <Tag tone={MUTANT_STATUS[m.status].tone}>{MUTANT_STATUS[m.status].label}</Tag>
                            <code title={m.class}>
                                {simpleName(m.class)}.{m.method}:{m.line}
                            </code>
                            <span className="se-mutation__what">
                                <b>{m.mutator}</b> {m.description}
                            </span>
                            <span className="se-mutation__test">{m.killingTest ?? ""}</span>
                            {m.originalLine !== null && <LineDiff line={m.line} original={m.originalLine} mutated={m.mutatedLine} />}
                        </li>
                    ))}
                </ul>
            </Card>
        </>
    );
}

/** The source line and the same line as PIT changed it, like a git diff. */
function LineDiff({ line, original, mutated }: { line: number; original: string; mutated: string | null }) {
    return (
        <div className="se-diff se-mono">
            <div className="se-diff__line is-del">
                <span className="se-diff__num">{line}</span>
                <span aria-label="original">-</span>
                <code>{original}</code>
            </div>
            {mutated === null ? (
                <div className="se-diff__note">PIT's description does not say exactly which part of this line it changed.</div>
            ) : (
                <div className="se-diff__line is-add">
                    <span className="se-diff__num">{line}</span>
                    <span aria-label="mutated">+</span>
                    {mutated === "" ? <em>call removed</em> : <code>{mutated}</code>}
                </div>
            )}
        </div>
    );
}
