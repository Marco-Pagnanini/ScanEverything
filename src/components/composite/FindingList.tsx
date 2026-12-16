import { useState } from "react";
import type { Finding } from "../../bindings/Finding";
import { Button, Icon, Tag, cx } from "../base";
import { cveUrl, cweUrl, whereOf, type FindingGroup } from "../../lib/findings";
import { scoreTone, simpleName, type Protection } from "../../lib/mutation";
import { SeverityBadge } from "./SeverityBadge";
import "./FindingList.css";

type Props = {
    groups: FindingGroup[];
    grouped: boolean;
    confirmed: Set<Finding>;
    dimQuality: boolean;
    /** PIT result for a finding's class; absent before the first PIT run */
    protection?: (finding: Finding) => Protection | null;
    onOpenUrl: (url: string) => void;
};

export function FindingList({ groups, grouped, confirmed, dimQuality, protection, onOpenUrl }: Props) {
    const [closed, setClosed] = useState<string[]>([]);
    const [openRow, setOpenRow] = useState<string | null>(null);

    function toggleGroup(key: string) {
        setClosed((c) => (c.includes(key) ? c.filter((k) => k !== key) : [...c, key]));
    }

    return (
        <div className="se-findings">
            {groups.map((group) => {
                const open = !closed.includes(group.key);
                return (
                    <section key={group.key} className="se-findings__group">
                        {grouped && (
                            <button className="se-findings__group-head" aria-expanded={open} onClick={() => toggleGroup(group.key)}>
                                <Icon name="chevron" size={14} className={cx("se-findings__chevron", open && "is-open")} />
                                <span className="se-findings__group-name" title={group.key}>
                                    {group.label}
                                </span>
                                <span className="se-findings__group-count se-num">{group.items.length}</span>
                            </button>
                        )}
                        {open &&
                            group.items.map((finding, i) => {
                                const id = `${group.key}:${i}`;
                                return (
                                    <FindingRow
                                        key={id}
                                        finding={finding}
                                        open={openRow === id}
                                        confirmed={confirmed.has(finding)}
                                        protection={protection?.(finding) ?? null}
                                        dim={dimQuality && !finding.security}
                                        onToggle={() => setOpenRow(openRow === id ? null : id)}
                                        onOpenUrl={onOpenUrl}
                                    />
                                );
                            })}
                    </section>
                );
            })}
        </div>
    );
}

type RowProps = {
    finding: Finding;
    open: boolean;
    confirmed: boolean;
    protection: Protection | null;
    dim: boolean;
    onToggle: () => void;
    onOpenUrl: (url: string) => void;
};

function FindingRow({ finding: f, open, confirmed, protection: p, dim, onToggle, onOpenUrl }: RowProps) {
    const where = whereOf(f);
    const cwe = f.cwe ? cweUrl(f.cwe) : null;

    return (
        <div className={cx("se-finding", open && "is-open")}>
            <button className={cx("se-finding__row", dim && "is-dim")} aria-expanded={open} onClick={onToggle}>
                <SeverityBadge severity={f.severity} />
                <span className="se-finding__main">
                    <span className="se-finding__title">{f.title}</span>
                    <span className="se-finding__meta">
                        {(f.cve ?? f.cwe) && <span className="se-mono">{f.cve ?? f.cwe}</span>}
                        <span>{f.tool}</span>
                        {!f.security && <span>Quality</span>}
                        {confirmed && (
                            <Tag tone="success" icon="check" title="A dynamic tool or an AI agent triggered it: same CWE, file and line">
                                Confirmed
                            </Tag>
                        )}
                        {p && (
                            <Tag tone={scoreTone(p.score)} title={`PIT mutation score of ${simpleName(p.class)}: ${p.killed} of ${p.mutants} changes caught by the tests`}>
                                PIT {p.score ?? "—"}%
                            </Tag>
                        )}
                        {p?.line === "weak" && (
                            <Tag tone="danger" icon="alert" title="PIT changed this line and no test noticed, or no test runs it">
                                Tests miss this line
                            </Tag>
                        )}
                    </span>
                </span>
                <span className="se-finding__where se-mono" title={where?.full}>
                    {where?.short ?? "No location"}
                </span>
            </button>

            {open && (
                <div className="se-finding__detail">
                    {f.description && <p className="se-finding__description">{f.description}</p>}
                    <dl>
                        <dt>Where</dt>
                        <dd className="se-mono">{where?.full ?? "The tool gave no file or package"}</dd>
                        {(confirmed || f.kind !== "static") && (
                            <>
                                <dt>Proof</dt>
                                <dd>
                                    {f.kind === "dynamic"
                                        ? "Triggered while the program ran"
                                        : f.kind === "agent"
                                          ? "An AI agent exploited it on the running app"
                                          : "Confirmed: a dynamic tool or an AI agent triggered it at the same CWE, file and line"}
                                </dd>
                            </>
                        )}
                        {p && (
                            <>
                                <dt>Tests</dt>
                                <dd>
                                    {simpleName(p.class)}: PIT score {p.score ?? "—"}%, {p.killed} of {p.mutants} changes caught.{" "}
                                    {p.line === "weak"
                                        ? "On this line PIT made a change no test noticed."
                                        : p.line === "guarded"
                                          ? "The tests catch every change PIT made on this line."
                                          : "PIT changed nothing on this line."}
                                </dd>
                            </>
                        )}
                        <dt>Rule</dt>
                        <dd className="se-mono">{f.rule}</dd>
                        <dt>Tool</dt>
                        <dd>
                            {f.tool}
                            <Tag tone={f.security ? "primary" : "neutral"} outline={!f.security}>
                                {f.security ? "Security" : "Quality"}
                            </Tag>
                        </dd>
                        {f.cwe && (
                            <>
                                <dt>CWE</dt>
                                <dd>
                                    {cwe ? (
                                        <Button variant="link" size="sm" iconEnd="external" onClick={() => onOpenUrl(cwe)}>
                                            {f.cwe} on cwe.mitre.org
                                        </Button>
                                    ) : (
                                        f.cwe
                                    )}
                                </dd>
                            </>
                        )}
                        {f.cve && (
                            <>
                                <dt>CVE</dt>
                                <dd>
                                    <Button variant="link" size="sm" iconEnd="external" onClick={() => onOpenUrl(cveUrl(f.cve!))}>
                                        {f.cve} on nvd.nist.gov
                                    </Button>
                                </dd>
                            </>
                        )}
                    </dl>
                </div>
            )}
        </div>
    );
}
