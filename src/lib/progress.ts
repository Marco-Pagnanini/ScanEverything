import type { ScanEvent } from "../bindings/ScanEvent";
import type { StepResult } from "../bindings/StepResult";

export type StepProgress = {
    name: string;
    startedAt: number;
    endedAt: number | null;
    result: StepResult | null;
};

/* Events */
export function applyEvent(progress: StepProgress[], event: ScanEvent, now: number): StepProgress[] {
    if (event.type === "started") {
        return [...progress, { name: event.name, startedAt: now, endedAt: null, result: null }];
    }
    const open = progress.find((p) => p.name === event.step.name && !p.result);
    if (!open) return [...progress, { name: event.step.name, startedAt: now, endedAt: now, result: event.step }];
    return progress.map((p) => (p === open ? { ...p, endedAt: now, result: event.step } : p));
}

/* Time */
export function clock(ms: number): string {
    const seconds = Math.max(0, Math.floor(ms / 1000));
    return `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
}
