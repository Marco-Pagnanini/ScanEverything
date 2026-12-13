import { Channel, invoke } from "@tauri-apps/api/core";
import { open, save } from "@tauri-apps/plugin-dialog";
import { openUrl } from "@tauri-apps/plugin-opener";
import type { AppTarget } from "./bindings/AppTarget";
import type { MutationReport } from "./bindings/MutationReport";
import type { MutationScope } from "./bindings/MutationScope";
import type { ScanEvent } from "./bindings/ScanEvent";
import type { ScanReport } from "./bindings/ScanReport";
import type { ToolCatalog } from "./bindings/ToolCatalog";
import type { Settings } from "./bindings/Settings";
import type { ToolCheck } from "./bindings/ToolCheck";

/* Commands */
export const listTools = () => invoke<ToolCatalog>("list_tools");
export const checkTools = () => invoke<ToolCheck[]>("check_tools");
export const scanProject = (input: string, tools: string[], app: AppTarget | null, onEvent: (event: ScanEvent) => void) =>
    invoke<ScanReport>("scan_project", { input, tools, app, onEvent: new Channel<ScanEvent>(onEvent) });
export const cancelScan = () => invoke<void>("cancel_scan");
export const runMutation = (input: string, scope: MutationScope) => invoke<MutationReport>("run_mutation", { input, scope });
export const manifestTemplate = () => invoke<string>("manifest_template");
export const validateTool = (text: string) => invoke<string[]>("validate_tool", { text });
export const saveTool = (text: string) => invoke<string>("save_tool", { text });
export const getSettings = () => invoke<Settings>("get_settings");
export const saveSettings = (settings: Settings) => invoke<void>("save_settings", { settings });

/** Asks where to save, then writes the text; null when the user cancels. */
export async function saveTextAs(name: string, text: string): Promise<string | null> {
    const path = await save({ defaultPath: name, filters: [{ name: "CSV", extensions: ["csv"] }] });
    if (!path) return null;
    await writeText(path, text);
    return path;
}

export const writeText = (path: string, text: string) => invoke<void>("save_text", { path, text });

/* Links */
export const openExternal = (url: string) => {
    openUrl(url);
};

/* Pickers */
export async function pickProject(): Promise<string | null> {
    const dir = await open({ directory: true, multiple: false, title: "Maven project to analyse" });
    return typeof dir === "string" ? dir : null;
}

export async function pickJar(): Promise<string | null> {
    const file = await open({
        directory: false,
        multiple: false,
        title: "Jar to analyse",
        filters: [{ name: "Java archive", extensions: ["jar"] }],
    });
    return typeof file === "string" ? file : null;
}
