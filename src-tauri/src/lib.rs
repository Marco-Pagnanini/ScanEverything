use scaneverything_core::porting;

use std::path::Path;

use porting::finding::Finding;
use porting::parsers::sarif::parse_sarif_to_finding;
use tauri::State;
use tauri::ipc::Channel;

use porting::pipeline::{self, ScanEvent, ScanReport, ToolCatalog};
use porting::process::{StopSignal, ToolCheck};
use porting::manifest::TEMPLATE;
use porting::mutation::{self, MutationScope};
use porting::parsers::pit::MutationReport;
use porting::settings::{Settings, load_settings, save_settings as write_settings, settings_path};
use porting::tools::app::AppTarget;

#[tauri::command]
fn load_findings(path: String) -> Result<Vec<Finding>, String> {
    let text = std::fs::read_to_string(&path)
        .map_err(|e| format!("Can't read the file {path}: {e}"))?;

    let mut findings: Vec<Finding> = if path.ends_with(".sarif") {
        parse_sarif_to_finding(&text)?
    } else {
        serde_json::from_str(&text).map_err(|e| format!("Invalid JSON: {e}"))?
    };

    findings.sort_by_key(|f| (!f.security, f.severity));
    Ok(findings)
}

#[tauri::command]
fn list_tools() -> ToolCatalog {
    pipeline::list_tools()
}

#[tauri::command]
async fn check_tools() -> Vec<ToolCheck> {
    tauri::async_runtime::spawn_blocking(pipeline::check_tools)
        .await
        .unwrap_or_default()
}

#[tauri::command]
async fn scan_project(
    input: String,
    tools: Vec<String>,
    app: Option<AppTarget>,
    on_event: Channel<ScanEvent>,
    stop: State<'_, StopSignal>,
) -> Result<ScanReport, String> {
    let stop = stop.inner().clone();
    stop.reset();
    tauri::async_runtime::spawn_blocking(move || {
        pipeline::scan(Path::new(&input), &tools, app.as_ref(), &stop, &|event| {
            let _ = on_event.send(event);
        })
    })
    .await
    .map_err(|e| format!("Internal error: {e}"))
}

/// PIT mutation testing, apart from the scan; Stop goes through cancel_scan too.
#[tauri::command]
async fn run_mutation(input: String, scope: MutationScope, stop: State<'_, StopSignal>) -> Result<MutationReport, String> {
    let stop = stop.inner().clone();
    stop.reset();
    tauri::async_runtime::spawn_blocking(move || mutation::run(Path::new(&input), &scope, &stop))
        .await
        .map_err(|e| format!("Internal error: {e}"))?
}

/// Lines of a project file for the report's code listings; refuses files outside the project.
#[tauri::command]
fn read_lines(root: String, file: String, from: u32, to: u32) -> Result<porting::source::SourceLines, String> {
    porting::source::read_lines(Path::new(&root), &file, from, to)
}

/// Writes a file the user picked in the save dialog, e.g. the mutation CSV.
#[tauri::command]
fn save_text(path: String, text: String) -> Result<(), String> {
    std::fs::write(&path, text).map_err(|e| format!("Cannot write {path}: {e}"))
}

/// Report as PDF at the path picked in the save dialog, printed by a local Chromium browser;
/// without one, the HTML is saved next to it and opened in the default browser.
#[tauri::command]
async fn export_pdf(html: String, path: String) -> Result<porting::pdf::PdfExport, String> {
    let export = tauri::async_runtime::spawn_blocking(move || porting::pdf::export_pdf(&html, Path::new(&path)))
        .await
        .map_err(|e| format!("Internal error: {e}"))??;
    if export.browser.is_none() {
        tauri_plugin_opener::open_path(&export.path, None::<&str>)
            .map_err(|e| format!("Saved {} but cannot open it: {e}", export.path))?;
    }
    Ok(export)
}

#[tauri::command]
fn cancel_scan(stop: State<'_, StopSignal>) {
    stop.stop();
}

#[tauri::command]
fn manifest_template() -> &'static str {
    TEMPLATE
}

#[tauri::command]
fn validate_tool(text: String) -> Result<Vec<String>, String> {
    pipeline::validate_tool(&text)
}

#[tauri::command]
fn save_tool(text: String) -> Result<String, String> {
    pipeline::save_tool(&text)
}

#[tauri::command]
fn get_settings() -> Settings {
    load_settings(&settings_path())
}

#[tauri::command]
fn save_settings(settings: Settings) -> Result<(), String> {
    write_settings(&settings_path(), settings)
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .manage(StopSignal::default())
        .invoke_handler(tauri::generate_handler![
            load_findings,
            list_tools,
            check_tools,
            scan_project,
            cancel_scan,
            run_mutation,
            save_text,
            export_pdf,
            read_lines,
            manifest_template,
            validate_tool,
            save_tool,
            get_settings,
            save_settings
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
