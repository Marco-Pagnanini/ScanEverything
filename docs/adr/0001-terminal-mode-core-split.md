# ADR 0001: Terminal mode through a shared core crate

**Status:** Accepted (core split done 2026-12-16)
**Date:** 2026-12-16
**Deciders:** Marco
**Code read at:** `5dabadc` (Implement PIT test)

## Context

ScanEverything is a Tauri 2 app: a React UI (`src/`) on top of a Rust backend (`src-tauri/`).
We want a second way in: a `scaneverything` command that opens a terminal UI, lists the configured
tools (built-in manifests + `~/.scaneverything/tools/*.toml`), lets the user pick them, asks 2-3 inputs
(project, app URL/start command, output folder), runs the scan and saves the report in the project folder.

What the code looks like today:

- **The backend logic is already UI-free.** Everything under `src-tauri/src/porting/` (pipeline, process,
  manifest, tools, parsers, mutation, settings, source, pdf) is plain Rust.
  - `pipeline::scan(input, tools, app, &StopSignal, &dyn Fn(ScanEvent)) -> ScanReport` already takes a
    **closure** for progress: the Tauri `Channel` is wrapped only in `lib.rs` (`scan_project`).
  - `StopSignal` (`process.rs`) is our own type, not Tauri's; `lib.rs` only puts it in Tauri `State`.
  - Built-in manifests are embedded with `include_str!` and user paths come from `$HOME`: no `AppHandle`.
- **Only two real couplings:**
  1. `pdf::export_pdf` calls `tauri_plugin_opener::open_path` in the "no browser" fallback (`pdf.rs:157`).
  2. The whole crate depends on `tauri`, and the module tree is private (`mod porting;` in `lib.rs`).
- **The report HTML is built on the frontend**: `buildReport(input)` in `src/lib/report.ts` (576 lines:
  sections, CSS, pagination script). Rust only prints the given HTML to PDF with headless Chromium
  (`--virtual-time-budget`, so page scripts run).
- `ts-rs` derives export the shared types to `src/bindings/` (`TS_RS_EXPORT_DIR` in `src-tauri/.cargo/config.toml`).

## Decision

Turn the repo into a **Cargo workspace with three Rust members**, and make the React report builder
the single source of the report for both front ends:

```
ScanEverything/
├─ Cargo.toml                       NEW   [workspace] members = core, src-tauri, cli
├─ .cargo/config.toml               MOVED TS_RS_EXPORT_DIR = "src/bindings"
├─ crates/
│  ├─ scaneverything-core/          NEW   lib crate, code MOVED from src-tauri/src/porting
│  │  ├─ src/lib.rs                 NEW   pub mod porting; re-exports
│  │  ├─ src/porting/*              MOVED unchanged (pdf.rs: one change)
│  │  ├─ src/porting/report.rs      NEW   ReportData + render_html (embeds report.js)
│  │  ├─ manifests/, fixtures/      MOVED (include_str! paths stay valid)
│  └─ scaneverything-cli/           NEW   bin "scaneverything": clap + ratatui + crossterm
├─ src-tauri/                       SLIMMED: lib.rs = commands only, depends on core
└─ src/                             + report-entry.ts, + vite.report.config.ts
```

### Report: one builder, two hosts

`report.ts` stays the only implementation. A second Vite build (`vite.report.config.ts`, lib mode,
IIFE) bundles `src/report-entry.ts` + `lib/report.ts` + `lib/findings.ts` into `dist-report/report.js`.
`core::report::render_html(&ReportData)` embeds that file (`include_str!`) and writes:

```html
<script>window.__SE_DATA__ = { ...ReportData as JSON... }</script>
<script>/* report.js */</script>   <!-- buildReport(...) -> document.open/write/close -->
```

Headless Chromium (already used by `pdf.rs`) runs the script and prints the PDF, exactly like today.
`ReportData` is the JSON form of `ReportInput` (date as ISO string, `sources` as an array of
`{finding index, SourceLines}` instead of a `Map`); `report-entry.ts` converts it back.

## Options considered

### A. Keep one crate, add a `[[bin]]` that depends on `tauri` anyway
| | |
|---|---|
| Effort | Lowest (no moves) |
| Cost | The CLI links WebKit/Tauri, bigger and slower to build; no clean boundary |

### B. Workspace: core + Tauri + CLI, report ported to Rust (minijinja/askama)
| | |
|---|---|
| Effort | High: rewrite 576 lines of report.ts (sections, CSS, pagination) |
| Cost | Two report implementations unless the GUI also switches to Rust: drift risk |

### C. Workspace: core + Tauri + CLI, report.ts bundled and run in headless Chromium (**chosen**)
| | |
|---|---|
| Effort | Low/medium: file moves + thin wrappers + a small JS entry |
| Pros | Zero logic duplication; GUI keeps working as is; same PDF engine |
| Cons | `cargo build -p scaneverything-cli` needs `dist-report/report.js` first (build.rs or `npm run build:report`); HTML-only without a Chromium browser (same as today) |

### D. Embed a JS engine (deno_core / boa) to run report.ts inside Rust
Rejected: heavy dependency for something Chromium already does.

## Trade-off analysis

The coupling to Tauri is so thin that the split is mostly moving files. The real choice is the
report. Option C keeps one implementation and reuses the browser we already need for PDF; it costs a
JS build step in the CLI build. Option B becomes attractive only if we later want a report without a
browser or without Node in the toolchain; C does not block it (ReportData is the same input B would need).

## Consequences

- Easier: tests of the core run without Tauri (`cargo test -p scaneverything-core`); CI can call
  `scaneverything scan --project . --tools spotbugs,zap --url ... --out report/`.
- Harder: the build has two steps for the CLI (Vite report bundle, then Cargo). One shared `target/`
  keeps the disk cost small.
- To revisit: if `report.ts` grows UI-only code, keep `report-entry.ts` importing only pure modules.

## Change map

### Moved, unchanged
`process.rs` (StopSignal, run_until_stopped), `pipeline.rs` (scan, list_tools, check_tools),
`tools/generic.rs`, `tools/maven.rs`, `tools/app.rs`, `parsers/*`, `mutation.rs`, `settings.rs`,
`source.rs`, `finding.rs`, `manifest.rs`. Only test paths to `samples/` gain one `../`
(`pipeline.rs:471,482,503`, `mutation.rs:364`).

### Modified
| File | Change |
|---|---|
| `src-tauri/Cargo.toml` | add `scaneverything-core = { path = "../crates/scaneverything-core" }`; `ts-rs`/`toml` move to core |
| `src-tauri/src/lib.rs` | `mod porting` → `use scaneverything_core::porting::*`; commands stay 1:1. `export_pdf` opens the fallback HTML with `tauri_plugin_opener` itself |
| `core/src/porting/pdf.rs` | `export_pdf` no longer opens the fallback page: returns `PdfExport{browser: None, ..}` and the caller decides (Tauri: opener plugin; CLI: prints the path) |
| `core/src/porting/mod.rs` | `pub mod report;` |
| `.cargo/config.toml` | moves to the workspace root, `TS_RS_EXPORT_DIR` path updated |
| `package.json` | `"build:report": "vite build -c vite.report.config.ts"` |

### New
| File | Role |
|---|---|
| `Cargo.toml` (root) | `[workspace]`, shared `[profile.release]` |
| `crates/scaneverything-core/Cargo.toml` | serde, serde_json, toml, ts-rs (optional feature `bindings`) |
| `crates/scaneverything-core/src/lib.rs` | `pub mod porting;` |
| `crates/scaneverything-core/src/porting/report.rs` | `ReportData`, `collect_sources(root, report, exploits)` via `source::read_lines`, `render_html(&ReportData) -> String`, `save_report(dir, ..)` → json + html + pdf |
| `crates/scaneverything-cli/Cargo.toml` | core, clap, ratatui, crossterm, ctrlc |
| `crates/scaneverything-cli/src/main.rs` | `scaneverything` (TUI), `scaneverything scan …`, `tools`, `check` |
| `crates/scaneverything-cli/src/run.rs` | spawns `pipeline::scan` on a thread, `mpsc::Sender<ScanEvent>` as the `on_event` closure, Ctrl-C → `StopSignal::stop` |
| `crates/scaneverything-cli/src/tui/app.rs` | state machine `Screen::{Tools, Inputs, Running, Done}` |
| `crates/scaneverything-cli/src/tui/ui.rs` | ratatui widgets: tool list + status from `check_tools`, input form (only fields the chosen tools `needs`), progress list, summary |
| `crates/scaneverything-cli/src/output.rs` | `./scaneverything-report/{report.json, report.html, report.pdf}` |
| `src/report-entry.ts` | reads `window.__SE_DATA__`, rebuilds `ReportInput`, `document.write(buildReport(...))` |
| `vite.report.config.ts` | lib build of `report-entry.ts` → `dist-report/report.js` |

## Effort (estimate)

| Step | Effort |
|---|---|
| Workspace + move `porting/` to core, fix paths, Tauri still green | 0.5 day |
| `pdf.rs` fallback change + `report.rs` + report bundle | 0.5–1 day |
| Non-interactive CLI (`scan`, `tools`, `check`) | 0.5 day |
| TUI (ratatui) | 1–2 days |
| **Total** | **~2.5–4 days** |

## Action items
1. [x] Create the workspace and move `porting/` (git mv, keep history); `cargo test -p scaneverything-core`.
2. [ ] Slim `src-tauri/src/lib.rs`; check `npm run tauri dev` still works.
3. [x] `report-entry.ts` + `vite.report.config.ts` + `core::report`.
4. [ ] CLI non-interactive mode.
5. [ ] TUI.

Diagram: `.archify/terminal-mode-20261216/` (Archify).
