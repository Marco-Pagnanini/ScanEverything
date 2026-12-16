# ScanEverything: ideas notebook

Ideas that come up while developing ScanEverything. Each entry: what, why, status, notes.
Status values: `idea` · `discussed` · `planned` · `in progress` · `done` · `dropped`.

---

## 1. Terminal mode (CLI + TUI)

**Status:** discussed (2026-12-16). Decision record: [ADR 0001](adr/0001-terminal-mode-core-split.md).
Diagram: `.archify/terminal-mode-20261216/`.

**What.** A `scaneverything` command that opens a terminal UI (like `claude` in a terminal):

1. Lists every configured tool (built-in manifests + `~/.scaneverything/tools/*.toml`) with its ready/missing status.
2. The user picks the tools (multi-select).
3. It asks only the inputs the chosen tools need: project path (default: cwd), app URL / start command
   (only if a tool `needs` the app), output folder.
4. Enter runs the scan with live progress. Ctrl-C stops it cleanly.
5. It saves `./scaneverything-report/{report.json, report.html, report.pdf}`.

Non-interactive form for scripts/CI:
`scaneverything scan --project . --tools spotbugs,zap --url http://localhost:8080 --out report/`

**Why.** Works without the GUI: over SSH, in CI, faster for terminal users.

**What the code already gives us (checked at `5dabadc`).**
- `pipeline::scan` already takes a closure for progress; the Tauri `Channel` lives only in `lib.rs`.
- `StopSignal` is our own type; manifests are `include_str!`; paths come from `$HOME`. No `AppHandle` anywhere.
- Only couplings: `tauri_plugin_opener` in `pdf.rs` (fallback), and the private `mod porting` in the Tauri crate.
- The report HTML is built in `src/lib/report.ts`; the plan is to bundle it and run it in the same headless
  Chromium that prints the PDF, so the report has one implementation.

**Effort:** ~2.5–4 days (see the ADR).
