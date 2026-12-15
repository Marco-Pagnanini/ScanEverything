<p align="center">
  <img src="docs/logo.svg" alt="ScanEverything logo" width="200">
</p>

<h1 align="center">ScanEverything</h1>

<p align="center">
  <b>One desktop app to run a full security-testing pipeline on a Java project.</b>
</p>

<p align="center">
  Point it at a Maven project. ScanEverything builds it, runs static and dynamic analysis,<br>
  fuzzing and mutation testing, and turns the results into one report you can hand in.
</p>

<p align="center">
  <img alt="Tauri 2" src="https://img.shields.io/badge/Tauri-2-24C8DB?logo=tauri&logoColor=white">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-2024-000000?logo=rust&logoColor=white">
  <img alt="React 19" src="https://img.shields.io/badge/React-19-61DAFB?logo=react&logoColor=black">
  <img alt="TypeScript" src="https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&logoColor=white">
  <img alt="Targets Java" src="https://img.shields.io/badge/targets-Java%20%2F%20Maven-ED8B00?logo=openjdk&logoColor=white">
  <img alt="Version" src="https://img.shields.io/badge/version-0.1.0-informational">
  <img alt="Status" src="https://img.shields.io/badge/status-in%20development-orange">
</p>

<p align="center">
  <b>English</b> · <a href="README.it.md">Italiano</a>
</p>

<p align="center">
  <a href="#getting-started"><img alt="Get started" src="https://img.shields.io/badge/GET%20STARTED-2f81f7?style=for-the-badge"></a>
  <a href="#releases"><img alt="Releases" src="https://img.shields.io/badge/RELEASES-8957e5?style=for-the-badge"></a>
  <a href="https://github.com/Marco-Pagnanini/ScanEverything/issues"><img alt="Report an issue" src="https://img.shields.io/badge/REPORT%20AN%20ISSUE-24292f?style=for-the-badge&logo=github"></a>
</p>

---

## What it is

ScanEverything is a desktop app (Tauri, with a Rust backend and a React frontend) that runs a security-testing pipeline on a Java project and exports the findings as a report.

You pick a project folder and the tools you want. The app takes care of the boring parts: it builds the project with Maven, copies its dependencies, starts the application when a dynamic tool needs it running, and stops it at the end. Each tool's output is parsed into one shared list of findings, with severity, location and source snippet.

## Tools

| Kind | Tool | What it gives you |
| --- | --- | --- |
| Static | **SpotBugs + FindSecBugs** | Bug patterns and security issues in the bytecode |
| Static | **CodeQL** | Taint flows from source to sink, drawn as graphs with a step table |
| Static | **Semgrep** | Pattern-based rules on the source code |
| Static | **OWASP Dependency-Check** | Known CVEs in third-party libraries |
| Dynamic | **OWASP ZAP** | Scan of the running web application |
| Dynamic | **JaCoCo** | Line and branch coverage, per package |
| Dynamic | **Jazzer** | Coverage-guided fuzzing of Java entry points |
| AI agent | **Strix** | An autonomous pentest agent (needs Docker) |
| Test quality | **PIT** | Mutation testing: which mutants your tests kill |

Maven build, dependency copy and app start-up run automatically as support steps. You can also add your own tool through a TOML manifest.

## Use cases

- **University course projects.** Built around the Security Testing course at the University of Trento: run every tool the course covers on your project and get an exam-style report with theory, figures, taint graphs and tables.
- **Auditing a Java web app.** Combine static findings with what ZAP and Jazzer confirm at runtime, so you know which warnings are real.
- **Coverage as a stop criterion.** Use JaCoCo coverage to decide when fuzzing or testing has gone far enough.
- **Checking your tests.** PIT mutation scores show where the test suite passes without really checking anything.

## Output

- **Report** in HTML or PDF, with findings grouped by analysis, severity summaries, taint flow graphs and coverage figures.
- **CSV** export of findings and mutation results, for spreadsheets or further processing.

## Getting started

You need [Node.js](https://nodejs.org/), [Rust](https://www.rust-lang.org/tools/install) and the [Tauri prerequisites](https://tauri.app/start/prerequisites/) for your OS. To scan a project you also need a JDK and Maven. Each tool must be installed on its own; the Tools page shows which ones the app can find. Strix needs Docker.

```bash
git clone https://github.com/Marco-Pagnanini/ScanEverything.git
cd ScanEverything
npm install
npm run tauri dev
```

A small vulnerable Maven app to try it on lives in `samples/vulnapp`.

## Releases

No release has been published yet. This is the plan; versions and contents may change.

| Version | Status | Highlights |
| --- | --- | --- |
| **v0.1.0** | In development | Pipeline with Maven build and app start-up; SpotBugs + FindSecBugs, Dependency-Check, ZAP, JaCoCo, Jazzer and Strix; HTML/PDF report |
| **v0.2.0** | Planned | CodeQL taint flows with graphs, Semgrep, PIT mutation testing, CSV export |
| **v0.3.0** | Planned | Exam-style report template with theory sections and figures |
| **v1.0.0** | Planned | Installers for macOS, Windows and Linux |
