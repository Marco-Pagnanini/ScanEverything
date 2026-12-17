import { defineConfig } from "vite";

// The report builder as one script for core::report (include_str!); see docs/adr/0001-terminal-mode-core-split.md.
// Run `npm run build:report` after changing src/lib/report.ts or src/lib/findings.ts, and commit the output.
export default defineConfig({
    build: {
        lib: { entry: "src/report-entry.ts", formats: ["iife"], name: "ScanEverythingReport", fileName: () => "report.js" },
        outDir: "crates/scaneverything-core/assets",
        emptyOutDir: false,
        copyPublicDir: false,
    },
});
