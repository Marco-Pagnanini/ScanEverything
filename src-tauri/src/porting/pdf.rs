use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use ts_rs::TS;

/*
    Report PDF: the WebView cannot print to a file, so a Chromium browser on the
    machine does it headless. Without one, the HTML is saved and opened in the
    default browser, where the user prints it.
*/

const TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Serialize, PartialEq, TS)]
#[ts(export)]
pub struct PdfExport {
    /// The file written: the PDF, or the HTML when no browser could print it
    pub path: String,
    /// Browser that printed the PDF; null when the HTML fallback was used
    pub browser: Option<String>,
    /// Why the PDF could not be made, when the fallback was used
    pub reason: Option<String>,
}

/// Browser names and executables, in order of preference.
const MAC: [(&str, &str); 4] = [
    ("Google Chrome", "Google Chrome.app/Contents/MacOS/Google Chrome"),
    ("Microsoft Edge", "Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
    ("Brave", "Brave Browser.app/Contents/MacOS/Brave Browser"),
    ("Chromium", "Chromium.app/Contents/MacOS/Chromium"),
];
const WINDOWS: [(&str, &str); 3] = [
    ("Google Chrome", r"Google\Chrome\Application\chrome.exe"),
    ("Microsoft Edge", r"Microsoft\Edge\Application\msedge.exe"),
    ("Brave", r"BraveSoftware\Brave-Browser\Application\brave.exe"),
];
const ON_PATH: [(&str, &str); 7] = [
    ("Google Chrome", "google-chrome"),
    ("Google Chrome", "google-chrome-stable"),
    ("Microsoft Edge", "microsoft-edge"),
    ("Brave", "brave-browser"),
    ("Chromium", "chromium"),
    ("Chromium", "chromium-browser"),
    ("Google Chrome", "chrome"),
];

/// Every place a browser could be, existing or not; `find_browser` keeps the first that exists.
fn candidates(home: Option<PathBuf>, windows_dirs: &[PathBuf], path_var: Option<std::ffi::OsString>) -> Vec<(&'static str, PathBuf)> {
    let mut out = Vec::new();
    let mut app_dirs = vec![PathBuf::from("/Applications")];
    app_dirs.extend(home.map(|h| h.join("Applications")));
    for dir in &app_dirs {
        out.extend(MAC.iter().map(|(name, exe)| (*name, dir.join(exe))));
    }
    for dir in windows_dirs {
        out.extend(WINDOWS.iter().map(|(name, exe)| (*name, dir.join(exe))));
    }
    for dir in path_var.iter().flat_map(std::env::split_paths) {
        out.extend(ON_PATH.iter().map(|(name, exe)| (*name, dir.join(exe))));
    }
    out
}

pub fn find_browser() -> Option<(&'static str, PathBuf)> {
    let windows_dirs: Vec<PathBuf> = ["ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"]
        .iter()
        .filter_map(|v| std::env::var_os(v).map(PathBuf::from))
        .collect();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    candidates(home, &windows_dirs, std::env::var_os("PATH"))
        .into_iter()
        .find(|(_, p)| p.is_file())
}

/// file:// URL for a local path; escapes what would break the URL.
fn file_url(path: &Path) -> String {
    let p = path.to_string_lossy().replace('\\', "/");
    let mut url = String::from(if p.starts_with('/') { "file://" } else { "file:///" });
    for c in p.chars() {
        match c {
            '%' => url.push_str("%25"),
            ' ' => url.push_str("%20"),
            '#' => url.push_str("%23"),
            '?' => url.push_str("%3F"),
            _ => url.push(c),
        }
    }
    url
}

/// Headless print of `html` to `pdf`: no browser header or footer, own throwaway profile.
pub fn pdf_args(html: &Path, pdf: &Path, profile: &Path) -> Vec<String> {
    vec![
        "--headless".into(),
        "--disable-gpu".into(),
        "--no-first-run".into(),
        "--no-default-browser-check".into(),
        "--no-pdf-header-footer".into(),
        "--virtual-time-budget=5000".into(),
        format!("--user-data-dir={}", profile.display()),
        format!("--print-to-pdf={}", pdf.display()),
        file_url(html),
    ]
}

fn print_with(browser: &Path, html: &str, pdf: &Path) -> Result<(), String> {
    let stamp = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or_default();
    let work = std::env::temp_dir().join(format!("se-report-{}-{stamp}", std::process::id()));
    std::fs::create_dir_all(&work).map_err(|e| format!("Cannot create a temporary folder: {e}"))?;
    let result = (|| {
        let page = work.join("report.html");
        std::fs::write(&page, html).map_err(|e| format!("Cannot write the temporary report: {e}"))?;
        let _ = std::fs::remove_file(pdf);
        let mut child = Command::new(browser)
            .args(pdf_args(&page, pdf, &work.join("profile")))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("Cannot start the browser: {e}"))?;
        let started = Instant::now();
        loop {
            if child.try_wait().map_err(|e| e.to_string())?.is_some() {
                break;
            }
            if started.elapsed() > TIMEOUT {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("The browser took more than {} s", TIMEOUT.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        match std::fs::metadata(pdf) {
            Ok(m) if m.len() > 0 => Ok(()),
            _ => Err("The browser did not write the PDF".into()),
        }
    })();
    let _ = std::fs::remove_dir_all(&work);
    result
}

/// Writes the report as PDF at `path`; falls back to `path` with .html, opened in the default browser.
pub fn export_pdf(html: &str, path: &Path) -> Result<PdfExport, String> {
    let reason = match find_browser() {
        Some((name, exe)) => match print_with(&exe, html, path) {
            Ok(()) => {
                return Ok(PdfExport { path: path.display().to_string(), browser: Some(name.into()), reason: None });
            }
            Err(e) => format!("{name}: {e}"),
        },
        None => "No Chrome, Edge, Brave or Chromium found".into(),
    };
    let page = path.with_extension("html");
    std::fs::write(&page, html).map_err(|e| format!("Cannot write {}: {e}", page.display()))?;
    tauri_plugin_opener::open_path(&page, None::<&str>).map_err(|e| format!("Saved {} but cannot open it: {e}", page.display()))?;
    Ok(PdfExport { path: page.display().to_string(), browser: None, reason: Some(reason) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cerca_il_browser_nei_posti_giusti_in_ordine() {
        let path = std::env::join_paths(["/usr/bin", "/opt/bin"]).unwrap();
        let all = candidates(Some(PathBuf::from("/Users/me")), &[PathBuf::from(r"C:\Program Files")], Some(path));
        assert_eq!(all[0], ("Google Chrome", PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")));
        assert!(all.contains(&("Brave", PathBuf::from("/Users/me/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"))));
        assert!(all.contains(&("Microsoft Edge", PathBuf::from(r"C:\Program Files").join(r"Microsoft\Edge\Application\msedge.exe"))));
        assert!(all.contains(&("Chromium", PathBuf::from("/opt/bin/chromium"))));
        let mac = all.iter().position(|(_, p)| p.starts_with("/Applications")).unwrap();
        let on_path = all.iter().position(|(_, p)| p.starts_with("/usr/bin")).unwrap();
        assert!(mac < on_path, "installed apps come before PATH");
    }

    #[test]
    fn argomenti_senza_intestazione_e_con_profilo_a_parte() {
        let args = pdf_args(Path::new("/tmp/a b/report.html"), Path::new("/out/r.pdf"), Path::new("/tmp/p"));
        assert!(args.contains(&"--headless".to_string()));
        assert!(args.contains(&"--no-pdf-header-footer".to_string()));
        assert!(args.contains(&"--print-to-pdf=/out/r.pdf".to_string()));
        assert!(args.contains(&"--user-data-dir=/tmp/p".to_string()));
        assert_eq!(args.last().unwrap(), "file:///tmp/a%20b/report.html");
        assert_eq!(file_url(Path::new(r"C:\x\r#1.html")), "file:///C:/x/r%231.html");
    }

    /// SE_REPORT_HTML=report.html SE_REPORT_PDF=out.pdf cargo test -- --ignored esporta_un_report
    #[test]
    #[ignore]
    fn esporta_un_report() {
        let html = std::fs::read_to_string(std::env::var("SE_REPORT_HTML").unwrap()).unwrap();
        let out = export_pdf(&html, Path::new(&std::env::var("SE_REPORT_PDF").unwrap())).unwrap();
        println!("{out:?}");
    }

    #[test]
    fn stampa_un_pdf_vero_se_c_e_un_browser() {
        let Some((_, exe)) = find_browser() else { return };
        let pdf = std::env::temp_dir().join(format!("se-test-report-{}.pdf", std::process::id()));
        print_with(&exe, "<!DOCTYPE html><html><body><h1>Report</h1></body></html>", &pdf).unwrap();
        let bytes = std::fs::read(&pdf).unwrap();
        assert!(bytes.starts_with(b"%PDF"));
        let _ = std::fs::remove_file(&pdf);
    }
}
