use std::io::ErrorKind;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde::Serialize;

use ts_rs::TS;

pub struct CommandOutput {
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

/*
    Stop
*/

#[derive(Clone, Default)]
pub struct StopSignal {
    stopped: Arc<AtomicBool>,
    running: Arc<Mutex<Option<u32>>>,
}

impl StopSignal {
    pub fn stop(&self) {
        self.stopped.store(true, Ordering::SeqCst);
        if let Some(pid) = *self.running.lock().unwrap() {
            kill_group(pid);
        }
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    pub fn reset(&self) {
        self.stopped.store(false, Ordering::SeqCst);
    }
}

// SIGTERM, not SIGKILL: Java tools get to close their files (Dependency-Check keeps a local database).
#[cfg(unix)]
fn kill_group(pid: u32) {
    let _ = Command::new("kill").args(["-TERM", "--", &format!("-{pid}")]).status();
}

// shortcut: Stop does not end the tool on Windows, add `taskkill /T /PID` when Windows becomes a target
#[cfg(not(unix))]
fn kill_group(_pid: u32) {}

/*
    Run
*/

pub fn run(path: &str, args: &[&str], dir: &Path) -> Result<CommandOutput, String> {
    run_until_stopped(path, args, dir, &StopSignal::default())
}

pub fn run_until_stopped(path: &str, args: &[&str], dir: &Path, stop: &StopSignal) -> Result<CommandOutput, String> {
    let mut command = Command::new(path);
    command
        .args(args)
        .current_dir(dir)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Own process group, so Stop also ends the processes the tool starts (they keep the pipes open).
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut command, 0);

    let child = command.spawn().map_err(|e| match e.kind() {
        ErrorKind::NotFound => format!("Comando non trovato: {path}"),
        _ => format!("Errore eseguendo il comando {path}: {e}"),
    })?;

    *stop.running.lock().unwrap() = Some(child.id());
    if stop.is_stopped() {
        kill_group(child.id());
    }
    let output = child.wait_with_output();
    *stop.running.lock().unwrap() = None;
    let output = output.map_err(|e| format!("Errore eseguendo il comando {path}: {e}"))?;

    Ok(CommandOutput {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).to_string(),
        stderr: String::from_utf8_lossy(&output.stderr).to_string(),
    })
}

#[derive(Debug, Serialize, TS)]
#[ts(export)]
pub struct ToolCheck {
    pub tool: String,
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

impl ToolCheck {
    pub fn new(tool: &str, name: &str, ok: bool, detail: impl Into<String>) -> Self {
        ToolCheck {
            tool: tool.to_string(),
            name: name.to_string(),
            ok,
            detail: detail.into(),
        }
    }
}

pub fn check_tool(tool: &str, name: &str, program: &str, args: &[&str]) -> ToolCheck {
    match run(program, args, Path::new(".")) {
        Ok(out) if out.code == Some(0) => ToolCheck {
            tool: tool.to_string(),
            name: name.to_string(),
            ok: true,
            detail: first_useful_line(&out.stdout)
                .or_else(|| first_useful_line(&out.stderr))
                .unwrap_or_else(|| "installed".to_string()),
        },
        Ok(out) => ToolCheck {
            tool: tool.to_string(),
            name: name.to_string(),
            ok: false,
            detail: format!("{program} answered with exit code {:?}", out.code),
        },
        Err(e) => ToolCheck {
            tool: tool.to_string(),
            name: name.to_string(),
            ok: false,
            detail: e,
        },
    }
}

fn first_useful_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with("WARNING") && !l.starts_with("Picked up"))
        .map(str::to_string)
}

pub fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

/*
    Tests
*/
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programma_inesistente() {
        let check = check_tool("fake", "Fake", "programma-che-non-esiste-123", &["-version"]);
        assert!(!check.ok);
        assert!(check.detail.contains("non trovato"));
    }

    #[test]
    fn stop_ferma_anche_i_processi_figli() {
        let stop = StopSignal::default();
        let stopper = {
            let stop = stop.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(300));
                stop.stop();
            })
        };
        let started = std::time::Instant::now();
        let out = run_until_stopped("sh", &["-c", "sleep 5; echo done"], Path::new("."), &stop).unwrap();
        stopper.join().unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_ne!(out.code, Some(0));
        assert!(!out.stdout.contains("done"));
    }

    #[test]
    fn stop_prima_di_partire() {
        let stop = StopSignal::default();
        stop.stop();
        let started = std::time::Instant::now();
        let out = run_until_stopped("sleep", &["5"], Path::new("."), &stop).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_ne!(out.code, Some(0));
    }

    #[test]
    fn ultime_righe() {
        assert_eq!(last_lines("a\nb\nc", 2), "b\nc");
        assert_eq!(last_lines("a", 5), "a");
    }
}
