use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant};

use serde::Deserialize;
use ts_rs::TS;

use crate::porting::process::{Background, StopSignal, last_lines, start_in_background};

/// The running project that tools such as ZAP attack.
#[derive(Debug, Clone, Deserialize, TS)]
#[ts(export)]
pub struct AppTarget {
    pub url: String,
    /// Shell command that starts the app; empty when the user starts it
    pub start: String,
}

const WAIT: Duration = Duration::from_secs(180);

/// Step "Start app": starts the app (if there is a command) and waits until it answers at its URL.
/// The app keeps running until the returned value is dropped.
pub fn start(target: &AppTarget, dir: &Path, out_dir: &Path, stop: &StopSignal) -> Result<Option<Background>, String> {
    let address = address_of(&target.url)?;
    let command = target.start.trim();

    if command.is_empty() {
        return if answers(&address) {
            Ok(None)
        } else {
            Err(format!("Nothing answers at {}: start the app, or give the command that starts it", target.url))
        };
    }
    // Otherwise the tools would attack whatever is already there, not this project
    if answers(&address) {
        return Err(format!("Something already answers at {}: stop it, or clear the start command", target.url));
    }

    std::fs::create_dir_all(out_dir).map_err(|e| format!("Cannot create {}: {e}", out_dir.display()))?;
    let log = out_dir.join("app.log");
    let mut app = start_in_background(command, dir, &log)?;
    let output = || last_lines(&std::fs::read_to_string(&log).unwrap_or_default(), 25);

    let deadline = Instant::now() + WAIT;
    loop {
        if answers(&address) {
            return Ok(Some(app));
        }
        if stop.is_stopped() {
            return Err("Stopped".to_string());
        }
        if let Some(code) = app.exited() {
            return Err(format!("The app ended (exit code {code:?}) before answering at {}:\n{}", target.url, output()));
        }
        if Instant::now() > deadline {
            return Err(format!("Nothing answered at {} after {} s:\n{}", target.url, WAIT.as_secs(), output()));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// host:port of an http(s) URL
fn address_of(url: &str) -> Result<String, String> {
    let url = url.trim();
    let (rest, port) = if let Some(rest) = url.strip_prefix("http://") {
        (rest, 80)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (rest, 443)
    } else {
        return Err(format!("The app URL must start with http:// or https://, not \"{url}\""));
    };

    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() {
        return Err(format!("No host in the app URL \"{url}\""));
    }
    let has_port = host
        .rsplit_once(':')
        .is_some_and(|(_, p)| !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()));
    Ok(if has_port { host.to_string() } else { format!("{host}:{port}") })
}

fn answers(address: &str) -> bool {
    address.to_socket_addrs().is_ok_and(|mut addrs| {
        addrs.any(|addr| TcpStream::connect_timeout(&addr, Duration::from_secs(1)).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn target(url: &str, start: &str) -> AppTarget {
        AppTarget { url: url.to_string(), start: start.to_string() }
    }

    #[test]
    fn indirizzo_dall_url() {
        assert_eq!(address_of("http://localhost:8080/app?x=1").unwrap(), "localhost:8080");
        assert_eq!(address_of("https://example.com").unwrap(), "example.com:443");
        assert_eq!(address_of("http://[::1]/").unwrap(), "[::1]:80");
        assert_eq!(address_of("http://[::1]:9000").unwrap(), "[::1]:9000");
        assert!(address_of("localhost:8080").is_err());
        assert!(address_of("http:///x").is_err());
    }

    #[test]
    fn app_gia_avviata_dall_utente() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let out = std::env::temp_dir().join("se-test-app");
        let stop = StopSignal::default();

        assert!(start(&target(&url, ""), Path::new("."), &out, &stop).unwrap().is_none());
        let err = start(&target(&url, "sleep 30"), Path::new("."), &out, &stop).unwrap_err();
        assert!(err.contains("already answers"), "{err}");

        // A freed port can be taken again at once by parallel tests: port 1 stays closed
        let err = start(&target("http://127.0.0.1:1", ""), Path::new("."), &out, &stop).unwrap_err();
        assert!(err.contains("Nothing answers"), "{err}");
    }

    #[test]
    fn app_che_si_chiude_subito() {
        let out = std::env::temp_dir().join("se-test-app-exit");
        let err = start(&target("http://127.0.0.1:1", "echo porta occupata; exit 2"), Path::new("."), &out, &StopSignal::default())
            .unwrap_err();
        assert!(err.contains("exit code Some(2)") && err.contains("porta occupata"), "{err}");
    }
}
