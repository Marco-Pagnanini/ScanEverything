use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// What the user saves in Settings: the variables tools need, such as API keys.
#[derive(Debug, Default, Serialize, Deserialize, TS)]
#[ts(export)]
pub struct Settings {
    #[serde(default)]
    pub env: BTreeMap<String, String>,
}

pub fn settings_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap_or_default();
    Path::new(&home).join(".scaneverything").join("settings.json")
}

pub fn load_settings(path: &Path) -> Settings {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

// shortcut: API keys sit in a file only the user can read, move them to the macOS Keychain before sharing the app
pub fn save_settings(path: &Path, mut settings: Settings) -> Result<(), String> {
    settings.env.retain(|_, value| !value.trim().is_empty());
    let text = serde_json::to_string_pretty(&settings).map_err(|e| e.to_string())?;

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(path)
        .map_err(|e| format!("Cannot write {}: {e}", path.display()))?;
    file.write_all(text.as_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn salva_e_rilegge_senza_valori_vuoti() {
        let path = std::env::temp_dir().join("se-test-settings/settings.json");
        let _ = std::fs::remove_file(&path);
        assert!(load_settings(&path).env.is_empty());

        let mut settings = Settings::default();
        settings.env.insert("LLM_API_KEY".to_string(), "sk-test".to_string());
        settings.env.insert("STRIX_LLM".to_string(), "  ".to_string());
        save_settings(&path, settings).unwrap();

        let loaded = load_settings(&path);
        assert_eq!(loaded.env.len(), 1);
        assert_eq!(loaded.env["LLM_API_KEY"], "sk-test");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
