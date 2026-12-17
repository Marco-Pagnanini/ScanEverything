//! The project is the folder `scaneverything` runs in, like `claude`:
//! walk up to the nearest pom.xml, the way git finds its root.

use std::path::{Path, PathBuf};

pub enum Project {
    Maven(PathBuf),
    Jar(PathBuf),
    /// No pom.xml from here up to `/`, or the path does not exist.
    NotFound(PathBuf),
}

/// `arg` is the optional path override: `scaneverything ../other` or `scaneverything app.jar`.
pub fn detect(arg: Option<String>) -> Project {
    let start = arg.map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    // Absolute path first, or ancestors() of a relative path would end at the cwd.
    let Ok(start) = start.canonicalize() else { return Project::NotFound(start) };
    if start.is_file() && start.extension().is_some_and(|e| e == "jar") {
        return Project::Jar(start);
    }
    match start.ancestors().find(|dir| dir.join("pom.xml").is_file()) {
        Some(root) => Project::Maven(root.to_path_buf()),
        None => Project::NotFound(start),
    }
}

/// `path` with the home folder shortened to `~`.
pub fn tilde(path: &Path) -> String {
    match std::env::var_os("HOME").and_then(|home| path.strip_prefix(home).ok().map(Path::to_path_buf)) {
        Some(rest) if rest.as_os_str().is_empty() => "~".into(),
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn samples() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../samples/vulnapp").canonicalize().unwrap()
    }

    #[test]
    fn walks_up_to_the_nearest_pom() {
        let inner = samples().join("src/main/java").display().to_string();
        assert!(matches!(detect(Some(inner)), Project::Maven(root) if root == samples()));
    }

    #[test]
    fn missing_path_is_not_found() {
        assert!(matches!(detect(Some("/no/such/folder".into())), Project::NotFound(_)));
    }
}
