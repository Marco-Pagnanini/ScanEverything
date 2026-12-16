use std::path::{Path, PathBuf};

use serde::Serialize;
use ts_rs::TS;

/*
    Source lines for the report: read-only, and only inside the scanned project
*/

/// Most lines one call returns
pub const MAX_LINES: u32 = 80;

#[derive(Debug, Serialize, PartialEq, TS)]
#[ts(export)]
pub struct SourceLines {
    /// Number of the first line in `lines`
    pub from: u32,
    pub lines: Vec<String>,
}

/// Where a finding's file is: as given, or under the usual Maven source folders of the project.
fn locate(root: &Path, file: &str) -> Option<PathBuf> {
    let file = file.strip_prefix("file://").unwrap_or(file);
    let given = Path::new(file);
    let candidates = if given.is_absolute() {
        vec![given.to_path_buf()]
    } else {
        ["", "src/main/java", "src/test/java", "src/main/webapp"]
            .iter()
            .map(|dir| root.join(dir).join(given))
            .collect()
    };
    candidates.into_iter().find(|p| p.is_file())
}

/// Lines from..=to (1-based) of `file`, which must resolve inside `root`.
pub fn read_lines(root: &Path, file: &str, from: u32, to: u32) -> Result<SourceLines, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("Cannot open the project {}: {e}", root.display()))?;
    let path = locate(&root, file).ok_or_else(|| format!("{file} is not in the project"))?;
    // canonicalize resolves ".." and links, so the check sees the real place of the file
    let path = path.canonicalize().map_err(|e| format!("Cannot open {file}: {e}"))?;
    if !path.starts_with(&root) {
        return Err(format!("{file} is outside the project"));
    }

    let from = from.max(1);
    let to = to.max(from).min(from + MAX_LINES - 1);
    let text = std::fs::read_to_string(&path).map_err(|e| format!("Cannot read {file}: {e}"))?;
    let lines = text
        .lines()
        .skip(from as usize - 1)
        .take((to - from + 1) as usize)
        .map(str::to_string)
        .collect();
    Ok(SourceLines { from, lines })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> (tempfile_dir::Dir, PathBuf) {
        let dir = tempfile_dir::Dir::new();
        let java = dir.path().join("proj/src/main/java/com/a");
        std::fs::create_dir_all(&java).unwrap();
        let text: String = (1..=200).map(|i| format!("line {i}\n")).collect();
        std::fs::write(java.join("B.java"), text).unwrap();
        std::fs::write(dir.path().join("secret.txt"), "key").unwrap();
        let root = dir.path().join("proj");
        (dir, root)
    }

    #[test]
    fn legge_le_righe_dal_percorso_della_classe() {
        let (_dir, root) = project();
        let got = read_lines(&root, "com/a/B.java", 3, 5).unwrap();
        assert_eq!(got, SourceLines { from: 3, lines: vec!["line 3".into(), "line 4".into(), "line 5".into()] });
        let abs = root.join("src/main/java/com/a/B.java");
        assert_eq!(read_lines(&root, abs.to_str().unwrap(), 1, 1).unwrap().lines, vec!["line 1"]);
    }

    #[test]
    fn limita_l_intervallo() {
        let (_dir, root) = project();
        let got = read_lines(&root, "com/a/B.java", 0, 10_000).unwrap();
        assert_eq!((got.from, got.lines.len()), (1, MAX_LINES as usize));
        assert_eq!(read_lines(&root, "com/a/B.java", 190, 400).unwrap().lines.len(), 11);
    }

    #[test]
    fn rifiuta_i_file_fuori_dal_progetto() {
        let (dir, root) = project();
        assert!(read_lines(&root, "../secret.txt", 1, 1).unwrap_err().contains("outside"));
        let outside = dir.path().join("secret.txt");
        assert!(read_lines(&root, outside.to_str().unwrap(), 1, 1).unwrap_err().contains("outside"));
        assert!(read_lines(&root, "/etc/hosts", 1, 1).is_err());
    }

    /// A temporary folder removed at the end of the test, without a new dependency.
    mod tempfile_dir {
        use std::path::{Path, PathBuf};
        pub struct Dir(PathBuf);
        impl Dir {
            pub fn new() -> Self {
                let n = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
                let p = std::env::temp_dir().join(format!("se-source-{}-{n}", std::process::id()));
                std::fs::create_dir_all(&p).unwrap();
                Dir(p)
            }
            pub fn path(&self) -> &Path {
                &self.0
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }
}
