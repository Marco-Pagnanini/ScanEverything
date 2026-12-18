use std::path::{Path, PathBuf};

use serde::Serialize;
use ts_rs::TS;

/*
    Endpoints: the URLs the app answers and the class that handles each one, read from the source.
    Covers web.xml servlet mappings, @WebServlet, Spring @*Mapping and HttpServer.createContext.
*/

#[derive(Debug, Clone, Serialize, PartialEq, TS)]
#[ts(export)]
pub struct Endpoint {
    /// "/user", "/books/*"; Spring path variables stay as written, e.g. "/book/{id}"
    pub route: String,
    /// "GET", "POST"... when the source says it
    pub verb: Option<String>,
    /// The handler class, e.g. "com.example.app.UserServlet"
    pub handler: String,
    /// The file to look at, relative to the project: the handler's source when found, else web.xml
    pub file: String,
    pub line: u32,
    /// Where the route comes from: "web.xml", "@WebServlet", "Spring", "createContext"
    pub via: String,
}

pub fn find(project: &Path) -> Vec<Endpoint> {
    let mut files = Vec::new();
    walk(project, &mut files);
    let rel = |p: &Path| p.strip_prefix(project).unwrap_or(p).display().to_string();
    let mut endpoints = Vec::new();
    for path in &files {
        let Ok(text) = std::fs::read_to_string(path) else { continue };
        if path.file_name().is_some_and(|n| n == "web.xml") {
            endpoints.extend(web_xml(&text, &rel(path), |class| {
                files.iter().find(|f| f.ends_with(format!("{}.java", class.replace('.', "/")))).map(|f| rel(f))
            }));
        } else {
            endpoints.extend(java(&text, &rel(path)));
        }
    }
    endpoints.sort_by(|a, b| (&a.route, &a.verb).cmp(&(&b.route, &b.verb)));
    endpoints.dedup();
    endpoints
}

/// .java and web.xml files, skipping build output, tests and hidden folders.
fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if !name.starts_with('.') && !["target", "build", "node_modules", "test"].contains(&name.as_str()) {
                walk(&path, out);
            }
        } else if name.ends_with(".java") || name == "web.xml" {
            out.push(path);
        }
    }
}

fn line_at(text: &str, index: usize) -> u32 {
    text[..index].matches('\n').count() as u32 + 1
}

/// The text of a call or annotation argument list starting at `open` (a '('), to its matching ')'.
fn args_at(text: &str, open: usize) -> &str {
    let mut depth = 0;
    for (i, c) in text[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return &text[open + 1..open + i];
                }
            }
            _ => {}
        }
    }
    &text[open + 1..]
}

fn quoted(text: &str) -> Vec<String> {
    text.split('"').skip(1).step_by(2).map(String::from).collect()
}

fn java(text: &str, file: &str) -> Vec<Endpoint> {
    let package = text
        .find("package ")
        .map(|i| text[i + 8..].split(';').next().unwrap_or("").trim().to_string())
        .unwrap_or_default();
    let class = Path::new(file).file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_default();
    let handler = if package.is_empty() { class } else { format!("{package}.{class}") };
    let class_at = text.find(" class ").or_else(|| text.find("\nclass ")).unwrap_or(text.len());
    let endpoint = |route: String, verb: Option<String>, at: usize, via: &str| Endpoint {
        route,
        verb,
        handler: handler.clone(),
        file: file.to_string(),
        line: line_at(text, at),
        via: via.to_string(),
    };

    let mut found = Vec::new();
    for (at, _) in text.match_indices("@WebServlet") {
        let open = at + "@WebServlet".len();
        if text[open..].starts_with('(') {
            for route in quoted(args_at(text, open)).into_iter().filter(|r| r.starts_with('/')) {
                found.push(endpoint(route, None, at, "@WebServlet"));
            }
        }
    }
    for (at, _) in text.match_indices("createContext(") {
        if let Some(route) = quoted(args_at(text, at + "createContext".len())).into_iter().next() {
            found.push(endpoint(route, None, at, "createContext"));
        }
    }

    // Spring: a @RequestMapping before the class declaration is the prefix of every method route
    let mapping = |at: usize| -> Option<(Option<String>, Vec<String>)> {
        let name = text[at + 1..].split(|c: char| !c.is_alphanumeric()).next()?;
        let verb = match name {
            "GetMapping" => Some("GET"),
            "PostMapping" => Some("POST"),
            "PutMapping" => Some("PUT"),
            "DeleteMapping" => Some("DELETE"),
            "PatchMapping" => Some("PATCH"),
            "RequestMapping" => None,
            _ => return None,
        };
        let open = at + 1 + name.len();
        let args = if text[open..].starts_with('(') { args_at(text, open) } else { "" };
        let verb = verb.map(String::from).or_else(|| {
            args.find("RequestMethod.").map(|i| args[i + 14..].chars().take_while(|c| c.is_alphabetic()).collect())
        });
        let paths = quoted(args).into_iter().filter(|p| p.is_empty() || p.starts_with('/')).collect();
        Some((verb, paths))
    };
    let mut prefix = String::new();
    for (at, _) in text.match_indices('@') {
        let Some((verb, paths)) = mapping(at) else { continue };
        if at < class_at {
            prefix = paths.into_iter().next().unwrap_or_default();
            continue;
        }
        let paths = if paths.is_empty() { vec![String::new()] } else { paths };
        for path in paths {
            let route = format!("{prefix}{path}");
            found.push(endpoint(if route.is_empty() { "/".into() } else { route }, verb.clone(), at, "Spring"));
        }
    }
    found
}

fn tag<'a>(block: &'a str, name: &str) -> Vec<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    block
        .match_indices(&open)
        .filter_map(|(i, _)| {
            let rest = &block[i + open.len()..];
            rest.find(&close).map(|end| rest[..end].trim())
        })
        .collect()
}

fn web_xml(text: &str, file: &str, source_of: impl Fn(&str) -> Option<String>) -> Vec<Endpoint> {
    let blocks = |name: &str| -> Vec<(usize, &str)> {
        let open = format!("<{name}>");
        let close = format!("</{name}>");
        text.match_indices(&open)
            .filter_map(|(i, _)| text[i..].find(&close).map(|end| (i, &text[i..i + end])))
            .collect()
    };
    let servlets: Vec<(String, String)> = blocks("servlet")
        .into_iter()
        .filter_map(|(_, b)| Some((tag(b, "servlet-name").first()?.to_string(), tag(b, "servlet-class").first()?.to_string())))
        .collect();
    let mut found = Vec::new();
    for (at, block) in blocks("servlet-mapping") {
        let Some(name) = tag(block, "servlet-name").first().map(|s| s.to_string()) else { continue };
        let handler = servlets.iter().find(|(n, _)| *n == name).map(|(_, c)| c.clone()).unwrap_or(name);
        let (file, line) = match source_of(&handler) {
            Some(source) => (source, 1),
            None => (file.to_string(), line_at(text, at)),
        };
        for route in tag(block, "url-pattern") {
            found.push(Endpoint {
                route: route.to_string(),
                verb: None,
                handler: handler.clone(),
                file: file.clone(),
                line,
                via: "web.xml".into(),
            });
        }
    }
    found
}

/*
    Tests
*/

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_da_web_xml() {
        let xml = "<web-app>\n<servlet><servlet-name>Login</servlet-name><servlet-class>com.shop.LoginServlet</servlet-class></servlet>\n<servlet-mapping><servlet-name>Login</servlet-name><url-pattern>/login</url-pattern><url-pattern>/signin</url-pattern></servlet-mapping>\n<servlet-mapping><servlet-name>Other</servlet-name><url-pattern>/x</url-pattern></servlet-mapping></web-app>";
        let got = web_xml(xml, "WEB-INF/web.xml", |c| (c == "com.shop.LoginServlet").then(|| "src/com/shop/LoginServlet.java".into()));
        assert_eq!(got.len(), 3);
        assert_eq!((got[0].route.as_str(), got[0].handler.as_str(), got[0].file.as_str()), ("/login", "com.shop.LoginServlet", "src/com/shop/LoginServlet.java"));
        assert_eq!(got[1].route, "/signin");
        // no servlet class and no source: the mapping line in web.xml
        assert_eq!((got[2].handler.as_str(), got[2].file.as_str(), got[2].line), ("Other", "WEB-INF/web.xml", 4));
    }

    #[test]
    fn route_da_annotazioni_e_create_context() {
        let src = "package com.a;\n@WebServlet(urlPatterns = {\"/one\", \"/two\"})\npublic class S {}\n";
        let got = java(src, "src/com/a/S.java");
        assert_eq!(got.iter().map(|e| e.route.as_str()).collect::<Vec<_>>(), ["/one", "/two"]);
        assert_eq!((got[0].handler.as_str(), got[0].line, got[0].via.as_str()), ("com.a.S", 2, "@WebServlet"));

        let src = "package p;\nclass WebApp {\n  void main() {\n    server.createContext(\"/user\", ex -> {});\n  }\n}";
        let got = java(src, "WebApp.java");
        assert_eq!((got[0].route.as_str(), got[0].line, got[0].handler.as_str()), ("/user", 4, "p.WebApp"));
    }

    #[test]
    fn route_spring_con_prefisso() {
        let src = "package p;\n@RestController\n@RequestMapping(\"/api\")\npublic class C {\n  @GetMapping(\"/books/{id}\") Book get() {}\n  @PostMapping Book add() {}\n  @RequestMapping(value = \"/old\", method = RequestMethod.DELETE) void old() {}\n}";
        let got = java(src, "C.java");
        let r: Vec<(&str, Option<&str>)> = got.iter().map(|e| (e.route.as_str(), e.verb.as_deref())).collect();
        assert_eq!(r, [("/api/books/{id}", Some("GET")), ("/api", Some("POST")), ("/api/old", Some("DELETE"))]);
    }
}
