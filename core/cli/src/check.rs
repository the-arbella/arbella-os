//! Reading a settings package from disk and judging it with `bundle::settings::parse`.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// Package members live under these directories (protocol §5.1).
const MEMBER_DIRS: [&str; 2] = ["files", "scripts"];

/// Placeholders for what the platform writes at publish, so a draft can be checked.
const DRAFT_VERSION: i64 = 1;
const DRAFT_ISSUED_AT: &str = "1970-01-01T00:00:00Z";
const DRAFT_SCHOOL_ID: &str = "00000000-0000-4000-8000-000000000000";

/// Check `path`: a directory with `manifest.toml` (and `files/`, `scripts/`), or one settings
/// file. Every problem is one line.
pub fn check(path: &Path) -> Result<(), Vec<String>> {
    let (manifest, members) = if path.is_dir() {
        let mut members = BTreeSet::new();
        for dir in MEMBER_DIRS {
            collect(&path.join(dir), dir, &mut members)?;
        }
        (path.join("manifest.toml"), members)
    } else {
        (path.to_path_buf(), BTreeSet::new())
    };
    let text =
        fs::read_to_string(&manifest).map_err(|e| vec![format!("{}: {e}", manifest.display())])?;
    let (text, added) = stamp_draft(&text);
    bundle::settings::parse(&text, &members)
        .map(drop)
        .map_err(|e| e.to_string().lines().map(|l| unstamp(l, &added)).collect())
}

fn collect(dir: &Path, prefix: &str, out: &mut BTreeSet<String>) -> Result<(), Vec<String>> {
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(vec![format!("{}: {e}", dir.display())]),
    };
    for entry in entries {
        let entry = entry.map_err(|e| vec![format!("{}: {e}", dir.display())])?;
        let name = format!("{prefix}/{}", entry.file_name().to_string_lossy());
        let kind = entry
            .file_type()
            .map_err(|e| vec![format!("{name}: {e}")])?;
        if kind.is_dir() {
            collect(&entry.path(), &name, out)?;
        } else if kind.is_file() {
            out.insert(name);
        }
    }
    Ok(())
}

/// Fill the header values the platform writes at publish when the text lacks them, by adding
/// whole lines (never rewriting), and return the text with the 1-based numbers of the added
/// lines. Text that is not TOML is returned unchanged, so `parse` reports its syntax error.
fn stamp_draft(text: &str) -> (String, Vec<usize>) {
    let Ok(doc) = text.parse::<toml::Table>() else {
        return (text.to_string(), Vec::new());
    };
    let mut head = Vec::new();
    for (key, line) in [
        ("format", format!("format = {}", bundle::settings::FORMAT)),
        ("version", format!("version = {DRAFT_VERSION}")),
        ("issued_at", format!("issued_at = \"{DRAFT_ISSUED_AT}\"")),
    ] {
        if !doc.contains_key(key) {
            head.push(line);
        }
    }
    let school_id = match doc.get("school") {
        Some(toml::Value::Table(t)) => !t.contains_key("id"),
        _ => false,
    };
    let mut lines: Vec<String> = head;
    let mut added: Vec<usize> = (1..=lines.len()).collect();
    for l in text.lines() {
        lines.push(l.to_string());
        if school_id && l.trim() == "[school]" {
            lines.push(format!("id = \"{DRAFT_SCHOOL_ID}\""));
            added.push(lines.len());
        }
    }
    (lines.join("\n") + "\n", added)
}

/// Point a `...: line N: ...` message back at the text as written, before `stamp_draft` added
/// lines.
fn unstamp(message: &str, added: &[usize]) -> String {
    let Some(at) = message.find("line ") else {
        return message.to_string();
    };
    let (head, rest) = message.split_at(at + "line ".len());
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let Ok(n) = digits.parse::<usize>() else {
        return message.to_string();
    };
    if !rest[digits.len()..].starts_with(':') {
        return message.to_string();
    }
    let before = added.iter().filter(|&&a| a < n).count();
    format!("{head}{}{}", n - before, &rest[digits.len()..])
}
