//! `arbella-os check`: the settings format of design §5, read the way the platform reads it.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn arbella_os(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_arbella-os"))
        .args(args)
        .output()
        .expect("run arbella-os")
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

const STAMPED: &str = r#"format = 1
version = 3
issued_at = "2027-01-05T08:00:00Z"

[school]
id = "00000000-0000-4000-8000-00000000000a"
name = "Test School A"
"#;

/// What a person or the AI skill writes: no format, version, issued_at or school id.
const DRAFT: &str = r#"[school]
name = "Test School A"
admins = ["admin@a.example"]
"#;

fn package(manifest: &str) -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::write(d.path().join("manifest.toml"), manifest).unwrap();
    d
}

fn path(d: &Path) -> &str {
    d.to_str().unwrap()
}

#[test]
fn the_program_is_called_arbella_os_and_has_only_check() {
    let v = arbella_os(&["--version"]);
    assert!(v.status.success());
    assert!(out(&v).starts_with("arbella-os "), "{}", out(&v));
    let help = out(&arbella_os(&["--help"]));
    assert!(help.contains("Usage: arbella-os"), "{help}");
    assert!(help.contains("check"), "{help}");
    for gone in [
        "init",
        "pull",
        "diff",
        "publish",
        "heartbeat",
        "key",
        "seed",
        "migrate",
        "recovery",
        "devices",
        "hash-password",
        "spec",
        "explain",
        "login",
        "logout",
        "verify",
    ] {
        let o = arbella_os(&[gone]);
        assert_eq!(o.status.code(), Some(2), "{gone}");
        assert!(
            err(&o).contains("unrecognized subcommand"),
            "{gone}: {}",
            err(&o)
        );
    }
}

#[test]
fn a_valid_package_directory_passes() {
    let d = package(STAMPED);
    let o = arbella_os(&["check", path(d.path())]);
    assert_eq!(o.status.code(), Some(0), "{}{}", out(&o), err(&o));
    assert_eq!(out(&o).trim(), "OK: settings are valid");
}

#[test]
fn a_valid_single_file_passes() {
    let d = package(STAMPED);
    let o = arbella_os(&["check", path(&d.path().join("manifest.toml"))]);
    assert_eq!(o.status.code(), Some(0), "{}{}", out(&o), err(&o));
}

#[test]
fn a_draft_without_the_platform_header_passes() {
    let d = package(DRAFT);
    let o = arbella_os(&["check", path(d.path())]);
    assert_eq!(o.status.code(), Some(0), "{}{}", out(&o), err(&o));
}

#[test]
fn an_invalid_file_prints_the_problem_and_exits_1() {
    let d = package(&format!("{STAMPED}\n[device_defaults]\nno_such_key = 1\n"));
    let o = arbella_os(&["check", path(d.path())]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("no_such_key"), "{}", err(&o));
    assert!(out(&o).is_empty(), "{}", out(&o));
}

#[test]
fn a_file_the_settings_name_must_be_in_files() {
    let text = format!("{}logo = \"files/logo.png\"\n", STAMPED);
    let d = package(&text);
    let o = arbella_os(&["check", path(d.path())]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("files/logo.png"), "{}", err(&o));

    fs::create_dir(d.path().join("files")).unwrap();
    fs::write(d.path().join("files/logo.png"), b"x").unwrap();
    let o = arbella_os(&["check", path(d.path())]);
    assert_eq!(o.status.code(), Some(0), "{}{}", out(&o), err(&o));
}

#[test]
fn a_single_file_has_no_files() {
    let d = package(&format!("{}logo = \"files/logo.png\"\n", STAMPED));
    fs::create_dir(d.path().join("files")).unwrap();
    fs::write(d.path().join("files/logo.png"), b"x").unwrap();
    let o = arbella_os(&["check", path(&d.path().join("manifest.toml"))]);
    assert_eq!(o.status.code(), Some(1));
}

#[test]
fn a_missing_path_exits_1() {
    let o = arbella_os(&["check", "/nonexistent/arbella-os-check"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        err(&o).contains("/nonexistent/arbella-os-check"),
        "{}",
        err(&o)
    );
}

#[test]
fn a_directory_without_manifest_exits_1() {
    let d = tempfile::tempdir().unwrap();
    let o = arbella_os(&["check", path(d.path())]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("manifest.toml"), "{}", err(&o));
}

#[test]
fn a_syntax_problem_names_the_line_as_written() {
    let d = package("[school]\nname = \"A\"\nadmins = 5\n");
    let o = arbella_os(&["check", path(d.path())]);
    assert_eq!(o.status.code(), Some(1));
    assert!(err(&o).contains("line 3:"), "{}", err(&o));
}
