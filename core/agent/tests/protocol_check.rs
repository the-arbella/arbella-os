//! `agent protocol-check` (protocol v2 conformance run) against the stand-in platform: in
//! process through `run_check`, and as the real binary. The operator commands are `curl` calls to
//! the stand-in's `/standin/` API.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use agent::protocol_check::{run_check, CheckInput, CheckReport};
use bundle::vectors::v2_platform_signer;
use serde_json::json;
use tokio::net::TcpListener;

const SCHOOL_A: &str = "00000000-0000-4000-8000-00000000000a";
const SCHOOL_B: &str = "00000000-0000-4000-8000-00000000000b";
const ADMIN: &str = "admin-token-for-tests";
const RECIPIENT: &str = "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p";

const STEPS: [&str; 16] = [
    "join",
    "retried_join",
    "second_school_same_serial",
    "second_computer",
    "settings",
    "settings_current",
    "key",
    "status",
    "escrow",
    "support",
    "support_credential_refused",
    "support_invalid_requests",
    "removal",
    "removed_credential_refused",
    "key_rotated",
    "support_without_credential",
];

struct Lab {
    base: String,
    dir: tempfile::TempDir,
    descriptor: PathBuf,
    token_cmd: String,
    remove_cmd: String,
}

fn descriptor_text(base: &str, settings_key: &str) -> String {
    format!(
        "origin = \"{base}\"\nissuer = \"{base}\"\nclient_id = \"arbella-os\"\n\
         settings_keys = [\"{settings_key}\"]\nescrow_recipient = \"{RECIPIENT}\"\n"
    )
}

async fn admin(base: &str, path: &str, body: serde_json::Value) {
    let r = reqwest::Client::new()
        .post(format!("{base}/standin/{path}"))
        .bearer_auth(ADMIN)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{path}: {}", r.status());
}

/// A stand-in with two enabled schools that have settings, and the operator scripts.
async fn lab(settings_key_seed: u8) -> Lab {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(standin::serve(
        l,
        standin::Config {
            platform_seed: [1; 32],
            admin_token: ADMIN.into(),
            state_file: None,
            escrow_recipient: Some(RECIPIENT.into()),
        },
    ));
    for (id, name) in [(SCHOOL_A, "School A"), (SCHOOL_B, "School B")] {
        admin(
            &base,
            "schools",
            json!({"id": id, "name": name, "enabled": true}),
        )
        .await;
        admin(
            &base,
            "publish",
            json!({"school_id": id, "settings_text": "[school]\nname = \"x\"\n", "files": {}}),
        )
        .await;
    }
    let dir = tempfile::tempdir().unwrap();
    let token = dir.path().join("token.sh");
    std::fs::write(
        &token,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n\
             member-a) b='{{\"login_name\":\"a@a.example\",\"org\":\"{SCHOOL_A}\"}}';;\n\
             member-b) b='{{\"login_name\":\"b@b.example\",\"org\":\"{SCHOOL_B}\"}}';;\n\
             *) exit 2;;\nesac\n\
             curl -fsS -H 'Authorization: Bearer {ADMIN}' -d \"$b\" {base}/standin/tokens \
             | sed -n 's/.*\"access_token\":\"\\([^\"]*\\)\".*/\\1/p'\n"
        ),
    )
    .unwrap();
    let remove = dir.path().join("remove.sh");
    std::fs::write(
        &remove,
        format!(
            "#!/bin/sh\ncurl -fsS -H 'Authorization: Bearer {ADMIN}' -d \"{{\\\"device_id\\\":\\\"$1\\\"}}\" {base}/standin/remove\n"
        ),
    )
    .unwrap();
    let descriptor = dir.path().join("platform.toml");
    let key = v2_platform_signer(settings_key_seed).trust_key().public_key;
    std::fs::write(&descriptor, descriptor_text(&base, &key)).unwrap();
    Lab {
        base,
        token_cmd: format!("sh {}", token.display()),
        remove_cmd: format!("sh {}", remove.display()),
        descriptor,
        dir,
    }
}

impl Lab {
    fn input(&self) -> CheckInput {
        CheckInput {
            platform: self.base.clone(),
            descriptor: self.descriptor.clone(),
            token_cmd: self.token_cmd.clone(),
            remove_cmd: self.remove_cmd.clone(),
            dir: self.dir.path().join("run"),
        }
    }
}

fn failures(r: &CheckReport) -> Vec<String> {
    r.steps
        .iter()
        .filter(|s| !s.ok)
        .map(|s| format!("{}: {}", s.step, s.detail))
        .collect()
}

#[tokio::test]
async fn every_step_passes_against_the_standin() {
    let lab = lab(1).await;
    let r = run_check(&lab.input()).await;
    assert!(r.ok, "{:?}", failures(&r));
    assert_eq!(r.protocol_check, 2);
    let names: Vec<&str> = r.steps.iter().map(|s| s.step.as_str()).collect();
    assert_eq!(names, STEPS);
    assert!(r.steps.iter().all(|s| !s.detail.is_empty()));
}

#[tokio::test]
async fn the_report_holds_no_token_secret_or_key() {
    let lab = lab(1).await;
    let r = run_check(&lab.input()).await;
    let text = serde_json::to_string(&r).unwrap();
    assert!(!text.contains("st-"), "no access token");
    // The run record names devices and the serial, never a secret.
    let record = std::fs::read_to_string(lab.dir.path().join("run/state/last-run.json")).unwrap();
    let v: serde_json::Value = serde_json::from_str(&record).unwrap();
    assert!(v["serial"].as_str().unwrap().starts_with("protocol-check-"));
    assert_eq!(v["device_ids"].as_array().unwrap().len(), 3);
    let devices: serde_json::Value = reqwest::Client::new()
        .get(format!("{}/standin/devices", lab.base))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // Three computers registered: A, the second one of A, and B.
    assert_eq!(devices.as_array().unwrap().len(), 3);
    use std::os::unix::fs::PermissionsExt;
    let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&lab.dir.path().join("run/state")), 0o700);
    assert_eq!(mode(&lab.dir.path().join("run/state/last-run.json")), 0o600);
}

#[tokio::test]
async fn runs_again_with_fresh_identities() {
    let lab = lab(1).await;
    let first = run_check(&lab.input()).await;
    assert!(first.ok, "{:?}", failures(&first));
    let second = run_check(&lab.input()).await;
    assert!(second.ok, "{:?}", failures(&second));
}

#[tokio::test]
async fn a_platform_signing_with_another_key_fails_the_join() {
    // The descriptor trusts key seed 2, the stand-in signs with seed 1.
    let lab = lab(2).await;
    let r = run_check(&lab.input()).await;
    assert!(!r.ok);
    let join = &r.steps[0];
    assert_eq!(join.step, "join");
    assert!(!join.ok);
    assert!(join.detail.contains("signature_invalid"), "{}", join.detail);
}

/// §4.4: a platform may answer a status report with the licence.
#[tokio::test]
async fn a_status_answer_with_the_licence_passes() {
    let lab = lab(1).await;
    let school = json!({"id": SCHOOL_A, "name": "School A", "enabled": true, "licence": "ok"});
    admin(&lab.base, "schools", school).await;
    let r = run_check(&lab.input()).await;
    assert!(r.ok, "{:?}", failures(&r));
    let status = r.steps.iter().find(|s| s.step == "status").unwrap();
    assert_eq!(status.detail, "200, licence Ok");
}

#[tokio::test]
async fn a_failing_token_command_fails_the_join_without_a_secret() {
    let lab = lab(1).await;
    let mut input = lab.input();
    input.token_cmd = "false".into();
    let r = run_check(&input).await;
    assert!(!r.ok);
    assert_eq!(r.steps[0].step, "join");
    assert!(
        r.steps[0].detail.contains("failed"),
        "{}",
        r.steps[0].detail
    );
}

#[tokio::test]
async fn http_to_a_non_loopback_host_is_refused_without_sending() {
    let lab = lab(1).await;
    let mut input = lab.input();
    // The token command would leave a marker if it ran.
    let marker = lab.dir.path().join("ran");
    input.token_cmd = format!("touch {} #", marker.display());
    input.platform = "http://203.0.113.7:9".into();
    let r = run_check(&input).await;
    assert!(!r.ok);
    assert_eq!(r.steps.len(), 1);
    assert_eq!(r.steps[0].step, "transport");
    assert!(!marker.exists());
}

#[tokio::test]
async fn a_bad_descriptor_is_reported() {
    let lab = lab(1).await;
    std::fs::write(&lab.descriptor, "origin = 1\n").unwrap();
    let r = run_check(&lab.input()).await;
    assert!(!r.ok);
    assert_eq!(r.steps[0].step, "descriptor");
}

#[tokio::test]
async fn the_binary_prints_one_json_report_and_exits_0() {
    let lab = lab(1).await;
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_agent"))
        .arg("protocol-check")
        .args(["--platform", &lab.base])
        .arg("--descriptor")
        .arg(&lab.descriptor)
        .args(["--token-cmd", &lab.token_cmd])
        .args(["--remove-cmd", &lab.remove_cmd])
        .arg("--dir")
        .arg(lab.dir.path().join("cli"))
        .output()
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stdout)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 1);
    let r: CheckReport = serde_json::from_str(&text).unwrap();
    assert!(r.ok, "{:?}", failures(&r));
}

#[tokio::test]
async fn the_binary_exits_1_when_a_step_fails() {
    let lab = lab(2).await;
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_agent"))
        .arg("protocol-check")
        .args(["--platform", &lab.base])
        .arg("--descriptor")
        .arg(&lab.descriptor)
        .args(["--token-cmd", &lab.token_cmd])
        .args(["--remove-cmd", &lab.remove_cmd])
        .arg("--dir")
        .arg(lab.dir.path().join("cli"))
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let r: CheckReport = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!r.ok);
}

// DIR safety: DIR is opened once with O_NOFOLLOW, must be ours and not writable by others, and a
// refused DIR is left as found, with nothing sent.

fn entries(d: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o7777
}

fn chmod(p: &Path, m: u32) {
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
}

/// The only step of a refused DIR; no computer was registered.
async fn refused(lab: &Lab) -> String {
    let r = run_check(&lab.input()).await;
    assert!(!r.ok);
    assert_eq!(r.steps.len(), 1, "{:?}", r.steps);
    assert_eq!(r.steps[0].step, "record");
    let devices: serde_json::Value = reqwest::Client::new()
        .get(format!("{}/standin/devices", lab.base))
        .bearer_auth(ADMIN)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(devices.as_array().unwrap().is_empty(), "nothing was sent");
    r.steps[0].detail.clone()
}

#[tokio::test]
async fn a_foreign_dir_is_refused_untouched() {
    let lab = lab(1).await;
    let dir = lab.input().dir;
    std::fs::create_dir(&dir).unwrap();
    chmod(&dir, 0o755);
    std::fs::write(dir.join("other.txt"), b"keep").unwrap();
    refused(&lab).await;
    assert_eq!(mode(&dir), 0o755);
    assert_eq!(entries(&dir), ["other.txt"]);
}

#[tokio::test]
async fn existing_dir_0755_is_tightened() {
    let lab = lab(1).await;
    let dir = lab.input().dir;
    std::fs::create_dir(&dir).unwrap();
    chmod(&dir, 0o755);
    let r = run_check(&lab.input()).await;
    assert!(r.ok, "{:?}", failures(&r));
    assert_eq!(mode(&dir), 0o700);
    for d in ["", "state"] {
        chmod(&dir.join(d), 0o755);
    }
    let r = run_check(&lab.input()).await;
    assert!(r.ok, "{:?}", failures(&r));
    for d in ["", "state"] {
        assert_eq!(mode(&dir.join(d)), 0o700, "{d}");
    }
}

#[tokio::test]
async fn symlinked_dir_is_refused() {
    let lab = lab(1).await;
    let target = lab.dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    std::os::unix::fs::symlink(&target, lab.input().dir).unwrap();
    refused(&lab).await;
    assert!(entries(&target).is_empty());
}

#[tokio::test]
async fn symlinked_state_is_refused() {
    let lab = lab(1).await;
    let target = lab.dir.path().join("target");
    std::fs::create_dir(&target).unwrap();
    chmod(&target, 0o755);
    let dir = lab.input().dir;
    std::fs::create_dir(&dir).unwrap();
    chmod(&dir, 0o700);
    std::os::unix::fs::symlink(&target, dir.join("state")).unwrap();
    refused(&lab).await;
    assert!(entries(&target).is_empty());
    assert_eq!(mode(&target), 0o755);
    assert_eq!(entries(&dir), ["state"]);
}

/// Changing the owner needs root; as another user this checks nothing (the decision itself has
/// a unit test in the module).
#[tokio::test]
async fn a_dir_of_another_user_is_refused() {
    if !rustix::process::geteuid().is_root() {
        return;
    }
    let lab = lab(1).await;
    let dir = lab.input().dir;
    std::fs::create_dir(&dir).unwrap();
    chmod(&dir, 0o755);
    std::os::unix::fs::chown(&dir, Some(65534), Some(65534)).unwrap();
    refused(&lab).await;
    assert_eq!(mode(&dir), 0o755);
    assert!(entries(&dir).is_empty());
}

/// DIR or `state/` writable by group or others may hold files planted by another user:
/// refused, every mode left as found.
async fn writable_layout_is_refused(modes: [u32; 2]) {
    let lab = lab(1).await;
    let dir = lab.input().dir;
    let r = run_check(&lab.input()).await;
    assert!(r.ok, "{:?}", failures(&r));
    for (d, m) in ["", "state"].iter().zip(modes) {
        chmod(&dir.join(d), m);
    }
    let before = entries(&dir.join("state"));
    let detail = refused_after_first(&lab).await;
    assert!(detail.contains("writable"), "{detail}");
    for (d, m) in ["", "state"].iter().zip(modes) {
        assert_eq!(mode(&dir.join(d)), m, "{d}");
    }
    assert_eq!(entries(&dir.join("state")), before);
}

/// Like [`refused`], after an earlier run registered three computers.
async fn refused_after_first(lab: &Lab) -> String {
    let r = run_check(&lab.input()).await;
    assert!(!r.ok);
    assert_eq!(r.steps.len(), 1, "{:?}", r.steps);
    assert_eq!(r.steps[0].step, "record");
    r.steps[0].detail.clone()
}

#[tokio::test]
async fn group_or_other_writable_layout_is_refused() {
    writable_layout_is_refused([0o775, 0o700]).await;
    writable_layout_is_refused([0o777, 0o700]).await;
    writable_layout_is_refused([0o755, 0o757]).await;
    writable_layout_is_refused([0o700, 0o770]).await;
}
