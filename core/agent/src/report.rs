//! The status report (protocol §4.4, `wire::Status`). Only facts about the machine and its settings: no people,
//! browsing, user files or location.

use bundle::settings::DeviceIdent;
use bundle::wire::Status;
use bundle::ItemResult;
use chrono::{DateTime, Duration, SecondsFormat, Utc};

use crate::config::{AgentConfig, STALE_WARN_DAYS};
use crate::homes::ITEM_FULL;
use crate::ident;

/// The limit of one `detail` (its end is kept); the platform takes at most 64 KiB.
const MAX_DETAIL_BYTES: usize = 2048;
/// The limit of all `detail`s together; entries beyond it keep only `ok` and `item`.
const MAX_DETAILS_TOTAL: usize = 32 * 1024;
/// As the platform: at most this many results.
const MAX_RESULTS: usize = 200;

/// The machine's hardware and system identity.
#[derive(Debug, Clone)]
pub struct Machine {
    pub ident: DeviceIdent,
    pub model: Option<String>,
    pub os_version: Option<String>,
}

impl Machine {
    /// DMI, os-release and the device credential.
    pub fn read(cfg: &AgentConfig) -> Machine {
        Machine {
            ident: ident::read(cfg),
            model: ident::model(cfg),
            os_version: ident::os_version(cfg),
        }
    }
}

/// Which settings version and device group this machine uses now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placement {
    pub settings_version: Option<u64>,
    pub device_group: Option<String>,
}

/// Stale (protocol §4.4): 7 days without a successful fetch. A computer that has not fetched yet is not stale.
pub fn is_stale(last_fetch_ok: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    last_fetch_ok.is_some_and(|t| now - t > Duration::days(STALE_WARN_DAYS))
}

fn tail_of(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut start = s.len() - max;
    while !s.is_char_boundary(start) {
        start += 1;
    }
    format!("…{}", &s[start..])
}

fn fit(mut results: Vec<ItemResult>) -> Vec<ItemResult> {
    // Somebody has to act on a full disk, and its entry comes last: without this the limit would drop it
    results.sort_by_key(|r| r.item != ITEM_FULL);
    results.truncate(MAX_RESULTS);
    let mut budget = MAX_DETAILS_TOTAL;
    for r in &mut results {
        if let Some(d) = r.detail.take() {
            let d = tail_of(&d, MAX_DETAIL_BYTES);
            if d.len() <= budget {
                budget -= d.len();
                r.detail = Some(d);
            }
        }
    }
    results
}

pub fn build(
    machine: &Machine,
    placement: &Placement,
    last_fetch_ok: Option<DateTime<Utc>>,
    results: Vec<ItemResult>,
    now: DateTime<Utc>,
) -> Status {
    Status {
        device_id: machine.ident.device_id.clone(),
        serial: machine.ident.serial.clone(),
        model: machine.model.clone(),
        os_version: machine.os_version.clone(),
        chrome_version: None,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        settings_version: placement.settings_version,
        device_group: placement.device_group.clone(),
        last_fetch_ok: last_fetch_ok.map(|t| t.to_rfc3339_opts(SecondsFormat::Secs, true)),
        stale: is_stale(last_fetch_ok, now),
        os_pending_version: None,
        quiet_since: None,
        user_group: None,
        results: fit(results),
    }
}

/// Where `update-run` (image/mkosi.extra/usr/lib/arbella-os/update-run) leaves the version of an
/// installed OS update that waits for a restart, relative to the root. /run is emptied by the
/// reboot that applies it.
pub const UPDATE_PENDING_REL: &str = "run/os-update-pending";
/// The file holds `YYYYMMDD.N\n`; anything longer is not ours.
const UPDATE_PENDING_MAX_BYTES: u64 = 64;

/// A release version `YYYYMMDD.N` as (date, N); None for anything else (N at most 9 digits, as
/// update-run accepts).
fn release_version(v: &str) -> Option<(u32, u64)> {
    let (d, n) = v.split_once('.')?;
    let digits = |s: &str, min: usize, max: usize| {
        (min..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
    };
    if !digits(d, 8, 8) || !digits(n, 1, 9) {
        return None;
    }
    Some((d.parse().ok()?, n.parse().ok()?))
}

/// The OS version installed and waiting for the next restart (`Status::os_pending_version`):
/// what update-run wrote to [`UPDATE_PENDING_REL`] under `root`, when it is a release version
/// greater than the running `os_version`. None when the file is missing, too long or malformed,
/// or when the running version is not a release version to compare against.
pub fn os_pending_version(root: &std::path::Path, os_version: Option<&str>) -> Option<String> {
    use std::io::Read;
    let running = release_version(os_version?)?;
    let f = std::fs::File::open(root.join(UPDATE_PENDING_REL)).ok()?;
    let mut b = Vec::new();
    f.take(UPDATE_PENDING_MAX_BYTES + 1)
        .read_to_end(&mut b)
        .ok()?;
    if b.len() as u64 > UPDATE_PENDING_MAX_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&b).ok()?;
    let v = text.strip_suffix('\n').unwrap_or(text);
    (release_version(v)? > running).then(|| v.to_owned())
}

/// The user config id of the open signed-in session (`Status::user_group`), from the
/// user layer's marker under `root`. None without a marker, with an unreadable one, or while the
/// session is closing. It is only the config id, never facts or names (user layer design §4.10).
pub fn active_user_config(root: &std::path::Path) -> Option<String> {
    crate::user_layer::read_active(root)
        .filter(|a| a.state == crate::user_layer::ActiveState::Open)
        .map(|a| a.user_config)
}

/// The latest report built, in the state directory (0600): help requests carry it in their
/// snapshot (plan 2026-11-05 Task 5), and the sender is another process.
pub const LAST_REPORT_FILE: &str = "last-status-report.json";

/// Keeps `r` as the latest report. Best effort: a failure is logged.
pub fn save_last(state_dir: &std::path::Path, r: &Status) {
    let save = || -> anyhow::Result<()> {
        let fd = crate::state::ensure_state_dir(state_dir)?;
        crate::safefs::write_at(&fd, LAST_REPORT_FILE, &serde_json::to_vec(r)?, 0o600)?;
        Ok(())
    };
    if let Err(e) = save() {
        log::warn!("keeping the latest status report failed: {e:#}");
    }
}

/// The latest report kept by [`save_last`], if there is one of at most `max_bytes`.
pub fn load_last(state_dir: &std::path::Path, max_bytes: u64) -> Option<Status> {
    use std::io::Read;
    let f = std::fs::File::open(state_dir.join(LAST_REPORT_FILE)).ok()?;
    let mut b = Vec::new();
    f.take(max_bytes + 1).read_to_end(&mut b).ok()?;
    if b.len() as u64 > max_bytes {
        return None;
    }
    serde_json::from_slice(&b).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn machine() -> Machine {
        Machine {
            ident: DeviceIdent {
                serial: Some("PF1".into()),
                device_id: "dev".into(),
            },
            model: Some("ThinkPad".into()),
            os_version: Some("1".into()),
        }
    }

    fn placement() -> Placement {
        Placement {
            settings_version: Some(3),
            device_group: Some("cart-g3".into()),
        }
    }

    #[test]
    fn build_carries_machine_and_placement() {
        let now = Utc::now();
        let r = build(&machine(), &placement(), Some(now), vec![], now);
        assert_eq!(r.device_id, "dev");
        assert_eq!(r.serial.as_deref(), Some("PF1"));
        assert_eq!(r.settings_version, Some(3));
        assert_eq!(r.device_group.as_deref(), Some("cart-g3"));
        assert!(!r.stale);
        assert_eq!(r.agent_version, env!("CARGO_PKG_VERSION"));
        assert!(r.last_fetch_ok.unwrap().ends_with('Z'));
        assert_eq!(r.os_pending_version, None);
    }

    #[test]
    fn os_pending_version_reads_the_file_update_run_writes() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path();
        let run = "20261105.9";
        assert_eq!(os_pending_version(root, Some(run)), None, "no file");
        std::fs::create_dir_all(root.join("run")).unwrap();
        let put = |s: &str| std::fs::write(root.join(UPDATE_PENDING_REL), s).unwrap();
        put("20261106.1\n");
        assert_eq!(
            os_pending_version(root, Some(run)).as_deref(),
            Some("20261106.1")
        );
        assert_eq!(os_pending_version(root, None), None, "no running version");
        assert_eq!(
            os_pending_version(root, Some("1.0")),
            None,
            "running version not comparable"
        );
        // N compares as a number
        put("20261105.10\n");
        assert_eq!(
            os_pending_version(root, Some(run)).as_deref(),
            Some("20261105.10")
        );
        assert_eq!(
            os_pending_version(root, Some("20261105.10")),
            None,
            "already running"
        );
        assert_eq!(
            os_pending_version(root, Some("20261105.11")),
            None,
            "older than running"
        );
        put("20261106.1");
        assert_eq!(
            os_pending_version(root, Some(run)).as_deref(),
            Some("20261106.1"),
            "no newline"
        );
        for bad in [
            "",
            "\n",
            "20261106\n",
            "20261106.\n",
            "2026110.1\n",
            "20261106.1\n\n",
            " 20261106.1\n",
            "20261106.1x\n",
            "20261106.1234567890\n",
            "20261106.-1\n",
            "２0261106.1\n",
        ] {
            put(bad);
            assert_eq!(os_pending_version(root, Some(run)), None, "{bad:?}");
        }
        put(&format!("20261106.1\n{}", " ".repeat(64)));
        assert_eq!(os_pending_version(root, Some(run)), None, "too long");
    }

    fn marker(state: crate::user_layer::ActiveState) -> crate::user_layer::Active {
        crate::user_layer::Active {
            uid: 1001,
            user: "alice".into(),
            user_config: "grade-7".into(),
            dir: crate::user_layer::config_dir_name("grade-7"),
            caps: crate::user_layer::Caps::new(),
            state,
            opened_at: 0,
            seen: false,
            held: false,
        }
    }

    #[test]
    fn report_carries_active_user_config() {
        let d = tempfile::tempdir().unwrap();
        crate::user_layer::switch::write_active(
            d.path(),
            &marker(crate::user_layer::ActiveState::Open),
        )
        .unwrap();
        assert_eq!(active_user_config(d.path()).as_deref(), Some("grade-7"));
        // A closing session no longer has a config to report.
        crate::user_layer::switch::write_active(
            d.path(),
            &marker(crate::user_layer::ActiveState::Closing),
        )
        .unwrap();
        assert_eq!(active_user_config(d.path()), None);
    }

    #[test]
    fn stale_after_seven_days_without_fetch() {
        let now = Utc::now();
        assert!(!is_stale(None, now));
        assert!(!is_stale(Some(now - Duration::days(6)), now));
        assert!(is_stale(Some(now - Duration::days(8)), now));
        let r = build(
            &machine(),
            &placement(),
            Some(now - Duration::days(8)),
            vec![],
            now,
        );
        assert!(r.stale);
    }

    #[test]
    fn a_full_disk_is_reported_past_the_result_limit() {
        let item = |i: String| ItemResult {
            item: i,
            ok: true,
            detail: None,
        };
        let mut results: Vec<ItemResult> = (0..MAX_RESULTS + 50)
            .map(|i| item(format!("scripts/{i}.sh")))
            .collect();
        // The background jobs' results come last
        results.push(ItemResult {
            item: ITEM_FULL.into(),
            ok: false,
            detail: Some("too little space".into()),
        });
        let now = Utc::now();
        let r = build(&machine(), &placement(), Some(now), results, now).results;
        assert_eq!(r.len(), MAX_RESULTS);
        let full = r.iter().find(|r| r.item == ITEM_FULL).expect("homes:full");
        assert_eq!(full.detail.as_deref(), Some("too little space"));
        let others: Vec<&str> = r
            .iter()
            .filter(|r| r.item != ITEM_FULL)
            .map(|r| r.item.as_str())
            .collect();
        let kept: Vec<String> = (0..MAX_RESULTS - 1)
            .map(|i| format!("scripts/{i}.sh"))
            .collect();
        assert_eq!(others, kept, "the others keep their order");
    }

    #[test]
    fn long_details_are_trimmed_to_fit_body_limit() {
        let big = "行".repeat(10_000);
        let results: Vec<ItemResult> = (0..300)
            .map(|i| ItemResult {
                item: format!("scripts/{i}.sh"),
                ok: false,
                detail: Some(big.clone()),
            })
            .collect();
        let now = Utc::now();
        let r = build(&machine(), &placement(), None, results, now);
        assert_eq!(r.results.len(), MAX_RESULTS);
        assert!(r.results[0].detail.as_ref().unwrap().len() <= MAX_DETAIL_BYTES + 3);
        assert!(r.results[199].detail.is_none());
        assert!(serde_json::to_vec(&r).unwrap().len() < 64 * 1024);
    }

    #[test]
    fn latest_report_is_kept_privately() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        assert!(load_last(d.path(), 1 << 20).is_none());
        let r = build(&machine(), &placement(), None, vec![], Utc::now());
        save_last(d.path(), &r);
        assert_eq!(load_last(d.path(), 1 << 20), Some(r));
        let mode = std::fs::metadata(d.path().join(LAST_REPORT_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        assert!(load_last(d.path(), 10).is_none(), "over the cap");
    }
}
