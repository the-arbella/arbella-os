//! The time zone and the language follow the school's settings (`[school] timezone`, `[school] locale`). Both steps are
//! fast; when the key is not set they do nothing and report nothing. The settings parser has already checked the shape of
//! both values.
//!
//! - `timezone`: `/usr/share/zoneinfo/<tz>` is a regular file (links are followed; some names in tzdata are links) and
//!   differs from `timedatectl show -p Timezone --value` → `timedatectl set-timezone`. `/etc/localtime` is a copy in the
//!   policy table.
//! - `locale`: it appears in `locale -a` (`/usr` is read-only, so languages can only be generated when the image is
//!   built; `locale -a` writes forms such as `th_TH.utf8`, so names are compared normalized), otherwise the step reports
//!   "not in the image"; and it differs from `localectl status`' `LANG` → `localectl set-locale LANG=<locale>`. The
//!   localed of 26.04 writes `/etc/locale.conf` (a temporary file, then a rename; GDM's pam_env reads
//!   `/etc/default/locale`, a compatibility link to `../locale.conf`), so `/etc/locale.conf` is a copy in the policy
//!   table and `/etc/default` a dir (otherwise the relative link would resolve into the factory copy of the image).

use anyhow::{bail, Result};
use bundle::ItemResult;

use super::{failed, ok, Env, Step};
use crate::apply::ApplyContext;
use crate::runner::{run_ok, Cmd};

pub const TIMEZONE_ITEM: &str = "timezone";
pub const LOCALE_ITEM: &str = "locale";
/// The directory of the time zone files (relative to the system root).
const ZONEINFO: &str = "usr/share/zoneinfo";

pub fn timezone_step() -> Step {
    Step {
        name: "timezone",
        fast: true,
        run: run_timezone,
        free: None,
    }
}

pub fn locale_step() -> Step {
    Step {
        name: "locale",
        fast: true,
        run: run_locale,
        free: None,
    }
}

fn report(item: &str, r: Result<()>) -> Vec<ItemResult> {
    vec![match r {
        Ok(()) => ok(item),
        Err(e) => failed(item, format!("{e:#}")),
    }]
}

fn run_timezone(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    match ctx.settings.school.timezone.as_deref() {
        None => Vec::new(),
        Some(tz) => report(TIMEZONE_ITEM, apply_timezone(env, tz)),
    }
}

fn apply_timezone(env: &mut Env, tz: &str) -> Result<()> {
    let file = env.paths.root.join(ZONEINFO).join(tz);
    if !std::fs::metadata(&file).is_ok_and(|m| m.is_file()) {
        bail!("time zone {tz} is not in the image (/{ZONEINFO}/{tz} is not a regular file); not setting it");
    }
    let current = run_ok(
        env.runner,
        Cmd::new("timedatectl", &["show", "-p", "Timezone", "--value"]),
    )?;
    if current.trim() == tz {
        return Ok(());
    }
    run_ok(env.runner, Cmd::new("timedatectl", &["set-timezone", tz]))?;
    Ok(())
}

fn run_locale(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    match ctx.settings.school.locale.as_deref() {
        None => Vec::new(),
        Some(l) => report(LOCALE_ITEM, apply_locale(env, l)),
    }
}

/// glibc's normalized name: the codeset lowercased without `-` (`th_TH.UTF-8` equals `locale -a`'s `th_TH.utf8`).
pub fn normalize_locale(l: &str) -> String {
    match l.split_once('.') {
        Some((name, codeset)) => {
            let (codeset, modifier) = match codeset.split_once('@') {
                Some((c, m)) => (c, Some(m)),
                None => (codeset, None),
            };
            let mut out = format!("{name}.{}", codeset.to_ascii_lowercase().replace('-', ""));
            if let Some(m) = modifier {
                out.push('@');
                out.push_str(m);
            }
            out
        }
        None => l.to_string(),
    }
}

/// The `LANG=` of `localectl status` (the first line is `System Locale: LANG=...`, each `LC_*` has its own line).
pub fn current_lang(status: &str) -> Option<&str> {
    status.lines().find_map(|line| {
        let line = line.trim();
        let line = line.strip_prefix("System Locale:").unwrap_or(line).trim();
        line.strip_prefix("LANG=")
    })
}

fn apply_locale(env: &mut Env, l: &str) -> Result<()> {
    let available = run_ok(env.runner, Cmd::new("locale", &["-a"]))?;
    let want = normalize_locale(l);
    if !available
        .lines()
        .any(|a| normalize_locale(a.trim()) == want)
    {
        bail!("locale {l} is not in the image (locales can only be generated when building the image); not setting it");
    }
    let status = run_ok(env.runner, Cmd::new("localectl", &["status"]))?;
    if current_lang(&status) == Some(l) {
        return Ok(());
    }
    run_ok(
        env.runner,
        Cmd::new("localectl", &["set-locale", &format!("LANG={l}")]),
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::{paths, tmp_root, with_ctx};
    use super::super::{steps, SysState};
    use super::*;
    use crate::apply::Phase;
    use crate::runner::{FakeRunner, Output};
    use crate::testutil::Fixture;
    use std::path::Path;

    const LOCALES: &str = "C\nC.utf8\nPOSIX\nen_GB.utf8\nen_US.utf8\nth_TH.utf8\nzh_CN.utf8\n";
    const STATUS_EN: &str = "System Locale: LANG=en_US.UTF-8\n                LC_TIME=en_GB.UTF-8\n    VC Keymap: (unset)\n   X11 Layout: us\n";

    fn run_step(root: &Path, fx: &Fixture, runner: &FakeRunner, tz: bool) -> Vec<ItemResult> {
        let p = paths(root);
        let mut sys = SysState::default();
        with_ctx(fx, Phase::Boot, |ctx| {
            let mut env = Env {
                paths: &p,
                runner,
                sys: &mut sys,
            };
            if tz {
                run_timezone(ctx, &mut env)
            } else {
                run_locale(ctx, &mut env)
            }
        })
    }

    fn tz_school(tz: &str) -> Fixture {
        Fixture::with_school(&format!("timezone = \"{tz}\"\n"), "")
    }

    fn locale_school(l: &str) -> Fixture {
        Fixture::with_school(&format!("locale = \"{l}\"\n"), "")
    }

    /// A temporary root with `usr/share/zoneinfo/Asia/Bangkok`。
    fn root_with_zone() -> tempfile::TempDir {
        let root = tmp_root();
        let d = root.path().join(ZONEINFO).join("Asia");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("Bangkok"), b"TZif2").unwrap();
        root
    }

    fn sets(r: &FakeRunner, prefix: &str) -> Vec<String> {
        r.calls()
            .into_iter()
            .filter(|c| c.starts_with(prefix))
            .collect()
    }

    #[test]
    fn unknown_timezone_is_reported_not_applied() {
        let root = root_with_zone();
        for tz in ["Mars/Olympus", "Asia"] {
            let r = FakeRunner::new();
            let out = run_step(root.path(), &tz_school(tz), &r, true);
            assert_eq!(out.len(), 1, "{tz}");
            assert_eq!(out[0].item, TIMEZONE_ITEM);
            assert!(!out[0].ok, "{tz}");
            assert!(sets(&r, "timedatectl set-timezone").is_empty(), "{tz}");
        }
    }

    #[test]
    fn timezone_unchanged_does_nothing() {
        let root = root_with_zone();
        let r = FakeRunner::new();
        r.respond(
            "timedatectl show -p Timezone --value",
            Output::ok("Asia/Bangkok\n"),
        );
        let out = run_step(root.path(), &tz_school("Asia/Bangkok"), &r, true);
        assert_eq!(out, vec![ok(TIMEZONE_ITEM)]);
        assert_eq!(r.calls(), vec!["timedatectl show -p Timezone --value"]);
    }

    #[test]
    fn timezone_changed_is_set() {
        let root = root_with_zone();
        let r = FakeRunner::new();
        r.respond("timedatectl show", Output::ok("Etc/UTC\n"));
        let out = run_step(root.path(), &tz_school("Asia/Bangkok"), &r, true);
        assert_eq!(out, vec![ok(TIMEZONE_ITEM)]);
        assert_eq!(
            sets(&r, "timedatectl set-timezone"),
            vec!["timedatectl set-timezone Asia/Bangkok"]
        );
        // 没设时区：什么都不做、不回报。
        let r = FakeRunner::new();
        assert!(run_step(root.path(), &Fixture::new(""), &r, true).is_empty());
        assert!(r.calls().is_empty());
    }

    #[test]
    fn missing_locale_is_reported_not_applied() {
        let root = tmp_root();
        let r = FakeRunner::new();
        r.respond("locale -a", Output::ok(LOCALES));
        r.respond("localectl status", Output::ok(STATUS_EN));
        let out = run_step(root.path(), &locale_school("fr_FR.UTF-8"), &r, false);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].item, LOCALE_ITEM);
        assert!(!out[0].ok);
        assert!(
            out[0]
                .detail
                .as_deref()
                .unwrap()
                .contains("is not in the image"),
            "{out:?}"
        );
        assert!(sets(&r, "localectl set-locale").is_empty());
    }

    #[test]
    fn locale_in_image_is_set_once() {
        let root = tmp_root();
        let r = FakeRunner::new();
        r.respond("locale -a", Output::ok(LOCALES));
        r.respond("localectl status", Output::ok(STATUS_EN));
        let out = run_step(root.path(), &locale_school("th_TH.UTF-8"), &r, false);
        assert_eq!(out, vec![ok(LOCALE_ITEM)]);
        assert_eq!(
            sets(&r, "localectl set-locale"),
            vec!["localectl set-locale LANG=th_TH.UTF-8"]
        );
        // 已经是它：不再设。
        let r = FakeRunner::new();
        r.respond("locale -a", Output::ok(LOCALES));
        r.respond(
            "localectl status",
            Output::ok("System Locale: LANG=th_TH.UTF-8\n    VC Keymap: (unset)\n"),
        );
        let out = run_step(root.path(), &locale_school("th_TH.UTF-8"), &r, false);
        assert_eq!(out, vec![ok(LOCALE_ITEM)]);
        assert!(sets(&r, "localectl set-locale").is_empty());
    }

    #[test]
    fn locale_names_normalize_like_glibc() {
        assert_eq!(normalize_locale("th_TH.UTF-8"), "th_TH.utf8");
        assert_eq!(normalize_locale("th_TH.utf8"), "th_TH.utf8");
        assert_eq!(normalize_locale("sr_RS.UTF-8@latin"), "sr_RS.utf8@latin");
        assert_eq!(normalize_locale("C"), "C");
        assert_eq!(current_lang(STATUS_EN), Some("en_US.UTF-8"));
        assert_eq!(current_lang("System Locale: n/a\n"), None);
    }

    #[test]
    fn timezone_and_locale_are_fast_steps() {
        let all = steps();
        for n in ["timezone", "locale"] {
            let s = all.iter().find(|s| s.name == n).unwrap();
            assert!(s.fast, "{n}");
        }
    }
}
