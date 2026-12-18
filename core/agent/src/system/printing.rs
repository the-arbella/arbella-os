//! Printing and scanning: the computer's `printers` become system queues through CUPS' `lpadmin -m everywhere` (IPP
//! Everywhere, no driver), its `scanners` are written to sane-airscan's `/etc/sane.d/airscan.d/arbella-os.conf`.
//! A free computer (no settings) keeps none of the queues and scanner lines Arbella OS added ([`free_printers`],
//! [`free_scanners`]).
//!
//! - The queue name is the printer's name, with the characters CUPS rejects replaced by `_` and cut to 127 bytes
//!   ([`bundle::settings::printer_queue`]): the print dialog shows the queue name, so people see the name IT chose. The
//!   name is also passed as `-D`. CUPS queue names are case-insensitive (ASCII), so every comparison uses
//!   `eq_ignore_ascii_case`. The settings parser has already refused invalid addresses and names that clash.
//! - **Ownership is only `SysState::printers`**: only the queues recorded there are changed or deleted. A queue of the
//!   same name that is not recorded (added by IT, or found by CUPS) is left alone, and that printer reports a failure.
//! - Each printer is recorded in `SysState::printers` and saved right before `lpadmin -p`: with `-E` lpadmin creates the
//!   queue before it asks the printer for its capabilities, so a printer that cannot be reached or a timeout leaves half
//!   a queue. With the record in place the next round retries it, and removing it from the settings deletes it.
//! - `printers` is not a fast step: `lpadmin -m everywhere` connects to each printer (60 seconds each). `superseded` is
//!   looked at before each printer and stops the step (Ruling 17: a lock for a lost computer must not wait behind a
//!   row of printers).
//! - When `lpstat -v` cannot be read (cupsd does not start) the whole step changes nothing: the current state is
//!   unknown, so it neither adds nor deletes, and each printer reports "not confirmed". When `system-state.json` could not
//!   be read this round the step changes nothing either (it is unknown which queues are ours) and reports once.
//! - CUPS commands always run with `LC_ALL=C.UTF-8`: messages are not translated (they are parsed by "device for"), and
//!   Thai and other names in queue names pass through as UTF-8.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use bundle::settings::NetDevice;
use bundle::{Descriptor, ItemResult};

use super::{failed, ok, Env, Step, SysState};
use crate::apply::{is_not_found, ApplyContext};
use crate::runner::{run_ok, Cmd, Runner};
use crate::safefs;

/// The time limit of each `lpadmin` (`-m everywhere` connects to the printer).
pub const LPADMIN_TIMEOUT: Duration = Duration::from_secs(60);
/// The locale of CUPS commands: English messages, UTF-8.
pub const CUPS_LOCALE: &str = "LC_ALL=C.UTF-8";
/// sane-airscan's extra configuration directory (relative to the system root) and our file name.
pub const AIRSCAN_DIR: &str = "etc/sane.d/airscan.d";
pub const AIRSCAN_FILE: &str = "arbella-os.conf";
/// Step-level failures (`lpstat` unreadable, a queue cannot be deleted or made the default, airscan directory cannot be
/// opened) use these report items.
pub const PRINTERS_ITEM: &str = "printers";
pub const SCANNERS_ITEM: &str = "scanners";

pub fn printers_step() -> Step {
    Step {
        name: "printers",
        fast: false,
        run: run_printers,
        free: Some(free_printers),
    }
}

pub fn scanners_step() -> Step {
    Step {
        name: "scanners",
        fast: true,
        run: run_scanners,
        free: Some(free_scanners),
    }
}

/// The CUPS queue name of a printer name.
pub fn queue_name(display: &str) -> String {
    bundle::settings::printer_queue(display)
}

fn printer_item(name: &str) -> String {
    format!("printer:{name}")
}

fn scanner_item(name: &str) -> String {
    format!("scanner:{name}")
}

fn run_printers(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    apply_printers(env, &ctx.device.settings.printers, ctx.superseded)
}

fn run_scanners(ctx: &ApplyContext, env: &mut Env) -> Vec<ItemResult> {
    let root = env.paths.root.clone();
    apply_scanners(&root, env.sys, &ctx.device.settings.scanners)
}

/// A free computer keeps none of the queues Arbella OS added.
fn free_printers(_: &Descriptor, env: &mut Env) -> Vec<ItemResult> {
    apply_printers(env, &[], &AtomicBool::new(false))
}

/// A free computer keeps no scanner line of ours.
fn free_scanners(_: &Descriptor, env: &mut Env) -> Vec<ItemResult> {
    let root = env.paths.root.clone();
    apply_scanners(&root, env.sys, &[])
}

/// `env LC_ALL=C.UTF-8 <args>`。
fn cups(args: &[&str]) -> Cmd {
    let mut a = vec![CUPS_LOCALE];
    a.extend_from_slice(args);
    Cmd::new("env", &a)
}

fn lpadmin(args: &[&str]) -> Cmd {
    let mut a = vec!["lpadmin"];
    a.extend_from_slice(args);
    cups(&a).timeout(LPADMIN_TIMEOUT)
}

/// `lpstat -v`: queue to device URI. With no queue at all CUPS says "No destinations added.", which counts as empty.
fn lpstat_devices(r: &dyn Runner) -> Result<BTreeMap<String, String>> {
    let out = r.run(&cups(&["lpstat", "-v"]))?;
    if out.code != 0 {
        if out.stderr.contains("No destinations added") {
            return Ok(BTreeMap::new());
        }
        anyhow::bail!(
            "lpstat -v exited with code {}: {}",
            out.code,
            crate::runner::last_lines(&out.stderr, 20)
        );
    }
    Ok(out
        .stdout
        .lines()
        .filter_map(|l| l.strip_prefix("device for "))
        .filter_map(|l| l.split_once(": "))
        .map(|(q, u)| (q.to_string(), u.trim().to_string()))
        .collect())
}

/// The system default queue of `lpstat -d`; `None` when there is none or it cannot be read.
fn lpstat_default(r: &dyn Runner) -> Option<String> {
    let out = run_ok(r, cups(&["lpstat", "-d"])).ok()?;
    out.lines()
        .find_map(|l| l.strip_prefix("system default destination: "))
        .map(|q| q.trim().to_string())
}

/// The entry of the map that equals `q` ignoring case (or exactly).
fn find_ci<'a, V>(m: &'a BTreeMap<String, V>, q: &str) -> Option<(&'a String, &'a V)> {
    m.iter().find(|(k, _)| k.eq_ignore_ascii_case(q))
}

fn apply_printers(env: &mut Env, list: &[NetDevice], superseded: &AtomicBool) -> Vec<ItemResult> {
    if env.sys.load_failed {
        return vec![failed(
            PRINTERS_ITEM,
            "system-state.json cannot be read this round, so it is unknown which printer queues Arbella OS added; not changing printers this round"
                .into(),
        )];
    }
    let mut out = Vec::new();
    // (queue, name, URI) in the order of the list.
    let want: Vec<(String, &str, &str)> = list
        .iter()
        .map(|d| (queue_name(&d.name), d.name.as_str(), d.uri.as_str()))
        .collect();

    // Change nothing when the current state cannot be read: which queues exist and their URIs are unknown.
    let current = match lpstat_devices(env.runner) {
        Ok(c) => c,
        Err(e) => {
            out.push(failed(PRINTERS_ITEM, format!("{e:#}")));
            out.extend(want.iter().map(|(_, name, _)| {
                failed(
                    &printer_item(name),
                    "cannot read the CUPS queues (lpstat -v failed); not confirmed this round"
                        .into(),
                )
            }));
            return out;
        }
    };

    // Our queues that are in CUPS this round with the right URI (in list order).
    let mut present: Vec<String> = Vec::new();
    for (q, name, uri) in &want {
        if superseded.load(Ordering::SeqCst) {
            log::info!("a newer apply request is pending; stopping before printer {q}");
            return out;
        }
        let item = printer_item(name);
        // The name we recorded (the record decides the case); none means it is new.
        let ours = find_ci(&env.sys.printers, q).map(|(k, _)| k.clone());
        match (find_ci(&current, q), &ours) {
            (Some((cq, _)), None) => {
                out.push(failed(
                    &item,
                    format!("this computer already has a printer queue named {cq:?} that Arbella OS did not add; leaving it alone"),
                ));
                continue;
            }
            (Some((cq, cu)), Some(_)) if cu == uri => {
                present.push(cq.clone());
                out.push(ok(&item));
                continue;
            }
            _ => {}
        }
        // Record and **save** before adding: the half queue left when lpadmin fails, times out, or the agent is killed
        // midway (shutdown, power loss) is ours too (the next round retries or deletes it). The save at the end of a round
        // would be too late for a kill. If it cannot be saved, this printer is not added.
        let key = ours.unwrap_or_else(|| q.clone());
        let prev = env.sys.printers.insert(key.clone(), uri.to_string());
        if let Err(e) = env.sys.save(env.paths) {
            match prev {
                Some(u) => env.sys.printers.insert(key.clone(), u),
                None => env.sys.printers.remove(&key),
            };
            out.push(failed(
                &item,
                format!("failed to record this printer ({e:#}); not adding it this round"),
            ));
            continue;
        }
        match run_ok(
            env.runner,
            lpadmin(&[
                "-p",
                &key,
                "-E",
                "-v",
                uri,
                "-m",
                "everywhere",
                "-D",
                name,
                "-o",
                "printer-is-shared=false",
            ]),
        ) {
            Ok(_) => {
                present.push(key);
                out.push(ok(&item));
            }
            Err(e) => out.push(failed(&item, format!("{e:#}"))),
        }
    }

    let wanted: BTreeSet<String> = want
        .iter()
        .map(|(q, _, _)| q.to_ascii_lowercase())
        .collect();
    // Not in the list and no longer in CUPS: the record is void.
    env.sys
        .printers
        .retain(|q, _| wanted.contains(&q.to_ascii_lowercase()) || find_ci(&current, q).is_some());

    // The first printer (the one in CUPS) becomes the system default; if it already is, nothing is done.
    if let Some(first) = present.first() {
        let is_default = lpstat_default(env.runner).is_some_and(|d| d.eq_ignore_ascii_case(first));
        if !is_default {
            if let Err(e) = run_ok(env.runner, lpadmin(&["-d", first])) {
                out.push(failed(PRINTERS_ITEM, format!("set default printer: {e:#}")));
            }
        }
    }

    // Removed from the list: only the ones we recorded are deleted; one that cannot be deleted does not stop the next, and
    // stays recorded.
    let stale: Vec<String> = env
        .sys
        .printers
        .keys()
        .filter(|q| {
            let l = q.to_ascii_lowercase();
            !wanted.contains(&l)
        })
        .cloned()
        .collect();
    for q in stale {
        match run_ok(env.runner, lpadmin(&["-x", &q])) {
            Ok(_) => {
                env.sys.printers.remove(&q);
            }
            Err(e) => out.push(failed(PRINTERS_ITEM, format!("delete queue {q}: {e:#}"))),
        }
    }
    out
}

/// A quoted string of the sane-airscan configuration: `\` and `"` get a `\` before them (its parser reads `\x` in quotes
/// as x, and `\n` and the like as control characters; device names have no control characters, the settings parser
/// refuses them).
fn airscan_quote(s: &str) -> String {
    let mut q = String::with_capacity(s.len() + 2);
    q.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            q.push('\\');
        }
        q.push(c);
    }
    q.push('"');
    q
}

/// The `[devices]` section: one line `"<name>" = "<uri>", eSCL` each. The URI is quoted too: unquoted, sane-airscan reads
/// `;` and `#` as the start of a comment and `,` as a separator, and a URI with them is cut short.
pub fn render_airscan(scanners: &[NetDevice]) -> String {
    let mut t = String::from(
        "# Generated by agent from the settings; local changes will be overwritten\n[devices]\n",
    );
    for s in scanners {
        t.push_str(&format!(
            "{} = {}, eSCL\n",
            airscan_quote(&s.name),
            airscan_quote(&s.uri)
        ));
    }
    t
}

fn apply_scanners(root: &Path, sys: &mut SysState, list: &[NetDevice]) -> Vec<ItemResult> {
    let mut out = Vec::new();
    let items: Vec<String> = list.iter().map(|d| scanner_item(&d.name)).collect();
    let lines = list;

    if lines.is_empty() {
        match safefs::open_dir(root, Path::new(AIRSCAN_DIR), false) {
            Ok(dir) => match safefs::remove_at(&dir, AIRSCAN_FILE) {
                Ok(()) => sys.scanners.clear(),
                Err(e) => out.push(failed(
                    SCANNERS_ITEM,
                    format!(
                        "{:#}",
                        e.context(format!("delete /{AIRSCAN_DIR}/{AIRSCAN_FILE}"))
                    ),
                )),
            },
            Err(e) if is_not_found(&e) => sys.scanners.clear(),
            Err(e) => out.push(failed(
                SCANNERS_ITEM,
                format!("{:#}", e.context(format!("open /{AIRSCAN_DIR}"))),
            )),
        }
        return out;
    }

    let res = safefs::open_dir(root, Path::new(AIRSCAN_DIR), true)
        .with_context(|| format!("open /{AIRSCAN_DIR}"))
        .and_then(|dir| {
            safefs::write_at(&dir, AIRSCAN_FILE, render_airscan(lines).as_bytes(), 0o644)
                .with_context(|| format!("write /{AIRSCAN_DIR}/{AIRSCAN_FILE}"))
        });
    match res {
        Ok(_) => {
            sys.scanners = lines
                .iter()
                .map(|l| (l.name.clone(), l.uri.clone()))
                .collect();
            out.extend(items.iter().map(|i| ok(i)));
        }
        Err(e) => out.extend(items.iter().map(|i| failed(i, format!("{e:#}")))),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::tests::{paths, tmp_root};
    use super::super::SysPaths;
    use super::*;
    use crate::runner::{FakeRunner, Output};
    use std::os::unix::fs::PermissionsExt;
    use std::sync::{Arc, Mutex};

    fn dev(name: &str, uri: &str) -> NetDevice {
        NetDevice {
            name: name.into(),
            uri: uri.into(),
        }
    }

    const LPSTAT_V: &str = "env LC_ALL=C.UTF-8 lpstat -v";
    const LPSTAT_D: &str = "env LC_ALL=C.UTF-8 lpstat -d";
    const LPADMIN: &str = "env LC_ALL=C.UTF-8 lpadmin";

    /// 记下每次调用的参数数组（`Cmd::line` 用空格连接，看不出参数边界）；第一次 `lpadmin -p` 返回后可置位 `superseded`。
    struct Rec {
        inner: FakeRunner,
        args: Mutex<Vec<Vec<String>>>,
        supersede: Option<Arc<AtomicBool>>,
    }

    impl Rec {
        fn new() -> Rec {
            Rec {
                inner: FakeRunner::new(),
                args: Mutex::new(Vec::new()),
                supersede: None,
            }
        }
        fn lines(&self) -> Vec<String> {
            self.inner.calls()
        }
        fn with(&self, prefix: &str) -> Vec<String> {
            self.lines()
                .into_iter()
                .filter(|l| l.starts_with(prefix))
                .collect()
        }
        fn adds(&self) -> Vec<String> {
            self.with(&format!("{LPADMIN} -p"))
        }
        fn args(&self) -> Vec<Vec<String>> {
            self.args.lock().unwrap().clone()
        }
    }

    impl Runner for Rec {
        fn run(&self, cmd: &Cmd) -> Result<Output> {
            let mut a = vec![cmd.program.clone()];
            a.extend(cmd.args.iter().cloned());
            self.args.lock().unwrap().push(a);
            let o = self.inner.run(cmd);
            if let Some(f) = &self.supersede {
                if cmd.line().starts_with(&format!("{LPADMIN} -p")) {
                    f.store(true, Ordering::SeqCst);
                }
            }
            o
        }
    }

    fn run_with(
        r: &dyn Runner,
        sys: &mut SysState,
        list: &[NetDevice],
        flag: &AtomicBool,
    ) -> Vec<ItemResult> {
        let root = tmp_root();
        let p = paths(root.path());
        let mut env = Env {
            paths: &p,
            runner: r,
            sys,
        };
        apply_printers(&mut env, list, flag)
    }

    fn add_line(name: &str, uri: &str) -> String {
        format!(
            "{LPADMIN} -p {} -E -v {uri} -m everywhere -D {name} -o printer-is-shared=false",
            queue_name(name)
        )
    }

    fn lpstat(r: &Rec, lines: &[(&str, &str)]) {
        let t: String = lines
            .iter()
            .map(|(q, u)| format!("device for {q}: {u}\n"))
            .collect();
        r.inner.respond(LPSTAT_V, Output::ok(&t));
    }

    fn recorded(pairs: &[(&str, &str)]) -> SysState {
        SysState {
            printers: pairs
                .iter()
                .map(|(q, u)| (q.to_string(), u.to_string()))
                .collect(),
            ..SysState::default()
        }
    }

    /// Review Focus 1：队列名是名称本身（CUPS 不收的字符换成 _），`-D` 是原名、作为**一个**参数传给 lpadmin。
    #[test]
    fn printer_display_name_keeps_unicode() {
        let name = "ห้อง 3/ชั้น #2 \"A\"";
        let q = queue_name(name);
        assert_eq!(q, "ห้อง_3_ชั้น__2__A_");
        let r = Rec::new();
        let mut sys = SysState::default();
        let out = run_with(
            &r,
            &mut sys,
            &[dev(name, "ipp://10.0.0.5/ipp/print")],
            &AtomicBool::new(false),
        );
        assert_eq!(out, vec![ok(&format!("printer:{name}"))]);
        let adds: Vec<Vec<String>> = r
            .args()
            .into_iter()
            .filter(|a| a.get(2).map(String::as_str) == Some("lpadmin") && a[3] == "-p")
            .collect();
        assert_eq!(
            adds,
            vec![vec![
                "env",
                "LC_ALL=C.UTF-8",
                "lpadmin",
                "-p",
                q.as_str(),
                "-E",
                "-v",
                "ipp://10.0.0.5/ipp/print",
                "-m",
                "everywhere",
                "-D",
                name,
                "-o",
                "printer-is-shared=false",
            ]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>()]
        );
        assert_eq!(
            sys.printers,
            BTreeMap::from([(q, "ipp://10.0.0.5/ipp/print".to_string())])
        );
    }

    /// 复审 N-I1：记录在 `lpadmin -p` 跑起来之前就已经落盘——agent 在 lpadmin 中途被杀（关机、断电、abort），半个队列
    /// 照样是我们的。这里的 runner 在看到 `lpadmin -p` 时从盘上读 state（等于那一刻进程死掉，后面的保存都没发生）。
    #[test]
    fn pending_record_is_on_disk_before_lpadmin() {
        struct DiskPeek {
            inner: FakeRunner,
            paths: SysPaths,
            seen: Mutex<Vec<BTreeMap<String, String>>>,
        }
        impl Runner for DiskPeek {
            fn run(&self, cmd: &Cmd) -> Result<Output> {
                if cmd.line().starts_with(&format!("{LPADMIN} -p")) {
                    let on_disk = SysState::load(&self.paths).unwrap();
                    self.seen.lock().unwrap().push(on_disk.printers);
                }
                self.inner.run(cmd)
            }
        }
        let root = tmp_root();
        let p = paths(root.path());
        let r = DiskPeek {
            inner: FakeRunner::new(),
            paths: p.clone(),
            seen: Mutex::new(Vec::new()),
        };
        let mut sys = SysState::default();
        let mut env = Env {
            paths: &p,
            runner: &r,
            sys: &mut sys,
        };
        apply_printers(
            &mut env,
            &[dev("A", "ipp://a/ipp/print"), dev("B", "ipp://b/ipp/print")],
            &AtomicBool::new(false),
        );
        let seen = r.seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert_eq!(
            seen[0],
            BTreeMap::from([("A".to_string(), "ipp://a/ipp/print".to_string())]),
            "A 的 lpadmin 开始时盘上已有 A"
        );
        assert!(seen[1].contains_key("A") && seen[1].contains_key("B"));
    }

    /// 存不下记录（var_dir 是个普通文件）：这一台不跑 lpadmin、回报失败，记录也不留在内存里。
    #[test]
    fn unsaved_record_skips_lpadmin() {
        let root = tmp_root();
        let p = paths(root.path());
        std::fs::write(&p.var_dir, b"not a dir").unwrap();
        let r = Rec::new();
        let mut sys = SysState::default();
        let mut env = Env {
            paths: &p,
            runner: &r,
            sys: &mut sys,
        };
        let out = apply_printers(
            &mut env,
            &[dev("A", "ipp://a/ipp/print")],
            &AtomicBool::new(false),
        );
        assert_eq!(out.len(), 1, "{out:?}");
        assert!(!out[0].ok && out[0].item == "printer:A");
        assert!(r.adds().is_empty(), "{:?}", r.lines());
        assert!(sys.printers.is_empty());
    }

    #[test]
    fn readds_when_uri_changes() {
        let r = Rec::new();
        let mut sys = SysState::default();
        let flag = AtomicBool::new(false);
        run_with(&r, &mut sys, &[dev("Office", "ipp://a/ipp/print")], &flag);
        assert_eq!(r.adds().len(), 1);
        // CUPS 里已经是这个 URI：不再 lpadmin。
        lpstat(&r, &[("Office", "ipp://a/ipp/print")]);
        let out = run_with(&r, &mut sys, &[dev("Office", "ipp://a/ipp/print")], &flag);
        assert_eq!(out, vec![ok("printer:Office")]);
        assert_eq!(r.adds().len(), 1, "{:?}", r.lines());
        // URI 变了：重新加。
        lpstat(&r, &[("Office", "ipp://a/ipp/print")]);
        run_with(&r, &mut sys, &[dev("Office", "ipps://b/ipp/print")], &flag);
        assert_eq!(r.adds().len(), 2);
        assert_eq!(r.adds()[1], add_line("Office", "ipps://b/ipp/print"));
        assert_eq!(sys.printers["Office"], "ipps://b/ipp/print");
    }

    /// Review Focus 2：只删我们记下的队列；IT 加的、没记的（哪怕名字像我们的）都不动。
    #[test]
    fn removes_only_managed_queues() {
        let r = Rec::new();
        let mut sys = recorded(&[("Office", "ipp://a/ipp/print")]);
        lpstat(
            &r,
            &[
                ("Office", "ipp://a/ipp/print"),
                ("HP_LaserJet", "ipp://10.0.0.9/ipp/print"),
                ("Library", "ipp://c/ipp/print"),
            ],
        );
        let out = run_with(&r, &mut sys, &[], &AtomicBool::new(false));
        assert_eq!(out, vec![]);
        assert_eq!(
            r.with(&format!("{LPADMIN} -x")),
            vec![format!("{LPADMIN} -x Office")]
        );
        assert!(sys.printers.is_empty());
        // 删不掉：回报，记录留着，下一轮再删。
        let mut sys = recorded(&[("Office", "ipp://a/ipp/print")]);
        lpstat(&r, &[("Office", "ipp://a/ipp/print")]);
        r.inner
            .respond(&format!("{LPADMIN} -x"), Output::fail(1, "lpadmin: busy"));
        let out = run_with(&r, &mut sys, &[], &AtomicBool::new(false));
        assert!(
            out.iter().any(|i| i.item == PRINTERS_ITEM && !i.ok),
            "{out:?}"
        );
        assert!(sys.printers.contains_key("Office"));
    }

    /// 复审 I1：lpadmin 失败或超时也先记下（-E 已经建了半个队列）；下一轮看到这个同名队列（device 是 file:///dev/null）
    /// 照样是我们的、重试，而不是当成「本机已有的同名队列」。
    #[test]
    fn failed_lpadmin_is_retried_next_time() {
        let r = Rec::new();
        let mut sys = SysState::default();
        let flag = AtomicBool::new(false);
        r.inner.respond(
            &format!("{LPADMIN} -p"),
            Output::fail(1, "lpadmin: Unable to connect to printer"),
        );
        let out = run_with(&r, &mut sys, &[dev("Office", "ipp://a/ipp/print")], &flag);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].item, "printer:Office");
        assert!(!out[0].ok);
        assert_eq!(
            sys.printers,
            BTreeMap::from([("Office".to_string(), "ipp://a/ipp/print".to_string())]),
            "失败也记着"
        );
        assert!(
            r.with(&format!("{LPADMIN} -d")).is_empty(),
            "没有队列就不设默认：{:?}",
            r.lines()
        );
        lpstat(&r, &[("Office", "file:///dev/null")]);
        let out = run_with(&r, &mut sys, &[dev("Office", "ipp://a/ipp/print")], &flag);
        assert_eq!(out, vec![ok("printer:Office")]);
        assert_eq!(r.adds().len(), 2);
        // 半个队列在、清单里去掉了：删掉。
        lpstat(&r, &[("Office", "file:///dev/null")]);
        run_with(&r, &mut sys, &[], &flag);
        assert_eq!(
            r.with(&format!("{LPADMIN} -x")),
            vec![format!("{LPADMIN} -x Office")]
        );
        assert!(sys.printers.is_empty());
    }

    /// URI 变了而重新加失败：记录换成新 URI、留着，清单再去掉它时照样删得掉。
    #[test]
    fn failed_readd_keeps_queue_owned() {
        let r = Rec::new();
        let mut sys = recorded(&[("Office", "ipp://a/ipp/print")]);
        let flag = AtomicBool::new(false);
        lpstat(&r, &[("Office", "ipp://a/ipp/print")]);
        r.inner
            .respond(&format!("{LPADMIN} -p"), Output::fail(1, "timeout"));
        let out = run_with(&r, &mut sys, &[dev("Office", "ipp://b/ipp/print")], &flag);
        assert!(!out[0].ok);
        assert!(sys.printers.contains_key("Office"));
        lpstat(&r, &[("Office", "ipp://a/ipp/print")]);
        run_with(&r, &mut sys, &[], &flag);
        assert_eq!(
            r.with(&format!("{LPADMIN} -x")),
            vec![format!("{LPADMIN} -x Office")]
        );
    }

    /// 裁定：本机已有同名（不分大小写）而不是我们记下的队列，不动它，这一台回报失败、不记。
    #[test]
    fn existing_foreign_queue_is_not_touched() {
        let r = Rec::new();
        let mut sys = SysState::default();
        lpstat(&r, &[("office", "ipp://it/ipp/print")]);
        let out = run_with(
            &r,
            &mut sys,
            &[dev("Office", "ipp://a/ipp/print")],
            &AtomicBool::new(false),
        );
        assert_eq!(out.len(), 1);
        assert!(!out[0].ok && out[0].item == "printer:Office", "{out:?}");
        assert!(
            r.with(LPADMIN).is_empty(),
            "不 lpadmin（-p、-d、-x 都没有）：{:?}",
            r.lines()
        );
        assert!(sys.printers.is_empty());
        // URI 恰好相同也一样：不收养。
        lpstat(&r, &[("Office", "ipp://a/ipp/print")]);
        let out = run_with(
            &r,
            &mut sys,
            &[dev("Office", "ipp://a/ipp/print")],
            &AtomicBool::new(false),
        );
        assert!(!out[0].ok);
        assert!(sys.printers.is_empty());
    }

    #[test]
    fn first_printer_is_default() {
        let r = Rec::new();
        let mut sys = SysState::default();
        let flag = AtomicBool::new(false);
        let list = [dev("A", "ipp://a/ipp/print"), dev("B", "ipp://b/ipp/print")];
        run_with(&r, &mut sys, &list, &flag);
        assert_eq!(
            r.with(&format!("{LPADMIN} -d")),
            vec![format!("{LPADMIN} -d A")]
        );
        // 已经是默认：不再设。
        r.inner
            .respond(LPSTAT_D, Output::ok("system default destination: A\n"));
        lpstat(
            &r,
            &[("A", "ipp://a/ipp/print"), ("B", "ipp://b/ipp/print")],
        );
        run_with(&r, &mut sys, &list, &flag);
        assert_eq!(r.with(&format!("{LPADMIN} -d")).len(), 1, "{:?}", r.lines());
        // lpstat -d 读不了：照样设。
        r.inner.respond(LPSTAT_D, Output::fail(1, "lpstat: boom"));
        lpstat(
            &r,
            &[("A", "ipp://a/ipp/print"), ("B", "ipp://b/ipp/print")],
        );
        run_with(&r, &mut sys, &list, &flag);
        assert_eq!(r.with(&format!("{LPADMIN} -d")).len(), 2, "{:?}", r.lines());
    }

    /// 第一台的 lpadmin 返回后置位 superseded：第二台没有 lpadmin，之后也不设默认、不删。
    #[test]
    fn superseded_stops_between_printers() {
        let flag = Arc::new(AtomicBool::new(false));
        let mut r = Rec::new();
        r.supersede = Some(flag.clone());
        let mut sys = recorded(&[("Old", "ipp://o/ipp/print")]);
        lpstat(&r, &[("Old", "ipp://o/ipp/print")]);
        run_with(
            &r,
            &mut sys,
            &[dev("A", "ipp://a/ipp/print"), dev("B", "ipp://b/ipp/print")],
            &flag,
        );
        assert_eq!(r.adds(), vec![add_line("A", "ipp://a/ipp/print")]);
        assert!(
            r.with(&format!("{LPADMIN} -d")).is_empty(),
            "{:?}",
            r.lines()
        );
        assert!(
            r.with(&format!("{LPADMIN} -x")).is_empty(),
            "{:?}",
            r.lines()
        );
        assert_eq!(
            sys.printers.keys().cloned().collect::<Vec<_>>(),
            vec!["A".to_string(), "Old".to_string()],
            "已经加上的照记，没删的也还记着"
        );
    }

    /// 复审 M3：lpstat -v 读不了（cupsd 起不来）：整步不动，每台回报未能确认，不 lpadmin、不删、不改记录。
    #[test]
    fn lpstat_failure_changes_nothing() {
        let r = Rec::new();
        let mut sys = recorded(&[
            ("Office", "ipp://a/ipp/print"),
            ("Gone", "ipp://g/ipp/print"),
        ]);
        let before = sys.clone();
        r.inner
            .respond(LPSTAT_V, Output::fail(1, "lpstat: Bad file descriptor"));
        let out = run_with(
            &r,
            &mut sys,
            &[
                dev("Office", "ipp://a/ipp/print"),
                dev("New", "ipp://n/ipp/print"),
            ],
            &AtomicBool::new(false),
        );
        assert_eq!(out.len(), 3, "{out:?}");
        assert_eq!(out[0].item, PRINTERS_ITEM);
        assert!(out.iter().all(|i| !i.ok));
        assert!(r.with(LPADMIN).is_empty(), "{:?}", r.lines());
        assert_eq!(sys, before);
    }

    /// 裁定 5：system-state.json 读不了时只回报一条、什么命令都不跑（不把每台都报成「本机已有的同名队列」）。
    #[test]
    fn state_load_failure_is_one_failure() {
        let r = Rec::new();
        let mut sys = SysState {
            load_failed: true,
            ..SysState::default()
        };
        lpstat(&r, &[("Office", "ipp://a/ipp/print")]);
        let out = run_with(
            &r,
            &mut sys,
            &[
                dev("Office", "ipp://a/ipp/print"),
                dev("B", "ipp://b/ipp/print"),
            ],
            &AtomicBool::new(false),
        );
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].item, PRINTERS_ITEM);
        assert!(r.lines().is_empty(), "{:?}", r.lines());
    }

    /// 记录里有、CUPS 里没了：不在清单里的记录作废（不 -x），还在清单里的重新加。
    #[test]
    fn missing_recorded_queue_is_pruned_or_readded() {
        let r = Rec::new();
        let mut sys = recorded(&[
            ("Office", "ipp://a/ipp/print"),
            ("Gone", "ipp://g/ipp/print"),
        ]);
        lpstat(&r, &[]);
        let out = run_with(
            &r,
            &mut sys,
            &[dev("Office", "ipp://a/ipp/print")],
            &AtomicBool::new(false),
        );
        assert_eq!(out, vec![ok("printer:Office")]);
        assert_eq!(r.adds(), vec![add_line("Office", "ipp://a/ipp/print")]);
        assert!(r.with(&format!("{LPADMIN} -x")).is_empty());
        assert_eq!(
            sys.printers.keys().cloned().collect::<Vec<_>>(),
            vec!["Office".to_string()]
        );
    }

    #[test]
    fn airscan_conf_lists_escl_devices() {
        let text = render_airscan(&[
            dev("ห้องสมุด", "http://10.0.0.6/eSCL"),
            dev("Lab \"2\" \\ #1;x", "https://s.lan:443/eSCL#a;b,c"),
        ]);
        assert_eq!(
            text,
            "# Generated by agent from the settings; local changes will be overwritten\n[devices]\n\
             \"ห้องสมุด\" = \"http://10.0.0.6/eSCL\", eSCL\n\
             \"Lab \\\"2\\\" \\\\ #1;x\" = \"https://s.lan:443/eSCL#a;b,c\", eSCL\n"
        );
        // 写进 airscan.d（0644）；不合格与重复的回报并跳过；列表空了删掉文件。
        let root = tmp_root();
        let mut sys = SysState::default();
        let out = apply_scanners(
            root.path(),
            &mut sys,
            &[
                dev("S", "http://10.0.0.6/eSCL"),
                dev("S", "http://10.0.0.7/eSCL"),
                dev("Bad", "ipp://x"),
            ],
        );
        assert_eq!(out.len(), 3, "{out:?}");
        assert!(out.contains(&ok("scanner:S")));
        let f = root.path().join(AIRSCAN_DIR).join(AIRSCAN_FILE);
        let mode = std::fs::metadata(&f).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o644);
        assert_eq!(
            std::fs::read_to_string(&f).unwrap(),
            render_airscan(&[dev("S", "http://10.0.0.6/eSCL")])
        );
        assert_eq!(apply_scanners(root.path(), &mut sys, &[]), vec![]);
        assert!(!f.exists());
        assert!(sys.scanners.is_empty());
        // 没有 airscan.d：不建、不报错。
        let root2 = tmp_root();
        assert_eq!(
            apply_scanners(root2.path(), &mut SysState::default(), &[]),
            vec![]
        );
        assert!(!root2.path().join(AIRSCAN_DIR).exists());
    }

    #[test]
    fn printers_step_is_not_fast() {
        assert!(!printers_step().fast);
        assert!(printers_step().free.is_some() && scanners_step().free.is_some());
        assert!(scanners_step().fast);
        let names: Vec<&str> = super::super::steps().iter().map(|s| s.name).collect();
        assert!(names.contains(&"printers") && names.contains(&"scanners"));
        assert!(super::super::WRITE_ROOTS.contains(&"/etc/sane.d/airscan.d"));
    }

    #[test]
    fn the_computers_printers_and_scanners_come_from_the_settings() {
        let fx = crate::testutil::Fixture::new(
            "[device_defaults]\nprinters = [{ name = \"Office\", uri = \"ipp://a/ipp/print\" }]\n\
             scanners = [{ name = \"Scan\", uri = \"http://s/eSCL\" }]\n",
        );
        let root = tmp_root();
        let p = paths(root.path());
        let r = Rec::new();
        let mut sys = SysState::default();
        let (pr, sc) = super::super::tests::with_ctx(&fx, crate::apply::Phase::Full, |c| {
            let mut env = Env {
                paths: &p,
                runner: &r,
                sys: &mut sys,
            };
            (run_printers(c, &mut env), run_scanners(c, &mut env))
        });
        assert_eq!(pr, vec![ok("printer:Office")]);
        assert_eq!(sc, vec![ok("scanner:Scan")]);
        assert_eq!(r.adds(), vec![add_line("Office", "ipp://a/ipp/print")]);
        let conf =
            std::fs::read_to_string(root.path().join(AIRSCAN_DIR).join(AIRSCAN_FILE)).unwrap();
        assert!(
            conf.contains("\"Scan\" = \"http://s/eSCL\", eSCL"),
            "{conf}"
        );
    }

    #[test]
    fn a_free_computer_keeps_none_of_ours() {
        let root = tmp_root();
        let p = paths(root.path());
        let r = Rec::new();
        let mut sys = recorded(&[("Office", "ipp://a/ipp/print")]);
        sys.scanners = BTreeMap::from([("Scan".to_string(), "http://s/eSCL".to_string())]);
        let dir = root.path().join(AIRSCAN_DIR);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(AIRSCAN_FILE), "x").unwrap();
        lpstat(&r, &[("Office", "ipp://a/ipp/print")]);
        let d = crate::testutil::descriptor();
        let mut env = Env {
            paths: &p,
            runner: &r,
            sys: &mut sys,
        };
        let _ = (printers_step().free.unwrap())(&d, &mut env);
        let _ = (scanners_step().free.unwrap())(&d, &mut env);
        assert_eq!(
            r.with(&format!("{LPADMIN} -x")),
            vec![format!("{LPADMIN} -x Office")]
        );
        assert!(sys.printers.is_empty() && sys.scanners.is_empty());
        assert!(!dir.join(AIRSCAN_FILE).exists());
    }

    #[test]
    fn lpstat_without_destinations_is_empty() {
        let r = FakeRunner::new();
        r.respond(
            LPSTAT_V,
            Output::fail(1, "lpstat: No destinations added.\n"),
        );
        assert_eq!(lpstat_devices(&r).unwrap(), BTreeMap::new());
        r.respond(LPSTAT_V, Output::fail(1, "lpstat: Bad file descriptor\n"));
        assert!(lpstat_devices(&r).is_err());
        r.respond(
            LPSTAT_V,
            Output::ok("device for ห้อง_3: ipp://h/ipp/print\ndevice for B: ipp://b:631/x\n"),
        );
        assert_eq!(
            lpstat_devices(&r).unwrap(),
            BTreeMap::from([
                ("ห้อง_3".to_string(), "ipp://h/ipp/print".to_string()),
                ("B".to_string(), "ipp://b:631/x".to_string())
            ])
        );
    }
}
