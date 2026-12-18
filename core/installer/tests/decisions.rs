use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use agent::runner::Cmd;
use installer::disk::*;
use installer::mode::*;
use installer::plan::*;

fn fixture(name: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name),
    )
    .unwrap()
}

fn disk(path: &str, size: u64, removable: bool, tran: Option<&str>) -> Disk {
    Disk {
        path: path.into(),
        model: Some("M".into()),
        size,
        removable,
        tran: tran.map(Into::into),
        is_installer: false,
        parts: vec![],
    }
}

const GIB: u64 = 1024 * 1024 * 1024;

#[test]
fn picks_single_internal_nvme() {
    let disks = parse_lsblk(&fixture("lsblk-single-nvme.json")).unwrap();
    assert_eq!(disks.len(), 2);
    match choose_target(&disks) {
        Target::One(d) => {
            assert_eq!(d.path, "/dev/nvme0n1");
            assert_eq!(d.model.as_deref(), Some("SAMSUNG MZVLB512HBJQ-000L7"));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn never_picks_installer_stick() {
    // Nothing in lsblk marks the stick: it is the disk that owns the partition the installer booted from.
    let mut disks = parse_lsblk(&fixture("lsblk-only-stick.json")).unwrap();
    assert!(!disks[0].is_installer);
    mark_installer_disk(&mut disks, "/dev/sdb1").unwrap();
    assert!(disks[0].is_installer);
    assert!(matches!(choose_target(&disks), Target::None));
    // A stick that looks like a fixed disk (not removable, not usb) is still left out once it is marked.
    let mut d = parse_lsblk(&fixture("lsblk-single-nvme.json")).unwrap();
    mark_installer_disk(&mut d, "/dev/sda1").unwrap();
    let stick = d.iter().find(|x| x.path == "/dev/sda").unwrap();
    assert!(stick.is_installer);
    assert!(d.iter().filter(|x| x.is_installer).count() == 1);
    assert!(mark_installer_disk(&mut d, "/dev/sdz9").is_err());
}

#[test]
fn excludes_small_and_removable() {
    let disks = vec![
        disk("/dev/sdb", 16 * GIB, false, Some("sata")),
        disk("/dev/sdc", 500 * GIB, true, Some("sata")),
        disk("/dev/sdd", 500 * GIB, false, Some("usb")),
    ];
    assert!(matches!(choose_target(&disks), Target::None));
    let mut ok = disk("/dev/sde", 48 * GIB, false, Some("sata"));
    let mut v = disks.clone();
    v.push(ok.clone());
    assert!(matches!(choose_target(&v), Target::One(_)));
    ok.size = 48 * GIB - 1;
    assert!(matches!(choose_target(&[ok]), Target::None));
}

#[test]
fn lsblk_ignores_non_disks() {
    let disks = parse_lsblk(&fixture("lsblk-noise.json")).unwrap();
    let paths: Vec<_> = disks.iter().map(|d| d.path.as_str()).collect();
    assert_eq!(paths, vec!["/dev/sda"]);
    assert!(
        !disks[0].removable,
        "rm given as the string \"0\" counts too"
    );
}

#[test]
fn two_internal_disks_need_choice() {
    let disks = parse_lsblk(&fixture("lsblk-two-internal.json")).unwrap();
    match choose_target(&disks) {
        Target::Choose(v) => {
            let p: Vec<_> = v.iter().map(|d| d.path.as_str()).collect();
            assert_eq!(
                p,
                vec!["/dev/nvme0n1", "/dev/sda"],
                "NVMe first, even when smaller"
            );
        }
        other => panic!("{other:?}"),
    }
}

fn facts(secure_boot: bool, mok_enrolled: bool, lab: bool) -> Facts {
    Facts {
        secure_boot,
        mok_enrolled,
        image_version: "20261012.1".into(),
        lab,
        ventoy: false,
    }
}

fn target() -> Disk {
    disk("/dev/nvme0n1", 512 * GIB, false, Some("nvme"))
}

fn lines(cmds: &[Cmd]) -> Vec<String> {
    cmds.iter().map(Cmd::line).collect()
}

#[test]
fn plan_writes_no_seed() {
    let l = lines(&plan(&target(), &facts(true, false, false)).unwrap());
    assert!(l.iter().all(|x| !x.contains("seed")), "{l:?}");
    assert_eq!(
        l[0],
        "systemd-repart --dry-run=no --empty=force --definitions=/usr/lib/arbella-os/install.repart.d /dev/nvme0n1"
    );
    assert!(l.iter().any(|x| x.starts_with(
        "efibootmgr --create --disk /dev/nvme0n1 --part 1 --label Arbella OS --loader"
    )));
    assert_eq!(l.last().unwrap(), "sync");
    let pos = |p: &str| l.iter().position(|x| x.starts_with(p)).unwrap();
    assert!(pos("systemd-repart") < pos("udevadm settle") && pos("udevadm settle") < pos("mount "));
}

#[test]
fn plan_imports_mok_only_when_sb_off() {
    for (sb, enrolled, want) in [
        (true, false, false),
        (true, true, false),
        (false, true, false),
        (false, false, true),
    ] {
        let l = lines(&plan(&target(), &facts(sb, enrolled, false)).unwrap());
        let has = l.iter().any(|x| x.contains("mokutil --import"));
        assert_eq!(has, want, "sb={sb} enrolled={enrolled}: {l:?}");
        assert_eq!(imports_mok(&facts(sb, enrolled, false)), want);
        if want {
            assert!(l.iter().all(|x| !x.starts_with("sh ")), "{l:?}");
            assert!(l
                .iter()
                .any(|x| x
                    .starts_with("mokutil --import /usr/share/arbella-os/mok.der --hash-file ")));
        }
    }
}

#[test]
fn plan_never_copies_installer_uki() {
    let l = lines(&plan(&target(), &facts(true, false, true)).unwrap());
    for x in &l {
        let rest = x.replace("/usr/lib/arbella-os/install.loader.conf", "");
        assert!(!rest.to_lowercase().contains("installer"), "{x}");
    }
    assert!(l
        .iter()
        .any(|x| x.contains("/usr/lib/arbella-os/install.loader.conf")));
}

#[test]
fn plan_installs_first_uki_without_counter() {
    let l = lines(&plan(&target(), &facts(true, false, false)).unwrap());
    let cp: Vec<_> = l.iter().filter(|x| x.contains("ArbellaOS_")).collect();
    assert_eq!(cp.len(), 1, "{l:?}");
    assert!(
        cp[0].ends_with("/EFI/Linux/ArbellaOS_20261012.1_x86-64.efi"),
        "{}",
        cp[0]
    );
    assert!(!cp[0].contains('+'));
    // The source is EFI/arbella-os/ on the stick's ESP (not EFI/Linux/, otherwise the stick's boot menu would grow the main system and "factory reset",
    // and choosing them would create partitions on the stick, Task 11 review I-1); the target is EFI/Linux/ on the internal disk
    assert!(
        cp[0].starts_with(
            "install -D -m 0644 /run/os-usb-esp/EFI/arbella-os/ArbellaOS_20261012.1_x86-64.efi "
        ),
        "{}",
        cp[0]
    );
    assert!(!cp[0].contains("/run/os-usb-esp/EFI/Linux/"), "{}", cp[0]);
    assert_eq!(USB_UKI_DIR, "EFI/arbella-os");
}

#[test]
fn formal_esp_has_no_auto_keys() {
    assert!(!esp_files(false)
        .iter()
        .any(|f| f.starts_with("loader/keys/auto")));
    assert!(esp_files(true)
        .iter()
        .any(|f| f.starts_with("loader/keys/auto")));
    for f in [
        "EFI/BOOT/BOOTX64.EFI",
        "EFI/BOOT/grubx64.efi",
        "EFI/BOOT/mmx64.efi",
        "EFI/systemd/systemd-bootx64.efi",
    ] {
        assert!(esp_files(false).contains(&f), "{f}");
    }
    let formal = lines(&plan(&target(), &facts(true, false, false)).unwrap());
    assert!(formal.iter().all(|x| !x.contains("keys/auto")));
    let lab = lines(&plan(&target(), &facts(true, false, true)).unwrap());
    assert!(lab.iter().any(|x| x.contains("keys/auto")));
}

/// The installed machine's ESP root carries the MOK certificate too: when the 10 seconds of "first boot after enabling Secure Boot" were missed, or NVRAM was cleared,
/// pick it on the internal disk under MokManager's "Enroll key from disk" after shim reports Security Violation, without looking for the stick again (Task 11).
#[test]
fn installed_esp_carries_mok_cert() {
    for lab in [false, true] {
        assert!(esp_files(lab).contains(&"mok.der"));
    }
    let l = lines(&plan(&target(), &facts(true, false, false)).unwrap());
    assert!(
        l.iter()
            .any(|x| x
                == "install -D -m 0644 /usr/share/arbella-os/mok.der /run/os-install/esp/mok.der"),
        "{l:?}"
    );
    // Never from the stick's ESP: nothing hashes it, while /usr is under dm-verity
    assert!(
        !l.iter().any(|x| x.contains("/run/os-usb-esp/mok.der")),
        "{l:?}"
    );
    // missing_sources looks for the /usr copy too
    let f = facts(true, false, false);
    assert_eq!(
        missing_sources(&f, &|p| p != MOK_CERT),
        vec![MOK_CERT.to_string()]
    );
}

#[test]
fn plan_sets_fat_labels_after_settle_before_mount() {
    for (disk_path, esp, golden) in [
        ("/dev/sda", "/dev/sda1", "/dev/sda11"),
        ("/dev/nvme0n1", "/dev/nvme0n1p1", "/dev/nvme0n1p11"),
    ] {
        let t = Disk {
            path: disk_path.into(),
            ..target()
        };
        let l = lines(&plan(&t, &facts(true, false, false)).unwrap());
        let at = |want: String| {
            l.iter()
                .position(|c| *c == want)
                .unwrap_or_else(|| panic!("missing {want:?} in {l:?}"))
        };
        let settle = at("udevadm settle".into());
        let esp_l = at(format!("fatlabel {esp} ARBELLAOS"));
        let gold_l = at(format!("fatlabel {golden} MOS-GOLDEN"));
        let mount = l.iter().position(|c| c.starts_with("mount ")).unwrap();
        assert!(
            settle < esp_l && settle < gold_l,
            "labels follow udevadm settle"
        );
        assert!(
            esp_l < mount && gold_l < mount,
            "labels are set before the ESP is mounted"
        );
    }
    assert_eq!(GOLDEN_ESP_PARTNO, 11);
}

#[test]
fn plan_zeroes_golden_sig() {
    for (disk_path, part) in [
        ("/dev/sda", "/dev/sda8"),
        ("/dev/nvme0n1", "/dev/nvme0n1p8"),
    ] {
        let t = Disk {
            path: disk_path.into(),
            ..target()
        };
        let l = lines(&plan(&t, &facts(true, false, false)).unwrap());
        let want = Cmd::new(
            "dd",
            &[
                "if=/dev/zero",
                &format!("of={part}"),
                "bs=16K",
                "count=1",
                "conv=fsync",
            ],
        )
        .line();
        let at = l
            .iter()
            .position(|c| *c == want)
            .unwrap_or_else(|| panic!("no golden-sig zeroing for {disk_path}: {l:?}"));
        let settle = l.iter().position(|c| c == "udevadm settle").unwrap();
        assert!(settle < at, "zeroing must follow udevadm settle");
    }
    assert_eq!(GOLDEN_SIG_PARTNO, 8);
}

#[test]
fn partition_paths_follow_disk_naming() {
    assert_eq!(partition("/dev/nvme0n1", 12), "/dev/nvme0n1p12");
    assert_eq!(partition("/dev/sda", 8), "/dev/sda8");
    assert_eq!(esp_partition("/dev/nvme0n1"), "/dev/nvme0n1p1");
    assert_eq!(esp_partition("/dev/mmcblk0"), "/dev/mmcblk0p1");
    assert_eq!(esp_partition("/dev/sda"), "/dev/sda1");
}

#[test]
fn screens_show_what_the_brief_requires() {
    let t = confirm_text(&target());
    assert!(
        t.contains("M") && t.contains("512") && t.contains("ERASES"),
        "{t}"
    );
    assert!(!t.contains("seed") && !t.contains("unmanaged"), "{t}");
    assert!(
        t.ends_with("Type y to continue, anything else cancels: "),
        "{t}"
    );
    assert!(finish_text(MokStep::Import).contains("arbellaos"));
    assert!(!finish_text(MokStep::None).contains("MOK"));
}

#[test]
fn facts_parsing() {
    assert!(secure_boot_from_efivar(&[6, 0, 0, 0, 1]));
    assert!(!secure_boot_from_efivar(&[6, 0, 0, 0, 0]));
    assert!(!secure_boot_from_efivar(&[]));
    assert_eq!(
        image_version_from_os_release("NAME=\"Arbella OS\"\nIMAGE_VERSION=20261012.1\n").as_deref(),
        Some("20261012.1")
    );
    assert_eq!(
        image_version_from_os_release("IMAGE_VERSION=\"20261012.2\"\n").as_deref(),
        Some("20261012.2")
    );
    assert_eq!(image_version_from_os_release("NAME=x\n"), None);
}

#[test]
fn constants_match_task11_interface() {
    assert_eq!(USB_ESP, "/run/os-usb-esp");
    let l = lines(&plan(&target(), &facts(true, false, false)).unwrap());
    assert!(l
        .iter()
        .any(|x| x.contains("/run/os-usb-esp/EFI/BOOT/BOOTX64.EFI")));
}

#[test]
fn missing_sources_are_found_before_wipe() {
    let f = facts(false, false, true);
    let none_exist = missing_sources(&f, &|_| false);
    assert!(none_exist
        .iter()
        .any(|p| p == "/run/os-usb-esp/EFI/arbella-os/ArbellaOS_20261012.1_x86-64.efi"));
    assert!(none_exist.iter().any(|p| p == LOADER_CONF));
    assert!(none_exist.iter().any(|p| p == MOK_CERT));
    assert!(none_exist.iter().any(|p| p.ends_with("loader/keys/auto")));
    assert!(missing_sources(&f, &|_| true).is_empty());
    let none = missing_sources(&facts(true, false, false), &|_| false);
    assert!(!none.iter().any(|p| p.contains("keys/auto")));
    // The /usr certificate is needed in every case: the installed ESP's copy comes from it
    assert!(none.iter().any(|p| p == MOK_CERT));
}

#[test]
fn mok_hash_goes_through_runner_not_shell() {
    assert_eq!(mok_hash_cmd().line(), "mokutil --generate-hash=arbellaos");
    let d = tempfile::tempdir().unwrap();
    let p = d.path().join("mok.hash");
    write_mok_hash(&p, "$6$abc$def\n").unwrap();
    assert_eq!(fs::read_to_string(&p).unwrap(), "$6$abc$def\n");
    assert!(write_mok_hash(&p, " \n").is_err());
    // N1/N2: creates the parent folder when missing (0700), the file is 0600, also when rewritten.
    let q = d.path().join("run/os-install/mok.hash");
    write_mok_hash(&q, "h1").unwrap();
    write_mok_hash(&q, "h2").unwrap();
    assert_eq!(fs::read_to_string(&q).unwrap(), "h2\n");
    assert_eq!(
        fs::metadata(&q).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        fs::metadata(q.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
}

// ---------- A TPM 2.0 is required (4b Task 3, Ruling 17) ----------

use agent::runner::{FakeRunner, Output};
use agent::tpm::{TpmVerdict, Unusable};
use installer::precheck::Profile;
use installer::tty::Tty;
use installer::{failure_text, run_install_with, InstallEnv, Restart};

#[test]
fn refusal_text_is_english_only() {
    let turn_on = "Turn on TPM 2.0 under Security -> TPM 2.0 Security";
    let clear = "Clear the TPM in BIOS and try again";
    let sha256 = "Switch the TPM PCR bank to SHA-256 in BIOS";
    let cases = [
        (TpmVerdict::Unusable(Unusable::NoTpm), turn_on),
        (TpmVerdict::Unusable(Unusable::NoSha256Bank), sha256),
        (TpmVerdict::Unusable(Unusable::Lockout), clear),
        (TpmVerdict::Unusable(Unusable::OwnerAuth), clear),
        (
            TpmVerdict::Undecided("the firmware or the kernel reports a TPM, but /dev/tpmrm0 did not appear within 30 seconds".into()),
            "please contact us",
        ),
    ];
    for (v, advice) in cases {
        let t = tpm_refusal_text(&v).unwrap_or_else(|| panic!("{v:?} must be refused"));
        let reason = match &v {
            TpmVerdict::Unusable(u) => u.text().to_string(),
            TpmVerdict::Undecided(r) => r.clone(),
            TpmVerdict::Usable => unreachable!(),
        };
        assert!(t.contains(&reason), "the reason on its own line: {t}");
        assert!(t.contains(advice), "the fix: {t}");
        if matches!(v, TpmVerdict::Undecided(_)) {
            assert!(t.contains("please contact us"), "{t}");
        }
        // English only (the console font has no CJK glyphs)
        assert!(t.contains("TPM 2.0") && t.contains("cannot install"), "{t}");
        assert!(
            !t.chars().any(|c| ('\u{4e00}'..='\u{9fff}').contains(&c)),
            "{t}"
        );
        // The failure screen, not the reason, says whether the disk was touched
        assert!(!t.contains("disk has not been touched"), "{t}");
    }
    // Other refusal reasons do not get "clear the TPM": that wipes what the TPM holds, only right for lockout / owner password
    let t = tpm_refusal_text(&TpmVerdict::Unusable(Unusable::NoTpm)).unwrap();
    assert!(!t.contains(clear), "{t}");
}

#[test]
fn usable_tpm_has_no_refusal() {
    assert_eq!(tpm_refusal_text(&TpmVerdict::Usable), None);
}

/// The tty for tests: answers prompts in order, records every text shown. `typed_ahead` are lines typed before a prompt
/// (an Enter pressed during the copy): they answer first unless `flush_input` dropped them.
#[derive(Default)]
struct FakeTty {
    answers: Vec<String>,
    shown: Vec<String>,
    typed_ahead: Vec<String>,
    flushes: usize,
}

impl Tty for FakeTty {
    fn say(&mut self, text: &str) {
        self.shown.push(text.into());
    }
    fn prompt(&mut self, text: &str) -> anyhow::Result<String> {
        self.shown.push(text.into());
        self.read_line()
    }
    fn read_line(&mut self) -> anyhow::Result<String> {
        if !self.typed_ahead.is_empty() {
            return Ok(self.typed_ahead.remove(0));
        }
        if self.answers.is_empty() {
            anyhow::bail!("input closed");
        }
        Ok(self.answers.remove(0))
    }
    fn flush_input(&mut self) {
        self.flushes += 1;
        self.typed_ahead.clear();
    }
}

/// The only commands allowed before a refusal (all read-only):
/// - `lsblk`: lists disks (choosing the disk, finding the installer stick);
/// - `udevadm settle`: only waits for udev to finish its events;
/// - `systemd-analyze has-tpm2`: only looks at firmware, driver and libraries;
/// - `systemd-creds encrypt`: only a trial seal of empty data in the TPM, output dropped, no disk touched.
///
/// An allow list rather than a deny list: the installer really writes disks through systemd-repart, mount/cp/install, efibootmgr, mokutil.
/// - `openssl smime -verify`, `sbverify --cert`: the pre-install check (4b Task 22) checks the shim's chain and hash against the active db's certificates,
///   reading only the image and the copies in the temporary folder, changing neither.
const READ_ONLY: &[&str] = &[
    "lsblk ",
    "udevadm settle",
    "systemd-analyze has-tpm2",
    "systemd-creds encrypt",
    "openssl smime -verify ",
    "sbverify --cert ",
];

/// Commands from the read-only list; openssl may only write /dev/null, sbverify only verifies --detached, never --output (review Minor 8: comparing prefixes only,
/// "openssl smime -verify ... -out /dev/sda" would slip through).
fn is_read_only(c: &str) -> bool {
    if !READ_ONLY.iter().any(|p| c.starts_with(p)) {
        return false;
    }
    if c.starts_with("openssl ") {
        let args: Vec<&str> = c.split(' ').collect();
        let outs: Vec<&str> = args
            .windows(2)
            .filter(|w| w[0] == "-out")
            .map(|w| w[1])
            .collect();
        return outs == ["/dev/null"];
    }
    if c.starts_with("sbverify ") {
        return c.contains(" --detached ") && !c.contains("--output");
    }
    true
}

#[test]
fn read_only_allowlist_checks_outputs() {
    assert!(is_read_only(
        "openssl smime -verify -nosigs -in /run/x.p7 -out /dev/null"
    ));
    assert!(!is_read_only(
        "openssl smime -verify -nosigs -in /run/x.p7 -out /dev/sda"
    ));
    assert!(!is_read_only(
        "openssl smime -verify -in /run/x.p7 -out /dev/null -out /dev/sda"
    ));
    assert!(!is_read_only("openssl smime -verify -in /run/x.p7"));
    assert!(is_read_only(
        "sbverify --cert /run/a.pem --detached /run/x.p7 /usr/lib/arbella-os/esp/BOOTX64.EFI"
    ));
    assert!(!is_read_only(
        "sbverify --cert /run/a.pem /usr/lib/arbella-os/esp/BOOTX64.EFI"
    ));
    assert!(!is_read_only(
        "sbverify --cert /run/a.pem --detached /run/x.p7 --output /dev/sda x"
    ));
}

/// What `os-installer-mount` records for the whole-stick installer: the ESP the machine booted from. The fixtures'
/// stick is `sda` (`sdb` in the two-internal one); its first partition is the ESP.
fn write_stick_part(root: &Path, lsblk: &str) {
    let part = if lsblk == "lsblk-two-internal-stick.json" {
        "/dev/sdb1"
    } else {
        "/dev/sda1"
    };
    fs::write(root.join("stick.part"), format!("{part}\n")).unwrap();
}

fn no_tpm_machine() -> (tempfile::TempDir, FakeRunner) {
    no_tpm_machine_with("lsblk-single-nvme.json")
}

fn no_tpm_machine_with(lsblk: &str) -> (tempfile::TempDir, FakeRunner) {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("sys")).unwrap();
    fs::create_dir_all(tmp.path().join("dev")).unwrap();
    write_stick_part(tmp.path(), lsblk);
    let r = FakeRunner::new();
    r.respond("lsblk", Output::ok(&fixture(lsblk)));
    r.respond(
        "systemd-analyze has-tpm2",
        Output::ok("no\n-firmware\n-driver\n+system\n+subsystem\n+libraries\n"),
    );
    (tmp, r)
}

#[test]
fn tpm_checked_before_any_disk_write() {
    // A personal-looking or school computer, it makes no difference: every computer needs a TPM
    let (tmp, r) = no_tpm_machine();
    let mut tty = FakeTty {
        // Should the confirm screen be reached: answer y (so a missed check really carries on and the assertions below catch it)
        answers: vec!["y".into(), String::new()],
        ..Default::default()
    };
    let env = InstallEnv {
        sysfs: &tmp.path().join("sys"),
        dev: &tmp.path().join("dev"),
        proc_dir: &tmp.path().join("proc"),
        restart: Restart {
            sysrq: &tmp.path().join("sysrq"),
            sleep: &|_| {},
        },
        sleep: &|_| {},
        profile: Profile::Release,
        shim: &tmp.path().join("BOOTX64.EFI"),
        tmp: tmp.path(),
        mode: Mode::Stick,
        stick_part_file: &tmp.path().join("stick.part"),
        ventoy_part_file: Path::new(VENTOY_PART_FILE),
    };
    let e = run_install_with(&r, &mut tty, &env).unwrap_err();
    let msg = format!("{e:#}");
    assert!(msg.contains(Unusable::NoTpm.text()), "{msg}");
    assert!(msg.contains("Security -> TPM 2.0 Security"), "{msg}");
    let calls = r.calls();
    for c in &calls {
        assert!(
            is_read_only(c),
            "a command outside the read-only list ran before the refusal: {c} (all: {calls:?})"
        );
    }
    assert!(
        calls.iter().any(|c| c == "systemd-analyze has-tpm2"),
        "{calls:?}"
    );
    // The confirm screen was not reached
    assert!(
        !tty.shown.iter().any(|s| s.contains("ERASES")),
        "{:?}",
        tty.shown
    );
    assert_eq!(
        tty.answers.len(),
        2,
        "no input may be read before a refusal"
    );
}

/// A usable TPM: the confirm screen only comes after the probe; any answer but y cancels, again without a single command that writes a disk.
#[test]
fn usable_tpm_reaches_confirm_screen() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("sys/class/tpm/tpm0/pcr-sha256")).unwrap();
    fs::create_dir_all(tmp.path().join("dev")).unwrap();
    fs::write(tmp.path().join("dev/tpmrm0"), "").unwrap();
    good_hw(tmp.path());
    write_stick_part(tmp.path(), "lsblk-single-nvme.json");
    let r = FakeRunner::new();
    r.respond("lsblk", Output::ok(&fixture("lsblk-single-nvme.json")));
    r.respond("openssl smime", Output::ok("Verification successful\n"));
    r.respond(
        "systemd-analyze has-tpm2",
        Output::ok("yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n"),
    );
    let mut tty = FakeTty {
        answers: vec!["n".into()],
        ..Default::default()
    };
    let env = InstallEnv {
        sysfs: &tmp.path().join("sys"),
        dev: &tmp.path().join("dev"),
        proc_dir: &tmp.path().join("proc"),
        restart: Restart {
            sysrq: &tmp.path().join("sysrq"),
            sleep: &|_| {},
        },
        sleep: &|_| {},
        profile: Profile::Release,
        shim: &tmp.path().join("BOOTX64.EFI"),
        tmp: tmp.path(),
        mode: Mode::Stick,
        stick_part_file: &tmp.path().join("stick.part"),
        ventoy_part_file: Path::new(VENTOY_PART_FILE),
    };
    let e = run_install_with(&r, &mut tty, &env).unwrap_err();
    assert!(format!("{e:#}").contains("Cancelled"), "{e:#}");
    let t = failure_text(&e);
    assert!(
        t.contains("Installation cancelled") && t.contains("The disk has not been touched."),
        "{t}"
    );
    assert!(
        tty.shown.iter().any(|s| s.contains("ERASES")),
        "{:?}",
        tty.shown
    );
    let calls = r.calls();
    assert!(
        calls.iter().any(|c| c.starts_with("systemd-creds encrypt")),
        "{calls:?}"
    );
    for c in &calls {
        assert!(is_read_only(c), "{c}");
    }
}

/// Several internal disks, no TPM: refused before choosing the disk, nobody picks a disk only to be refused (no input read).
#[test]
fn tpm_checked_before_disk_picker() {
    let disks = parse_lsblk(&fixture("lsblk-two-internal-stick.json")).unwrap();
    assert!(matches!(choose_target(&disks), Target::Choose(_)));
    let (tmp, r) = no_tpm_machine_with("lsblk-two-internal-stick.json");
    let mut tty = FakeTty {
        answers: vec!["1".into(), "y".into(), String::new()],
        ..Default::default()
    };
    let env = InstallEnv {
        sysfs: &tmp.path().join("sys"),
        dev: &tmp.path().join("dev"),
        proc_dir: &tmp.path().join("proc"),
        restart: Restart {
            sysrq: &tmp.path().join("sysrq"),
            sleep: &|_| {},
        },
        sleep: &|_| {},
        profile: Profile::Release,
        shim: &tmp.path().join("BOOTX64.EFI"),
        tmp: tmp.path(),
        mode: Mode::Stick,
        stick_part_file: &tmp.path().join("stick.part"),
        ventoy_part_file: Path::new(VENTOY_PART_FILE),
    };
    let e = run_install_with(&r, &mut tty, &env).unwrap_err();
    assert!(format!("{e:#}").contains(Unusable::NoTpm.text()), "{e:#}");
    assert_eq!(
        tty.answers.len(),
        3,
        "no input may be read before a refusal: {:?}",
        tty.shown
    );
    assert!(
        !tty.shown.iter().any(|s| s.contains("Several disks")),
        "{:?}",
        tty.shown
    );
}

// ---------- Hardware checks before installing (4b Task 22): after the TPM, before choosing the disk ----------

use agent::secureboot::{pe_with_signatures, x509_signature_list, DB_VAR, SECURE_BOOT_VAR};

const MS_2011: &[u8] =
    include_bytes!("../../../image/keys/microsoft/MicCorUEFCA2011_2011-06-27.der");
const MS_2023: &[u8] = include_bytes!("../../../image/keys/microsoft/microsoft-uefi-ca-2023.der");

/// The Secure Boot variable (on) and db (the given certificates) in `<root>/sys`; `<root>/BOOTX64.EFI` is the shim to be installed.
fn hw_db(root: &Path, certs: &[&[u8]]) {
    let ev = root.join("sys/firmware/efi/efivars");
    fs::create_dir_all(&ev).unwrap();
    fs::write(root.join("sys").join(SECURE_BOOT_VAR), [6, 0, 0, 0, 1]).unwrap();
    let mut db = vec![0x27, 0, 0, 0];
    for c in certs {
        db.extend_from_slice(&x509_signature_list(&[c]));
    }
    fs::write(root.join("sys").join(DB_VAR), db).unwrap();
    fs::write(
        root.join("BOOTX64.EFI"),
        pe_with_signatures(&[&[0x30, 0x03, 1, 2, 3]]),
    )
    .unwrap();
}

/// A machine the precheck reports nothing on: db has 2011 and 2023, one AX201 from the allow list (FakeRunner's openssl and sbverify exit 0 by default: chains).
fn good_hw(root: &Path) {
    hw_db(root, &[MS_2011, MS_2023]);
    wifi(root, (0x8086, 0xa0f0));
}

fn wifi(root: &Path, id: (u16, u16)) {
    let d = root.join("sys/bus/pci/devices/0000:00:14.3");
    fs::create_dir_all(&d).unwrap();
    fs::write(d.join("class"), "0x028000\n").unwrap();
    fs::write(d.join("vendor"), format!("0x{:04x}\n", id.0)).unwrap();
    fs::write(d.join("device"), format!("0x{:04x}\n", id.1)).unwrap();
    let drv = root.join("sys/bus/pci/drivers/iwlwifi");
    fs::create_dir_all(&drv).unwrap();
    std::os::unix::fs::symlink(&drv, d.join("driver")).unwrap();
}

/// A machine with a usable TPM (the precheck inputs are set up separately).
fn tpm_ok_machine(lsblk: &str) -> (tempfile::TempDir, FakeRunner) {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("sys/class/tpm/tpm0/pcr-sha256")).unwrap();
    fs::create_dir_all(tmp.path().join("dev")).unwrap();
    fs::write(tmp.path().join("dev/tpmrm0"), "").unwrap();
    write_stick_part(tmp.path(), lsblk);
    let r = FakeRunner::new();
    r.respond("lsblk", Output::ok(&fixture(lsblk)));
    r.respond(
        "systemd-analyze has-tpm2",
        Output::ok("yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n"),
    );
    // The precheck checks the shim's chain: openssl only counts as chaining with exit 0 and "Verification successful"
    r.respond("openssl smime", Output::ok("Verification successful\n"));
    (tmp, r)
}

fn install(r: &FakeRunner, tty: &mut FakeTty, root: &Path, profile: Profile) -> anyhow::Result<()> {
    let env = InstallEnv {
        sysfs: &root.join("sys"),
        dev: &root.join("dev"),
        proc_dir: &root.join("proc"),
        restart: Restart {
            sysrq: &root.join("sysrq"),
            sleep: &|_| {},
        },
        sleep: &|_| {},
        profile,
        shim: &root.join("BOOTX64.EFI"),
        tmp: root,
        mode: Mode::Stick,
        stick_part_file: &root.join("stick.part"),
        ventoy_part_file: Path::new(VENTOY_PART_FILE),
    };
    run_install_with(r, tty, &env)
}

/// Warnings only (no Wi-Fi card): the warnings are listed, y continues; answering n cancels before choosing the disk and the confirm screen, only read-only commands ran.
#[test]
fn warnings_need_y() {
    let (tmp, r) = tpm_ok_machine("lsblk-single-nvme.json");
    hw_db(tmp.path(), &[MS_2011, MS_2023]); // no Wi-Fi card
    let mut tty = FakeTty {
        answers: vec!["n".into(), "y".into()],
        ..Default::default()
    };
    let e = install(&r, &mut tty, tmp.path(), Profile::Release).unwrap_err();
    assert!(format!("{e:#}").contains("Cancelled"), "{e:#}");
    assert_eq!(tty.answers.len(), 1, "asked only once: {:?}", tty.shown);
    let shown = tty.shown.join("\n");
    assert!(
        shown.contains("Checking hardware and Secure Boot certificates"),
        "{shown}"
    );
    assert!(shown.contains("Wi-Fi will not work"), "{shown}");
    assert!(shown.contains("type y to continue"), "{shown}");
    assert!(!shown.contains("ERASES"), "{shown}");
    let calls = r.calls();
    assert!(
        calls
            .iter()
            .any(|c| c.starts_with("openssl smime -verify ")),
        "{calls:?}"
    );
    for c in &calls {
        assert!(is_read_only(c), "{c}");
    }
    // Answer y: carries on to the confirm screen (where n cancels)
    let (tmp, r) = tpm_ok_machine("lsblk-single-nvme.json");
    hw_db(tmp.path(), &[MS_2011, MS_2023]);
    let mut tty = FakeTty {
        answers: vec!["y".into(), "n".into()],
        ..Default::default()
    };
    let e = install(&r, &mut tty, tmp.path(), Profile::Release).unwrap_err();
    assert!(format!("{e:#}").contains("Cancelled"), "{e:#}");
    assert!(
        tty.shown.iter().any(|s| s.contains("ERASES")),
        "{:?}",
        tty.shown
    );
    // lab with only 2011 in db: one more warning, db_no_2023, also continues after y
    let (tmp, r) = tpm_ok_machine("lsblk-single-nvme.json");
    hw_db(tmp.path(), &[MS_2011]);
    let mut tty = FakeTty {
        answers: vec!["n".into()],
        ..Default::default()
    };
    let e = install(&r, &mut tty, tmp.path(), Profile::Lab).unwrap_err();
    assert!(format!("{e:#}").contains("Cancelled"), "{e:#}");
    let shown = tty.shown.join("\n");
    assert!(
        shown.contains("Microsoft UEFI CA 2023") && shown.contains("ms-cert=2023k"),
        "{shown}"
    );
}

/// Release, no 2023 in db: refused before choosing the disk (with several disks) and the confirm screen, no input read, only read-only commands ran.
#[test]
fn refusal_before_disk_selection() {
    let (tmp, r) = tpm_ok_machine("lsblk-two-internal-stick.json");
    hw_db(tmp.path(), &[MS_2011]);
    wifi(tmp.path(), (0x8086, 0x51f0)); // one more warning: listed with the refusal, but no y asked
    let mut tty = FakeTty {
        answers: vec!["y".into(), "1".into(), "y".into()],
        ..Default::default()
    };
    let e = install(&r, &mut tty, tmp.path(), Profile::Release).unwrap_err();
    let msg = format!("{e:#}");
    assert!(msg.contains("Microsoft UEFI CA 2023"), "{msg}");
    assert!(msg.contains("Reset All Keys"), "{msg}");
    assert!(
        failure_text(&e).contains("Installation failed")
            && failure_text(&e).contains("The disk has not been touched."),
        "{msg}"
    );
    assert_eq!(
        tty.answers.len(),
        3,
        "no input may be read before a refusal: {:?}",
        tty.shown
    );
    assert!(
        !tty.shown
            .iter()
            .any(|s| s.contains("Several disks") || s.contains("ERASES")),
        "{:?}",
        tty.shown
    );
    for c in r.calls() {
        assert!(is_read_only(&c), "{c}");
    }
    // The precheck comes after the TPM: with an unusable TPM it is never reached (no openssl, no sbverify)
    let (tmp, r) = no_tpm_machine();
    hw_db(tmp.path(), &[MS_2011]);
    let mut tty = FakeTty::default();
    let e = install(&r, &mut tty, tmp.path(), Profile::Release).unwrap_err();
    assert!(format!("{e:#}").contains(Unusable::NoTpm.text()), "{e:#}");
    assert!(
        !r.calls()
            .iter()
            .any(|c| c.starts_with("sbverify") || c.starts_with("openssl")),
        "{:?}",
        r.calls()
    );
}

// ---- Ventoy mode ----

fn vfacts(sb: bool, enrolled: bool) -> Facts {
    Facts {
        image_version: "20261028.4".into(),
        ventoy: true,
        ..facts(sb, enrolled, false)
    }
}

#[test]
fn mok_step_matrix() {
    assert_eq!(mok_step(&vfacts(false, false)), MokStep::Import);
    assert_eq!(mok_step(&vfacts(true, false)), MokStep::EnrollFromDisk);
    assert_eq!(mok_step(&vfacts(true, true)), MokStep::None);
    assert_eq!(mok_step(&vfacts(false, true)), MokStep::None);
}

#[test]
fn stick_mode_never_gets_enroll_from_disk() {
    // Whole-stick installs keep the pre-Ventoy behaviour: SB on and not enrolled -> no MOK command.
    assert_eq!(mok_step(&facts(true, false, false)), MokStep::None);
    let l = lines(&plan(&target(), &facts(true, false, false)).unwrap());
    assert!(!l.iter().any(|x| x.contains("mokutil")), "{l:?}");
}

#[test]
fn mok_timeout_is_best_effort_and_nothing_else_is() {
    assert!(is_best_effort(&mok_timeout_cmd()));
    assert!(!is_best_effort(&mok_hash_cmd()));
    assert!(!is_best_effort(&Cmd::new("sync", &[])));
    let l = plan(&target(), &vfacts(true, false)).unwrap();
    assert_eq!(l.iter().filter(|c| is_best_effort(c)).count(), 1);
    for c in plan(&target(), &vfacts(false, false)).unwrap() {
        assert!(!is_best_effort(&c), "{}", c.line());
    }
}

#[test]
fn plan_sets_mok_timeout_only_for_enroll_from_disk() {
    let l = lines(&plan(&target(), &vfacts(true, false)).unwrap());
    assert!(l.iter().any(|x| x == "mokutil --timeout -1"), "{l:?}");
    assert!(!l.iter().any(|x| x.contains("--import")), "{l:?}");
    let sync = l.iter().position(|x| x == "sync").unwrap();
    let to = l.iter().position(|x| x == "mokutil --timeout -1").unwrap();
    assert!(to < sync);
    let l = lines(&plan(&target(), &vfacts(true, true)).unwrap());
    assert!(!l.iter().any(|x| x.contains("mokutil")), "{l:?}");
}

#[test]
fn finish_text_enroll_from_disk() {
    let t = finish_text(MokStep::EnrollFromDisk);
    assert!(t.contains("Enroll key from disk"));
    assert!(t.contains("Choose ARBELLAOS (not MOS-GOLDEN)"));
    // PVE (Task 8): the firmware still lists the golden ESP, and MokManager waits on its menu for "Reboot"
    assert!(t.contains("not MOS-GOLDEN"), "{t}");
    assert!(t.contains("\"Yes\" -> \"Reboot\""), "{t}");
    assert!(!t.contains("restarts by itself"), "{t}");
    assert!(t.contains("mok.der"));
    assert!(t.contains("blue screen"));
    assert!(!t.contains("MOK password"));
}

#[test]
fn finish_text_none_has_no_blue_screen() {
    let t = finish_text(MokStep::None);
    assert!(!t.contains("blue screen"));
    assert!(t.contains("Press Enter to restart"), "{t}");
}

/// Run `run_install_with` in Ventoy mode with this part file; the stick is looked up first, so these refusals happen
/// before any non-read-only command.
fn ventoy_run(part_file: &Path) -> (anyhow::Result<()>, FakeRunner) {
    let (tmp, r) = no_tpm_machine_with("lsblk-ventoy.json");
    let mut tty = FakeTty::default();
    let env = InstallEnv {
        sysfs: &tmp.path().join("sys"),
        dev: &tmp.path().join("dev"),
        proc_dir: &tmp.path().join("proc"),
        restart: Restart {
            sysrq: &tmp.path().join("sysrq"),
            sleep: &|_| {},
        },
        sleep: &|_| {},
        profile: Profile::Release,
        shim: &tmp.path().join("BOOTX64.EFI"),
        tmp: tmp.path(),
        mode: Mode::Ventoy {
            version: "20261028.4".into(),
        },
        stick_part_file: Path::new(STICK_PART_FILE),
        ventoy_part_file: part_file,
    };
    let res = run_install_with(&r, &mut tty, &env);
    (res, r)
}

#[test]
fn ventoy_missing_part_file_refused() {
    let d = tempfile::tempdir().unwrap();
    for content in [None, Some("  \n")] {
        let pf = d.path().join("part");
        let _ = fs::remove_file(&pf);
        if let Some(c) = content {
            fs::write(&pf, c).unwrap();
        }
        let (res, r) = ventoy_run(&pf);
        let msg = failure_text(&res.unwrap_err());
        assert!(
            msg.contains("ArbellaOS folder on the Ventoy stick not found")
                && msg.contains("The disk has not been touched."),
            "{msg}"
        );
        assert!(r.calls().iter().all(|c| !c.contains("repart")));
    }
}

#[test]
fn stick_missing_part_file_refused() {
    let tmp = tempfile::tempdir().unwrap();
    for content in [None, Some("  \n")] {
        let (_t, r) = no_tpm_machine();
        let pf = tmp.path().join("stick.part");
        let _ = fs::remove_file(&pf);
        if let Some(c) = content {
            fs::write(&pf, c).unwrap();
        }
        let mut tty = FakeTty::default();
        let env = InstallEnv {
            sysfs: &tmp.path().join("sys"),
            dev: &tmp.path().join("dev"),
            proc_dir: &tmp.path().join("proc"),
            restart: Restart {
                sysrq: &tmp.path().join("sysrq"),
                sleep: &|_| {},
            },
            sleep: &|_| {},
            profile: Profile::Release,
            shim: &tmp.path().join("BOOTX64.EFI"),
            tmp: tmp.path(),
            mode: Mode::Stick,
            stick_part_file: &pf,
            ventoy_part_file: Path::new(VENTOY_PART_FILE),
        };
        let msg = failure_text(&run_install_with(&r, &mut tty, &env).unwrap_err());
        assert!(
            msg.contains("Installer stick not found")
                && msg.contains("The disk has not been touched."),
            "{msg}"
        );
        assert!(r.calls().iter().all(|c| !c.contains("repart")));
    }
}

fn usable_tpm_machine(lsblk: &str) -> (tempfile::TempDir, FakeRunner) {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("sys/class/tpm/tpm0/pcr-sha256")).unwrap();
    fs::create_dir_all(tmp.path().join("dev")).unwrap();
    fs::write(tmp.path().join("dev/tpmrm0"), "").unwrap();
    good_hw(tmp.path());
    write_stick_part(tmp.path(), lsblk);
    let r = FakeRunner::new();
    r.respond("lsblk", Output::ok(&fixture(lsblk)));
    r.respond("openssl smime", Output::ok("Verification successful\n"));
    r.respond(
        "systemd-analyze has-tpm2",
        Output::ok("yes\n+firmware\n+driver\n+system\n+subsystem\n+libraries\n"),
    );
    (tmp, r)
}

/// The Ventoy stick looks internal to lsblk (rm=0, no tran, 64 GiB) and carries no marker of its own: the partition the
/// initrd attached marks it, so it is never a target.
#[test]
fn ventoy_disk_is_never_a_target() {
    let (tmp, r) = usable_tpm_machine("lsblk-ventoy.json");
    let pf = tmp.path().join("part");
    fs::write(&pf, "/dev/sdb1\n").unwrap();
    let mut tty = FakeTty {
        answers: vec!["n".into()],
        ..Default::default()
    };
    let env = InstallEnv {
        sysfs: &tmp.path().join("sys"),
        dev: &tmp.path().join("dev"),
        proc_dir: &tmp.path().join("proc"),
        restart: Restart {
            sysrq: &tmp.path().join("sysrq"),
            sleep: &|_| {},
        },
        sleep: &|_| {},
        profile: Profile::Release,
        shim: &tmp.path().join("BOOTX64.EFI"),
        tmp: tmp.path(),
        mode: Mode::Ventoy {
            version: "20261028.4".into(),
        },
        stick_part_file: Path::new(STICK_PART_FILE),
        ventoy_part_file: &pf,
    };
    let e = format!("{:#}", run_install_with(&r, &mut tty, &env).unwrap_err());
    assert!(e.contains("Cancelled"), "{e}");
    let confirm = tty
        .shown
        .iter()
        .find(|s| s.contains("ERASES"))
        .expect("confirm screen");
    assert!(
        confirm.contains("/dev/nvme0n1") && !confirm.contains("/dev/sdb"),
        "{confirm}"
    );
    // No disk picker was shown: the Ventoy disk was not a second choice.
    assert!(
        !tty.shown.iter().any(|s| s.contains("Several disks")),
        "{:?}",
        tty.shown
    );
    assert!(r.calls().iter().all(|c| is_read_only(c)));
}

#[test]
fn ventoy_part_not_in_lsblk_refused() {
    let d = tempfile::tempdir().unwrap();
    let pf = d.path().join("part");
    fs::write(&pf, "/dev/sdz9\n").unwrap();
    let (res, r) = ventoy_run(&pf);
    let msg = failure_text(&res.unwrap_err());
    assert!(
        msg.contains("The installer stick is not in the disk list")
            && msg.contains("The disk has not been touched."),
        "{msg}"
    );
    assert!(r.calls().iter().all(|c| !c.contains("repart")));
}

// ---------- Failure screen, restart order, releasing the old partition table, disk report ----------

use installer::{
    disk_report, fail_and_restart, release_cmd, run_plan, settle_cmd, DiskWritten, RELEASE_TRIES,
    RESTART_PROMPT,
};

fn has_cjk(s: &str) -> bool {
    s.chars().any(|c| {
        ('\u{4e00}'..='\u{9fff}').contains(&c)
            || ('\u{3000}'..='\u{303f}').contains(&c)
            || ('\u{ff00}'..='\u{ffef}').contains(&c)
    })
}

#[test]
fn failure_text_says_whether_the_disk_was_touched() {
    let e = anyhow::anyhow!("No suitable internal disk (>= 48 GiB, not USB)");
    let t = failure_text(&e);
    assert!(t.contains("Installation failed"), "{t}");
    assert!(t.contains("Reason: No suitable internal disk"), "{t}");
    assert!(t.contains("The disk has not been touched."), "{t}");
    assert!(!has_cjk(&t), "{t}");

    // Failed while releasing / partitioning / copying: erased, not installed
    let e: anyhow::Error = DiskWritten {
        disk: "/dev/nvme0n1".into(),
        copied: false,
        error: anyhow::anyhow!("systemd-repart exited with 1: Failed to reread partition table"),
    }
    .into();
    let t = failure_text(&e);
    assert!(t.contains("Reason: systemd-repart exited with 1"), "{t}");
    assert!(!t.contains("has not been touched"), "{t}");
    assert!(
        t.contains("The disk /dev/nvme0n1 was erased and Arbella OS is not installed on it.")
            && t.contains("Run the installer again."),
        "{t}"
    );
    // A context on top of DiskWritten still counts as written
    let e = e.context("installing");
    assert!(!failure_text(&e).contains("has not been touched"));

    // Failed after the copy (boot entry, sync): copied, setup unfinished
    let e: anyhow::Error = DiskWritten {
        disk: "/dev/nvme0n1".into(),
        copied: true,
        error: anyhow::anyhow!("efibootmgr exited with 5"),
    }
    .into();
    let t = failure_text(&e);
    assert!(
        t.contains("Arbella OS was copied to /dev/nvme0n1, but the setup did not finish.")
            && t.contains("Run the installer again to be safe."),
        "{t}"
    );
    assert!(!t.contains("was erased") && !has_cjk(&t), "{t}");
}

/// A Restart that writes the sysrq letters to a temporary file and never sleeps.
fn test_restart(d: &tempfile::TempDir) -> (std::path::PathBuf, Restart<'static>) {
    let p = d.path().join("sysrq");
    let leaked: &'static Path = Box::leak(p.clone().into_boxed_path());
    (
        p,
        Restart {
            sysrq: leaked,
            sleep: &|_| {},
        },
    )
}

#[test]
fn fail_and_restart_reboots_only_after_enter() {
    let d = tempfile::tempdir().unwrap();
    let (sysrq, restart) = test_restart(&d);
    let r = FakeRunner::new();
    let mut tty = FakeTty {
        answers: vec!["".into()],
        ..Default::default()
    };
    fail_and_restart(&r, &mut tty, &anyhow::anyhow!("x"), restart);
    assert_eq!(tty.shown.last().map(String::as_str), Some(RESTART_PROMPT));
    assert_eq!(r.calls(), vec!["systemctl reboot"]);
    assert!(!sysrq.exists(), "systemctl worked: sysrq untouched");
    // Input closed: the screen stays, no reboot, no shell
    let r = FakeRunner::new();
    let mut tty = FakeTty::default();
    fail_and_restart(&r, &mut tty, &anyhow::anyhow!("x"), restart);
    assert!(r.calls().is_empty(), "{:?}", r.calls());
    // Never ask to remove the stick before restarting: /usr lives on it
    assert!(!RESTART_PROMPT.to_lowercase().contains("remove"));
}

/// An Enter pressed during the long copy sits in the line buffer: it must not answer the failure prompt unread.
#[test]
fn typed_ahead_enter_does_not_answer_the_restart_prompt() {
    let d = tempfile::tempdir().unwrap();
    let (_, restart) = test_restart(&d);
    let r = FakeRunner::new();
    let mut tty = FakeTty {
        typed_ahead: vec!["".into()],
        ..Default::default()
    };
    fail_and_restart(&r, &mut tty, &anyhow::anyhow!("x"), restart);
    assert_eq!(tty.flushes, 1);
    assert!(
        r.calls().is_empty(),
        "the queued Enter was dropped, nobody answered: {:?}",
        r.calls()
    );
}

/// `systemctl reboot` fails (the stick with /usr was pulled: "Input/output error"): sysrq s, u, b through /proc.
#[test]
fn reboot_falls_back_to_sysrq() {
    let d = tempfile::tempdir().unwrap();
    let sysrq = d.path().join("sysrq");
    // Each write replaces the file: the sleep between letters records the one just written
    let seen = std::cell::RefCell::new(Vec::new());
    let record =
        |_: std::time::Duration| seen.borrow_mut().push(fs::read_to_string(&sysrq).unwrap());
    let restart = Restart {
        sysrq: &sysrq,
        sleep: &record,
    };
    let r = FakeRunner::new();
    r.respond("systemctl reboot", Output::fail(1, "Input/output error"));
    let mut tty = FakeTty {
        answers: vec!["".into()],
        ..Default::default()
    };
    fail_and_restart(&r, &mut tty, &anyhow::anyhow!("x"), restart);
    // sync, remount read-only (a second apart), then reboot
    assert_eq!(*seen.borrow(), vec!["s", "u"]);
    assert_eq!(fs::read_to_string(&sysrq).unwrap(), "b");
    let shown = tty.shown.join("\n");
    assert!(shown.contains("restarting through the kernel"), "{shown}");
    assert!(!shown.contains("hold the power button"), "{shown}");
    // No /proc either: says to hold the power button
    let r = FakeRunner::new();
    r.respond("systemctl reboot", Output::fail(1, "Input/output error"));
    let mut tty = FakeTty {
        answers: vec!["".into()],
        ..Default::default()
    };
    let gone = Restart {
        sysrq: Path::new("/nonexistent-os-test/sysrq-trigger"),
        sleep: &|_| {},
    };
    fail_and_restart(&r, &mut tty, &anyhow::anyhow!("x"), gone);
    assert!(
        tty.shown.last().unwrap().contains("hold the power button"),
        "{:?}",
        tty.shown
    );
}

#[test]
fn panic_screen_is_english_and_honest_about_the_disk() {
    let t = installer::panic_text("index out of bounds");
    assert!(t.contains("internal error: index out of bounds"), "{t}");
    assert!(t.contains("Run the installer again"), "{t}");
    assert!(!t.contains("has not been touched") && !has_cjk(&t), "{t}");
}

#[test]
fn finish_text_restarts_before_the_stick_comes_out() {
    for step in [MokStep::None, MokStep::Import, MokStep::EnrollFromDisk] {
        let t = finish_text(step);
        assert!(!has_cjk(&t), "{t}");
        let lower = t.to_lowercase();
        assert!(!lower.contains("remove the usb stick, then"), "{t}");
        let enter = lower.find("press enter to restart").expect(&t);
        let remove = lower.find("remove the usb stick").expect(&t);
        assert!(enter < remove, "{t}");
        assert!(
            t.contains("If the Ventoy menu or the installer appears again"),
            "{t}"
        );
    }
    assert!(finish_text(MokStep::EnrollFromDisk)
        .contains("1. Press Enter to restart, then remove the USB stick"));
}

/// A fake sysfs/proc: nvme0n1 with partitions p1..p3; p3 is held by dm-0 (/dev/mapper/old-root), p1 is mounted, p2 is swap.
fn busy_machine() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    let b = d.path().join("sys/class/block");
    for p in ["nvme0n1p1", "nvme0n1p2", "nvme0n1p3"] {
        fs::create_dir_all(b.join("nvme0n1").join(p).join("holders")).unwrap();
        fs::write(b.join("nvme0n1").join(p).join("partition"), "1\n").unwrap();
        // /sys/class/block/<part> exists too (a symlink in a real sysfs)
        fs::create_dir_all(b.join(p).join("holders")).unwrap();
    }
    fs::create_dir_all(b.join("nvme0n1/holders")).unwrap();
    fs::create_dir_all(b.join("nvme0n1p3/holders/dm-0")).unwrap();
    fs::create_dir_all(b.join("dm-0/dm")).unwrap();
    fs::write(b.join("dm-0/dm/name"), "old-root\n").unwrap();
    fs::create_dir_all(d.path().join("proc")).unwrap();
    fs::write(
        d.path().join("proc/mounts"),
        "/dev/sda1 /run/os-usb-esp vfat ro 0 0\n/dev/nvme0n1p1 /mnt/probe ext4 ro 0 0\n/dev/mapper/old-root /mnt/x ext4 ro 0 0\n",
    )
    .unwrap();
    fs::write(
        d.path().join("proc/swaps"),
        "Filename Type Size Used Priority\n/dev/nvme0n1p2 partition 8388604 0 -2\n",
    )
    .unwrap();
    d
}

/// Nothing holds the disk: one partition, unused.
fn idle_machine() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir_all(d.path().join("sys/class/block/nvme0n1/nvme0n1p1")).unwrap();
    fs::write(
        d.path().join("sys/class/block/nvme0n1/nvme0n1p1/partition"),
        "1",
    )
    .unwrap();
    fs::create_dir_all(d.path().join("proc")).unwrap();
    fs::write(
        d.path().join("proc/mounts"),
        "/dev/sda1 /run/x vfat ro 0 0\n",
    )
    .unwrap();
    fs::write(
        d.path().join("proc/swaps"),
        "Filename Type Size Used Priority\n",
    )
    .unwrap();
    d
}

#[test]
fn disk_report_lists_holders_mounts_and_swaps() {
    let d = busy_machine();
    let r = FakeRunner::new();
    r.respond("lsblk -o", Output::ok("NAME SIZE\nnvme0n1 512G\n"));
    r.respond("dmsetup ls", Output::ok("old-root\t(252:0)\n"));
    let sys = d.path().join("sys");
    let proc_dir = d.path().join("proc");
    let short = disk_report(&r, &sys, &proc_dir, "/dev/nvme0n1", false).join("\n");
    assert!(
        r.calls().is_empty(),
        "the short report runs nothing: {:?}",
        r.calls()
    );
    assert!(
        short.contains("partitions nvme0n1p1, nvme0n1p2, nvme0n1p3"),
        "{short}"
    );
    assert!(
        short.contains("nvme0n1p3 -> dm-0 (/dev/mapper/old-root)"),
        "{short}"
    );
    assert!(short.contains("/dev/nvme0n1p1 /mnt/probe"), "{short}");
    assert!(short.contains("/dev/mapper/old-root /mnt/x"), "{short}");
    assert!(short.contains("/dev/nvme0n1p2 partition"), "{short}");
    assert!(
        !short.contains("/dev/sda1"),
        "only the target disk: {short}"
    );
    let full = disk_report(&r, &sys, &proc_dir, "/dev/nvme0n1", true).join("\n");
    assert!(full.contains("nvme0n1 512G"), "{full}");
    assert!(full.contains("old-root\t(252:0)"), "{full}");
    assert_eq!(
        r.calls(),
        vec![
            "lsblk -o NAME,SIZE,FSTYPE,PARTLABEL,MOUNTPOINTS /dev/nvme0n1",
            "dmsetup ls"
        ]
    );
    // No dmsetup, unreadable /proc: said on the screen, never an error
    let r = FakeRunner::new();
    r.respond("dmsetup", Output::fail(127, "not found"));
    let full = disk_report(&r, &sys, &d.path().join("nope"), "/dev/nvme0n1", true).join("\n");
    assert!(full.contains("dmsetup ls: not available"), "{full}");
    assert!(full.contains("mounted: cannot read"), "{full}");
}

fn cmds_for(t: &Disk) -> Vec<Cmd> {
    plan(t, &facts(true, false, false)).unwrap()
}

/// The target as found on the ChromeOS Flex laptop: 12 old partitions.
fn old_layout() -> Disk {
    let mut t = target();
    t.parts = (1..=12).map(|n| format!("/dev/nvme0n1p{n}")).collect();
    t
}

#[test]
fn run_plan_releases_the_old_table_before_repart() {
    let d = idle_machine();
    let t = old_layout();
    let r = FakeRunner::new();
    let mut tty = FakeTty::default();
    run_plan(
        &r,
        &mut tty,
        cmds_for(&t),
        &t,
        &d.path().join("sys"),
        &d.path().join("proc"),
        &|_| {},
    )
    .unwrap();
    let calls = r.calls();
    let release = release_cmd("/dev/nvme0n1", &t.parts).line();
    let i = calls
        .iter()
        .position(|c| *c == release)
        .expect("release ran");
    let repart = calls
        .iter()
        .position(|c| c.starts_with("systemd-repart"))
        .unwrap();
    assert!(i < repart, "{calls:?}");
    let settle = settle_cmd().line();
    assert_eq!(settle, "udevadm settle --timeout=30");
    assert_eq!(calls[i - 1], settle, "{calls:?}");
    assert_eq!(calls[i + 1], settle, "{calls:?}");
    // A bounded lock; partitions already gone from /dev are skipped, not an error
    assert!(release.contains("--timeout=30"), "{release}");
    assert!(release.contains("[ -b \"$p\" ] || continue"), "{release}");
    // The lock covers wiping every old partition, the disk, and the re-read
    assert!(
        release.starts_with("udevadm lock --device=/dev/nvme0n1 "),
        "{release}"
    );
    assert!(release.contains("wipefs --all --force") && release.contains("blockdev --rereadpt"));
    let tail: Vec<String> = std::iter::once("/dev/nvme0n1".to_string())
        .chain(t.parts.iter().cloned())
        .collect();
    assert!(release.ends_with(&tail.join(" ")), "{release}");
    // Nothing touches the disk before the release
    assert!(calls[..i].iter().all(|c| *c == settle), "{calls:?}");
    let shown = tty.shown.join("\n");
    assert!(
        shown.contains("Disk /dev/nvme0n1: partitions nvme0n1p1; holders none"),
        "{shown}"
    );
    assert!(!has_cjk(&shown), "{shown}");
}

#[test]
fn run_plan_retries_the_release() {
    let d = idle_machine();
    let t = old_layout();
    let r = FakeRunner::new();
    r.respond(
        "udevadm lock",
        Output::fail(1, "BLKRRPART: Device or resource busy"),
    );
    r.respond(
        "udevadm lock",
        Output::fail(1, "BLKRRPART: Device or resource busy"),
    );
    let mut tty = FakeTty::default();
    let slept = std::cell::Cell::new(0);
    run_plan(
        &r,
        &mut tty,
        cmds_for(&t),
        &t,
        &d.path().join("sys"),
        &d.path().join("proc"),
        &|_| slept.set(slept.get() + 1),
    )
    .unwrap();
    let calls = r.calls();
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.starts_with("udevadm lock"))
            .count(),
        3
    );
    assert_eq!(slept.get(), 2);
    assert!(calls.iter().any(|c| c.starts_with("systemd-repart")));
}

#[test]
fn run_plan_names_the_busy_partition_when_the_release_fails() {
    let d = busy_machine();
    let mut t = target();
    t.parts = vec![
        "/dev/nvme0n1p1".into(),
        "/dev/nvme0n1p2".into(),
        "/dev/nvme0n1p3".into(),
    ];
    let r = FakeRunner::new();
    for _ in 0..RELEASE_TRIES {
        r.respond(
            "udevadm lock",
            Output::fail(1, "BLKRRPART: Device or resource busy"),
        );
    }
    let mut tty = FakeTty::default();
    let e = run_plan(
        &r,
        &mut tty,
        cmds_for(&t),
        &t,
        &d.path().join("sys"),
        &d.path().join("proc"),
        &|_| {},
    )
    .unwrap_err();
    let calls = r.calls();
    assert!(
        !calls.iter().any(|c| c.starts_with("systemd-repart")),
        "{calls:?}"
    );
    assert_eq!(
        calls
            .iter()
            .filter(|c| c.starts_with("udevadm lock"))
            .count(),
        RELEASE_TRIES as usize
    );
    assert!(e.downcast_ref::<DiskWritten>().is_some(), "{e:#}");
    let msg = format!("{e:#}");
    assert!(msg.contains("could not be released"), "{msg}");
    assert!(
        msg.contains("/dev/nvme0n1p1")
            && msg.contains("/dev/nvme0n1p2")
            && msg.contains("/dev/nvme0n1p3"),
        "{msg}"
    );
    let shown = tty.shown.join("\n");
    assert!(shown.contains("What holds the disk"), "{shown}");
    assert!(calls.iter().any(|c| c == "dmsetup ls"), "{calls:?}");
    assert!(!has_cjk(&shown) && !has_cjk(&msg));
}

#[test]
fn run_plan_reports_and_marks_written_when_repart_fails() {
    let d = idle_machine();
    let t = old_layout();
    let r = FakeRunner::new();
    r.respond(
        "systemd-repart",
        Output::fail(
            1,
            "Failed to reread partition table: Device or resource busy",
        ),
    );
    let mut tty = FakeTty::default();
    let e = run_plan(
        &r,
        &mut tty,
        cmds_for(&t),
        &t,
        &d.path().join("sys"),
        &d.path().join("proc"),
        &|_| {},
    )
    .unwrap_err();
    assert!(e.downcast_ref::<DiskWritten>().is_some(), "{e:#}");
    assert!(failure_text(&e).contains("was erased and Arbella OS is not installed"));
    let calls = r.calls();
    let repart = calls
        .iter()
        .position(|c| c.starts_with("systemd-repart"))
        .unwrap();
    assert_eq!(
        calls[repart + 1],
        "lsblk -o NAME,SIZE,FSTYPE,PARTLABEL,MOUNTPOINTS /dev/nvme0n1"
    );
    assert_eq!(calls[repart + 2], "dmsetup ls");
    assert_eq!(
        calls.len(),
        repart + 3,
        "nothing runs after the failure: {calls:?}"
    );
    assert!(tty
        .shown
        .iter()
        .any(|s| s.contains("systemd-repart failed")));
}

/// The copy went through, the boot entry failed: the screen says Arbella OS was copied, not that the disk was erased.
#[test]
fn run_plan_failure_after_the_copy_says_copied() {
    let d = idle_machine();
    let t = old_layout();
    let r = FakeRunner::new();
    r.respond(
        "efibootmgr",
        Output::fail(5, "Could not prepare Boot variable"),
    );
    let mut tty = FakeTty::default();
    let e = run_plan(
        &r,
        &mut tty,
        cmds_for(&t),
        &t,
        &d.path().join("sys"),
        &d.path().join("proc"),
        &|_| {},
    )
    .unwrap_err();
    let w = e.downcast_ref::<DiskWritten>().expect("written");
    assert!(w.copied, "{e:#}");
    let text = failure_text(&e);
    assert!(
        text.contains("Arbella OS was copied to /dev/nvme0n1"),
        "{text}"
    );
    assert!(!text.contains("was erased"), "{text}");
}

/// A key held at power-on: the characters typed ahead must not answer the warnings prompt (or any later one).
#[test]
fn held_keys_do_not_answer_the_prompts() {
    let (tmp, r) = tpm_ok_machine("lsblk-single-nvme.json");
    hw_db(tmp.path(), &[MS_2011, MS_2023]); // no Wi-Fi card: the warnings prompt comes first
    let mut tty = FakeTty {
        typed_ahead: vec!["dddddddd".into()],
        answers: vec!["y".into(), "n".into()],
        ..Default::default()
    };
    let e = install(&r, &mut tty, tmp.path(), Profile::Release).unwrap_err();
    assert!(format!("{e:#}").contains("Cancelled"), "{e:#}");
    let shown = tty.shown.join("\n");
    assert!(
        shown.contains("ERASES"),
        "the keys typed ahead answered the warnings prompt: {shown}"
    );
    assert!(tty.answers.is_empty(), "{:?}", tty.answers);
}
