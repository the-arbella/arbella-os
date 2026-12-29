//! Space on the root partition that only root can use.
//!
//! `/etc`, `/var` and `/home` share one ext4 file system, so one person's files can fill it. With nothing free, no
//! session can be opened or closed: the settings of the next person cannot be switched in. ext4 keeps its reserved
//! blocks for root: people run out of space first, and the agent, PAM and the login services go on writing.
//!
//! [`ensure`] runs at every start, before the login screen (`agent apply-local`), on every computer, with or without a
//! school. It writes only when the file system has another value, so an installed computer gets the reserve at the first
//! start after its update. Measured 2026-12-29 (kernel 7.0, e2fsprogs 1.47.2): `tune2fs -r` takes effect at once on the
//! mounted root. A clean restart keeps the value, and a power cut after that too. A power cut in the same run that set it
//! loses it, even minutes and a `sync` later; the next start sets it again.
//!
//! The agent's own downloads (Chrome, .deb apps, the files the settings list by `url`) keep to the space people have
//! ([`crate::deb_apps::build::statvfs_free`]), and so does the journal. Flatpak does not: it counts the reserve as free
//! and stops at 500 MB (its `min-free-space-size`), so about half of the reserve is left after it.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

use std::path::Path;

use anyhow::{ensure, Context, Result};

use crate::runner::{run_ok, Cmd, Runner};

/// What the system keeps for itself: about 5% of the data partition of the smallest supported disk (48 GiB, of which the
/// system partitions take 27).
pub const RESERVE_BYTES: u64 = 1 << 30;

/// `f_type` of ext2, ext3 and ext4.
const EXT_MAGIC: u64 = 0xEF53;

/// Gives the file system of `root` its reserve. `true`: it was set now. Another kind of file system is left alone.
pub fn ensure(root: &Path, runner: &dyn Runner) -> Result<bool> {
    let fs = rustix::fs::statfs(root)
        .map_err(std::io::Error::from)
        .with_context(|| format!("statfs {}", root.display()))?;
    if fs.f_type as u64 != EXT_MAGIC {
        return Ok(false);
    }
    let dev = rustix::fs::stat(root)
        .map_err(std::io::Error::from)
        .with_context(|| format!("stat {}", root.display()))?
        .st_dev;
    // By number: the name the root was mounted by (/dev/mapper/root) belongs to the initrd and is gone after it
    ensure_on(&device_of(dev), runner)
}

fn device_of(dev: rustix::fs::Dev) -> String {
    format!(
        "/dev/block/{}:{}",
        rustix::fs::major(dev),
        rustix::fs::minor(dev)
    )
}

fn ensure_on(device: &str, runner: &dyn Runner) -> Result<bool> {
    let listing = run_ok(runner, Cmd::new("tune2fs", &["-l", device]))?;
    let field = |name: &str| {
        listing
            .lines()
            .find_map(|l| {
                l.strip_prefix(name)?
                    .strip_prefix(':')?
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .with_context(|| format!("tune2fs shows no {name:?}"))
    };
    let block_size = field("Block size")?;
    ensure!(block_size > 0, "tune2fs shows a block size of 0");
    let want = RESERVE_BYTES / block_size;
    if field("Reserved block count")? == want {
        return Ok(false);
    }
    run_ok(
        runner,
        Cmd::new("tune2fs", &["-r", &want.to_string(), device]),
    )?;
    Ok(true)
}

#[cfg(test)]
mod tests;
