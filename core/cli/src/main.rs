//! `arbella-os`: the Arbella OS admin command line. It only checks settings; they are edited
//! and published on the platform.
#![forbid(unsafe_code)]

mod check;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

const EXIT_CODES: &str = "Exit codes: 0 the settings are valid; 1 the settings have problems (printed one per line on stderr) or cannot be read; 2 the command line is wrong.";

#[derive(Parser)]
#[command(
    name = "arbella-os",
    version = bundle::source::version(env!("CARGO_PKG_VERSION")),
    about = "Arbella OS admin command line: check a settings package before it is published on the platform.",
    after_help = EXIT_CODES
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check settings against the settings format. PATH is a directory holding `manifest.toml`
    /// and optionally `files/` and `scripts/`, or a single settings file (no files). The
    /// header the platform writes at publish (format, version, issued_at, [school] id) may be
    /// left out.
    Check {
        /// The package directory or the settings file
        path: PathBuf,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Check { path } => match check::check(&path) {
            Ok(()) => {
                println!("OK: settings are valid");
                ExitCode::SUCCESS
            }
            Err(problems) => {
                for p in problems {
                    eprintln!("{p}");
                }
                ExitCode::from(1)
            }
        },
    }
}
