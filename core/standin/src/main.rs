//! `standin`: the stand-in platform for protocol v2 (lab and tests; never shipped).

use std::path::PathBuf;

use clap::Parser;
use standin::{platform_signer, Config};

#[derive(Parser)]
#[command(about = "Stand-in platform for the device protocol v2 (test and lab use only)")]
struct Args {
    /// Address to listen on.
    #[arg(long, default_value = "127.0.0.1:8080")]
    listen: String,
    /// Bearer token of the /standin/ administration API.
    #[arg(long)]
    admin_token: String,
    /// Keep the state in this JSON file between runs (read at start, written after every change).
    #[arg(long, value_name = "FILE")]
    state: Option<PathBuf>,
    /// Seed of the platform's settings key, 64 hex characters. The default is the test-only key
    /// of bundle::vectors::v2_platform_signer(1): never use it for a real school.
    #[arg(long, value_name = "HEX")]
    platform_seed_hex: Option<String>,
    /// Refuse escrow requests that name another recipient than this one (the descriptor's).
    #[arg(long, value_name = "AGE1")]
    escrow_recipient: Option<String>,
}

fn parse_seed(hex: &str) -> Result<[u8; 32], String> {
    if hex.len() != 64 || !hex.is_ascii() {
        return Err("--platform-seed-hex must be 64 hex characters".into());
    }
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)
            .map_err(|_| "--platform-seed-hex must be 64 hex characters".to_string())?;
    }
    Ok(seed)
}

#[tokio::main]
async fn main() -> Result<(), String> {
    let a = Args::parse();
    let seed = match &a.platform_seed_hex {
        Some(h) => parse_seed(h)?,
        None => [1; 32],
    };
    let listener = tokio::net::TcpListener::bind(&a.listen)
        .await
        .map_err(|e| format!("listen {}: {e}", a.listen))?;
    let signer = platform_signer(&seed);
    let key = signer.trust_key();
    println!(
        "standin listening on http://{}",
        listener.local_addr().map_err(|e| e.to_string())?
    );
    println!("settings key {} id {}", key.public_key, key.id);
    standin::serve(
        listener,
        Config {
            platform_seed: seed,
            admin_token: a.admin_token,
            state_file: a.state,
            escrow_recipient: a.escrow_recipient,
        },
    )
    .await
    .map_err(|e| e.to_string())
}
