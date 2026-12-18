//! The protocol v2 vector files, loaded by their protocol names. The platform copies
//! `testdata/{digest,protocol-v2,escrow-v2}-vectors.json` byte for byte into its tests. The checks live in
//! `bundle::vectors`.

use bundle::vectors;

fn testdata(name: &str) -> String {
    let path = format!("{}/testdata/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("reading {path}: {e}"))
}

#[test]
fn digest_vectors_match() {
    assert!(vectors::check_digest_vectors(&testdata("digest-vectors.json")) >= 5);
}

/// `testdata/protocol-v2-vectors.json` (protocol v2 §8) equals what `vectors::protocol_v2_vectors`
/// computes, and every package opens and every refusal gives its code. `ARBELLA_OS_REGEN_VECTORS=1`
/// rewrites it.
#[test]
fn protocol_v2_vectors_are_current() {
    let path = format!(
        "{}/testdata/protocol-v2-vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    if vectors::regen() {
        std::fs::write(&path, vectors::file_text(&vectors::protocol_v2_vectors())).unwrap();
        return;
    }
    vectors::check_protocol_v2_vectors(&std::fs::read_to_string(&path).unwrap_or_default());
}

/// `testdata/escrow-v2-vectors.json` holds a random ciphertext the platform pins: only
/// `ARBELLA_OS_REGEN_ESCROW=1` writes a fresh one.
#[test]
fn escrow_v2_vectors_decrypt() {
    let path = format!(
        "{}/testdata/escrow-v2-vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    if vectors::regen_escrow() {
        std::fs::write(
            &path,
            vectors::file_text(&vectors::fresh_escrow_v2_vector()),
        )
        .unwrap();
        return;
    }
    // The age identity is random, so a missing file is created from a fresh vector, printed as
    // numbered `ESCV2|` lines for a runner that cannot write back.
    if !std::path::Path::new(&path).exists() {
        let text = vectors::file_text(&vectors::fresh_escrow_v2_vector());
        for (n, line) in text.lines().enumerate() {
            println!("ESCV2|{:04}|{line}", n + 1);
        }
        panic!("testdata/escrow-v2-vectors.json is missing (see ESCV2 lines)");
    }
    assert_eq!(
        vectors::check_escrow_v2_vectors(&testdata("escrow-v2-vectors.json")),
        1
    );
}

/// Every settings text in `testdata/protocol-v2-vectors.json` passes the one checker (protocol v2 §1.4): the platform
/// copies these packages into its tests, so a text the checker refuses would teach it settings no computer accepts.
#[test]
fn protocol_v2_vector_settings_pass_the_checker() {
    let v: serde_json::Value = serde_json::from_str(&testdata("protocol-v2-vectors.json")).unwrap();
    let packages = v["packages"].as_array().unwrap();
    assert!(!packages.is_empty());
    for p in packages {
        let names: std::collections::BTreeSet<String> = p["files"]
            .as_object()
            .map(|f| f.keys().cloned().collect())
            .unwrap_or_default();
        let text = p["manifest_text"].as_str().unwrap();
        if let Err(e) = bundle::settings::parse(text, &names) {
            panic!("{}: {e}", p["name"]);
        }
    }
}
