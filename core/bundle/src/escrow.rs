//! Sealing a LUKS recovery key for escrow (design
//! `docs/specs/2026-12-18-settings-and-binding-design.md` §6.4): the computer encrypts its
//! recovery key with age to the platform's escrow recipient ([`seal`]) and sends the
//! ASCII-armored ciphertext (at most [`SEALED_MAX`] bytes) with the recipient's fingerprint
//! ([`recipients_fp`]). The request body is [`crate::wire::EscrowRequest`].

use std::io::Write as _;

use base64::Engine as _;
use sha2::{Digest, Sha256};

use crate::BundleError;

/// The systemd recovery key alphabet (modhex).
const MODHEX: &[u8] = b"cbdefghijklnrtuv";
/// The largest sealed recovery key accepted (bytes of ASCII armor). Sealed to the most
/// recipients a manifest may list it stays well under this.
pub const SEALED_MAX: usize = 2 * 1024;
/// The first line of age's ASCII armor.
pub const AGE_ARMOR_BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
/// The last line of age's ASCII armor.
pub const AGE_ARMOR_END: &str = "-----END AGE ENCRYPTED FILE-----";
/// Domain prefix of [`recipients_fp`].
const RECIPIENTS_FP_PREFIX: &[u8] = b"mastersos-escrow-recipients-v1\n";

/// 8 组、每组 8 个 modhex 字符、`-` 连接。
pub fn is_recovery_key(s: &str) -> bool {
    s.len() == 8 * 8 + 7
        && s.split('-').count() == 8
        && s.split('-')
            .all(|g| g.len() == 8 && g.bytes().all(|b| MODHEX.contains(&b)))
}

/// 小写、带横线的 8-4-4-4-12 UUID。
pub fn is_luks_uuid(s: &str) -> bool {
    let groups: Vec<&str> = s.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// The fingerprint of a set of escrow recipients: sha256 over
/// `"mastersos-escrow-recipients-v1\n"` and the recipients sorted and deduplicated, one per line,
/// as 64 lowercase hex digits. The order the manifest lists them in does not matter.
pub fn recipients_fp(recipients: &[String]) -> String {
    let set: std::collections::BTreeSet<&str> = recipients.iter().map(String::as_str).collect();
    let mut h = Sha256::new();
    h.update(RECIPIENTS_FP_PREFIX);
    for (i, r) in set.iter().enumerate() {
        if i > 0 {
            h.update(b"\n");
        }
        h.update(r.as_bytes());
    }
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Whether `s` looks like a [`recipients_fp`]: 64 lowercase hex digits.
pub fn is_recipients_fp(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Encrypt `recovery_key` with age to every one of `recipients` (age X25519, `age1…`, as
/// [`checks::escrow_recipients`](crate::checks::escrow_recipients) requires them, at least one)
/// and return the ASCII armor. Errors never carry the key.
pub fn seal(recovery_key: &str, recipients: &[String]) -> Result<String, BundleError> {
    if recipients.is_empty() {
        return bad("no escrow recipients to seal to");
    }
    crate::checks::escrow_recipients(recipients).map_err(BundleError::Invalid)?;
    let parsed: Vec<age::x25519::Recipient> = recipients
        .iter()
        .map(|r| {
            r.parse()
                .map_err(|_| BundleError::Invalid("bad escrow recipient".into()))
        })
        .collect::<Result<_, _>>()?;
    let encryptor =
        age::Encryptor::with_recipients(parsed.iter().map(|r| r as &dyn age::Recipient))
            .map_err(|_| BundleError::Invalid("cannot seal to these recipients".into()))?;
    let io = |_| BundleError::Io("sealing the recovery key failed".into());
    let mut out = Vec::with_capacity(SEALED_MAX);
    let armor = age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
        .map_err(io)?;
    let mut w = encryptor.wrap_output(armor).map_err(io)?;
    w.write_all(recovery_key.as_bytes()).map_err(io)?;
    w.finish().map_err(io)?.finish().map_err(io)?;
    let text =
        String::from_utf8(out).map_err(|_| BundleError::Io("age armor is not text".into()))?;
    if text.len() > SEALED_MAX {
        return bad("the sealed recovery key is larger than 2 KiB");
    }
    Ok(text)
}

/// Whether `s` is an age file in ASCII armor of at most [`SEALED_MAX`] bytes whose header
/// parses and names recipients (not a passphrase). It is not decrypted: the server cannot.
pub fn is_sealed(s: &str) -> bool {
    if s.len() > SEALED_MAX
        || !s.starts_with(AGE_ARMOR_BEGIN)
        || !s.trim_end().ends_with(AGE_ARMOR_END)
        || !s
            .bytes()
            .all(|b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r'))
    {
        return false;
    }
    age::Decryptor::new(age::armor::ArmoredReader::new(s.as_bytes())).is_ok_and(|d| !d.is_scrypt())
}

/// How many X25519 recipient stanzas the header of an armored age file has. `None` when it is not
/// an armored age file, or a stanza has another type; grease stanzas (`<random>-grease`, which age
/// writes to keep parsers honest) are skipped. The stanzas do not name their recipients, so this
/// can only tell how many recipients a file was sealed to, not which.
pub fn x25519_stanza_count(armor: &str) -> Option<usize> {
    let body: String = armor
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body)
        .ok()?;
    let end = bytes.windows(4).position(|w| w == b"\n---")?;
    let header = std::str::from_utf8(&bytes[..end]).ok()?;
    let mut lines = header.split('\n');
    if lines.next()? != "age-encryption.org/v1" {
        return None;
    }
    let mut n = 0;
    for line in lines {
        if let Some(rest) = line.strip_prefix("-> ") {
            match rest.split(' ').next()? {
                "X25519" => n += 1,
                tag if tag.ends_with("-grease") => {}
                _ => return None,
            }
        }
    }
    Some(n)
}

fn bad<T>(m: &str) -> Result<T, BundleError> {
    Err(BundleError::Invalid(m.to_owned()))
}

/// Whether `secret` has the form of an escrow secret (also the push secret): 32 bytes of
/// base64url without padding.
pub fn is_escrow_secret(secret: &str) -> bool {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(secret)
        .is_ok_and(|b| b.len() == 32)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv";

    /// `n` fresh age identities.
    fn identities(n: usize) -> Vec<age::x25519::Identity> {
        (0..n).map(|_| age::x25519::Identity::generate()).collect()
    }

    fn recipient(i: &age::x25519::Identity) -> String {
        i.to_public().to_string()
    }

    #[test]
    fn recovery_key_format() {
        assert!(is_recovery_key(KEY));
        for k in [
            "",
            "cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi",
            "abdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv",
            "CBDEFGHI-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv",
            "cbdefgh-ijklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv-cbdefghi-jklnrtuv",
        ] {
            assert!(!is_recovery_key(k), "{k:?}");
        }
    }

    #[test]
    fn recipients_fp_order_independent() {
        let ids = identities(3);
        let (a, b, c) = (recipient(&ids[0]), recipient(&ids[1]), recipient(&ids[2]));
        let fp = recipients_fp(&[a.clone(), b.clone(), c.clone()]);
        assert!(is_recipients_fp(&fp), "{fp}");
        assert_eq!(fp, recipients_fp(&[c.clone(), a.clone(), b.clone()]));
        assert_eq!(
            fp,
            recipients_fp(&[b.clone(), a.clone(), c.clone(), a.clone()])
        );
        assert_ne!(fp, recipients_fp(&[a.clone(), b.clone()]));
        assert_ne!(
            recipients_fp(std::slice::from_ref(&a)),
            recipients_fp(std::slice::from_ref(&b))
        );
        // One recipient cannot pose as the concatenation of two: the hash joins the sorted
        // recipients with line breaks, so it relies on a valid recipient never holding one.
        assert!(crate::checks::escrow_recipients(&[format!("{a}\n{b}")]).is_err());
    }

    #[test]
    fn seal_then_open() {
        let ids = identities(9);
        let recipients: Vec<String> = ids[..8].iter().map(recipient).collect();
        let sealed = seal(KEY, &recipients).unwrap();
        assert!(sealed.starts_with(AGE_ARMOR_BEGIN), "{sealed}");
        assert!(sealed.len() <= SEALED_MAX, "{}", sealed.len());
        assert!(is_sealed(&sealed));
        assert!(!sealed.contains(KEY));
        for id in &ids[..8] {
            let opened = age::decrypt(id, sealed.as_bytes()).unwrap();
            assert_eq!(opened, KEY.as_bytes());
        }
        assert!(age::decrypt(&ids[8], sealed.as_bytes()).is_err());
        // Sealing twice gives different ciphertexts (fresh file key and ephemeral shares).
        assert_ne!(
            seal(KEY, &recipients[..1]).unwrap(),
            seal(KEY, &recipients[..1]).unwrap()
        );
        // No recipients, a bad one, nine: refused, without the key in the error.
        for list in [
            vec![],
            vec!["age1nope".to_owned()],
            ids.iter().map(recipient).collect(),
        ] {
            let msg = seal(KEY, &list).unwrap_err().to_string();
            assert!(!msg.contains(KEY), "{msg}");
        }
    }

    #[test]
    fn x25519_stanzas_counted() {
        let ids = identities(8);
        for n in 1..=8usize {
            let to: Vec<String> = ids[..n].iter().map(recipient).collect();
            assert_eq!(x25519_stanza_count(&seal(KEY, &to).unwrap()), Some(n));
        }
        let scrypt = {
            let e = age::Encryptor::with_user_passphrase(age::secrecy::SecretString::from(
                "pass".to_owned(),
            ));
            let mut out = Vec::new();
            let a =
                age::armor::ArmoredWriter::wrap_output(&mut out, age::armor::Format::AsciiArmor)
                    .unwrap();
            let mut w = e.wrap_output(a).unwrap();
            w.write_all(KEY.as_bytes()).unwrap();
            w.finish().unwrap().finish().unwrap();
            String::from_utf8(out).unwrap()
        };
        assert_eq!(x25519_stanza_count(&scrypt), None);
        assert_eq!(x25519_stanza_count("not armor"), None);
        assert_eq!(
            x25519_stanza_count(&format!("{AGE_ARMOR_BEGIN}\nAAAA\n{AGE_ARMOR_END}\n")),
            None
        );
    }
}
