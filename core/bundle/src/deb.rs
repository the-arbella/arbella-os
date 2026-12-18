//! The `ubuntu_mirror` spelling rule, shared by the agent's apt step.

/// `ubuntu_mirror` is at most this many bytes.
pub const MAX_MIRROR_LEN: usize = 2048;

/// `ubuntu_mirror`: an `http://` or `https://` Ubuntu archive root, at most [`MAX_MIRROR_LEN`] bytes.
pub fn check_mirror(url: &str) -> Result<(), String> {
    crate::checks::archive_url(
        url,
        "ubuntu_mirror",
        "http://archive.ubuntu.com/ubuntu",
        MAX_MIRROR_LEN,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mirror_rules() {
        for ok in [
            "http://th.archive.ubuntu.com/ubuntu",
            "https://mirror.school.ac.th/ubuntu/",
            "http://10.0.0.5:8080/ubuntu",
        ] {
            check_mirror(ok).unwrap_or_else(|e| panic!("{ok}: {e}"));
        }
        for bad in [
            "",
            "file:///srv/ubuntu",
            "ftp://x/y",
            "https://u:p@x/y",
            "http://x/a b",
        ] {
            assert!(check_mirror(bad).is_err(), "{bad:?}");
        }
        let e = check_mirror("ftp://x").unwrap_err();
        assert!(e.contains("ubuntu_mirror"), "{e}");
        assert!(e.contains("archive.ubuntu.com"), "{e}");
        assert!(!e.contains("cache.school.ac.th"), "{e}");
    }

    #[test]
    fn mirror_length_cap_is_2048() {
        let prefix = "http://m.example/";
        let of_len = |n: usize| format!("{prefix}{}", "a".repeat(n - prefix.len()));
        check_mirror(&of_len(2048)).unwrap();
        let e = check_mirror(&of_len(2049)).unwrap_err();
        assert!(e.contains("too long") && e.contains("ubuntu_mirror"), "{e}");
    }
}
