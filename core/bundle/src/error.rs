//! The error every bundle, archive, signature and settings function reports.

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    #[error("Cannot parse the settings: {0}")]
    Parse(String),
    /// The text's `format` is newer than this OS reads: found before parsing the rest, so that
    /// keys this OS does not know yet are not reported as unknown.
    #[error(
        "these settings use format {found}, newer than this OS understands ({max}); update the OS first"
    )]
    FormatTooNew { found: u32, max: u32 },
    #[error("The settings are invalid: {0}")]
    Invalid(String),
    #[error("The bundle contains an unsafe path: {0}")]
    UnsafePath(String),
    #[error("The settings bundle exceeds the size limit")]
    TooLarge,
    #[error("The signature is incorrect")]
    BadSignature,
    #[error("The signing public key is not in the trust list: {0}")]
    UnknownKey(String),
    #[error("Read or write failed: {0}")]
    Io(String),
}
