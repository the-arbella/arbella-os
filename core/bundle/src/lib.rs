//! The settings format, the signed package, the wire types and the shared rules of Arbella OS.
#![forbid(unsafe_code)]

pub mod archive;
pub mod checks;
pub mod deb;
pub mod descriptor;
pub mod diag;
pub mod error;
pub mod escrow;
pub mod kiosk;
pub mod package;
pub mod push;
pub mod settings;
pub mod sign;
pub mod source;
pub mod status;
pub mod user_layer;
#[cfg(any(test, feature = "test-util"))]
pub mod vectors;
pub mod wire;

/// 长轮询最多挂住的秒数；server 与 agent 共用。
pub const LONG_POLL_SECS: u64 = 60;

pub use archive::*;
pub use descriptor::{Descriptor, DESCRIPTOR_PATH};
pub use diag::*;
pub use error::BundleError;
pub use escrow::*;
pub use package::valid_school_id;
pub use push::*;
pub use sign::*;
pub use status::*;
pub use user_layer::*;
