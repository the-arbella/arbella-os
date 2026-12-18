//! The result of one item the agent applied, as reported in a status (protocol §4).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct ItemResult {
    pub item: String,
    pub ok: bool,
    pub detail: Option<String>,
}
