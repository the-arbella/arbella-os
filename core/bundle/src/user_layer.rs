//! The identity facts a settings `match` is judged on (design
//! `docs/specs/2026-12-18-settings-and-binding-design.md` §5.3): the roles and age band of a
//! person and the facts an issuer states at sign-in.

use serde::{Deserialize, Serialize};

/// The person's role in the organization, an issuer fact (rule condition `org_role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OrgRole {
    /// Owner of the school.
    Owner,
    /// Teacher at the school.
    Teacher,
    /// Student at the school.
    Student,
}

/// The person's role in at least one class, an issuer fact (rule condition `class_role`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClassRole {
    /// Teaches the class.
    Teacher,
    /// Assists in the class.
    Assistant,
    /// Studies in the class.
    Student,
}

/// The person's age band, an issuer fact (rule condition `age_band`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AgeBand {
    /// Under 13 years old.
    #[serde(rename = "under13")]
    Under13,
    /// 13 to 17 years old.
    #[serde(rename = "13-17")]
    Teen,
    /// 18 years old or more.
    #[serde(rename = "18+")]
    Adult,
}

/// One class of the person, from the issuer facts (design §5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassFact {
    /// The class id, a lowercase UUID.
    pub id: String,
    /// The person's role in that class.
    pub role: ClassRole,
}

/// The issuer facts of one login: the userinfo JSON of design §5. Unknown claims are ignored
/// because the issuer may add some.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IssuerFacts {
    /// The issuer subject id.
    pub sub: String,
    /// The organisation id.
    pub org: String,
    /// The person's role in the organisation, when the issuer says.
    #[serde(default)]
    pub org_role: Option<OrgRole>,
    /// The person's org-tree node and all its ancestors.
    #[serde(default)]
    pub org_nodes: Vec<String>,
    /// The classes the person is in.
    #[serde(default)]
    pub classes: Vec<ClassFact>,
    /// The person's age band, when the issuer says.
    #[serde(default)]
    pub age_band: Option<AgeBand>,
}
