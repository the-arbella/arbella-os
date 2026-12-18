//! `match` of a people group (design §5.3): all written conditions hold (AND); a list matches any
//! element (OR). Groups are tried in file order and the first match wins.

use super::{Match, Settings, UserGroup};

/// The facts the platform gives at every sign-in.
pub type Facts = crate::IssuerFacts;

/// Who is signing in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    /// A guest session.
    pub guest: bool,
    /// The sign-in name; `None` for a guest.
    pub login_name: Option<String>,
    /// The platform's facts; `None` for a guest or when they are missing.
    pub facts: Option<Facts>,
}

/// Whether a condition list holds: absent means no condition.
fn any_of<T>(c: &Option<Vec<T>>, any: impl Fn(&T) -> bool) -> bool {
    c.as_ref().is_none_or(|v| v.iter().any(any))
}

impl Match {
    /// Whether `p` on a computer of group `device_group` meets every written condition of `self`.
    pub(super) fn holds(&self, s: &Settings, p: &Person, device_group: Option<&str>) -> bool {
        let login = p.login_name.as_deref();
        let is_admin =
            login.is_some_and(|l| s.school.admins.iter().any(|a| a.eq_ignore_ascii_case(l)));
        if !(self.guest.is_none_or(|g| g == p.guest)
            && self.admin.is_none_or(|a| a == is_admin)
            && any_of(&self.user, |u| {
                login.is_some_and(|l| l.eq_ignore_ascii_case(u))
            })
            && any_of(&self.device_group, |g| device_group == Some(g.as_str())))
        {
            return false;
        }
        let has_fact_condition = self.org_role.is_some()
            || self.class_role.is_some()
            || self.class.is_some()
            || self.org_node.is_some()
            || self.age_band.is_some()
            || self.sub.is_some();
        if !has_fact_condition {
            return true;
        }
        let (Some(f), false) = (p.facts.as_ref(), p.guest) else {
            return false;
        };
        any_of(&self.org_role, |x| f.org_role == Some(*x))
            && any_of(&self.class_role, |x| f.classes.iter().any(|c| c.role == *x))
            && any_of(&self.class, |x| f.classes.iter().any(|c| c.id == *x))
            && any_of(&self.org_node, |x| f.org_nodes.iter().any(|n| n == x))
            && any_of(&self.age_band, |x| f.age_band == Some(*x))
            && any_of(&self.sub, |x| f.sub == *x)
    }
}

/// The first group of `s` whose `match` holds for `p`; `None`: `[user_defaults]` alone.
pub(super) fn pick_group<'a>(
    s: &'a Settings,
    p: &Person,
    device_group: Option<&str>,
) -> Option<&'a UserGroup> {
    s.user_group.iter().find(|g| {
        g.match_
            .as_ref()
            .is_some_and(|m| m.holds(s, p, device_group))
    })
}
