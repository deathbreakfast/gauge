//! Everyone and Anyone signed in: View grants that reach past named principals.
//!
//! Gauge normally checks a caller against the people, service users and groups on a
//! permission's allow list, and a caller with no session holds nothing. Two well-known
//! principals widen that for one permission at a time:
//!
//! - [`BroadPrincipal::Everyone`] matches any caller, including people who aren't signed in
//!   and service users.
//! - [`BroadPrincipal::AnyoneSignedIn`] matches any signed-in person. It never matches
//!   anonymous callers or service users.
//!
//! Use them to make a demo workspace or a public page readable without an account. Both are
//! View-only (see [`is_view_eligible`]), both sit on one permission's allow list like any other
//! grant, every change lands in the permission's history, and either can be taken off again.
//!
//! # Turning it on
//!
//! Each principal has its own host switch, and both start off. A host turns them on once at
//! boot, before it serves requests, and lists any product permission outside resource
//! bundles that counts as View:
//!
//! ```
//! use gauge::broad_access::{install_broad_access, BroadAccess};
//!
//! install_broad_access(BroadAccess {
//!     everyone: true,
//!     anyone_signed_in: false,
//!     view_only_permissions: vec!["FinanceView".into()],
//! });
//! assert!(gauge::broad_access::current().everyone);
//! # install_broad_access(BroadAccess::default());
//! ```
//!
//! The switch guards both sides. With it off, Gauge refuses new grants
//! ([`BroadAccessError::Disabled`]) and an existing grant has no effect on checks, so a row
//! that arrives through an import can't make anything public. Every app process in a fleet
//! cell needs the same setting, since the switch lives in the process.
//!
//! # Granting
//!
//! An owner of the permission gives it to a broad principal with
//! [`crate::service::grant_permission_to_broad`]. The same people who can edit the allow list
//! can do this; nothing else is needed.
//!
//! ```no_run
//! # async fn demo(owner_v: &valence::Valence, view_perm_id: &str, view_perm_name: &str, edit_perm_name: &str) -> anyhow::Result<()> {
//! use gauge::broad_access::BroadPrincipal;
//! use valence::Actor;
//!
//! gauge::service::grant_permission_to_broad(view_perm_id, BroadPrincipal::Everyone, owner_v).await?;
//!
//! // A caller with no session now passes the check, and only for that permission.
//! let anon = owner_v.with_actor(Actor::Anonymous);
//! assert!(gauge::service::actor_can(&anon, view_perm_name).await?);
//! assert!(!gauge::service::actor_can(&anon, edit_perm_name).await?);
//! # Ok(()) }
//! ```
//!
//! For a resource bundle, [`crate::resource_permissions::set_principal_role`] takes
//! `(PrincipalKind::Everyone, "everyone")` with `Role::View`; any other role is refused.
//!
//! # Revoking
//!
//! [`crate::service::revoke_permission_from_broad`] takes the principal off the allow list.
//! It works while the switch is off too, so a host can always clean up. Callers lose the
//! access at their next check.
//!
//! # Errors
//!
//! Refusals come back as [`BroadAccessError`] inside `anyhow::Error`; downcast to tell
//! [`BroadAccessError::Disabled`] from [`BroadAccessError::NotViewOnly`].

mod eligibility;
mod error;
pub(crate) mod raw_check;

use std::sync::RwLock;

use serde::{Deserialize, Serialize};
use valence::Actor;

pub use eligibility::is_view_eligible;
pub(crate) use eligibility::is_view_eligible_in;
pub use error::BroadAccessError;

/// Valence table holding the two well-known principal rows.
pub const BROAD_PRINCIPAL_TABLE: &str = "permission_broad_principal";

/// A principal that stands for a whole audience rather than a named person or group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum BroadPrincipal {
    /// Any caller, signed in or not, people and service users alike.
    Everyone,
    /// Any signed-in person. Not anonymous callers, not service users.
    AnyoneSignedIn,
}

impl BroadPrincipal {
    /// Both principals, Everyone first.
    pub const ALL: [Self; 2] = [Self::Everyone, Self::AnyoneSignedIn];

    /// Stable key: the principal row's id and the value history records.
    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Everyone => "everyone",
            Self::AnyoneSignedIn => "anyone_signed_in",
        }
    }

    /// Name people read.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Everyone => "Everyone",
            Self::AnyoneSignedIn => "Anyone signed in",
        }
    }

    /// Parse a [`Self::key`].
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        let key = key
            .strip_prefix("permission_broad_principal:")
            .unwrap_or(key);
        Self::ALL.into_iter().find(|p| p.key() == key)
    }

    /// `true` when this principal covers `actor`.
    #[must_use]
    pub fn matches(self, actor: &Actor) -> bool {
        match self {
            Self::Everyone => true,
            Self::AnyoneSignedIn => actor.is_user(),
        }
    }
}

impl std::fmt::Display for BroadPrincipal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.label())
    }
}

/// The host's broad-access settings. [`Default`] turns everything off.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BroadAccess {
    /// Allow Everyone grants, and let existing ones count.
    pub everyone: bool,
    /// Allow Anyone signed in grants, and let existing ones count.
    pub anyone_signed_in: bool,
    /// Product permission names, outside resource bundles, that count as View.
    pub view_only_permissions: Vec<String>,
}

impl BroadAccess {
    /// `true` when `principal`'s switch is on.
    #[must_use]
    pub const fn is_on(&self, principal: BroadPrincipal) -> bool {
        match principal {
            BroadPrincipal::Everyone => self.everyone,
            BroadPrincipal::AnyoneSignedIn => self.anyone_signed_in,
        }
    }

    /// The principals whose switch is on, Everyone first.
    #[must_use]
    pub fn offered(&self) -> Vec<BroadPrincipal> {
        BroadPrincipal::ALL
            .into_iter()
            .filter(|p| self.is_on(*p))
            .collect()
    }
}

static BROAD_ACCESS: RwLock<BroadAccess> = RwLock::new(BroadAccess {
    everyone: false,
    anyone_signed_in: false,
    view_only_permissions: Vec::new(),
});

/// Set this process's broad-access settings, replacing any earlier call.
///
/// Call once at boot, before serving requests. See [Turning it on](self#turning-it-on).
///
/// # Examples
///
/// ```
/// use gauge::broad_access::{install_broad_access, BroadAccess};
///
/// install_broad_access(BroadAccess { anyone_signed_in: true, ..BroadAccess::default() });
/// assert!(!gauge::broad_access::current().everyone);
/// # install_broad_access(BroadAccess::default());
/// ```
pub fn install_broad_access(settings: BroadAccess) {
    log::info!(
        target: "gauge.broad_access.install",
        "everyone={} anyone_signed_in={} view_only_count={}",
        settings.everyone,
        settings.anyone_signed_in,
        settings.view_only_permissions.len()
    );
    match BROAD_ACCESS.write() {
        Ok(mut guard) => *guard = settings,
        Err(poisoned) => *poisoned.into_inner() = settings,
    }
}

/// A copy of this process's broad-access settings.
#[must_use]
pub fn current() -> BroadAccess {
    match BROAD_ACCESS.read() {
        Ok(guard) => guard.clone(),
        Err(poisoned) => poisoned.into_inner().clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::{BroadAccess, BroadPrincipal};
    use valence::Actor;

    #[test]
    fn default_is_all_off() {
        let settings = BroadAccess::default();
        assert!(!settings.everyone);
        assert!(!settings.anyone_signed_in);
        assert!(settings.offered().is_empty());
    }

    #[test]
    fn matches_table() {
        let user = Actor::User {
            user_id: "user:ada".into(),
        };
        let service = Actor::ServiceUser {
            service_name: "bot".into(),
        };
        let cases = [
            (BroadPrincipal::Everyone, Actor::Anonymous, true),
            (BroadPrincipal::Everyone, user.clone(), true),
            (BroadPrincipal::Everyone, service.clone(), true),
            (BroadPrincipal::AnyoneSignedIn, Actor::Anonymous, false),
            (BroadPrincipal::AnyoneSignedIn, user, true),
            (BroadPrincipal::AnyoneSignedIn, service, false),
        ];
        for (principal, actor, want) in cases {
            assert_eq!(
                principal.matches(&actor),
                want,
                "{principal:?} vs {actor:?}"
            );
        }
    }

    #[test]
    fn keys_round_trip() {
        for p in BroadPrincipal::ALL {
            assert_eq!(BroadPrincipal::from_key(p.key()), Some(p));
        }
        assert_eq!(
            BroadPrincipal::from_key("permission_broad_principal:everyone"),
            Some(BroadPrincipal::Everyone)
        );
        assert_eq!(BroadPrincipal::from_key("nobody"), None);
    }
}
