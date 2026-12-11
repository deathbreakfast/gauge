//! Why Gauge refused a broad-access change.

use super::BroadPrincipal;

/// Why Gauge refused to give or change a broad grant.
///
/// The service layer returns these inside `anyhow::Error`. Callers that need the reason
/// downcast: `err.downcast_ref::<BroadAccessError>()`. Each variant names only a principal
/// key or a permission id, never user data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum BroadAccessError {
    /// The host has not turned this principal on (see [`super::install_broad_access`]).
    #[error("{principal} grants are turned off on this host")]
    Disabled {
        /// The principal whose switch is off.
        principal: BroadPrincipal,
    },
    /// The permission is not a View permission, or the role asked for is not View.
    #[error("only View can go to a broad principal; {permission_id} is not a View permission")]
    NotViewOnly {
        /// The permission (or resource) the grant named.
        permission_id: String,
    },
}
