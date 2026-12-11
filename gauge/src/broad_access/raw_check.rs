//! The broad-grant check, using raw reads only.
//!
//! A caller with no session can't read `permission` rows through typed privacy, so this walk
//! reads them raw, the same way [`crate::actor_can_raw`] does. It never elevates.

use valence::{Actor, Valence};

use super::{current, is_view_eligible_in, BroadPrincipal, BROAD_PRINCIPAL_TABLE};
use crate::actor_can_raw::{model_pk_id, permissions_named_raw};

/// `true` when a switched-on broad grant on `permission_name` covers `actor`.
///
/// `v` only supplies storage; its own actor is not consulted.
///
/// Returns `Ok(false)` without reading anything while both switches are off. A grant on a
/// permission that is not View-eligible never counts, even if one was written directly.
pub async fn broad_allows(
    v: &Valence,
    actor: &Actor,
    permission_name: &str,
) -> anyhow::Result<bool> {
    let settings = current();
    let applicable: Vec<BroadPrincipal> = settings
        .offered()
        .into_iter()
        .filter(|p| p.matches(actor))
        .collect();
    let permission_name = permission_name.trim();
    if applicable.is_empty() || permission_name.is_empty() {
        return Ok(false);
    }
    for permission in permissions_named_raw(permission_name, v).await? {
        let permission_id = model_pk_id(permission.id());
        if !is_view_eligible_in(
            &permission_id,
            permission.name(),
            &settings.view_only_permissions,
        ) {
            continue;
        }
        for principal in permission.get_allowed_principals_record_ids(v, valence::use_!(r"When **Gauge** checks whether **Everyone or Anyone signed in** holds a permission, we **follow the allowed-principal edges** to find those well-known rows. Checks use it only to allow or deny.")).await? {
            if principal.table() != BROAD_PRINCIPAL_TABLE {
                continue;
            }
            let key = principal.id().to_string();
            if applicable.iter().any(|p| p.key() == key) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
