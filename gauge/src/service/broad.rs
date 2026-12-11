//! Give a permission to Everyone or Anyone signed in, and take it away again.
//!
//! See [`crate::broad_access`] for what the principals match and how a host turns them on.

use valence::{Model, RecordId, Valence};

use crate::broad_access::{
    current, is_view_eligible_in, BroadAccessError, BroadPrincipal, BROAD_PRINCIPAL_TABLE,
};
use crate::generated::{Permission, PermissionBroadPrincipal};
use crate::types::HistoryDiffItemDto;

use super::access::can_edit_permission;
use super::helpers::{get_permission_raw, persist_history_entry, require_writer_id};

/// History field that records broad grants.
const GRANTED_BROAD_FIELD: &str = "granted_broad";

/// Give `permission_id` to `principal` (owners of the permission and super users only).
///
/// A job that started as System (boot, Chronon) counts as a super user, as on group writes;
/// a request never elevates to System to call this.
///
/// Records a `grant_broad` history row, which Activity shows under Broad access. Giving a
/// principal a permission it already holds is a no-op that writes no history. No one is
/// notified: there is no single person to tell.
///
/// # Errors
///
/// - [`BroadAccessError::Disabled`] when the host has not turned `principal` on.
/// - [`BroadAccessError::NotViewOnly`] when the permission is not View-eligible
///   ([`crate::broad_access::is_view_eligible`]).
/// - [`super::GaugeServiceError`] `NotAuthorized` when the caller can't edit the permission,
///   and `NotFound` when it doesn't exist.
/// - Valence failures otherwise.
///
/// # Examples
///
/// ```no_run
/// # async fn demo(owner_v: &valence::Valence, view_perm_id: &str, edit_perm_id: &str) -> anyhow::Result<()> {
/// use gauge::broad_access::{BroadAccessError, BroadPrincipal};
///
/// gauge::service::grant_permission_to_broad(view_perm_id, BroadPrincipal::Everyone, owner_v).await?;
///
/// let err = gauge::service::grant_permission_to_broad(edit_perm_id, BroadPrincipal::Everyone, owner_v)
///     .await
///     .unwrap_err();
/// assert!(matches!(err.downcast_ref(), Some(BroadAccessError::NotViewOnly { .. })));
/// # Ok(()) }
/// ```
pub async fn grant_permission_to_broad(
    permission_id: &str,
    principal: BroadPrincipal,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let settings = current();
    if !settings.is_on(principal) {
        refused(permission_id, principal, "disabled");
        return Err(BroadAccessError::Disabled { principal }.into());
    }
    let permission = get_permission_raw(permission_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission", permission_id))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }
    if !is_view_eligible_in(
        permission_id,
        permission.name(),
        &settings.view_only_permissions,
    ) {
        refused(permission_id, principal, "not_view_only");
        return Err(BroadAccessError::NotViewOnly {
            permission_id: permission_id.to_string(),
        }
        .into());
    }

    let principal_rid = ensure_broad_principal(principal, v).await?;
    if has_principal(&permission, &principal_rid, v).await? {
        return Ok(());
    }
    permission
        .relate_to_allowed_principal_record(&principal_rid, v, valence::use_!(r"When an owner **gives a permission to Everyone or Anyone signed in** in **Gauge**, we **write the allowed-principal edge** so that audience passes the permission's check. Owners see the change on the allow list and in Activity."))
        .await?;
    persist_history_entry(
        v,
        "permission",
        permission_id.to_string(),
        "grant_broad",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: GRANTED_BROAD_FIELD.to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(principal.key().to_string()),
        }],
    )
    .await?;
    log::info!(
        target: "gauge.broad_access.grant",
        "permission_id={permission_id} principal={} outcome=granted",
        principal.key()
    );
    Ok(())
}

/// Take `principal` off `permission_id`'s allow list (owners and super users only).
///
/// Works while the host switch is off, so a host can always clean up. Revoking a grant
/// that isn't there is a no-op that writes no history.
///
/// # Errors
///
/// [`super::GaugeServiceError`] `NotAuthorized` when the caller can't edit the permission
/// and `NotFound` when it doesn't exist. Valence failures otherwise.
pub async fn revoke_permission_from_broad(
    permission_id: &str,
    principal: BroadPrincipal,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let permission = get_permission_raw(permission_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission", permission_id))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }
    let principal_rid = RecordId::new(BROAD_PRINCIPAL_TABLE, principal.key());
    if !has_principal(&permission, &principal_rid, v).await? {
        return Ok(());
    }
    permission
        .unrelate_from_allowed_principal_record(&principal_rid, v, valence::use_!(r"When an owner **takes Everyone or Anyone signed in off a permission** in **Gauge**, we **delete the allowed-principal edge** so that audience stops passing the check. Owners see the change on the allow list and in Activity."))
        .await?;
    persist_history_entry(
        v,
        "permission",
        permission_id.to_string(),
        "revoke_broad",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: GRANTED_BROAD_FIELD.to_string(),
            old_value: serde_json::Value::String(principal.key().to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    log::info!(
        target: "gauge.broad_access.grant",
        "permission_id={permission_id} principal={} outcome=revoked",
        principal.key()
    );
    Ok(())
}

/// The broad principals on `permission`'s allow list, Everyone first.
///
/// # Errors
///
/// Valence failures reading the allow list.
pub async fn broad_principals_on(
    permission: &Permission,
    v: &Valence,
) -> anyhow::Result<Vec<BroadPrincipal>> {
    let edges = permission.get_allowed_principals_record_ids(v, valence::use_!(r"When **Gauge** shows **whether a permission is public**, we **follow the allowed-principal edges** to find Everyone and Anyone signed in. Editors see the markers on the permission and its allow list.")).await?;
    Ok(BroadPrincipal::ALL
        .into_iter()
        .filter(|p| {
            edges
                .iter()
                .any(|rid| rid.table() == BROAD_PRINCIPAL_TABLE && rid.id() == p.key())
        })
        .collect())
}

fn refused(permission_id: &str, principal: BroadPrincipal, reason_class: &str) {
    log::warn!(
        target: "gauge.broad_access.refused",
        "permission_id={permission_id} principal={} reason_class={reason_class}",
        principal.key()
    );
}

async fn has_principal(
    permission: &Permission,
    principal: &RecordId,
    v: &Valence,
) -> anyhow::Result<bool> {
    Ok(permission
        .get_allowed_principals_record_ids(v, valence::use_!(r"When **Gauge** checks or shows **who holds a permission**, we **follow the allowed-principal edges** so the product can build the allow list or decide whether you already have access. Editors see that list; permission checks use it only to allow or deny."))
        .await?
        .iter()
        .any(|p| p == principal))
}

/// The well-known row for `principal`, created on first use.
async fn ensure_broad_principal(
    principal: BroadPrincipal,
    v: &Valence,
) -> anyhow::Result<RecordId> {
    let rid = RecordId::new(BROAD_PRINCIPAL_TABLE, principal.key());
    if crate::actor_can_raw::raw_get_json(BROAD_PRINCIPAL_TABLE, principal.key(), v)
        .await?
        .is_none()
    {
        let row = PermissionBroadPrincipal::new(principal.key().to_string())?;
        PermissionBroadPrincipal::upsert(principal.key(), row, v, valence::use_!(r"When an owner first **gives a permission to Everyone or Anyone signed in** in **Gauge**, we **save that well-known principal row** so allow lists can point at it. It holds no personal data."))
            .await?;
    }
    Ok(rid)
}
