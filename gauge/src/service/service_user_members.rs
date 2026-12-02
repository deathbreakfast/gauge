//! Add and remove Lepton service users as permission group members.
//!
//! Members show up in [`get_group_detail`](super::get_group_detail) as
//! [`PrincipalKind::ServiceUser`](crate::types::PrincipalKind::ServiceUser) entries, with the
//! service user's handle as the label and the owner's label in `owner_label`.

use lepton_identity::service_users::ServiceUserId;
use valence::{Model, RecordId, Valence};

use crate::generated::{PermissionGroup, PermissionServiceUserPrincipal};
use crate::service_users::{service_user_principal_id, SERVICE_USER_PRINCIPAL_TABLE};
use crate::side_effects::permission_request_notifier::{notify_access_change, AccessChange};
use crate::super_user::SUPER_USER_GROUP_ID;
use crate::types::HistoryDiffItemDto;

use super::helpers::{
    get_group_raw, group_has_member_principal, persist_history_entry, require_model_id,
    require_user_id, require_writer_id, user_id_candidates,
};
use super::membership::{group_for_member_edit, may_edit_members};
use super::GaugeServiceError;

/// Ensure the service user's principal row exists (idempotent upsert) and return it.
///
/// Shared by the group-member add path and the permission allow-list grant. Creating the row
/// takes the service user's owner or a manage-any user (`SERVICE_USER_PRINCIPAL_MANAGER`), so the
/// owner saves it when filing an on-behalf-of request; the approving maintainer then finds it
/// already there.
///
/// # Errors
///
/// Valence failures, or `Invariant` when the row is missing after the save.
pub async fn ensure_service_user_principal(
    service_user: &ServiceUserId,
    v: &Valence,
) -> anyhow::Result<PermissionServiceUserPrincipal> {
    let principal_id = service_user_principal_id(service_user);
    if get_service_user_principal_raw(service_user, v)
        .await?
        .is_none()
    {
        let row = PermissionServiceUserPrincipal::new(
            RecordId::new("service_user_account", service_user.as_str()),
            service_user.as_str().to_string(),
        )?;
        PermissionServiceUserPrincipal::upsert(&principal_id, row, v, valence::use_!(r"When an operator **adds a service user to a permission group or grants it a permission**, we **save a principal row for the service user** that points at the service user's id. Member and allow lists show the service user's handle, and permission checks use the row to tell whether the service user belongs."))
            .await?;
    }
    get_service_user_principal_raw(service_user, v)
        .await?
        .ok_or_else(|| {
            GaugeServiceError::invariant("service user principal missing after save").into()
        })
}

pub async fn get_service_user_principal_raw(
    service_user: &ServiceUserId,
    v: &Valence,
) -> anyhow::Result<Option<PermissionServiceUserPrincipal>> {
    match crate::actor_can_raw::raw_get_json(
        SERVICE_USER_PRINCIPAL_TABLE,
        &service_user_principal_id(service_user),
        v,
    )
    .await?
    {
        Some(row) => Ok(Some(serde_json::from_value(row)?)),
        None => Ok(None),
    }
}

/// Whether the caller can see `service_user` under their own Valence: its owner, or a user who
/// manages every service user.
pub(super) async fn actor_can_see_service_user(
    service_user: &ServiceUserId,
    v: &Valence,
) -> anyhow::Result<bool> {
    Ok(lepton::generated::ServiceUserAccount::get(service_user.as_str(), v, valence::use_!(r"When an operator **grants a permission to a service user**, we **check that they can see the service user**, meaning they own it or manage every service user. Nothing about the service user is shown here; the check only decides whether the grant may go ahead."))
        .await?
        .is_some())
}

/// Whether the caller may add service users to `group_id` with [`add_group_member_service_user`].
///
/// True when the caller is a signed-in user who owns the group (directly or
/// through a group), a Gauge admin or a super user, and the group isn't the
/// Super User group. Use it to decide whether a UI offers the group as a choice; the add
/// itself checks again, and also checks that the caller can see the service user.
///
/// # Errors
///
/// [`GaugeServiceError`] (via `anyhow`): `NotFound` when the group doesn't
/// exist. Valence failures otherwise. A caller that isn't a signed-in user gets
/// `Ok(false)`.
pub async fn can_add_group_member_service_user(
    group_id: &str,
    v: &Valence,
) -> anyhow::Result<bool> {
    let Ok(actor_user_id) = require_user_id(v) else {
        return Ok(false);
    };
    if group_id == SUPER_USER_GROUP_ID {
        return Ok(false);
    }
    let group = get_group_raw(group_id, v)
        .await?
        .ok_or_else(|| GaugeServiceError::not_found("permission_group", group_id))?;
    may_edit_members(&group, &user_id_candidates(&actor_user_id), v).await
}

/// Add `service_user` as a member of `group_id`, so it holds everything the group holds.
///
/// The caller must own the group (or be a Gauge admin or super user) **and** be able to see the
/// service user under their own Valence: its owner, or a user who manages every service user. A
/// group owner can't pull in a service user they can't see, and a service user owner can't put
/// their service user in a group they don't own. Service users never join the Super User group.
/// Adding a service user that is already a member changes nothing. The service user's owner
/// is notified of the add.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
///
/// # Errors
///
/// [`GaugeServiceError`] (via `anyhow`): `NotAuthorized` when the caller isn't a
/// signed-in user or System, doesn't own the group, or isn't a Gauge admin or super user; `NotFound` for a
/// missing group or a service user the caller can't see; `Validation` for the Super User
/// group. Valence failures otherwise.
pub async fn add_group_member_service_user(
    group_id: &str,
    service_user: &ServiceUserId,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    if group_id == SUPER_USER_GROUP_ID {
        return Err(GaugeServiceError::validation(
            "Service users cannot join the Super User group",
        )
        .into());
    }
    let group = group_for_member_edit(group_id, &actor_user_id, v).await?;
    let visible = lepton::generated::ServiceUserAccount::get(service_user.as_str(), v, valence::use_!(r"When an operator **adds a service user to a permission group**, we **check that they can see the service user**, meaning they own it or manage every service user. Nothing about the service user is shown here; the check only decides whether the add may go ahead."))
        .await?
        .is_some();
    if !visible {
        return Err(GaugeServiceError::not_found("service_user", service_user.as_str()).into());
    }

    relate_service_user_member(&group, group_id, service_user, actor_user_id, v).await
}

/// Add `service_user` as a member of `group_id` on behalf of an approved access request.
///
/// Like [`add_group_member_service_user`] but **without** the lepton service-user visibility
/// check: the approved request carries the service-user owner's consent (established when the
/// owner filed it), and the caller is the target's maintainer (checked by
/// [`group_for_member_edit`]). The caller stays the session actor — this never elevates to
/// [`valence::Actor::System`].
///
/// # Errors
///
/// As [`add_group_member_service_user`], minus the service-user `NotFound`.
pub async fn add_group_member_service_user_via_request(
    group_id: &str,
    service_user: &ServiceUserId,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    if group_id == SUPER_USER_GROUP_ID {
        return Err(GaugeServiceError::validation(
            "Service users cannot join the Super User group",
        )
        .into());
    }
    let group = group_for_member_edit(group_id, &actor_user_id, v).await?;
    relate_service_user_member(&group, group_id, service_user, actor_user_id, v).await
}

/// Shared write path: ensure the service user's principal row exists, relate it as a member of
/// `group`, and record history. Callers authorize the add and establish consent first.
async fn relate_service_user_member(
    group: &PermissionGroup,
    group_id: &str,
    service_user: &ServiceUserId,
    actor_user_id: String,
    v: &Valence,
) -> anyhow::Result<()> {
    let principal = ensure_service_user_principal(service_user, v).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;
    if group_has_member_principal(group, &principal_id, v).await? {
        return Ok(());
    }
    group
        .relate_to_member_record(&principal_id, v, valence::use_!(r"When an operator **adds a service user to a permission group**, we **write the member edge** so the service user holds the group's permissions while it is active. Operators see the service user in the group's member list."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "add_member_service_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "member_service_users".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(service_user.as_str().to_string()),
        }],
    )
    .await?;
    notify_access_change(v, AccessChange::service_user_added(group, service_user)).await;
    Ok(())
}

/// Remove `service_user` from `group_id`. The service user loses what the group granted at once.
///
/// The caller must own the group or be a Gauge admin or super user. Seeing the service user isn't
/// required, so a group owner can always remove a service user someone else added.
/// Removing a service user that isn't a member changes nothing. The service user's owner is
/// notified of the removal.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
///
/// # Errors
///
/// [`GaugeServiceError`] (via `anyhow`): `NotAuthorized` or `NotFound` for the
/// group, as for [`add_group_member_service_user`]. Valence failures otherwise.
pub async fn remove_group_member_service_user(
    group_id: &str,
    service_user: &ServiceUserId,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let group = group_for_member_edit(group_id, &actor_user_id, v).await?;
    let Some(principal) = get_service_user_principal_raw(service_user, v).await? else {
        return Ok(());
    };
    let principal_id = require_model_id(principal.id(), "principal")?;
    if !group_has_member_principal(&group, &principal_id, v).await? {
        return Ok(());
    }
    group
        .unrelate_from_member_record(&principal_id, v, valence::use_!(r"When an operator **removes a service user from a permission group**, we **delete the member edge** so the service user stops holding the group's permissions. Operators see the updated member list."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "remove_member_service_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "member_service_users".to_string(),
            old_value: serde_json::Value::String(service_user.as_str().to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    notify_access_change(v, AccessChange::service_user_removed(&group, service_user)).await;
    Ok(())
}
