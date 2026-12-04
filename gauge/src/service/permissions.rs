use chrono::Utc;
use valence::{Model, RecordId, Valence};

use crate::generated::{Permission, PermissionGroup};
use crate::types::{
    HistoryDiffItemDto, PermissionCreateInput, PermissionDetailDto, PermissionGroupDetailDto,
};

use super::access::{can_edit_group, can_edit_permission, has_permission, permission_allows_user};
use super::helpers::{
    current_user_id, ensure_group_principal, ensure_user_principal, get_domain_raw, get_group_raw,
    get_permission_raw, get_user_by_actor_id, get_user_principal_raw, group_has_user,
    pascal_case_key, permissions_named, persist_history_entry, persist_history_entry_with_note,
    principal_ref_from_record, record_pk_id, redact_user_principal_label,
    require_actor_controls_owner_group, require_model_id, require_raw_record, require_user_id,
    resolve_or_create_default_owner_group, user_id_candidates, user_principal_id,
};
use crate::side_effects::permission_request_notifier::{notify_access_change, AccessChange};

/// Longest display name a permission takes, the same limit as its key.
const MAX_DISPLAY_NAME_CHARS: usize = 200;

/// Longest note a grant takes, matching `MaxLength(2000)` on `permission_history.note`.
pub const MAX_GRANT_NOTE_CHARS: usize = 2000;

/// A grant's note, trimmed; `None` for no note or a blank one.
fn grant_note(note: Option<&str>) -> anyhow::Result<Option<String>> {
    let Some(note) = note.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    if note.chars().count() > MAX_GRANT_NOTE_CHARS {
        return Err(super::GaugeServiceError::validation(format!(
            "Note is too long (max {MAX_GRANT_NOTE_CHARS} characters)"
        ))
        .into());
    }
    Ok(Some(note.to_string()))
}

/// Create a new permission under the given domain and owners group.
///
/// `input.display_name` is the name people read; `input.name` is the key code checks, which
/// never changes after create. An empty key becomes the display name in `PascalCase`
/// ("Approve payroll runs" gives `ApprovePayrollRuns`); an empty display name reads as the
/// key. The description is Markdown.
///
/// With an empty `owners_group_id` the create also makes the permission's own owner group,
/// `Owners of {display name}`, owned by and containing the caller.
///
/// # Errors
///
/// [`GaugeServiceError::Validation`](super::GaugeServiceError) when both names are empty, the
/// display name is too long, or the key is taken. An error when the caller isn't signed in or
/// can't use the owners group they named. Valence failures otherwise.
pub async fn create_permission(
    input: PermissionCreateInput,
    v: &Valence,
) -> anyhow::Result<Permission> {
    let actor_user_id = require_user_id(v)?;
    let system = v;
    let display_name = input.display_name.trim().to_string();
    let name = match input.name.trim() {
        "" => pascal_case_key(&display_name),
        key => key.to_string(),
    };
    if name.is_empty() {
        return Err(super::GaugeServiceError::validation("Permission name is required").into());
    }
    let display_name = if display_name.is_empty() {
        name.clone()
    } else {
        display_name
    };
    if display_name.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err(super::GaugeServiceError::validation(format!(
            "Permission name is too long (max {MAX_DISPLAY_NAME_CHARS} characters)"
        ))
        .into());
    }
    if !permissions_named(&name, system).await?.is_empty() {
        return Err(super::GaugeServiceError::validation(format!(
            "Permission name already exists: {name}"
        ))
        .into());
    }

    let owner_group_id = if input.owners_group_id.trim().is_empty() {
        let group =
            resolve_or_create_default_owner_group(&actor_user_id, &display_name, &name, system)
                .await?;
        record_pk_id(group.id())
    } else {
        let supplied = input.owners_group_id.trim().to_string();
        require_actor_controls_owner_group(&supplied, v).await?;
        supplied
    };
    // Prefer raw existence checks: typed `get` can fail to deserialize trait fields
    // (`name`) via the ownership/read-cache path even when the stored row is complete.
    require_raw_record("permission_group", &owner_group_id, system).await?;
    require_raw_record("permission_domain", input.domain_id.trim(), system).await?;

    let created_by = get_user_by_actor_id(&actor_user_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Actor user not found: {actor_user_id}"))?;

    let now = Utc::now();
    let permission = Permission::new(
        Some(require_model_id(created_by.id(), "created_by")?),
        RecordId::new("permission_group", &owner_group_id),
        RecordId::new("permission_domain", input.domain_id.trim()),
        Some(display_name),
        name,
        if input.description.trim().is_empty() {
            None
        } else {
            Some(input.description)
        },
        now,
        now,
    )?;

    let created = Permission::create(permission, system, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields.")).await?;
    Ok(created)
}

/// Rename a permission for people: set the display name pages show (owner or super-user only).
///
/// The key (`name`) stays as it is, so code that checks the permission keeps working. History
/// records the change.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `NotFound` for an unknown id,
/// `NotAuthorized` for a caller who can't edit the permission, `Validation` for an empty or
/// too long name. Valence failures otherwise.
pub async fn set_permission_display_name(
    id: &str,
    display_name: &str,
    v: &Valence,
) -> anyhow::Result<Permission> {
    let actor_user_id = require_user_id(v)?;
    let display_name = display_name.trim();
    if display_name.is_empty() {
        return Err(super::GaugeServiceError::validation("Permission name is required").into());
    }
    if display_name.chars().count() > MAX_DISPLAY_NAME_CHARS {
        return Err(super::GaugeServiceError::validation(format!(
            "Permission name is too long (max {MAX_DISPLAY_NAME_CHARS} characters)"
        ))
        .into());
    }
    let existing = get_permission_raw(id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission", id))?;
    if !can_edit_permission(&existing, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }
    let old = permission_display_name(&existing);
    if old == display_name {
        return Ok(existing);
    }
    let saved = existing
        .get_mutable(v, valence::use_!(r"When a permission's owner **renames it for people** in **Gauge**, we **save its display name** so pages show the new name. The key code checks stays as it was."))
        .set_display_name(display_name.to_string())?
        .set_updated_at(Utc::now())?
        .commit()
        .await?;
    persist_history_entry(
        v,
        "permission",
        id.to_string(),
        "display_name",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "display_name".to_string(),
            old_value: serde_json::Value::String(old),
            new_value: serde_json::Value::String(display_name.to_string()),
        }],
    )
    .await?;
    Ok(saved)
}

/// The name people read for `permission`: its display name, or its key for rows written
/// before display names existed.
#[must_use]
pub fn permission_display_name(permission: &Permission) -> String {
    permission
        .display_name()
        .filter(|name| !name.trim().is_empty())
        .cloned()
        .unwrap_or_else(|| permission.name().clone())
}

/// Update a permission's name/description/owners group/domain (owner or super-user
/// only) and record history for any changed fields.
pub async fn update_permission(
    id: &str,
    name: String,
    description: String,
    owners_group_id: String,
    domain_id: String,
    v: &Valence,
) -> anyhow::Result<Permission> {
    let _actor_user_id = require_user_id(v)?;
    let system = v;
    let existing = get_permission_raw(id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission", id))?;
    if !can_edit_permission(&existing, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }

    require_actor_controls_owner_group(owners_group_id.trim(), v).await?;

    let next_owners_group = get_group_raw(owners_group_id.trim(), system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Owner group not found: {owners_group_id}"))?;
    let domain = get_domain_raw(&domain_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission domain not found: {domain_id}"))?;
    let next_owners_group_id = next_owners_group
        .id()
        .ok_or_else(|| anyhow::anyhow!("Owner group id missing: {owners_group_id}"))?
        .clone();
    let domain_record_id = domain
        .id()
        .ok_or_else(|| anyhow::anyhow!("Permission domain id missing: {domain_id}"))?
        .clone();

    let desc = if description.trim().is_empty() {
        String::new()
    } else {
        description
    };
    let saved = existing
        .get_mutable(v, valence::use_!(r"In **Gauge permissions**, we **update this data** so later steps see the latest values for this workflow. Callers allowed for **Gauge permissions** use the updated data; this is not a public export of unrelated fields."))
        .set_owners_group(next_owners_group_id)?
        .set_domain(domain_record_id)?
        .set_name(name)?
        .set_description(desc)?
        .set_updated_at(Utc::now())?
        .commit()
        .await?;
    // Field-level history is appended by PermissionHistoryWriter side effect.
    Ok(saved)
}

/// Delete a permission (owner or super-user only).
pub async fn delete_permission(id: &str, v: &Valence) -> anyhow::Result<()> {
    let _actor_user_id = require_user_id(v)?;
    let system = v;
    let existing = get_permission_raw(id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission", id))?;
    if !can_edit_permission(&existing, v).await? {
        return Err(super::GaugeServiceError::not_authorized("delete permission").into());
    }
    crate::side_effects::history_logger::delete_history_source("permission", id, v).await?;
    Ok(())
}

/// Grant `permission_id` directly to `user_id` (owner or super-user only). Records history.
pub async fn grant_permission_to_user(
    permission_id: &str,
    user_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    grant_permission_to_user_with_note(permission_id, user_id, None, v).await
}

/// [`grant_permission_to_user`] with a note for the activity log, kept on the grant's history
/// row and shown on its [`ActivityRow`](crate::types::ActivityRow).
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `Validation` for a note over
/// [`MAX_GRANT_NOTE_CHARS`], `NotAuthorized` when the caller can't edit the permission.
/// Valence failures otherwise.
pub async fn grant_permission_to_user_with_note(
    permission_id: &str,
    user_id: &str,
    note: Option<&str>,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let note = grant_note(note)?;
    let system = v;
    let permission = get_permission_raw(permission_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission not found: {permission_id}"))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }

    let principal = ensure_user_principal(user_id, system).await?;
    permission
        .relate_to_allowed_principal_record(&require_model_id(principal.id(), "principal")?, system, valence::use_!(r"When an operator **grants a permission** in **Gauge**, we **write the allowed-principal edge** so that user or group may use the permission. Operators see the updated allow list on the permission detail."))
        .await?;
    persist_history_entry_with_note(
        v,
        "permission",
        permission_id.to_string(),
        "grant_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "granted_users".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(user_id.to_string()),
        }],
        note,
    )
    .await?;
    notify_access_change(v, AccessChange::user_granted(&permission, user_id)).await;
    Ok(())
}

/// Grant `permission_id` directly to `service_user`, checking that the caller can see it.
///
/// The caller must be able to edit the permission (owner or super-user) **and** see the service
/// user under their own Valence: its owner, or a user who manages every service user. The edge
/// is an allowed-principal edge to the service user's principal, which
/// [`crate::service::actor_can`] honours while the service user is active. Granting a permission
/// the service user already holds changes nothing. The caller stays the session actor, never
/// `Actor::System`.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `NotAuthorized` when the caller can't edit
/// the permission; `NotFound` for a service user the caller can't see. Valence failures
/// otherwise.
pub async fn grant_permission_to_service_user_checked(
    permission_id: &str,
    service_user: &lepton_identity::service_users::ServiceUserId,
    v: &Valence,
) -> anyhow::Result<()> {
    grant_permission_to_service_user_with_note(permission_id, service_user, None, v).await
}

/// [`grant_permission_to_service_user_checked`] with a note for the activity log, kept on the
/// grant's history row and shown on its [`ActivityRow`](crate::types::ActivityRow).
///
/// # Errors
///
/// As [`grant_permission_to_service_user_checked`], plus `Validation` for a note over
/// [`MAX_GRANT_NOTE_CHARS`].
pub async fn grant_permission_to_service_user_with_note(
    permission_id: &str,
    service_user: &lepton_identity::service_users::ServiceUserId,
    note: Option<&str>,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let note = grant_note(note)?;
    let permission = get_permission_raw(permission_id, v)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission not found: {permission_id}"))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }
    if !super::service_user_members::actor_can_see_service_user(service_user, v).await? {
        return Err(
            super::GaugeServiceError::not_found("service_user", service_user.as_str()).into(),
        );
    }
    relate_permission_to_service_user(
        &permission,
        permission_id,
        service_user,
        actor_user_id,
        note,
        v,
    )
    .await
}

/// Grant `permission_id` directly to `service_user` on behalf of an approved access request.
///
/// Like [`grant_permission_to_service_user_checked`] but **without** the service-user visibility
/// check: the approved request carries the owner's consent (given when the owner filed it), and
/// the caller is the permission's maintainer. The caller stays the session actor, never
/// `Actor::System`. Not re-exported.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `NotAuthorized` when the caller can't edit
/// the permission. Valence failures otherwise.
pub async fn grant_permission_to_service_user_approved(
    permission_id: &str,
    service_user: &lepton_identity::service_users::ServiceUserId,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let permission = get_permission_raw(permission_id, v)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission not found: {permission_id}"))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }
    relate_permission_to_service_user(
        &permission,
        permission_id,
        service_user,
        actor_user_id,
        None,
        v,
    )
    .await
}

/// Shared write path: ensure the principal row, write the allowed-principal edge and record
/// history. Callers authorize and establish consent first.
async fn relate_permission_to_service_user(
    permission: &Permission,
    permission_id: &str,
    service_user: &lepton_identity::service_users::ServiceUserId,
    actor_user_id: String,
    note: Option<String>,
    v: &Valence,
) -> anyhow::Result<()> {
    let principal =
        super::service_user_members::ensure_service_user_principal(service_user, v).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;
    if permission_has_allowed_principal(permission, &principal_id, v).await? {
        return Ok(());
    }
    permission
        .relate_to_allowed_principal_record(&principal_id, v, valence::use_!(r"When an operator **grants a permission to a service user** in **Gauge**, we **write the allowed-principal edge** so the service user may use the permission while it is active. Operators see the updated allow list on the permission detail."))
        .await?;
    persist_history_entry_with_note(
        v,
        "permission",
        permission_id.to_string(),
        "grant_service_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "granted_service_users".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(service_user.as_str().to_string()),
        }],
        note,
    )
    .await?;
    notify_access_change(
        v,
        AccessChange::service_user_granted(permission, service_user),
    )
    .await;
    Ok(())
}

async fn permission_has_allowed_principal(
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

/// Revoke `permission_id` from `service_user` (owner or super-user of the permission).
///
/// Seeing the service user isn't required, so a permission owner can always remove a grant
/// someone else made. Revoking a permission the service user doesn't hold is a no-op: it returns
/// `Ok(())` and writes no history row.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `NotAuthorized` when the caller can't edit
/// the permission. Valence failures otherwise.
pub async fn revoke_permission_from_service_user(
    permission_id: &str,
    service_user: &lepton_identity::service_users::ServiceUserId,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let permission = get_permission_raw(permission_id, v)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission not found: {permission_id}"))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }

    let Some(principal) =
        super::service_user_members::get_service_user_principal_raw(service_user, v).await?
    else {
        return Ok(());
    };
    let principal_id = require_model_id(principal.id(), "principal")?;
    if !permission_has_allowed_principal(&permission, &principal_id, v).await? {
        return Ok(());
    }
    permission
        .unrelate_from_allowed_principal_record(&principal_id, v, valence::use_!(r"When an operator **revokes a permission from a service user** in **Gauge**, we **delete the allowed-principal edge** so the service user no longer holds the grant. Operators see the updated allow list on the permission detail."))
        .await?;
    persist_history_entry(
        v,
        "permission",
        permission_id.to_string(),
        "revoke_service_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "granted_service_users".to_string(),
            old_value: serde_json::Value::String(service_user.as_str().to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    notify_access_change(
        v,
        AccessChange::service_user_revoked(&permission, service_user),
    )
    .await;
    Ok(())
}

/// Revoke `permission_id` from `user_id` (owner or super-user only). Records history.
pub async fn revoke_permission_from_user(
    permission_id: &str,
    user_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let system = v;
    let permission = get_permission_raw(permission_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission not found: {permission_id}"))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }

    let principal = ensure_user_principal(user_id, system).await?;
    permission
        .unrelate_from_allowed_principal_record(
            &require_model_id(principal.id(), "principal")?,
            system,
        valence::use_!(r"When an operator **revokes a permission** in **Gauge**, we **delete the allowed-principal edge** so that user or group no longer holds the grant. Operators see the updated allow list on the permission detail."),
    )
        .await?;
    persist_history_entry(
        v,
        "permission",
        permission_id.to_string(),
        "revoke_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "granted_users".to_string(),
            old_value: serde_json::Value::String(user_id.to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    notify_access_change(v, AccessChange::user_revoked(&permission, user_id)).await;
    Ok(())
}

/// Drop the signed-in user's own direct grant of `permission_id`, so any holder can give up
/// a permission without owner rights. Records history.
///
/// Only the caller's own allowed-principal edge is touched; grants that reach the caller
/// through a group stay (leave the group with
/// [`leave_group`](super::groups::leave_group)). Revoking a permission the caller doesn't
/// hold directly changes nothing.
///
/// # Errors
///
/// An actor without a user id (anonymous, service users, System), a missing permission, or
/// a failed history or edge write.
pub async fn revoke_own_permission(permission_id: &str, v: &Valence) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let permission = get_permission_raw(permission_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission", permission_id))?;
    let Some(principal) = get_user_principal_raw(&user_principal_id(&actor_user_id), v).await?
    else {
        return Ok(());
    };
    let principal_id = require_model_id(principal.id(), "principal")?;
    let holds_directly = permission
        .get_allowed_principals_record_ids(v, valence::use_!(r"When **Gauge** checks or shows **who holds a permission**, we **follow the allowed-principal edges** so the product can build the allow list or decide whether you already have access. Editors see that list; permission checks use it only to allow or deny."))
        .await?
        .iter()
        .any(|p| p == &principal_id);
    if !holds_directly {
        return Ok(());
    }
    // History first: the append check accepts a self-removal row only while the caller's
    // edge still exists.
    persist_history_entry(
        v,
        "permission",
        permission_id.to_string(),
        "revoke_user",
        Some(actor_user_id.clone()),
        vec![HistoryDiffItemDto {
            field: "granted_users".to_string(),
            old_value: serde_json::Value::String(actor_user_id),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    // The permission's Update policy can't see which edge is removed, so it only admits
    // owners. The caller's own edge was checked above; remove it as the caller (no System).
    v.unrelate_edge(
        "permission_allowed_principal",
        &RecordId::new("permission", permission_id),
        &principal_id,
        valence::use_!(r"When a holder **gives up a permission** in **Gauge**, we **delete their own allowed-principal edge** so they no longer hold the grant. Owners see the updated allow list on the permission detail."),
    )
    .await?;
    Ok(())
}

/// Grant `permission_id` to every member of `group_id` (owner or super-user only).
/// Records history.
pub async fn grant_permission_to_group(
    permission_id: &str,
    group_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    grant_permission_to_group_with_note(permission_id, group_id, None, v).await
}

/// [`grant_permission_to_group`] with a note for the activity log, kept on the grant's history
/// row and shown on its [`ActivityRow`](crate::types::ActivityRow).
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `Validation` for a note over
/// [`MAX_GRANT_NOTE_CHARS`], `NotAuthorized` when the caller can't edit the permission.
/// Valence failures otherwise.
pub async fn grant_permission_to_group_with_note(
    permission_id: &str,
    group_id: &str,
    note: Option<&str>,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let note = grant_note(note)?;
    let system = v;
    let permission = get_permission_raw(permission_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission not found: {permission_id}"))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }

    let principal = ensure_group_principal(group_id, system).await?;
    permission
        .relate_to_allowed_principal_record(&require_model_id(principal.id(), "principal")?, system, valence::use_!(r"When an operator **grants a permission** in **Gauge**, we **write the allowed-principal edge** so that user or group may use the permission. Operators see the updated allow list on the permission detail."))
        .await?;
    persist_history_entry_with_note(
        v,
        "permission",
        permission_id.to_string(),
        "grant_group",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "granted_groups".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(group_id.to_string()),
        }],
        note,
    )
    .await?;
    Ok(())
}

/// Revoke `permission_id` from `group_id` (owner or super-user only). Records history.
pub async fn revoke_permission_from_group(
    permission_id: &str,
    group_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let system = v;
    let permission = get_permission_raw(permission_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission not found: {permission_id}"))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }

    let principal = ensure_group_principal(group_id, system).await?;
    permission
        .unrelate_from_allowed_principal_record(
            &require_model_id(principal.id(), "principal")?,
            system,
        valence::use_!(r"When an operator **revokes a permission** in **Gauge**, we **delete the allowed-principal edge** so that user or group no longer holds the grant. Operators see the updated allow list on the permission detail."),
    )
        .await?;
    persist_history_entry(
        v,
        "permission",
        permission_id.to_string(),
        "revoke_group",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "granted_groups".to_string(),
            old_value: serde_json::Value::String(group_id.to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    Ok(())
}

/// Load a single permission's detail view (allow-list, domain context, and whether
/// the current actor may request access), or `None` if it does not exist.
pub async fn get_permission_detail(
    id: &str,
    v: &Valence,
) -> anyhow::Result<Option<PermissionDetailDto>> {
    let _actor_user_id = require_user_id(v)?;
    let Some(permission) = get_permission_raw(id, v).await? else {
        return Ok(None);
    };

    let reveal_sensitive = can_edit_permission(&permission, v).await?;
    let reveal_creator = has_permission(v, "GaugeAdmin").await?;
    let system = v;

    // Grant graph is editor-only. Outsiders still see the permission row
    // (browsable for access requests) but not who already holds it.
    let mut allow_list = Vec::new();
    if reveal_sensitive {
        let mut seen = std::collections::HashSet::new();
        for principal in permission.get_allowed_principals_record_ids(v, valence::use_!(r"When **Gauge** checks or shows **who holds a permission**, we **follow the allowed-principal edges** so the product can build the allow list or decide whether you already have access. Editors see that list; permission checks use it only to allow or deny.")).await? {
            if let Some(reference) = principal_ref_from_record(&principal, v).await? {
                let key = format!("{:?}:{}", reference.kind, reference.id);
                if seen.insert(key) {
                    allow_list.push(redact_user_principal_label(reference, true));
                }
            }
        }
    }

    let can_request_access = if let Some(actor_user_id) = current_user_id(v) {
        !permission_allows_user(&permission, &user_id_candidates(&actor_user_id), system).await?
    } else {
        false
    };
    let domain_id = valence::extract_id_from_record(permission.domain()).unwrap_or_default();
    let domain = get_domain_raw(&domain_id, v)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission domain not found: {domain_id}"))?;

    Ok(Some(PermissionDetailDto {
        id: record_pk_id(permission.id()),
        name: permission.name().clone(),
        display_name: permission_display_name(&permission),
        description: permission.description().cloned().unwrap_or_default(),
        // Creator id is GaugeAdmin-only (list + detail share this DTO).
        created_by_user_id: if reveal_creator {
            permission
                .created_by()
                .and_then(|r| valence::extract_id_from_record(r).ok())
                .unwrap_or_default()
        } else {
            String::new()
        },
        owners_group_id: valence::extract_id_from_record(permission.owners_group())
            .unwrap_or_default(),
        domain_id: record_pk_id(domain.id()),
        domain_name: domain.name().clone(),
        created_at: *permission.created_at(),
        allow_list,
        can_request_access,
    }))
}

/// Load a single group's detail view (owners, members, and whether the current
/// actor may request access), or `None` if it does not exist.
pub async fn get_group_detail(
    id: &str,
    v: &Valence,
) -> anyhow::Result<Option<PermissionGroupDetailDto>> {
    let _actor_user_id = require_user_id(v)?;
    let Some(group) = get_group_raw(id, v).await? else {
        return Ok(None);
    };

    let reveal_sensitive = can_edit_group(&group, v).await?;
    let system = v;

    // Owners and members are editor-only — same grant-graph posture as
    // `allow_list` on permissions.
    let mut owner_users = Vec::new();
    let mut members = Vec::new();
    if reveal_sensitive {
        let mut owner_seen = std::collections::HashSet::new();
        for owner in group.get_owners_record_ids(v, valence::use_!(r"When **Gauge** needs the **owners of a permission group**, we **follow the owner edges** so the product can show owners on the group detail or decide who may edit. Editors see that list; access checks use it only to allow or deny.")).await? {
            if let Some(reference) = principal_ref_from_record(&owner, v).await? {
                let key = format!("{:?}:{}", reference.kind, reference.id);
                if owner_seen.insert(key) {
                    owner_users.push(redact_user_principal_label(reference, true));
                }
            }
        }

        let mut member_seen = std::collections::HashSet::new();
        for principal in group.get_members_record_ids(v, valence::use_!(r"When **Gauge** needs the **members of a permission group**, we **follow the member edges** so the product can show members on the group detail or decide who inherits grants. Editors see that list; access checks use it only to allow or deny.")).await? {
            if let Some(reference) = principal_ref_from_record(&principal, v).await? {
                let key = format!("{:?}:{}", reference.kind, reference.id);
                if member_seen.insert(key) {
                    members.push(redact_user_principal_label(reference, true));
                }
            }
        }
    }

    let can_request_access = if let Some(actor_user_id) = current_user_id(v) {
        !group_has_user(&group, &user_id_candidates(&actor_user_id), system).await?
    } else {
        false
    };

    Ok(Some(PermissionGroupDetailDto {
        id: record_pk_id(group.id()),
        name: group.name().clone(),
        description: group.description().cloned().unwrap_or_default(),
        owner_users,
        members,
        can_request_access,
    }))
}

/// List permission detail views, optionally filtered by a name/description-contains
/// `search` term (case-insensitive).
pub async fn list_permissions(
    v: &Valence,
    search: Option<String>,
) -> anyhow::Result<Vec<PermissionDetailDto>> {
    let _actor_user_id = require_user_id(v)?;
    // Post-filter like [`list_domains`] / [`list_groups`]: Valence `Contains` +
    // `union` against the in-memory engine can return empty for clear matches.
    let needle = search
        .as_ref()
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());

    let mut out = Vec::new();
    for permission in Permission::query(v, valence::use_!(r"In **Gauge permissions**, we **list Permission** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors.")).await? {
        if let Some(ref needle) = needle {
            let name = permission.name().to_lowercase();
            let description = permission
                .description()
                .map_or_else(String::new, |d| d.to_lowercase());
            if !name.contains(needle) && !description.contains(needle) {
                continue;
            }
        }
        if let Some(detail) = get_permission_detail(&record_pk_id(permission.id()), v).await? {
            out.push(detail);
        }
    }
    Ok(out)
}

/// Lists every permission group the caller can read, sorted by name, with
/// details. `search` matches name or description, ignoring case.
pub async fn list_groups(
    v: &Valence,
    search: Option<String>,
) -> anyhow::Result<Vec<PermissionGroupDetailDto>> {
    search_groups(v, search.as_deref(), None).await
}

/// Up to `limit` permission groups whose name or description contains
/// `search` (ignoring case), sorted by name, with details. An empty search
/// lists the first groups by name.
///
/// Details are loaded only for the groups returned, so a picker asking for 20
/// rows costs one group scan plus 20 detail reads.
pub async fn search_groups(
    v: &Valence,
    search: Option<&str>,
    limit: Option<usize>,
) -> anyhow::Result<Vec<PermissionGroupDetailDto>> {
    let _actor_user_id = require_user_id(v)?;
    let mut out = Vec::new();
    for group in matching_groups(v, search, limit).await? {
        if let Some(detail) = get_group_detail(&record_pk_id(group.id()), v).await? {
            out.push(detail);
        }
    }
    Ok(out)
}

/// Every readable group whose name or description contains `search`, ignoring
/// case, sorted by name and cut to `limit`.
///
/// The match runs in process over one scan of the table, not as a `Contains`
/// filter: `Contains` is case-sensitive on the in-memory and Postgres engines,
/// and `Contains` unions can drop matching rows on the in-memory engine. A
/// fixed row window would hide groups past it, so there isn't one.
pub async fn matching_groups(
    v: &Valence,
    search: Option<&str>,
    limit: Option<usize>,
) -> anyhow::Result<Vec<PermissionGroup>> {
    let needle = search
        .map(|s| s.trim().to_lowercase())
        .filter(|s| !s.is_empty());
    let mut groups: Vec<(String, PermissionGroup)> = PermissionGroup::query(v, valence::use_!(r"In **Gauge permissions**, we **list Permission Group** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors."))
        .await?
        .into_iter()
        .filter_map(|group| {
            let name = group.name().to_lowercase();
            let matches = needle.as_ref().is_none_or(|needle| {
                name.contains(needle.as_str())
                    || group
                        .description()
                        .is_some_and(|d| d.to_lowercase().contains(needle.as_str()))
            });
            matches.then_some((name, group))
        })
        .collect();
    groups.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.name().cmp(b.1.name())));
    Ok(groups
        .into_iter()
        .map(|(_, group)| group)
        .take(limit.unwrap_or(usize::MAX))
        .collect())
}
