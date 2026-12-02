use chrono::Utc;
use valence::{Model, RecordId, Valence};

use crate::generated::PermissionGroup;
use crate::side_effects::permission_request_notifier::{notify_access_change, AccessChange};
use crate::super_user::{actor_is_super_user, SUPER_USER_GROUP_ID, SUPER_USER_GROUP_NAME};
use crate::types::{HistoryDiffItemDto, ManagedStatus, PermissionGroupCreateInput};

use super::helpers::{
    canonical_user_id, ensure_group_principal, ensure_user_principal, get_group_principal_raw,
    get_group_raw, get_user_by_actor_id, get_user_principal_raw, group_has_member_principal,
    group_has_owner_principal, group_has_owner_user, group_principal_id, groups_named,
    persist_history_entry, record_pk_id, relate_first_owner, require_model_id, require_user_id,
    require_writer_id, user_id_candidates, user_principal_id,
};

/// Which edges the creator gets on a group they create.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CreateMode {
    OwnerAndMember,
    OwnerOnly,
}

/// Create a new permission group, making the current actor its initial owner and member.
///
/// To own a group without belonging to it, use [`create_group_owner_only`].
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
/// System has no user row, so a group it creates here has no owner; use
/// [`create_managed_group`] to name one.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError) (via `anyhow`): `Validation` for an
/// empty name, the reserved Super User group name, or a name that already exists. A caller
/// that is neither a signed-in user nor System is refused. Valence failures otherwise.
pub async fn create_group(
    input: PermissionGroupCreateInput,
    v: &Valence,
) -> anyhow::Result<PermissionGroup> {
    create_group_with(input, CreateMode::OwnerAndMember, v).await
}

/// Create a group the caller owns but does not belong to.
///
/// Use this when the caller wants to manage a group without inheriting what the group
/// holds, for example a host that creates a group on behalf of a team and later empties it
/// with [`clear_group_members`](super::clear_group_members) when the team is archived.
/// [`create_group`] also writes the member edge for the caller; this does not, so the new
/// group starts with the caller as its only owner and no members. The owner can still add
/// members. Gauge treats an owner as holding what the group holds, so the caller keeps the
/// group's grants; only the member listing differs.
///
/// Under [`valence::Actor::System`] this returns `NotAuthorized`, since System has no user
/// record to own the group; use [`create_managed_group`] with an `owner_user` instead.
///
/// ```ignore
/// let group = service::create_group_owner_only(input, &v).await?;
/// service::add_group_member_user(&id, "alice", &v).await?;
/// // Later, when the team is archived:
/// let removed = service::clear_group_members(&id, &v).await?;
/// ```
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError) (via `anyhow`):
///
/// - `NotAuthorized`: the caller has no user record to own the group with (a service user or
///   System, say). Nothing is saved.
/// - `Validation`: an empty, reserved or already used name, as for [`create_group`].
/// - A caller that isn't a signed-in user is refused before anything is saved.
pub async fn create_group_owner_only(
    input: PermissionGroupCreateInput,
    v: &Valence,
) -> anyhow::Result<PermissionGroup> {
    create_group_with(input, CreateMode::OwnerOnly, v).await
}

/// Resolve the creator's principal before anything is saved, so an owner-only create that
/// can't name an owner leaves no ownerless group behind. `None` only for
/// [`CreateMode::OwnerAndMember`], which keeps creating a group when the actor has no user row.
async fn resolve_creator_principal(
    actor_user_id: &str,
    mode: CreateMode,
    v: &Valence,
) -> anyhow::Result<Option<RecordId>> {
    match get_user_by_actor_id(actor_user_id, v).await? {
        // One principal for both owner + member relates. Re-fetching the principal
        // after the first trait-targeted relate can fail to deserialize trait
        // fields (`source_id`) under L0 in-memory/SQLite readback.
        Some(user) => {
            let principal = ensure_user_principal(&record_pk_id(user.id()), v).await?;
            Ok(Some(require_model_id(principal.id(), "principal")?))
        }
        None if mode == CreateMode::OwnerOnly => {
            Err(super::GaugeServiceError::not_authorized("create group as owner").into())
        }
        None => Ok(None),
    }
}

async fn create_group_with(
    input: PermissionGroupCreateInput,
    mode: CreateMode,
    v: &Valence,
) -> anyhow::Result<PermissionGroup> {
    let actor_user_id = require_writer_id(v)?;
    let system = v;
    let name = input.name.trim().to_string();
    if name.is_empty() {
        return Err(super::GaugeServiceError::validation("Group name is required").into());
    }
    if name == SUPER_USER_GROUP_NAME {
        return Err(super::GaugeServiceError::validation(format!(
            "Group name '{SUPER_USER_GROUP_NAME}' is reserved for the well-known super-user group"
        ))
        .into());
    }
    if !groups_named(&name, system).await?.is_empty() {
        return Err(super::GaugeServiceError::validation(format!(
            "Permission group name already exists: {name}"
        ))
        .into());
    }

    let principal_id = resolve_creator_principal(&actor_user_id, mode, v).await?;

    let now = Utc::now();
    let group = PermissionGroup::new(
        None,
        None,
        None,
        name,
        if input.description.trim().is_empty() {
            None
        } else {
            Some(input.description)
        },
        now,
        now,
    )?;
    let created = PermissionGroup::create(group, system, valence::use_!(r"When a **permission group is created** in **Gauge**, we **save the group's name and description and when it was created** so it can own permissions and receive grants. Owners and operators see the group on its detail page in group management.")).await?;

    if let Some(principal_id) = principal_id {
        relate_first_owner(
            system,
            "permission_group_owner_principal",
            &require_model_id(created.id(), "group")?,
            &principal_id,
            valence::use_!(r"When a **permission group is created** in **Gauge**, we **write an owner edge** from the new group to its creator so the creator can edit it and approve requests for it. Owners see themselves on the group detail."),
        )
        .await?;
        if mode == CreateMode::OwnerAndMember {
            created
                .relate_to_member_record(&principal_id, system, valence::use_!(r"When a **permission group is created** with its creator as a member, we **write a member edge** from the new group to the creator so they inherit what the group holds. Members see the group on the group detail."))
                .await?;
        }
    }

    Ok(created)
}

/// Create a group with a caller-chosen `id`, owned by `owner_user`, or by the session user
/// when `owner_user` is `None`.
///
/// Use this when a host or job manages a group under a stable id it can look up later, for
/// example a team's group created at boot. The group starts with one owner and no members.
/// If a group with `id` already exists and the requested owner owns it directly, it is
/// returned as is, so a job can call this on every run; the name, description and owners of
/// the existing group are left alone. If the requested owner doesn't own it, the call fails,
/// so a group someone else created under the same id first is never taken for the managed
/// one.
///
/// `managed_by` names the product that manages the group's members (for example `polaron`)
/// and `external_ref` that product's id for what the group mirrors (a team id). With
/// `managed_by` set the group starts with `managed_status = active`, and member edits are
/// refused unless the caller is System, so only the managing product's sync changes members.
/// Owners can still grant the group permissions and nest it in other groups. `None` creates
/// an ordinary group. An existing group is returned unchanged, management fields included.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
/// A System caller must name `owner_user`. A session caller can name only themselves unless
/// they are a super user.
///
/// ```ignore
/// let group = service::create_managed_group(
///     "polaron_team_ops", "Ops", "", Some("alice"), Some("polaron"), Some("ops"), &system,
/// )
/// .await?;
/// // Running it again returns the same group and changes nothing.
/// service::create_managed_group(
///     "polaron_team_ops", "Ops", "", Some("alice"), Some("polaron"), Some("ops"), &system,
/// )
/// .await?;
/// ```
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError) (via `anyhow`):
///
/// - `Validation`: an empty id or name, the Super User group id or name, a name already used
///   by a group with a different id, a System caller with no `owner_user`, or an existing
///   group under `id` that the requested owner doesn't own.
/// - `NotAuthorized`: a session caller who isn't a super user names someone else as owner.
/// - `NotFound`: `owner_user` (or the session user) has no user record. Nothing is saved.
/// - A caller that is neither a signed-in user nor System is refused. Valence failures
///   otherwise.
pub async fn create_managed_group(
    id: &str,
    name: &str,
    description: &str,
    owner_user: Option<&str>,
    managed_by: Option<&str>,
    external_ref: Option<&str>,
    v: &Valence,
) -> anyhow::Result<PermissionGroup> {
    let actor_user_id = require_writer_id(v)?;
    let id = id.trim();
    let name = name.trim();
    if id.is_empty() || name.is_empty() {
        return Err(super::GaugeServiceError::validation("Group id and name are required").into());
    }
    if id == SUPER_USER_GROUP_ID || name == SUPER_USER_GROUP_NAME {
        return Err(super::GaugeServiceError::validation(format!(
            "Group id '{SUPER_USER_GROUP_ID}' and name '{SUPER_USER_GROUP_NAME}' are reserved for the well-known super-user group"
        ))
        .into());
    }
    let is_system = v.actor().is_system();
    let owner = match owner_user {
        Some(owner) => owner.to_string(),
        None if is_system => {
            return Err(super::GaugeServiceError::validation(
                "owner_user is required when System creates a managed group",
            )
            .into())
        }
        None => actor_user_id.clone(),
    };
    if !is_system
        && canonical_user_id(&owner) != canonical_user_id(&actor_user_id)
        && !actor_is_super_user(v).await?
    {
        return Err(super::GaugeServiceError::not_authorized(
            "create a group owned by another user",
        )
        .into());
    }
    let owner_row = get_user_by_actor_id(&owner, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("user", &owner))?;
    let principal = ensure_user_principal(&record_pk_id(owner_row.id()), v).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;

    if let Some(existing) = get_group_raw(id, v).await? {
        if group_has_owner_principal(&existing, &principal_id, v).await? {
            return Ok(existing);
        }
        return Err(super::GaugeServiceError::validation(format!(
            "Permission group {id} already exists and is not owned by {owner}"
        ))
        .into());
    }
    if groups_named(name, v)
        .await?
        .iter()
        .any(|g| record_pk_id(g.id()) != id)
    {
        return Err(super::GaugeServiceError::validation(format!(
            "Permission group name already exists: {name}"
        ))
        .into());
    }

    let now = Utc::now();
    let managed_by = managed_by
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_string);
    let managed_status = managed_by
        .as_ref()
        .map(|_| ManagedStatus::Active.as_str().to_string());
    let group = PermissionGroup::new(
        managed_by,
        external_ref
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(str::to_string),
        managed_status,
        name.to_string(),
        if description.trim().is_empty() {
            None
        } else {
            Some(description.to_string())
        },
        now,
        now,
    )?;
    let created = PermissionGroup::upsert(id, group, v, valence::use_!(r"When a **managed permission group is created** in **Gauge**, we **save the group's chosen id, name and description and when it was created** so a host or job can find it again by id. Owners and operators see the group on its detail page in group management.")).await?;
    relate_first_owner(
        v,
        "permission_group_owner_principal",
        &require_model_id(created.id(), "group")?,
        &principal_id,
        valence::use_!(r"When a **managed permission group is created** in **Gauge**, we **write an owner edge** from the new group to the named owner so they can edit it and approve requests for it. Owners see themselves on the group detail."),
    )
    .await?;
    Ok(created)
}

/// Record the managing product's status for a managed group: `active` or `archived`.
///
/// The managing product's sync calls this, for example when a team is archived (after emptying
/// the group with [`super::clear_group_members`]) or restored. Grants on the group are left
/// alone. Setting the status the group already has changes nothing. The change is recorded in
/// the group's history.
///
/// System only: the sync starts as System, and nobody else speaks for the managing product.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError) (via `anyhow`): `NotAuthorized` for any
/// caller other than System, `NotFound` when the group doesn't exist, `Validation` when the
/// group isn't managed. Valence failures otherwise.
pub async fn set_managed_group_status(
    group_id: &str,
    status: ManagedStatus,
    v: &Valence,
) -> anyhow::Result<()> {
    crate::actor_guard::refuse_non_system_writer(v, "set_managed_group_status")?;
    let group = get_group_raw(group_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    if group.managed_by().is_none() {
        return Err(super::GaugeServiceError::validation(format!(
            "Permission group {group_id} is not managed by another product"
        ))
        .into());
    }
    if group.managed_status().map(String::as_str) == Some(status.as_str()) {
        return Ok(());
    }
    // Field-level history is appended by the PermissionHistoryWriter side effect.
    group
        .get_mutable(v, valence::use_!(r"When a **managing product archives or restores a managed permission group** in **Gauge**, we **save the group's managed status** so the group page can show it as archived or active. People who can view the group see that status."))
        .set_managed_status(status.as_str().to_string())?
        .set_updated_at(Utc::now())?
        .commit()
        .await?;
    Ok(())
}

/// Mark an existing group as managed by another product.
///
/// [`create_managed_group`] returns an existing group unchanged, so a product that starts
/// managing groups it made earlier calls this to take them over. It sets `managed_by`,
/// `external_ref` and, when the group has none, `managed_status = active`. From then on the
/// group's members come only from that product's sync. Owners, members and grants are left
/// alone. Each changed field is recorded in the group's history.
///
/// Adopting a group the same product already manages under the same `external_ref` returns
/// it unchanged.
///
/// System only, like [`set_managed_group_status`]: the managing product's sync starts as
/// System, and nobody else speaks for it.
///
/// ```ignore
/// let group = service::adopt_managed_group("polaron.team.ops", "polaron", "ops", &system).await?;
/// assert_eq!(group.managed_by().map(String::as_str), Some("polaron"));
/// ```
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError) (via `anyhow`):
///
/// - `NotAuthorized`: any caller other than System.
/// - `Validation`: an empty `managed_by` or `external_ref`, the Super User group, a group
///   another product manages, or a group this product manages under a different
///   `external_ref`.
/// - `NotFound`: no group with that id.
/// - Valence failures otherwise.
pub async fn adopt_managed_group(
    group_id: &str,
    managed_by: &str,
    external_ref: &str,
    v: &Valence,
) -> anyhow::Result<PermissionGroup> {
    crate::actor_guard::refuse_non_system_writer(v, "adopt_managed_group")?;
    let group_id = group_id.trim();
    let managed_by = managed_by.trim();
    let external_ref = external_ref.trim();
    if managed_by.is_empty() || external_ref.is_empty() {
        return Err(super::GaugeServiceError::validation(
            "managed_by and external_ref are required to adopt a group",
        )
        .into());
    }
    if group_id == SUPER_USER_GROUP_ID {
        return Err(super::GaugeServiceError::validation(
            "The well-known Super User group can't be managed by another product",
        )
        .into());
    }
    let group = get_group_raw(group_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    match group.managed_by().map(String::as_str) {
        None => {}
        Some(current) if current == managed_by => {
            if group.external_ref().map(String::as_str) == Some(external_ref) {
                return Ok(group);
            }
            return Err(super::GaugeServiceError::validation(format!(
                "Permission group {group_id} is already managed by {managed_by} for another record"
            ))
            .into());
        }
        Some(current) => {
            return Err(super::GaugeServiceError::validation(format!(
                "Permission group {group_id} is already managed by {current}"
            ))
            .into());
        }
    }
    let mut builder = group
        .get_mutable(v, valence::use_!(r"When a **product takes over an existing permission group** in **Gauge**, we **save which product manages it and the product's id for it** so the group's members come from that product from then on. People who can view the group see that it is managed and by which product."))
        .set_managed_by(managed_by.to_string())?
        .set_external_ref(external_ref.to_string())?
        .set_updated_at(Utc::now())?;
    if group.managed_status().is_none() {
        builder = builder.set_managed_status(ManagedStatus::Active.as_str().to_string())?;
    }
    // Field-level history is appended by the PermissionHistoryWriter side effect.
    Ok(builder.commit().await?)
}

/// Update a group's name/description (owner or super-user only) and record history
/// for any changed fields.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
pub async fn update_group(
    id: &str,
    name: String,
    description: String,
    v: &Valence,
) -> anyhow::Result<PermissionGroup> {
    let actor_user_id = require_writer_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let existing = get_group_raw(id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission group", id))?;
    if !group_has_owner_user(&existing, &actor_candidates, system).await?
        && !actor_is_super_user(v).await?
    {
        return Err(super::GaugeServiceError::not_authorized("edit group").into());
    }

    let next_name = name.trim().to_string();
    if next_name == SUPER_USER_GROUP_NAME && id != SUPER_USER_GROUP_ID {
        anyhow::bail!(
            "Group name '{SUPER_USER_GROUP_NAME}' is reserved for the well-known super-user group"
        );
    }
    if id == SUPER_USER_GROUP_ID && next_name != SUPER_USER_GROUP_NAME {
        anyhow::bail!(
            "Cannot rename the well-known super-user group away from '{SUPER_USER_GROUP_NAME}'"
        );
    }

    let desc = if description.trim().is_empty() {
        None
    } else {
        Some(description)
    };
    // get_mutable keeps record id for owner privacy policies (upsert of a new()
    // model without id fails GROUP_OWNER_RECURSIVE).
    let mut builder = existing
        .get_mutable(v, valence::use_!(r"In **Gauge permissions**, we **update this data** so later steps see the latest values for this workflow. Callers allowed for **Gauge permissions** use the updated data; this is not a public export of unrelated fields."))
        .set_name(next_name)?
        .set_updated_at(Utc::now())?;
    builder = match desc {
        Some(d) => builder.set_description(d)?,
        None => builder,
    };
    let saved = builder.commit().await?;
    // Field-level history is appended by PermissionHistoryWriter side effect.
    Ok(saved)
}

/// Delete a group (owner or super-user only).
pub async fn delete_group(id: &str, v: &Valence) -> anyhow::Result<()> {
    if id == SUPER_USER_GROUP_ID {
        return Err(super::GaugeServiceError::validation(
            "Cannot delete the well-known Super User group",
        )
        .into());
    }
    let actor_user_id = require_user_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let existing = get_group_raw(id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission group", id))?;
    if !group_has_owner_user(&existing, &actor_candidates, system).await?
        && !actor_is_super_user(v).await?
    {
        return Err(super::GaugeServiceError::not_authorized("delete group").into());
    }
    crate::side_effects::history_logger::delete_history_source("permission_group", id, v).await?;
    Ok(())
}

/// Add `user_id` as an owner of `group_id` (owner or super-user only) and record history.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
pub async fn add_group_owner_user(
    group_id: &str,
    user_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let group = get_group_raw(group_id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    if !group_has_owner_user(&group, &actor_candidates, system).await?
        && !actor_is_super_user(v).await?
    {
        return Err(super::GaugeServiceError::not_authorized("edit group ownership").into());
    }

    let principal = ensure_user_principal(user_id, system).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;
    if group_has_owner_principal(&group, &principal_id, system).await? {
        return Ok(());
    }
    group
        .relate_to_owner_record(&principal_id, system, valence::use_!(r"When an operator **adds a group owner** in **Gauge**, we **write the owner edge** from the permission group to that principal so later checks know who can approve and edit. Operators see the updated owners on the group detail."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "add_owner_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "owner_users".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(user_id.to_string()),
        }],
    )
    .await?;
    Ok(())
}

/// Remove `user_id` as an owner of `group_id` (owner or super-user only); fails if
/// it would remove the group's last owner. Records history.
///
/// An owner may pass their own id to give up ownership while another owner remains.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
pub async fn remove_group_owner_user(
    group_id: &str,
    user_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let group = get_group_raw(group_id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    if !group_has_owner_user(&group, &actor_candidates, system).await?
        && !actor_is_super_user(v).await?
    {
        return Err(super::GaugeServiceError::not_authorized("edit group ownership").into());
    }

    let principal = ensure_user_principal(user_id, system).await?;
    let owner_ids = group
        .get_owners_record_ids(system, valence::use_!(r"When **Gauge** needs the **owners of a permission group**, we **follow the owner edges** so the product can show owners on the group detail or decide who may edit. Editors see that list; access checks use it only to allow or deny."))
        .await?
        .into_iter()
        .map(|rid| rid.id().to_string())
        .collect::<Vec<_>>();
    let target_principal_id =
        valence::extract_id_from_record(&require_model_id(principal.id(), "principal")?)
            .unwrap_or_default();
    let target_is_owner = owner_ids.iter().any(|id| id == &target_principal_id);
    if !target_is_owner {
        return Ok(());
    }
    if owner_ids.len() <= 1 {
        return Err(super::GaugeServiceError::validation(
            "Cannot remove the last owner from a group",
        )
        .into());
    }

    // History first: an owner removing themselves no longer passes the history append
    // check once their owner edge is gone.
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "remove_owner_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "owner_users".to_string(),
            old_value: serde_json::Value::String(user_id.to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    group
        .unrelate_from_owner_record(&require_model_id(principal.id(), "principal")?, system, valence::use_!(r"When an operator **removes a group owner** in **Gauge**, we **delete the owner edge** so that principal no longer counts as an owner for approvals and edits. Operators see the updated owners on the group detail."))
        .await?;
    Ok(())
}

/// Add `owner_group_id` as an owner of `group_id` (owner or super-user only).
///
/// Everyone who owns `owner_group_id` (directly or through further groups) can then edit
/// `group_id`. Adding an owner group that already owns the group changes nothing. Records
/// history.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError) (via `anyhow`): `NotFound` for a missing
/// group or owner group; `NotAuthorized` when the caller doesn't own `group_id` and isn't a
/// super user; `Validation` when `group_id == owner_group_id`. Valence failures otherwise.
pub async fn add_group_owner_group(
    group_id: &str,
    owner_group_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let group = group_for_owner_edit(group_id, &actor_user_id, v).await?;
    if group_id == owner_group_id {
        return Err(super::GaugeServiceError::validation("Group cannot own itself").into());
    }

    let principal = ensure_group_principal(owner_group_id, v).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;
    if group_has_owner_principal(&group, &principal_id, v).await? {
        return Ok(());
    }
    group
        .relate_to_owner_record(&principal_id, v, valence::use_!(r"When an operator **adds an owner group** to a permission group in **Gauge**, we **write the owner edge** from the group to the owner group so its owners can approve and edit. Operators see the updated owners on the group detail."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "add_owner_group",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "owner_groups".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(owner_group_id.to_string()),
        }],
    )
    .await?;
    Ok(())
}

/// Remove `owner_group_id` as an owner of `group_id` (owner or super-user only).
///
/// Fails if it is the group's last owner. Removing a group that isn't an owner changes
/// nothing. Records history.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError) (via `anyhow`): `NotFound` for a missing
/// group; `NotAuthorized` as for [`add_group_owner_group`]; `Validation` when it would remove
/// the last owner. Valence failures otherwise.
pub async fn remove_group_owner_group(
    group_id: &str,
    owner_group_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let group = group_for_owner_edit(group_id, &actor_user_id, v).await?;
    let Some(principal) = get_group_principal_raw(&group_principal_id(owner_group_id), v).await?
    else {
        return Ok(());
    };
    let principal_id = require_model_id(principal.id(), "principal")?;
    let owner_ids = group
        .get_owners_record_ids(v, valence::use_!(r"When **Gauge** needs the **owners of a permission group**, we **follow the owner edges** so the product can show owners on the group detail or decide who may edit. Editors see that list; access checks use it only to allow or deny."))
        .await?;
    if !owner_ids.contains(&principal_id) {
        return Ok(());
    }
    if owner_ids.len() <= 1 {
        return Err(super::GaugeServiceError::validation(
            "Cannot remove the last owner from a group",
        )
        .into());
    }
    group
        .unrelate_from_owner_record(&principal_id, v, valence::use_!(r"When an operator **removes an owner group** from a permission group in **Gauge**, we **delete the owner edge** so that group's owners no longer count as owners for approvals and edits. Operators see the updated owners on the group detail."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "remove_owner_group",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "owner_groups".to_string(),
            old_value: serde_json::Value::String(owner_group_id.to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    Ok(())
}

/// Load the group and check the caller owns it (directly or through a group) or is a super
/// user, the rule for every ownership edit.
async fn group_for_owner_edit(
    group_id: &str,
    actor_user_id: &str,
    v: &Valence,
) -> anyhow::Result<PermissionGroup> {
    let group = get_group_raw(group_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    if !group_has_owner_user(&group, &user_id_candidates(actor_user_id), v).await?
        && !actor_is_super_user(v).await?
    {
        return Err(super::GaugeServiceError::not_authorized("edit group ownership").into());
    }
    Ok(group)
}

/// Add `user_id` as a member of `group_id` (owner or super-user only) and record history.
///
/// Refused on a managed group (`managed_by` set) unless the caller is System; its members come
/// from the product that manages it.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
pub async fn add_group_member_user(
    group_id: &str,
    user_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let group = get_group_raw(group_id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    if !may_edit_members(&group, &actor_candidates, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit group membership").into());
    }
    super::membership::refuse_managed_member_edit(&group, v)?;

    let principal = ensure_user_principal(user_id, system).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;
    if group_has_member_principal(&group, &principal_id, system).await? {
        return Ok(());
    }
    group
        .relate_to_member_record(&principal_id, system, valence::use_!(r"When an operator **adds a group member** in **Gauge**, we **write the member edge** so that principal inherits the group's grants. Operators see the updated members on the group detail."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "add_member_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "member_users".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(user_id.to_string()),
        }],
    )
    .await?;
    notify_access_change(v, AccessChange::user_added(&group, user_id)).await;
    Ok(())
}

/// Remove `user_id` as a member of `group_id` (owner or super-user only) and record history.
///
/// Refused on a managed group (`managed_by` set) unless the caller is System; its members come
/// from the product that manages it.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
pub async fn remove_group_member_user(
    group_id: &str,
    user_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_writer_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let group = get_group_raw(group_id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    if !may_edit_members(&group, &actor_candidates, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit group membership").into());
    }
    super::membership::refuse_managed_member_edit(&group, v)?;

    let principal = ensure_user_principal(user_id, system).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;
    if !group_has_member_principal(&group, &principal_id, system).await? {
        return Ok(());
    }
    group
        .unrelate_from_member_record(&principal_id, system, valence::use_!(r"When an operator **removes a group member** in **Gauge**, we **delete the member edge** so that principal no longer inherits through this group. Operators see the updated members on the group detail."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "remove_member_user",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "member_users".to_string(),
            old_value: serde_json::Value::String(user_id.to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    notify_access_change(v, AccessChange::user_removed(&group, user_id)).await;
    Ok(())
}

/// Remove the signed-in user from `group_id`'s members, so any member can leave a group
/// without owner rights. Records history.
///
/// Only the caller's own direct member edge is touched; leaving a group the caller isn't a
/// direct member of changes nothing. Refused on a managed group (`managed_by` set): its
/// members come from the product that manages it, so the caller leaves there. Owners give up
/// ownership with [`remove_group_owner_user`] on their own id.
///
/// # Errors
///
/// An actor without a user id (anonymous, service users, System), a missing group, a managed
/// group ([`GaugeServiceError::Validation`](super::GaugeServiceError)), or a failed history
/// or edge write.
pub async fn leave_group(group_id: &str, v: &Valence) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let group = get_group_raw(group_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    // A managed group's members come from its product's sync; leave there instead.
    super::membership::refuse_managed_member_edit(&group, v)?;
    let Some(principal) = get_user_principal_raw(&user_principal_id(&actor_user_id), v).await?
    else {
        return Ok(());
    };
    let principal_id = require_model_id(principal.id(), "principal")?;
    if !group_has_member_principal(&group, &principal_id, v).await? {
        return Ok(());
    }
    // History first: the append check accepts a self-removal row only while the caller's
    // edge still exists.
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "remove_member_user",
        Some(actor_user_id.clone()),
        vec![HistoryDiffItemDto {
            field: "member_users".to_string(),
            old_value: serde_json::Value::String(actor_user_id),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    // The group's Update policy can't see which edge is removed, so it only admits owners.
    // The caller's own edge was checked above; remove it as the caller (no System).
    v.unrelate_edge(
        "permission_group_member_principal",
        &RecordId::new("permission_group", group_id),
        &principal_id,
        valence::use_!(r"When a member **leaves a permission group** in **Gauge**, we **delete their own member edge** so they no longer inherit through this group. Owners see the updated members on the group detail."),
    )
    .await?;
    Ok(())
}

/// Add `child_group_id` as a nested member group of `group_id` (owner or super-user
/// only); fails if `group_id == child_group_id`. Records history.
///
/// Refused on a managed group (`managed_by` set) unless the caller is System; its members come
/// from the product that manages it.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
pub async fn add_group_member_group(
    group_id: &str,
    child_group_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    if group_id == SUPER_USER_GROUP_ID || child_group_id == SUPER_USER_GROUP_ID {
        return Err(super::GaugeServiceError::validation(
            "Cannot nest the well-known Super User group as a parent or child",
        )
        .into());
    }
    let actor_user_id = require_writer_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let group = get_group_raw(group_id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    if !may_edit_members(&group, &actor_candidates, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit group membership").into());
    }
    super::membership::refuse_managed_member_edit(&group, v)?;
    if group_id == child_group_id {
        return Err(
            super::GaugeServiceError::validation("Group cannot be a member of itself").into(),
        );
    }

    let principal = ensure_group_principal(child_group_id, system).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;
    if group_has_member_principal(&group, &principal_id, system).await? {
        return Ok(());
    }
    group
        .relate_to_member_record(&principal_id, system, valence::use_!(r"When an operator **adds a group member** in **Gauge**, we **write the member edge** so that principal inherits the group's grants. Operators see the updated members on the group detail."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "add_member_group",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "member_groups".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(child_group_id.to_string()),
        }],
    )
    .await?;
    Ok(())
}

/// Remove `child_group_id` as a nested member group of `group_id` (owner or
/// super-user only). Records history.
///
/// Refused on a managed group (`managed_by` set) unless the caller is System; its members come
/// from the product that manages it.
///
/// [`valence::Actor::System`] is allowed and counts as a super user (history records the actor
/// as `system`). Use it only from a job that starts as System (boot, Chronon), never from a
/// request that elevated midway.
pub async fn remove_group_member_group(
    group_id: &str,
    child_group_id: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    if group_id == SUPER_USER_GROUP_ID || child_group_id == SUPER_USER_GROUP_ID {
        return Err(super::GaugeServiceError::validation(
            "Cannot nest the well-known Super User group as a parent or child",
        )
        .into());
    }
    let actor_user_id = require_writer_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let group = get_group_raw(group_id, system)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    if !may_edit_members(&group, &actor_candidates, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit group membership").into());
    }
    super::membership::refuse_managed_member_edit(&group, v)?;

    let principal = ensure_group_principal(child_group_id, system).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;
    if !group_has_member_principal(&group, &principal_id, system).await? {
        return Ok(());
    }
    group
        .unrelate_from_member_record(&principal_id, system, valence::use_!(r"When an operator **removes a group member** in **Gauge**, we **delete the member edge** so that principal no longer inherits through this group. Operators see the updated members on the group detail."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "remove_member_group",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "member_groups".to_string(),
            old_value: serde_json::Value::String(child_group_id.to_string()),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    Ok(())
}

/// Who may add and remove a group's members: the group's owners (direct or through an owner
/// group), Gauge admins and super users. System counts as a super user. Product servers put
/// these calls behind step-up (a fresh code on the Super User group).
async fn may_edit_members(
    group: &crate::generated::PermissionGroup,
    actor_candidates: &[String],
    v: &Valence,
) -> anyhow::Result<bool> {
    Ok(group_has_owner_user(group, actor_candidates, v).await?
        || actor_is_super_user(v).await?
        || super::access::actor_is_gauge_admin(v).await?)
}
