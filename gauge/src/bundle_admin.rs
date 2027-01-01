//! The admin group of a group-seeded resource permission bundle.
//!
//! [`crate::resource_permissions::ensure_resource_permission_bundle_for_group`] makes a host's
//! admin group an owner of the bundle's owners group (`rp_owners_*`) and records it in a
//! `permission_bundle_admin` row keyed by that owners group. Two rules follow from the row,
//! and nothing else in Gauge changes:
//!
//! - **Edits:** every member of the admin group (nested member groups included) counts as an
//!   owner of the owners group, so they can change the bundle's roles and grants.
//! - **Access:** owning gives no access to the resource. Walks that decide who holds a
//!   permission skip the owners group's owner edge to its admin group, so an admin who wants
//!   to see the resource needs a role on it like anyone else.
//!
//! Every read here goes straight to the backend, so privacy evaluators can call these
//! helpers without re-entering ORM privacy.

use std::collections::HashSet;

use valence::{RecordId, Valence};

use crate::generated::{
    PermissionBundleAdmin, PermissionGroup, PermissionGroupPrincipal, PermissionUserPrincipal,
};

/// Valence table holding one row per group-seeded bundle, keyed by its owners group id.
pub const BUNDLE_ADMIN_TABLE: &str = "permission_bundle_admin";

/// Owners group ids all start with this (see `resource_permissions::owners_group_id`); other
/// groups never have an admin row, so the lookup is skipped for them.
const OWNERS_GROUP_PREFIX: &str = "rp_owners_";

async fn raw_json(table: &str, id: &str, v: &Valence) -> anyhow::Result<Option<serde_json::Value>> {
    let backend = v
        .backend_for_table(table)
        .map_err(|e| anyhow::anyhow!("resolve {table} backend: {e}"))?;
    valence::get_record(backend.as_ref(), table, id, valence::use_!(r"When **Gauge** checks who may **edit a group-seeded resource permission bundle** or who **holds its permissions**, we **read the bundle's admin group and its member rows** from storage. Nobody sees these rows; the check only allows or denies."))
        .await
        .map_err(|e| anyhow::anyhow!("read {table}: {e}"))
}

/// The admin group recorded for owners group `owners_group_id`, if it was seeded for a group.
pub async fn admin_group_of(owners_group_id: &str, v: &Valence) -> anyhow::Result<Option<String>> {
    if !owners_group_id.starts_with(OWNERS_GROUP_PREFIX) {
        return Ok(None);
    }
    let Some(row) = raw_json(BUNDLE_ADMIN_TABLE, owners_group_id, v).await? else {
        return Ok(None);
    };
    // A row on its way out (pending deletion) hands out no edit rights.
    let bare = valence::ownership::normalize_record_id_for_ownership(owners_group_id);
    match valence::ownership::OwnershipService::pending_deletion_gate(BUNDLE_ADMIN_TABLE, &bare, v)
        .await
    {
        Ok(()) => {}
        Err(valence::Error::PendingDeletion(_)) => return Ok(None),
        Err(e) => {
            return Err(anyhow::anyhow!(
                "ownership gate for {BUNDLE_ADMIN_TABLE}:{owners_group_id}: {e}"
            ))
        }
    }
    let admin: PermissionBundleAdmin = serde_json::from_value(row)
        .map_err(|e| anyhow::anyhow!("decode {BUNDLE_ADMIN_TABLE}:{owners_group_id}: {e}"))?;
    let admin_group = valence::extract_id_from_record(admin.admin_group())
        .map_err(|e| anyhow::anyhow!("{BUNDLE_ADMIN_TABLE}:{owners_group_id} admin_group: {e}"))?;
    Ok(Some(admin_group))
}

/// The group id behind a `permission_group_principal` record, read raw.
async fn group_id_of_principal(
    principal: &RecordId,
    v: &Valence,
) -> anyhow::Result<Option<String>> {
    if principal.table() != "permission_group_principal" {
        return Ok(None);
    }
    let Some(row) = raw_json("permission_group_principal", principal.id(), v).await? else {
        return Ok(None);
    };
    let principal: PermissionGroupPrincipal = serde_json::from_value(row)?;
    let group_id = valence::extract_id_from_record(principal.group())
        .map_err(|e| anyhow::anyhow!("permission_group_principal group id: {e}"))?;
    Ok(Some(group_id))
}

/// `owners` (the owner edges of group `group_id`) without the edge to its bundle admin group.
///
/// Walks that decide who holds a permission follow owner edges, because a group's owners hold
/// what the group holds. On a bundle's owners group they use this instead, since owning the
/// bundle gives edit rights only, never access to the resource.
pub async fn owners_for_access(
    group_id: &str,
    owners: Vec<RecordId>,
    v: &Valence,
) -> anyhow::Result<Vec<RecordId>> {
    let Some(admin) = admin_group_of(group_id, v).await? else {
        return Ok(owners);
    };
    let mut kept = Vec::with_capacity(owners.len());
    for owner in owners {
        if group_id_of_principal(&owner, v).await?.as_deref() != Some(admin.as_str()) {
            kept.push(owner);
        }
    }
    Ok(kept)
}

/// Whether one of `user_ids` is a member of the admin group recorded for `owners_group_id`,
/// directly or through nested member groups.
///
/// Only member edges are followed: an owner of the admin group who isn't a member doesn't
/// count, matching who the host put in the admin group.
pub async fn admin_member_counts_as_owner(
    owners_group_id: &str,
    user_ids: &[String],
    v: &Valence,
) -> anyhow::Result<bool> {
    if user_ids.is_empty() {
        return Ok(false);
    }
    let Some(admin) = admin_group_of(owners_group_id, v).await? else {
        return Ok(false);
    };
    let mut visited = HashSet::new();
    let mut queue = vec![admin];
    while let Some(group_id) = queue.pop() {
        if !visited.insert(group_id.clone()) {
            continue;
        }
        let Some(row) = raw_json("permission_group", &group_id, v).await? else {
            continue;
        };
        let group: PermissionGroup = serde_json::from_value(row)?;
        for member in group.get_members_record_ids(v, valence::use_!(r"When **Gauge** checks whether you may **edit a group-seeded resource permission bundle**, we **follow the member edges** of its admin group. Nobody sees this list; the check only allows or denies.")).await? {
            match member.table() {
                "permission_user_principal" => {
                    if let Some(row) = raw_json("permission_user_principal", member.id(), v).await? {
                        let principal: PermissionUserPrincipal = serde_json::from_value(row)?;
                        let uid = valence::extract_id_from_record(principal.user()).map_err(
                            |e| anyhow::anyhow!("permission_user_principal user id: {e}"),
                        )?;
                        if user_ids.iter().any(|id| id == &uid) {
                            return Ok(true);
                        }
                    }
                }
                "permission_group_principal" => {
                    if let Some(nested) = group_id_of_principal(&member, v).await? {
                        queue.push(nested);
                    }
                }
                _ => {}
            }
        }
    }
    Ok(false)
}
