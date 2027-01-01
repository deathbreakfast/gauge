//! Ensure a per-resource Gauge permission domain, owners group, and action permissions.

use std::collections::HashMap;

use chrono::Utc;
use log::{debug, info};
use valence::{Actor, Model, RecordId, StringPredicate, Valence};

use crate::generated::{
    Permission, PermissionBundleAdmin, PermissionDomain, PermissionGroup, PermissionUserPrincipal,
};

use super::default_groups::{ensure_group_principal, grant_named_permission_to_group};
use super::error::ResourcePermissionError;
use super::kinds::{
    domain_id, normalize_id_fragment, owners_group_id, permission_name, permission_record_id,
    ResourceAction, ResourceKindDescriptor,
};
use super::revoke_umbrella_grants::revoke_group_from_permission;
use super::spec::{ResourcePermissionBundle, ResourcePermissionSpec};

fn as_system(v: &Valence, operation: &str) -> Valence {
    v.with_actor(Actor::System {
        operation: operation.to_string(),
    })
}

fn canonical_user_id(user_id: &str) -> String {
    user_id
        .strip_prefix("user:")
        .unwrap_or(user_id)
        .trim()
        .to_string()
}

fn map_err(
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    operation: &str,
    source: impl Into<anyhow::Error>,
) -> ResourcePermissionError {
    ResourcePermissionError::service(kind.prefix, resource_id, operation, source)
}

async fn ensure_user_principal(
    system: &Valence,
    user_id: &str,
) -> Result<PermissionUserPrincipal, ResourcePermissionError> {
    let uid = canonical_user_id(user_id);
    let user = lepton::generated::User::get(&uid, system, valence::use_!(r"In **Gauge permissions**, we **load User** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
        .await
        .map_err(|e| ResourcePermissionError::service("user", &uid, "get_user", e))?
        .ok_or_else(|| {
            ResourcePermissionError::service(
                "user",
                &uid,
                "user_missing",
                anyhow::anyhow!("User not found: {uid}"),
            )
        })?;
    let user_thing = user.id().cloned().ok_or_else(|| {
        ResourcePermissionError::service(
            "user",
            &uid,
            "user_id_missing",
            anyhow::anyhow!("User id missing: {uid}"),
        )
    })?;
    let principal_id = format!("user:{uid}");
    if let Some(existing) = PermissionUserPrincipal::get(&principal_id, system, valence::use_!(r"In **Gauge permissions**, we **load Permission User Principal** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
        .await
        .map_err(|e| ResourcePermissionError::service("user", &uid, "get_principal", e))?
    {
        return Ok(existing);
    }
    let principal = PermissionUserPrincipal::new(user_thing, uid.clone())
        .map_err(|e| ResourcePermissionError::service("user", &uid, "new_principal", e))?;
    PermissionUserPrincipal::upsert(&principal_id, principal, system, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission User Principal** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields."))
        .await
        .map_err(|e| ResourcePermissionError::service("user", &uid, "upsert_principal", e))
}

async fn add_owner_user(
    system: &Valence,
    group_id: &str,
    user_id: &str,
) -> Result<(), ResourcePermissionError> {
    let group = PermissionGroup::get(group_id, system, valence::use_!(r"In **Gauge permissions**, we **load Permission Group** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
        .await
        .map_err(|e| ResourcePermissionError::service("owners", group_id, "get_group", e))?
        .ok_or_else(|| {
            ResourcePermissionError::service(
                "owners",
                group_id,
                "group_missing",
                anyhow::anyhow!("owners group missing"),
            )
        })?;
    let principal = ensure_user_principal(system, user_id).await?;
    let pid = principal.id().cloned().ok_or_else(|| {
        ResourcePermissionError::service(
            "owners",
            group_id,
            "principal_id_missing",
            anyhow::anyhow!("principal id missing"),
        )
    })?;
    match group.relate_to_owner_record(&pid, system, valence::use_!(r"When an operator **adds a group owner** in **Gauge**, we **write the owner edge** from the permission group to that principal so later checks know who can approve and edit. Operators see the updated owners on the group detail.")).await {
        Ok(()) => Ok(()),
        Err(e) => {
            let msg = e.to_string();
            if msg.contains("duplicate") || msg.contains("unique") || msg.contains("already") {
                Ok(())
            } else {
                Err(ResourcePermissionError::service(
                    "owners",
                    group_id,
                    "relate_owner",
                    e,
                ))
            }
        }
    }
}

#[allow(clippy::too_many_arguments)] // row identity + domain/owner/creator context
async fn ensure_permission_row(
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    action: ResourceAction,
    domain_rid: &RecordId,
    owners_group_id: &str,
    display_name: &str,
    creator_user_id: &str,
) -> Result<String, ResourcePermissionError> {
    let name = permission_name(kind, resource_id, action);
    let perm_id = permission_record_id(kind, resource_id, action);

    if Permission::query(system, valence::use_!(r"In **Gauge permissions**, we **list Permission** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors."))
        .where_name(StringPredicate::Equals(name.clone()))
        .limit(1)
        .first()
        .await
        .map_err(|e| map_err(kind, resource_id, "query_permission", e))?
        .is_some()
    {
        return Ok(name);
    }

    if Permission::get(&perm_id, system, valence::use_!(r"In **Gauge permissions**, we **load Permission** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
        .await
        .map_err(|e| map_err(kind, resource_id, "get_permission", e))?
        .is_some()
    {
        return Ok(name);
    }

    let now = Utc::now();
    let permission = Permission::new(
        Some(RecordId::new("user", creator_user_id)),
        RecordId::new("permission_group", owners_group_id),
        domain_rid.clone(),
        None,
        name.clone(),
        Some(format!(
            "{action} on {display} ({resource})",
            action = action.as_str(),
            display = display_name,
            resource = resource_id
        )),
        now,
        now,
    )
    .map_err(|e| map_err(kind, resource_id, "new_permission", e))?;
    Permission::upsert(&perm_id, permission, system, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields."))
        .await
        .map_err(|e| map_err(kind, resource_id, "upsert_permission", e))?;
    Ok(name)
}

/// Kind-wide groups that receive `action` on every bundle of `kind` (empty for
/// [`super::UmbrellaPolicy::None`] and for Maintain).
pub(super) fn umbrella_grants(
    kind: &ResourceKindDescriptor,
    action: ResourceAction,
) -> Vec<&'static str> {
    if kind.umbrella == super::kinds::UmbrellaPolicy::None {
        return Vec::new();
    }
    let g = kind.groups;
    match action {
        ResourceAction::View => {
            if g.editors == g.operators {
                vec![g.viewers, g.operators]
            } else {
                vec![g.viewers, g.editors, g.operators]
            }
        }
        // Can edit includes Run, so editors receive Run with Edit.
        ResourceAction::Edit | ResourceAction::Run => {
            if g.editors == g.operators {
                vec![g.operators]
            } else {
                vec![g.editors, g.operators]
            }
        }
        ResourceAction::Delete | ResourceAction::Reveal | ResourceAction::Unmask => {
            vec![g.operators]
        }
        // Owners group only: who may change access, and who may read the activity.
        ResourceAction::Maintain | ResourceAction::Audit => Vec::new(),
    }
}

async fn ensure_domain(
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    dom_id: &str,
    display: &str,
) -> Result<(RecordId, bool), ResourcePermissionError> {
    let domain = if let Some(existing) = PermissionDomain::get(dom_id, system, valence::use_!(r"In **Gauge permissions**, we **load Permission Domain** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
        .await
        .map_err(|e| map_err(kind, resource_id, "get_domain", e))?
    {
        debug!("[permission] domain existing id={dom_id}");
        existing
    } else {
        let now = Utc::now();
        let d = PermissionDomain::new(
            true,
            Some(resource_id.to_string()),
            false,
            display.to_string(),
            Some(format!("Resource permissions for {display}")),
            now,
            now,
        )
        .map_err(|e| map_err(kind, resource_id, "new_domain", e))?;
        let created = PermissionDomain::upsert(dom_id, d, system, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission Domain** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields."))
            .await
            .map_err(|e| map_err(kind, resource_id, "upsert_domain", e))?;
        debug!("[permission] domain created id={dom_id}");
        created
    };
    let umbrella_removed = *domain.umbrella_removed();
    let rid = domain.id().cloned().ok_or_else(|| {
        map_err(
            kind,
            resource_id,
            "domain_id_missing",
            anyhow::anyhow!("domain id missing"),
        )
    })?;
    Ok((rid, umbrella_removed))
}

/// Make `owner_group_id` an owner of `group_id` unless it already is (System only).
async fn ensure_group_owned_by_group(
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    group_id: &str,
    owner_group_id: &str,
) -> Result<(), ResourcePermissionError> {
    let group = PermissionGroup::get(group_id, system, valence::use_!(r"When a **host seeds a resource permission bundle for a group**, we **load the bundle's owners group** so the granted group can be made its owner and change who can act on the resource. Used only during host boot."))
        .await
        .map_err(|e| map_err(kind, resource_id, "get_owners_group", e))?
        .ok_or_else(|| {
            map_err(
                kind,
                resource_id,
                "owners_group_missing",
                anyhow::anyhow!("group {group_id} not found"),
            )
        })?;
    let principal = ensure_group_principal(system, owner_group_id).await?;
    let pid = principal.id().cloned().ok_or_else(|| {
        map_err(
            kind,
            resource_id,
            "principal_id_missing",
            anyhow::anyhow!("principal id missing"),
        )
    })?;
    let owners = group
        .get_owners_record_ids(system, valence::use_!(r"When a **host seeds a resource permission bundle for a group**, we **read the owners of the bundle's owners group** so re-running the seed does not add the same owner twice. Used only during host boot."))
        .await
        .map_err(|e| map_err(kind, resource_id, "get_group_owners", e))?;
    if owners.contains(&pid) {
        return Ok(());
    }
    group
        .relate_to_owner_record(&pid, system, valence::use_!(r"When a **host seeds a resource permission bundle for a group**, we **write an owner edge** from the bundle's owners group to the granted group so the bundle has an owner who can change who can act on the resource. Owners see the group on the owners group's detail."))
        .await
        .map_err(|e| map_err(kind, resource_id, "relate_group_owner", e))
}

/// Make the bundle's owners group an owner of its domain unless it already is, so the
/// resource's owners can update the domain (for example its `umbrella_removed` flag) under
/// their own session. Runs on every ensure, so bundles made before this existed catch up.
async fn ensure_domain_owned_by_owners_group(
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    dom_id: &str,
    own_id: &str,
) -> Result<(), ResourcePermissionError> {
    let domain = PermissionDomain::get(dom_id, system, valence::use_!(r"When **Gauge** sets up a **resource permission bundle**, we **load its domain** so the resource's owners group can be recorded as the domain's owner. Nobody sees this step; it lets owners change the resource's settings."))
        .await
        .map_err(|e| map_err(kind, resource_id, "get_domain", e))?
        .ok_or_else(|| {
            map_err(
                kind,
                resource_id,
                "domain_missing",
                anyhow::anyhow!("domain {dom_id} not found"),
            )
        })?;
    let principal = ensure_group_principal(system, own_id).await?;
    let pid = principal.id().cloned().ok_or_else(|| {
        map_err(
            kind,
            resource_id,
            "principal_id_missing",
            anyhow::anyhow!("principal id missing"),
        )
    })?;
    let owners = domain
        .get_owners_record_ids(system, valence::use_!(r"When **Gauge** sets up a **resource permission bundle**, we **read the owners of its domain** so the owners group is not added twice. Nobody sees this step; it only decides whether to write the owner edge."))
        .await
        .map_err(|e| map_err(kind, resource_id, "get_domain_owners", e))?;
    if owners.contains(&pid) {
        return Ok(());
    }
    domain
        .relate_to_owner_record(&pid, system, valence::use_!(r"When **Gauge** sets up a **resource permission bundle**, we **write an owner edge** from its domain to the resource's owners group so the resource's owners can change its settings. Owners see the domain on its detail page."))
        .await
        .map_err(|e| map_err(kind, resource_id, "relate_domain_owner", e))
}

async fn ensure_owners_group(
    request: &Valence,
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    own_id: &str,
    display: &str,
    maintainer: &str,
) -> Result<(), ResourcePermissionError> {
    let existed = PermissionGroup::get(own_id, system, valence::use_!(r"In **Gauge permissions**, we **load Permission Group** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
        .await
        .map_err(|e| map_err(kind, resource_id, "get_owners_group", e))?
        .is_some();
    if !existed {
        let now = Utc::now();
        let group = PermissionGroup::new(
            None,
            None,
            None,
            format!("{display} owners"),
            Some("Maintain ACL owners for this resource".to_string()),
            now,
            now,
        )
        .map_err(|e| map_err(kind, resource_id, "new_owners_group", e))?;
        PermissionGroup::upsert(own_id, group, system, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission Group** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields."))
            .await
            .map_err(|e| map_err(kind, resource_id, "upsert_owners_group", e))?;
        // First owner: chicken-and-egg — no owners yet, so GROUP_OWNER_RECURSIVE cannot pass.
        return add_owner_user(system, own_id, maintainer).await;
    }

    // Pre-existing owners group: only add the caller when they already hold Maintain
    // or are Super User (prevents co-opting someone else's resource via re-ensure).
    let maintain_name = permission_name(kind, resource_id, ResourceAction::Maintain);
    let may_join = crate::service::actor_can(request, &maintain_name)
        .await
        .map_err(|e| map_err(kind, resource_id, "actor_can_maintain", e))?
        || crate::super_user::actor_is_super_user(request)
            .await
            .map_err(|e| map_err(kind, resource_id, "actor_is_super_user", e))?;
    if may_join {
        add_owner_user(system, own_id, maintainer).await?;
    } else {
        debug!(
            "[permission] skip owner add on existing group={own_id} resource={resource_id} (no Maintain)"
        );
    }
    Ok(())
}

async fn grant_action_to_umbrellas(
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    action: ResourceAction,
    owners_group_id: &str,
    perm_name: &str,
) -> Result<(), ResourcePermissionError> {
    // Owners / maintainer group always receives every action on this resource.
    grant_named_permission_to_group(system, owners_group_id, perm_name).await?;
    if action == ResourceAction::Maintain {
        return Ok(());
    }
    for group_id in umbrella_grants(kind, action) {
        // Soft: group may be missing if host skipped catalog seed; skip with debug.
        if PermissionGroup::get(group_id, system, valence::use_!(r"In **Gauge permissions**, we **load Permission Group** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
            .await
            .map_err(|e| map_err(kind, resource_id, "get_umbrella", e))?
            .is_none()
        {
            debug!("[permission] skip grant missing group={group_id} permission={perm_name}");
            continue;
        }
        grant_named_permission_to_group(system, group_id, perm_name).await?;
    }
    Ok(())
}

/// Idempotently ensure a Gauge permission domain, owners group, and action permissions
/// for one resource.
///
/// The owners group is recorded as the domain's owner, so the resource's owners can change
/// its settings. On a domain an owner restricted with [`super::set_umbrella_removed`], the
/// kind's umbrella groups are not granted again.
///
/// # Errors
///
/// Returns [`ResourcePermissionError::MissingMaintainer`] when `actor` is not a user,
/// [`ResourcePermissionError::InvalidMaintainer`] when a session user names someone else,
/// [`ResourcePermissionError::InvalidResourceId`] when `resource_id` normalizes empty,
/// or [`ResourcePermissionError::GaugeService`] on Valence/Gauge failures.
///
/// Hosts should call [`super::seed_resource_kind_catalog`] (or product `create_initial_*`) before
/// product create paths so umbrella groups exist to receive grants.
///
/// `spec.kind` accepts a [`super::ResourceKind`] or a
/// [`ResourceKindDescriptor`], so a product that owns a kind Gauge has no variant for
/// passes its own descriptor here.
pub async fn ensure_resource_permission_bundle<K>(
    v: &Valence,
    spec: ResourcePermissionSpec<K>,
) -> Result<ResourcePermissionBundle, ResourcePermissionError>
where
    K: Into<ResourceKindDescriptor>,
{
    let ResourcePermissionSpec {
        kind,
        resource_id,
        display_name,
        actions,
        actor,
    } = spec;
    let kind = kind.into();
    let resource_id = resource_id.trim().to_string();
    if normalize_id_fragment(&resource_id).is_empty() {
        return Err(ResourcePermissionError::InvalidResourceId {
            kind: kind.prefix.to_string(),
        });
    }
    crate::actor_guard::refuse_unattributed_writer(v, "ensure_resource_permission_bundle")
        .map_err(|e| map_err(&kind, &resource_id, "ensure_resource_permission_bundle", e))?;

    // Session users may only name themselves as maintainer.
    if matches!(v.actor(), valence::Actor::User { .. }) && !actor.matches_valence_user(v) {
        return Err(ResourcePermissionError::InvalidMaintainer {
            kind: kind.prefix.to_string(),
            resource_id: resource_id.clone(),
        });
    }

    let Some(maintainer) = actor
        .as_user_id()
        .map(str::to_string)
        .filter(|s| !s.is_empty())
    else {
        return Err(ResourcePermissionError::MissingMaintainer {
            kind: kind.prefix.to_string(),
            resource_id: resource_id.clone(),
        });
    };

    let system = as_system(v, "ensure_resource_permission_bundle");
    let dom_id = domain_id(kind, &resource_id);
    let own_id = owners_group_id(kind, &resource_id);
    let display = if display_name.trim().is_empty() {
        format!("{} {resource_id}", kind.display_label)
    } else {
        display_name.trim().to_string()
    };
    let actions = if actions.is_empty() {
        kind.default_actions()
    } else {
        actions
    };

    info!(
        "[permission] ensure_resource_permission_bundle start kind={} resource_id={}",
        kind.prefix, resource_id
    );

    let (domain_rid, umbrella_removed) =
        ensure_domain(&system, &kind, &resource_id, &dom_id, &display).await?;
    ensure_owners_group(
        v,
        &system,
        &kind,
        &resource_id,
        &own_id,
        &display,
        &maintainer,
    )
    .await?;
    ensure_domain_owned_by_owners_group(&system, &kind, &resource_id, &dom_id, &own_id).await?;

    let mut permission_names = HashMap::new();
    for action in actions {
        let name = ensure_permission_row(
            &system,
            &kind,
            &resource_id,
            action,
            &domain_rid,
            &own_id,
            &display,
            &maintainer,
        )
        .await?;
        if umbrella_removed {
            // An owner restricted this resource; keep the kind's umbrella groups off it.
            grant_named_permission_to_group(&system, &own_id, &name).await?;
        } else {
            grant_action_to_umbrellas(&system, &kind, &resource_id, action, &own_id, &name).await?;
        }
        permission_names.insert(action.as_str().to_string(), name);
    }

    info!(
        "[permission] ensure_resource_permission_bundle ok kind={} resource_id={}",
        kind.prefix, resource_id
    );

    Ok(ResourcePermissionBundle {
        domain_id: dom_id,
        owners_group_id: own_id,
        permission_names,
    })
}

/// Record `admin_group_id` as the admin group of the bundle whose owners group is `own_id`.
///
/// No row for this group yet means the bundle is new, or an earlier Gauge seeded it with
/// every action granted straight to the admin group. Those grants are taken back (a no-op on
/// a new bundle) before the row is written, so later runs leave grants owners make alone.
async fn record_bundle_admin(
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    own_id: &str,
    admin_group_id: &str,
) -> Result<(), ResourcePermissionError> {
    let recorded = crate::bundle_admin::admin_group_of(own_id, system)
        .await
        .map_err(|e| map_err(kind, resource_id, "get_bundle_admin", e))?;
    if recorded.as_deref() == Some(admin_group_id) {
        return Ok(());
    }
    for action in kind.actions {
        let perm_id = permission_record_id(*kind, resource_id, *action);
        revoke_group_from_permission(system, &perm_id, admin_group_id)
            .await
            .map_err(|e| map_err(kind, resource_id, "revoke_admin_group_grant", e))?;
    }
    let row = PermissionBundleAdmin::new(
        RecordId::new("permission_group", own_id),
        RecordId::new("permission_group", admin_group_id),
    )
    .map_err(|e| map_err(kind, resource_id, "new_bundle_admin", e))?;
    PermissionBundleAdmin::upsert(own_id, row, system, valence::use_!(r"When a **host seeds a resource permission bundle for a group**, we **save which group administers the bundle** so that group's members can change its roles. Used only during host boot; nobody sees the row."))
        .await
        .map_err(|e| map_err(kind, resource_id, "upsert_bundle_admin", e))?;
    Ok(())
}

/// Idempotently ensure the permission bundle for a resource that has no human
/// maintainer, and make an existing group its admin group.
///
/// For control-plane seeds that run as System before any user exists (for
/// example a secret sealed from env at host boot). [`ensure_resource_permission_bundle`]
/// needs a real user as maintainer; this variant makes the bundle's owners group
/// hold the actions and makes `grant_group_id` an owner of that owners group. Its role on
/// the bundle reads as Owner (the default owner on the resource's access card).
///
/// Every member of `grant_group_id`, nested member groups included, counts as an owner of
/// the bundle for edits: they can change who can act on the resource
/// ([`super::set_principal_role`]) under their own session. Owning the bundle gives no
/// access to the resource itself. An admin who wants to use it gives themselves (or anyone)
/// a role like any other owner would, and that grant is recorded in the permission's
/// history with them as the actor. This applies only to bundles seeded here; elsewhere in
/// Gauge a group that owns a group gives edit rights to its owners, not its members.
///
/// A bundle seeded by an earlier Gauge granted its actions straight to `grant_group_id`.
/// The first run on such a bundle takes those grants back; later runs leave the grants
/// owners make alone.
///
/// `actions` empty means the kind's default actions. Umbrella grants are not
/// applied here, so a kind with [`UmbrellaPolicy::None`](super::UmbrellaPolicy)
/// (Neutrino secrets) stays closed to its standing umbrella groups.
///
/// # Errors
///
/// [`ResourcePermissionError::InvalidResourceId`] when `resource_id` normalizes empty,
/// [`ResourcePermissionError::GaugeService`] when `system` is not a System
/// actor, when `grant_group_id` does not exist, or on Valence/Gauge failures.
pub async fn ensure_resource_permission_bundle_for_group<K>(
    system: &Valence,
    kind: K,
    resource_id: &str,
    display_name: &str,
    actions: &[ResourceAction],
    grant_group_id: &str,
) -> Result<ResourcePermissionBundle, ResourcePermissionError>
where
    K: Into<ResourceKindDescriptor>,
{
    let kind = kind.into();
    let resource_id = resource_id.trim().to_string();
    if normalize_id_fragment(&resource_id).is_empty() {
        return Err(ResourcePermissionError::InvalidResourceId {
            kind: kind.prefix.to_string(),
        });
    }
    if !system.actor().is_system() {
        return Err(map_err(
            &kind,
            &resource_id,
            "requires_system_actor",
            anyhow::anyhow!(
                "group-owned bundles are control-plane seeds and need a System Valence"
            ),
        ));
    }
    if PermissionGroup::get(grant_group_id, system, valence::use_!(r"When a **host seeds a resource permission bundle for a group**, we **load that group** to confirm it exists before granting it access, so the grant never points at a missing group. Used only during host boot."))
        .await
        .map_err(|e| map_err(&kind, &resource_id, "get_grant_group", e))?
        .is_none()
    {
        return Err(map_err(
            &kind,
            &resource_id,
            "grant_group_missing",
            anyhow::anyhow!("group {grant_group_id} not found"),
        ));
    }

    let dom_id = domain_id(kind, &resource_id);
    let own_id = owners_group_id(kind, &resource_id);
    let display = if display_name.trim().is_empty() {
        format!("{} {resource_id}", kind.display_label)
    } else {
        display_name.trim().to_string()
    };
    let actions = if actions.is_empty() {
        kind.default_actions()
    } else {
        actions.to_vec()
    };

    let (domain_rid, _) = ensure_domain(system, &kind, &resource_id, &dom_id, &display).await?;
    if PermissionGroup::get(&own_id, system, valence::use_!(r"When a **host seeds a resource permission bundle for a group**, we **load the bundle's owners group** to see whether it already exists, so re-running the seed does not create a second one. Used only during host boot."))
        .await
        .map_err(|e| map_err(&kind, &resource_id, "get_owners_group", e))?
        .is_none()
    {
        let now = Utc::now();
        let group = PermissionGroup::new(
            None,
            None,
            None,
            format!("{display} owners"),
            Some("Maintain ACL owners for this resource".to_string()),
            now,
            now,
        )
        .map_err(|e| map_err(&kind, &resource_id, "new_owners_group", e))?;
        PermissionGroup::upsert(&own_id, group, system, valence::use_!(r"When a **host seeds a resource permission bundle for a group**, we **save the bundle's owners group** so the resource has a group to hold its actions. Used only during host boot."))
            .await
            .map_err(|e| map_err(&kind, &resource_id, "upsert_owners_group", e))?;
    }
    ensure_group_owned_by_group(system, &kind, &resource_id, &own_id, grant_group_id).await?;
    ensure_domain_owned_by_owners_group(system, &kind, &resource_id, &dom_id, &own_id).await?;
    let mut permission_names = HashMap::new();
    for action in actions {
        let name = ensure_permission_row(
            system,
            &kind,
            &resource_id,
            action,
            &domain_rid,
            &own_id,
            &display,
            "system",
        )
        .await?;
        grant_named_permission_to_group(system, &own_id, &name).await?;
        permission_names.insert(action.as_str().to_string(), name);
    }
    record_bundle_admin(system, &kind, &resource_id, &own_id, grant_group_id).await?;

    Ok(ResourcePermissionBundle {
        domain_id: dom_id,
        owners_group_id: own_id,
        permission_names,
    })
}

/// Physically delete one schema row (permission / principal / domain teardown).
///
/// Strips a matching `table:` prefix so colon-bearing primary keys such as
/// `permission_group:{group_id}` on `permission_group_principal` stay intact.
/// Uses a direct backend delete (same lane as owners-group teardown) so this
/// compiles against Valence revisions that do not yet export `delete_entity_now`.
async fn delete_entity_now(
    table: &str,
    id: &str,
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    operation: &str,
) -> Result<(), ResourcePermissionError> {
    let prefix = format!("{table}:");
    let bare = id.strip_prefix(&prefix).unwrap_or(id).trim();
    if bare.is_empty() {
        return Ok(());
    }
    let backend = system
        .backend_for_table(table)
        .map_err(|e| map_err(kind, resource_id, operation, e))?;
    match valence::delete_record(backend.as_ref(), table, bare, valence::use_!(r"When **Gauge** finishes tearing down a **resource permission bundle**, we **delete the leftover group or table row** from storage so cleanup completes. Operators and resource teardown use this path.")).await {
        Ok(()) | Err(valence::Error::NotFound(_)) => {}
        Err(e) => return Err(map_err(kind, resource_id, operation, e)),
    }
    valence::read_cache::invalidate(table, bare);
    Ok(())
}

/// Tear down a `permission_group` row after explicit owner/member edge unrelate.
///
/// Valence's deletion DAG treats M2M `on_delete: Cascade` as peer-safe (no
/// principal `CascadeDelete`) but does not emit `RemoveEdge` for Cascade M2M, so
/// this helper still unrelates before `delete_record`. Prefer
/// [`valence::delete_entity_now`] for permission / principal / domain rows.
async fn delete_permission_group_row(
    system: &Valence,
    own_id: &str,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
) -> Result<(), ResourcePermissionError> {
    let record_id = own_id.trim();
    if valence::query::QueryCore::get_record_json(
        "permission_group",
        record_id,
        system,
        valence::use_!(r"When Gauge finishes removing owners and members from a **permission group**, we **load that group row once** to see whether it still exists before deleting it. The app uses this only to decide whether cleanup should continue; the row is not shown to a user on this path."),
    )
    .await
    .map_err(|e| map_err(kind, resource_id, "delete_owners_group", e))?
    .is_none()
    {
        return Ok(());
    }
    let backend = system
        .backend_for_table("permission_group")
        .map_err(|e| map_err(kind, resource_id, "delete_owners_group", e))?;
    let endpoint = valence::RecordId::new("permission_group", record_id);
    for edge in [
        "permission_group_owner_principal",
        "permission_group_member_principal",
    ] {
        for to in backend
            .get_edge_targets(&endpoint, edge)
            .await
            .map_err(|e| map_err(kind, resource_id, "delete_owners_group", e))?
        {
            system
                .unrelate_edge(edge, &endpoint, &to, valence::use_!(r"When **Gauge** tears down a **permission group**, we **remove its owner and member edges** before deleting the group row so no orphaned links remain. Cleanup uses this only."))
                .await
                .map_err(|e| map_err(kind, resource_id, "delete_owners_group", e))?;
        }
        for from in backend
            .get_edge_sources(&endpoint, edge)
            .await
            .map_err(|e| map_err(kind, resource_id, "delete_owners_group", e))?
        {
            system
                .unrelate_edge(edge, &from, &endpoint, valence::use_!(r"When **Gauge** tears down a **permission group**, we **remove its owner and member edges** before deleting the group row so no orphaned links remain. Cleanup uses this only."))
                .await
                .map_err(|e| map_err(kind, resource_id, "delete_owners_group", e))?;
        }
    }
    valence::delete_record(backend.as_ref(), "permission_group", record_id, valence::use_!(r"When **Gauge** finishes tearing down a **resource permission bundle**, we **delete the leftover group or table row** from storage so cleanup completes. Operators and resource teardown use this path."))
        .await
        .map_err(|e| map_err(kind, resource_id, "delete_owners_group", e))?;
    valence::read_cache::invalidate("permission_group", record_id);
    Ok(())
}

/// Gate a `User` caller of [`delete_resource_permission_bundle`] on owning the
/// bundle's owners group. `Ok(false)` means the bundle does not exist, so there
/// is nothing to tear down.
async fn require_bundle_maintainer(
    system: &Valence,
    kind: &ResourceKindDescriptor,
    resource_id: &str,
    own_id: &str,
    user_id: &str,
) -> Result<bool, ResourcePermissionError> {
    let op = "delete_resource_permission_bundle";
    let Some(group) = crate::service::helpers::get_group_raw(own_id, system)
        .await
        .map_err(|e| map_err(kind, resource_id, op, e))?
    else {
        return Ok(false);
    };
    let candidates = crate::service::helpers::user_id_candidates(user_id);
    let is_maintainer = crate::service::helpers::group_has_owner_user(&group, &candidates, system)
        .await
        .map_err(|e| map_err(kind, resource_id, op, e))?;
    if !is_maintainer {
        log::warn!(
            target: "gauge.write_guard",
            "gauge write refused op={op} actor_kind=non_maintainer_user"
        );
        return Err(map_err(
            kind,
            resource_id,
            op,
            crate::service::GaugeServiceError::not_authorized(op),
        ));
    }
    Ok(true)
}

/// Tear down a per-resource permission bundle (permissions → owners group → domain).
///
/// Idempotent: a never-ensured or already-removed resource returns `Ok(())`. Never
/// touches shared user principals, umbrella groups, or catalog `Create*` permissions.
///
/// Deletes per-resource permissions, then the owners group, then the domain —
/// the order required by `on_delete: Restrict` edges from permission → domain /
/// `owners_group`. Allowed-principal M2M edges cascade with the permission rows.
///
/// A `User` caller must own the bundle's owners group (the maintainer that
/// [`ensure_resource_permission_bundle`] recorded, directly or through a nested
/// owner group); any other user is refused and the bundle stays intact. `System`
/// callers skip that check. The teardown itself runs as System because domain
/// delete still requires Super User (or System via the Super User evaluator) for
/// resource-scoped plumbing rows. Physical
/// deletes use [`valence::delete_entity_now`] (and a group-row edge teardown helper)
/// so Restrict blockers are gone before the next step.
///
/// # Errors
///
/// Returns [`ResourcePermissionError::InvalidResourceId`] when `resource_id`
/// normalizes empty, or [`ResourcePermissionError::GaugeService`] when the caller
/// is a service user or anonymous, when a `User` caller does not own the bundle's
/// owners group, or when a Valence Restrict violation or backend failure blocks a
/// step.
pub async fn delete_resource_permission_bundle(
    v: &Valence,
    kind: impl Into<ResourceKindDescriptor>,
    resource_id: &str,
) -> Result<(), ResourcePermissionError> {
    let kind = kind.into();
    let resource_id = resource_id.trim().to_string();
    if normalize_id_fragment(&resource_id).is_empty() {
        return Err(ResourcePermissionError::InvalidResourceId {
            kind: kind.prefix.to_string(),
        });
    }
    crate::actor_guard::refuse_unattributed_writer(v, "delete_resource_permission_bundle")
        .map_err(|e| map_err(&kind, &resource_id, "delete_resource_permission_bundle", e))?;

    let system = as_system(v, "delete_resource_permission_bundle");
    let dom_id = domain_id(kind, &resource_id);
    let own_id = owners_group_id(kind, &resource_id);

    if let Some(user_id) = v.actor().user_id() {
        if !require_bundle_maintainer(&system, &kind, &resource_id, &own_id, user_id).await? {
            return Ok(());
        }
    }

    info!(
        "[permission] delete_resource_permission_bundle start kind={} resource_id={}",
        kind.prefix, resource_id
    );

    for &action in kind.actions {
        let perm_id = permission_record_id(kind, &resource_id, action);
        let name = permission_name(kind, &resource_id, action);
        let mut ids = std::collections::HashSet::new();
        ids.insert(perm_id);
        if let Some(by_name) = Permission::query(&system, valence::use_!(r"In **Gauge permissions**, we **list Permission** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors."))
            .where_name(StringPredicate::Equals(name))
            .limit(1)
            .first()
            .await
            .map_err(|e| map_err(&kind, &resource_id, "query_permission_for_delete", e))?
        {
            if let Some(id) = by_name
                .id()
                .and_then(|r| valence::extract_id_from_record(r).ok())
            {
                ids.insert(id);
            }
        }
        for id in ids {
            delete_entity_now(
                "permission",
                &id,
                &system,
                &kind,
                &resource_id,
                "delete_permission",
            )
            .await?;
            debug!("[permission] deleted permission id={id}");
        }
    }

    // Owners-group principal row Restrict-blocks group delete — remove it first.
    let owners_principal_id = format!("permission_group:{own_id}");
    delete_entity_now(
        "permission_group_principal",
        &owners_principal_id,
        &system,
        &kind,
        &resource_id,
        "delete_owners_principal",
    )
    .await?;

    delete_permission_group_row(&system, &own_id, &kind, &resource_id).await?;
    debug!("[permission] deleted owners group id={own_id}");

    // A group-seeded bundle's admin row is keyed by the owners group; absent otherwise.
    delete_entity_now(
        crate::bundle_admin::BUNDLE_ADMIN_TABLE,
        &own_id,
        &system,
        &kind,
        &resource_id,
        "delete_bundle_admin",
    )
    .await?;

    delete_entity_now(
        "permission_domain",
        &dom_id,
        &system,
        &kind,
        &resource_id,
        "delete_domain",
    )
    .await?;
    debug!("[permission] deleted domain id={dom_id}");

    info!(
        "[permission] delete_resource_permission_bundle ok kind={} resource_id={}",
        kind.prefix, resource_id
    );
    Ok(())
}
