use chrono::Utc;
use valence::{Model, RecordId, Valence};

use crate::generated::{
    Permission, PermissionDomain, PermissionGroup, PermissionGroupPrincipal, PermissionRequest,
    PermissionRequestStatus, PermissionUserPrincipal,
};
use crate::super_user::actor_is_super_user;
use crate::types::{
    HistoryDiffItemDto, PermissionRequestStatusDto, PrincipalKind, PrincipalRefDto,
};

pub fn current_user_id(v: &Valence) -> Option<String> {
    v.actor().user_id().map(ToString::to_string)
}

pub fn user_id_candidates(user_id: &str) -> Vec<String> {
    let mut out = Vec::new();
    out.push(user_id.to_string());
    if let Some((_, key)) = user_id.split_once(':') {
        out.push(key.to_string());
    }
    out.sort();
    out.dedup();
    out
}

pub fn canonical_user_id(user_id: &str) -> String {
    user_id
        .split_once(':')
        .map_or_else(|| user_id.to_string(), |(_, key)| key.to_string())
}

pub async fn get_user_by_actor_id(
    user_id: &str,
    system: &Valence,
) -> anyhow::Result<Option<lepton::generated::User>> {
    let lookup = system;
    for candidate in user_id_candidates(user_id) {
        if let Some(user) = lepton::generated::User::get(&candidate, lookup, valence::use_!(r"In **Gauge permissions**, we **load User** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it.")).await? {
            return Ok(Some(user));
        }
    }
    Ok(None)
}

pub fn record_pk_id(opt: Option<&valence::RecordId>) -> String {
    opt.and_then(|r| valence::extract_id_from_record(r).ok())
        .unwrap_or_default()
}

/// Require a persisted model id. Missing ids are invariant failures, not panics.
pub fn require_model_id(
    id: Option<&RecordId>,
    what: &str,
) -> Result<RecordId, super::GaugeServiceError> {
    id.cloned().ok_or_else(|| {
        super::GaugeServiceError::invariant(format!("{what} id missing after persist"))
    })
}

/// Write the first owner edge of a row the actor just created.
///
/// The generated `relate_to_owner_record` checks the row's Update policy, which is owner
/// based and so refuses the creator before any owner exists. The raw edge write skips that
/// check; the actor's Create policy already admitted the row, and the actor stays the
/// session actor throughout.
///
/// Callers must pass only a row they created in the same call. It does no Update check, so
/// using it on an existing group or domain would add owners without authorization.
pub(super) async fn relate_first_owner(
    v: &Valence,
    edge_table: &str,
    row: &RecordId,
    principal: &RecordId,
    purpose: valence::DataUsePurpose,
) -> anyhow::Result<()> {
    v.relate_edge(edge_table, row, principal, purpose).await?;
    Ok(())
}

/// Whether `principal` is already a member of `group`. Used to skip a redundant edge write
/// (and the history row that follows it) when an add changes nothing.
pub async fn group_has_member_principal(
    group: &PermissionGroup,
    principal: &RecordId,
    v: &Valence,
) -> anyhow::Result<bool> {
    Ok(group
        .get_members_record_ids(v, valence::use_!(r"When **Gauge** needs the **members of a permission group**, we **follow the member edges** so the product can show members on the group detail or decide who inherits grants. Editors see that list; access checks use it only to allow or deny."))
        .await?
        .iter()
        .any(|m| m == principal))
}

/// Whether `principal` is already an owner of `group`. Used to skip a redundant edge write
/// (and the history row that follows it) when an add changes nothing.
pub async fn group_has_owner_principal(
    group: &PermissionGroup,
    principal: &RecordId,
    v: &Valence,
) -> anyhow::Result<bool> {
    Ok(group
        .get_owners_record_ids(v, valence::use_!(r"When **Gauge** needs the **owners of a permission group**, we **follow the owner edges** so the product can show owners on the group detail or decide who may edit. Editors see that list; access checks use it only to allow or deny."))
        .await?
        .iter()
        .any(|o| o == principal))
}

pub async fn require_raw_record(table: &str, id: &str, v: &Valence) -> anyhow::Result<()> {
    if id.is_empty() {
        anyhow::bail!("{table} id is required");
    }
    let backend = v
        .backend_for_table(table)
        .map_err(|e| anyhow::anyhow!("resolve backend for {table}: {e}"))?;
    let row = valence::get_record(backend.as_ref(), table, id, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| anyhow::anyhow!("read {table}: {e}"))?;
    if row.is_none() {
        anyhow::bail!(
            "{} not found: {}",
            match table {
                "permission_domain" => "Permission domain",
                "permission_group" => "Owner group",
                other => other,
            },
            id
        );
    }
    Ok(())
}

/// Load all rows from a table via the raw backend.
///
/// Prefer [`permissions_named`] / [`groups_named`] (predicate queries) on hot
/// paths. Use this for list-all admin surfaces where a full scan is intentional.
/// Typed `Model::query` can drop trait fields (`name`) on some MEM/read-cache
/// paths; callers that need complete documents after a list scan decode here.
pub async fn raw_table_rows(table: &str, v: &Valence) -> anyhow::Result<Vec<serde_json::Value>> {
    let backend = v
        .backend_for_table(table)
        .map_err(|e| anyhow::anyhow!("resolve backend for {table}: {e}"))?;
    let rows = backend
        .execute_compiled_query(&valence::__internal::CompiledQuery {
            query_string: format!("SELECT * FROM {table}"),
            params: vec![],
        })
        .await
        .map_err(|e| anyhow::anyhow!("scan {table}: {e}"))?;
    Ok(rows)
}

/// Look up permissions by exact name (indexed predicate — not a full table scan).
pub async fn permissions_named(name: &str, v: &Valence) -> anyhow::Result<Vec<Permission>> {
    use valence::StringPredicate;

    Permission::query(v, valence::use_!(r"In **Gauge permissions**, we **list Permission** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors."))
        .where_name(StringPredicate::Equals(name.to_string()))
        .await
        .map_err(|e| anyhow::anyhow!("query permission by name: {e}"))
}

/// Look up groups by exact name (indexed predicate — not a full table scan).
pub async fn groups_named(name: &str, v: &Valence) -> anyhow::Result<Vec<PermissionGroup>> {
    use valence::StringPredicate;

    PermissionGroup::query(v, valence::use_!(r"In **Gauge permissions**, we **list Permission Group** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors."))
        .where_name(StringPredicate::Equals(name.to_string()))
        .await
        .map_err(|e| anyhow::anyhow!("query permission_group by name: {e}"))
}

/// `false` when ownership marks the row `pending_deletion` (noop deletion dispatcher).
async fn record_is_live(table: &str, id: &str, v: &Valence) -> anyhow::Result<bool> {
    let bare = valence::ownership::normalize_record_id_for_ownership(id);
    match valence::ownership::OwnershipService::pending_deletion_gate(table, &bare, v).await {
        Ok(()) => Ok(true),
        Err(valence::Error::PendingDeletion(_)) => Ok(false),
        Err(e) => Err(anyhow::anyhow!("ownership gate for {table}:{id}: {e}")),
    }
}

pub async fn get_permission_raw(id: &str, v: &Valence) -> anyhow::Result<Option<Permission>> {
    let backend = v
        .backend_for_table("permission")
        .map_err(|e| anyhow::anyhow!("resolve permission backend: {e}"))?;
    match valence::get_record(backend.as_ref(), "permission", id, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| anyhow::anyhow!("read permission: {e}"))?
    {
        None => Ok(None),
        Some(row) => {
            if !record_is_live("permission", id, v).await? {
                return Ok(None);
            }
            Ok(Some(
                serde_json::from_value(row)
                    .map_err(|e| anyhow::anyhow!("decode permission: {e}"))?,
            ))
        }
    }
}

pub async fn get_group_raw(id: &str, v: &Valence) -> anyhow::Result<Option<PermissionGroup>> {
    let backend = v
        .backend_for_table("permission_group")
        .map_err(|e| anyhow::anyhow!("resolve permission_group backend: {e}"))?;
    match valence::get_record(backend.as_ref(), "permission_group", id, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| anyhow::anyhow!("read permission_group: {e}"))?
    {
        None => Ok(None),
        Some(row) => {
            if !record_is_live("permission_group", id, v).await? {
                return Ok(None);
            }
            Ok(Some(serde_json::from_value(row).map_err(|e| {
                anyhow::anyhow!("decode permission_group: {e}")
            })?))
        }
    }
}

pub async fn get_request_raw(id: &str, v: &Valence) -> anyhow::Result<Option<PermissionRequest>> {
    let backend = v
        .backend_for_table("permission_request")
        .map_err(|e| anyhow::anyhow!("resolve permission_request backend: {e}"))?;
    match valence::get_record(backend.as_ref(), "permission_request", id, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| anyhow::anyhow!("read permission_request: {e}"))?
    {
        None => Ok(None),
        Some(row) => {
            Ok(Some(serde_json::from_value(row).map_err(|e| {
                anyhow::anyhow!("decode permission_request: {e}")
            })?))
        }
    }
}

pub async fn get_domain_raw(id: &str, v: &Valence) -> anyhow::Result<Option<PermissionDomain>> {
    let backend = v
        .backend_for_table("permission_domain")
        .map_err(|e| anyhow::anyhow!("resolve permission_domain backend: {e}"))?;
    match valence::get_record(backend.as_ref(), "permission_domain", id, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| anyhow::anyhow!("read permission_domain: {e}"))?
    {
        None => Ok(None),
        Some(row) => {
            if !record_is_live("permission_domain", id, v).await? {
                return Ok(None);
            }
            Ok(Some(serde_json::from_value(row).map_err(|e| {
                anyhow::anyhow!("decode permission_domain: {e}")
            })?))
        }
    }
}

pub fn user_principal_id(user_id: &str) -> String {
    format!("user:{}", canonical_user_id(user_id))
}

pub fn group_principal_id(group_id: &str) -> String {
    format!("permission_group:{group_id}")
}

pub fn principal_kind_from_record(r: &RecordId) -> Option<PrincipalKind> {
    match r.table() {
        "permission_user_principal" => Some(PrincipalKind::User),
        "permission_group_principal" => Some(PrincipalKind::Group),
        crate::service_users::SERVICE_USER_PRINCIPAL_TABLE => Some(PrincipalKind::ServiceUser),
        crate::broad_access::BROAD_PRINCIPAL_TABLE => {
            match crate::broad_access::BroadPrincipal::from_key(r.id()) {
                Some(crate::broad_access::BroadPrincipal::Everyone) => {
                    Some(PrincipalKind::Everyone)
                }
                Some(crate::broad_access::BroadPrincipal::AnyoneSignedIn) => {
                    Some(PrincipalKind::AnyoneSignedIn)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

pub async fn get_user_principal_raw(
    id: &str,
    v: &Valence,
) -> anyhow::Result<Option<PermissionUserPrincipal>> {
    let backend = v
        .backend_for_table("permission_user_principal")
        .map_err(|e| anyhow::anyhow!("resolve permission_user_principal backend: {e}"))?;
    match valence::get_record(backend.as_ref(), "permission_user_principal", id, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| anyhow::anyhow!("read permission_user_principal: {e}"))?
    {
        None => Ok(None),
        Some(row) => Ok(Some(serde_json::from_value(row).map_err(|e| {
            anyhow::anyhow!("decode permission_user_principal: {e}")
        })?)),
    }
}

pub async fn get_group_principal_raw(
    id: &str,
    v: &Valence,
) -> anyhow::Result<Option<PermissionGroupPrincipal>> {
    let backend = v
        .backend_for_table("permission_group_principal")
        .map_err(|e| anyhow::anyhow!("resolve permission_group_principal backend: {e}"))?;
    match valence::get_record(backend.as_ref(), "permission_group_principal", id, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| anyhow::anyhow!("read permission_group_principal: {e}"))?
    {
        None => Ok(None),
        Some(row) => Ok(Some(serde_json::from_value(row).map_err(|e| {
            anyhow::anyhow!("decode permission_group_principal: {e}")
        })?)),
    }
}

pub async fn ensure_user_principal(
    user_id: &str,
    system: &Valence,
) -> anyhow::Result<PermissionUserPrincipal> {
    let lookup = system;
    let user = lepton::generated::User::get(user_id, lookup, valence::use_!(r"In **Gauge permissions**, we **load User** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it."))
        .await?
        .ok_or_else(|| anyhow::anyhow!("User not found: {user_id}"))?;
    let user_thing = user
        .id()
        .ok_or_else(|| anyhow::anyhow!("User id missing: {user_id}"))?
        .clone();
    let principal_id = user_principal_id(user_id);
    if let Some(existing) = get_user_principal_raw(&principal_id, lookup).await? {
        return Ok(existing);
    }

    let principal = PermissionUserPrincipal::new(user_thing, canonical_user_id(user_id))?;
    Ok(PermissionUserPrincipal::upsert(&principal_id, principal, lookup, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission User Principal** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields.")).await?)
}

pub async fn ensure_group_principal(
    group_id: &str,
    system: &Valence,
) -> anyhow::Result<PermissionGroupPrincipal> {
    let lookup = system;
    let group = get_group_raw(group_id, lookup)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("permission_group", group_id))?;
    let group_thing = group
        .id()
        .ok_or_else(|| anyhow::anyhow!("Permission group id missing: {group_id}"))?
        .clone();
    let principal_id = group_principal_id(group_id);
    if let Some(existing) = get_group_principal_raw(&principal_id, lookup).await? {
        return Ok(existing);
    }

    let principal = PermissionGroupPrincipal::new(group_thing, group_id.to_string())?;
    Ok(PermissionGroupPrincipal::upsert(&principal_id, principal, lookup, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission Group Principal** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields.")).await?)
}

pub async fn principal_ref_from_record(
    rid: &RecordId,
    v: &Valence,
) -> anyhow::Result<Option<PrincipalRefDto>> {
    let principal_id = rid.id().to_string();
    if principal_id.is_empty() {
        return Ok(None);
    }

    match principal_kind_from_record(rid) {
        Some(PrincipalKind::User) => {
            let Some(principal) = get_user_principal_raw(&principal_id, v).await? else {
                return Ok(None);
            };
            let user_id = valence::extract_id_from_record(principal.user()).unwrap_or_default();
            if user_id.is_empty() {
                return Ok(None);
            }
            let label = match lepton::generated::User::get(&user_id, v, valence::use_!(r"In **Gauge permissions**, we **load User** so the application can decide what to do next in this workflow. The result is used by **Gauge permissions** logic—not necessarily displayed on a page unless that feature’s UI shows it.")).await {
                Ok(Some(u)) => crate::search_sources::user_principal_label(&u, &user_id, v).await,
                Ok(None) | Err(_) => user_id.clone(),
            };
            Ok(Some(PrincipalRefDto {
                kind: PrincipalKind::User,
                id: user_id,
                label,
                owner_label: None,
            }))
        }
        Some(PrincipalKind::Group) => {
            let Some(principal) = get_group_principal_raw(&principal_id, v).await? else {
                return Ok(None);
            };
            let group_id = valence::extract_id_from_record(principal.group()).unwrap_or_default();
            if group_id.is_empty() {
                return Ok(None);
            }
            let label = get_group_raw(&group_id, v)
                .await?
                .map_or_else(|| group_id.clone(), |g| g.name().clone());
            Ok(Some(PrincipalRefDto {
                kind: PrincipalKind::Group,
                id: group_id,
                label,
                owner_label: None,
            }))
        }
        Some(PrincipalKind::ServiceUser) => service_user_principal_ref(&principal_id, v).await,
        Some(PrincipalKind::Everyone | PrincipalKind::AnyoneSignedIn) => {
            Ok(crate::broad_access::BroadPrincipal::from_key(&principal_id)
                .map(broad_principal_ref))
        }
        None => Ok(None),
    }
}

/// Display reference for a broad principal: the key as the id, the label people read.
pub fn broad_principal_ref(principal: crate::broad_access::BroadPrincipal) -> PrincipalRefDto {
    let kind = match principal {
        crate::broad_access::BroadPrincipal::AnyoneSignedIn => PrincipalKind::AnyoneSignedIn,
        _ => PrincipalKind::Everyone,
    };
    PrincipalRefDto {
        kind,
        id: principal.key().to_string(),
        label: principal.label().to_string(),
        owner_label: None,
    }
}

/// Display label of the user who owns `account`: their profile name or email, the owner id when
/// the owner can't be loaded under `v`, and `None` when the service user has no owner.
pub async fn service_user_owner_label(
    account: &lepton::generated::ServiceUserAccount,
    v: &Valence,
) -> Option<String> {
    let owner_id = account
        .user()
        .and_then(|owner| valence::extract_id_from_record(owner).ok())?;
    match lepton::generated::User::get(&owner_id, v, valence::use_!(r"When **Gauge** shows a **service user** (in a group's member list or on an access request), we **load its owning user** so the page can show who owns the service user. People who may see that list or request see the owner's name; nothing else uses it.")).await {
        Ok(Some(owner)) => {
            Some(crate::search_sources::user_principal_label(&owner, &owner_id, v).await)
        }
        Ok(None) | Err(_) => Some(owner_id),
    }
}

/// Resolve a service user principal row to a display reference: the service user's handle as
/// the label and the owning user's label as `owner_label`. `None` when the principal or its
/// service user is gone or unreadable under `v`.
async fn service_user_principal_ref(
    principal_id: &str,
    v: &Valence,
) -> anyhow::Result<Option<PrincipalRefDto>> {
    let Some(row) = crate::actor_can_raw::raw_get_json(
        crate::service_users::SERVICE_USER_PRINCIPAL_TABLE,
        principal_id,
        v,
    )
    .await?
    else {
        return Ok(None);
    };
    let principal: crate::generated::PermissionServiceUserPrincipal = serde_json::from_value(row)?;
    let service_user_id =
        valence::extract_id_from_record(principal.service_user()).unwrap_or_default();
    if service_user_id.is_empty() {
        return Ok(None);
    }
    let Some(account) = lepton::generated::ServiceUserAccount::get(&service_user_id, v, valence::use_!(r"When **Gauge** shows the **members of a permission group**, we **load each service user member** so the group detail can show its handle and who owns it. Editors of the group see that list; nothing else uses it."))
        .await?
    else {
        return Ok(None);
    };
    let owner_label = service_user_owner_label(&account, v).await;
    Ok(Some(PrincipalRefDto {
        kind: PrincipalKind::ServiceUser,
        id: service_user_id,
        label: account.handle().clone(),
        owner_label,
    }))
}

pub const fn map_request_status(status: &PermissionRequestStatus) -> PermissionRequestStatusDto {
    match status {
        PermissionRequestStatus::Pending => PermissionRequestStatusDto::Pending,
        PermissionRequestStatus::Approved => PermissionRequestStatusDto::Approved,
        PermissionRequestStatus::Denied => PermissionRequestStatusDto::Denied,
        PermissionRequestStatus::Withdrawn => PermissionRequestStatusDto::Withdrawn,
    }
}

/// A permission key from a display name: each run of letters and digits becomes one word with
/// its first letter upper-cased, everything else is dropped. "Approve payroll runs" gives
/// `ApprovePayrollRuns`; "see 2fa codes" gives `See2faCodes`.
#[must_use]
pub fn pascal_case_key(display_name: &str) -> String {
    display_name
        .split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
        .map(|word| {
            let mut chars = word.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_uppercase().chain(chars).collect::<String>()
            })
        })
        .collect()
}

/// A user's display label (profile name or email) for `user_id`, or the bare id when the user
/// can't be loaded under `v`. `system` (history rows written by a System job) reads as "Gauge".
pub async fn user_label(user_id: &str, v: &Valence) -> String {
    let bare = canonical_user_id(user_id);
    if bare == SYSTEM_ACTOR_ID {
        return "Gauge".to_string();
    }
    match lepton::generated::User::get(&bare, v, valence::use_!(r"When **Gauge** shows **who did something or who holds access** (a request's requester, a change log row, a holder list), we **load that user** so the page shows their name instead of an id. People allowed to see that page see the name; nothing else uses it.")).await {
        Ok(Some(user)) => crate::search_sources::user_principal_label(&user, &bare, v).await,
        Ok(None) | Err(_) => bare,
    }
}

pub fn require_user_id(v: &Valence) -> anyhow::Result<String> {
    current_user_id(v).ok_or_else(|| anyhow::anyhow!("Authenticated user required"))
}

/// Actor id recorded for a group write: the signed-in user's id, or `"system"` for
/// [`valence::Actor::System`] (history stores it as `user:system`).
///
/// System counts as a super user on group writes. It is meant for jobs that start as System
/// (boot, Chronon), never for a request that elevated midway. Other actors without a user id
/// are refused as by [`require_user_id`].
pub fn require_writer_id(v: &Valence) -> anyhow::Result<String> {
    if v.actor().is_system() {
        return Ok(SYSTEM_ACTOR_ID.to_string());
    }
    require_user_id(v)
}

/// Id [`require_writer_id`] returns for [`valence::Actor::System`].
const SYSTEM_ACTOR_ID: &str = "system";

pub fn redact_user_principal_label(
    reference: PrincipalRefDto,
    reveal_email: bool,
) -> PrincipalRefDto {
    if reveal_email {
        return reference;
    }
    match reference.kind {
        PrincipalKind::User => PrincipalRefDto {
            label: reference.id.clone(),
            ..reference
        },
        PrincipalKind::ServiceUser => PrincipalRefDto {
            owner_label: None,
            ..reference
        },
        PrincipalKind::Group | PrincipalKind::Everyone | PrincipalKind::AnyoneSignedIn => reference,
    }
}

pub async fn require_actor_controls_owner_group(group_id: &str, v: &Valence) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    if actor_is_super_user(v).await? {
        return Ok(());
    }
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let Some(group) = get_group_raw(group_id, system).await? else {
        anyhow::bail!("Owner group not found: {group_id}");
    };
    if !group_has_owner_user(&group, &actor_candidates, system).await? {
        anyhow::bail!("Not authorized to use owner group: {group_id}");
    }
    Ok(())
}

/// The owner group a permission create makes when the caller names none: `Owners of
/// {display_name}`, owned by and containing the caller. One per permission, so each
/// permission's owners can change without touching another's. An existing group with the same
/// id is reused only when the caller already owns it; anyone else's group is never handed over.
pub async fn resolve_or_create_default_owner_group(
    user_id: &str,
    display_name: &str,
    key: &str,
    system: &Valence,
) -> anyhow::Result<PermissionGroup> {
    let key_fragment: String = key
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    // Keys that differ only in case or punctuation share a fragment, and a group outlives the
    // permission it was made for. Reuse the group only when the caller already owns it (a retry
    // of their own create); otherwise give this permission a fresh group of its own.
    let mut group_id = format!("owners_of_{key_fragment}");
    if let Some(existing) = get_group_raw(&group_id, system).await? {
        if group_has_owner_user(&existing, &user_id_candidates(user_id), system).await? {
            return Ok(existing);
        }
        group_id = format!("{group_id}_{}", uuid::Uuid::new_v4().simple());
    }

    let now = Utc::now();
    let group = PermissionGroup::new(
        None,
        None,
        None,
        format!("Owners of {display_name}"),
        Some(format!(
            "People who manage the **{display_name}** permission."
        )),
        now,
        now,
    )?;
    let created = PermissionGroup::upsert(&group_id, group, system, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission Group** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields.")).await?;
    if let Some(user) = get_user_by_actor_id(user_id, system).await? {
        let principal = ensure_user_principal(&record_pk_id(user.id()), system).await?;
        relate_first_owner(
            system,
            "permission_group_owner_principal",
            &require_model_id(created.id(), "group")?,
            &require_model_id(principal.id(), "principal")?,
            valence::use_!(r"When an operator **adds a group owner** in **Gauge**, we **write the owner edge** from the permission group to that principal so later checks know who can approve and edit. Operators see the updated owners on the group detail."),
        )
        .await?;
        let principal = ensure_user_principal(&record_pk_id(user.id()), system).await?;
        created
            .relate_to_member_record(&require_model_id(principal.id(), "principal")?, system, valence::use_!(r"When an operator **adds a group member** in **Gauge**, we **write the member edge** so that principal inherits the group's grants. Operators see the updated members on the group detail."))
            .await?;
    }
    Ok(created)
}

pub async fn persist_history_entry(
    v: &Valence,
    subject_kind: &str,
    subject_id: String,
    action: &str,
    actor_user_id: Option<String>,
    fields: Vec<HistoryDiffItemDto>,
) -> anyhow::Result<()> {
    persist_history_entry_with_note(
        v,
        subject_kind,
        subject_id,
        action,
        actor_user_id,
        fields,
        None,
    )
    .await
}

/// [`persist_history_entry`] with the note the actor left for the activity log, stored on every
/// row written.
pub async fn persist_history_entry_with_note(
    v: &Valence,
    subject_kind: &str,
    subject_id: String,
    _action: &str,
    actor_user_id: Option<String>,
    fields: Vec<HistoryDiffItemDto>,
    note: Option<String>,
) -> anyhow::Result<()> {
    use crate::side_effects::history_logger::append_history_row_with_note;
    use record_history::{history_edge_added, history_edge_removed, history_field_changed};

    let source = RecordId::new(subject_kind, &subject_id);
    let actor = actor_user_id.map(|uid| {
        let bare = valence::ownership::normalize_record_id_for_ownership(&uid);
        RecordId::new("user", bare)
    });

    for item in fields {
        let old_s = json_to_history_string(&item.old_value);
        let new_s = json_to_history_string(&item.new_value);
        let parts = if old_s.is_empty() && !new_s.is_empty() {
            history_edge_added(&item.field, &new_s)
        } else if !old_s.is_empty() && new_s.is_empty() {
            history_edge_removed(&item.field, &old_s)
        } else {
            history_field_changed(&item.field, &old_s, &new_s)
        };
        append_history_row_with_note(source.clone(), parts, actor.clone(), note.clone(), v).await?;
    }
    Ok(())
}

fn json_to_history_string(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::Null => String::new(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

pub async fn group_has_user(
    group: &PermissionGroup,
    user_ids: &[String],
    v: &Valence,
) -> anyhow::Result<bool> {
    let mut visited = std::collections::HashSet::new();
    let mut queue = vec![group.clone()];

    while let Some(current) = queue.pop() {
        let current_id = record_pk_id(current.id());
        if !visited.insert(current_id.clone()) {
            continue;
        }

        for owner in crate::bundle_admin::owners_for_access(
            &current_id,
            current.get_owners_record_ids(v, valence::use_!(r"When **Gauge** needs the **owners of a permission group**, we **follow the owner edges** so the product can show owners on the group detail or decide who may edit. Editors see that list; access checks use it only to allow or deny.")).await?,
            v,
        )
        .await?
        {
            let owner_id = owner.id().to_string();
            match principal_kind_from_record(&owner) {
                Some(PrincipalKind::User) => {
                    if let Some(principal) = get_user_principal_raw(&owner_id, v).await? {
                        let principal_user_id =
                            valence::extract_id_from_record(principal.user()).unwrap_or_default();
                        if user_ids.iter().any(|id| id == &principal_user_id) {
                            return Ok(true);
                        }
                    }
                }
                Some(PrincipalKind::Group) => {
                    if let Some(principal) = get_group_principal_raw(&owner_id, v).await? {
                        let group_id =
                            valence::extract_id_from_record(principal.group()).unwrap_or_default();
                        if let Some(child) = get_group_raw(&group_id, v).await? {
                            queue.push(child);
                        }
                    }
                }
                // Service users never count as people: they neither own nor inherit user checks.
                // Broad principals can't be group members or owners (Gauge refuses them).
                Some(
                    PrincipalKind::ServiceUser
                    | PrincipalKind::Everyone
                    | PrincipalKind::AnyoneSignedIn,
                )
                | None => {}
            }
        }

        // New trait-targeted principal membership path.
        for member in current.get_members_record_ids(v, valence::use_!(r"When **Gauge** needs the **members of a permission group**, we **follow the member edges** so the product can show members on the group detail or decide who inherits grants. Editors see that list; access checks use it only to allow or deny.")).await? {
            let member_id = member.id().to_string();
            match principal_kind_from_record(&member) {
                Some(PrincipalKind::User) => {
                    if let Some(principal) = get_user_principal_raw(&member_id, v).await? {
                        let principal_user_id =
                            valence::extract_id_from_record(principal.user()).unwrap_or_default();
                        if user_ids.iter().any(|id| id == &principal_user_id) {
                            return Ok(true);
                        }
                    }
                }
                Some(PrincipalKind::Group) => {
                    if let Some(principal) = get_group_principal_raw(&member_id, v).await? {
                        let group_id =
                            valence::extract_id_from_record(principal.group()).unwrap_or_default();
                        if let Some(child) = get_group_raw(&group_id, v).await? {
                            queue.push(child);
                        }
                    }
                }
                // Service users never count as people: they neither own nor inherit user checks.
                // Broad principals can't be group members or owners (Gauge refuses them).
                Some(
                    PrincipalKind::ServiceUser
                    | PrincipalKind::Everyone
                    | PrincipalKind::AnyoneSignedIn,
                )
                | None => {}
            }
        }
    }

    Ok(false)
}

pub async fn group_has_owner_user(
    group: &PermissionGroup,
    user_ids: &[String],
    v: &Valence,
) -> anyhow::Result<bool> {
    let mut visited = std::collections::HashSet::new();
    let mut queue = vec![group.clone()];
    while let Some(current) = queue.pop() {
        let current_id = record_pk_id(current.id());
        // On a group-seeded bundle's owners group, the admin group's members count as owners.
        if crate::bundle_admin::admin_member_counts_as_owner(&current_id, user_ids, v).await? {
            return Ok(true);
        }
        if !visited.insert(current_id) {
            continue;
        }
        for owner in current.get_owners_record_ids(v, valence::use_!(r"When **Gauge** needs the **owners of a permission group**, we **follow the owner edges** so the product can show owners on the group detail or decide who may edit. Editors see that list; access checks use it only to allow or deny.")).await? {
            let owner_id = owner.id().to_string();
            match principal_kind_from_record(&owner) {
                Some(PrincipalKind::User) => {
                    if let Some(principal) = get_user_principal_raw(&owner_id, v).await? {
                        let principal_user_id =
                            valence::extract_id_from_record(principal.user()).unwrap_or_default();
                        if user_ids.iter().any(|id| id == &principal_user_id) {
                            return Ok(true);
                        }
                    }
                }
                Some(PrincipalKind::Group) => {
                    if let Some(principal) = get_group_principal_raw(&owner_id, v).await? {
                        let group_id =
                            valence::extract_id_from_record(principal.group()).unwrap_or_default();
                        if let Some(nested_owner_group) = get_group_raw(&group_id, v).await? {
                            queue.push(nested_owner_group);
                        }
                    }
                }
                // Service users never count as people: they neither own nor inherit user checks.
                // Broad principals can't be group members or owners (Gauge refuses them).
                Some(
                    PrincipalKind::ServiceUser
                    | PrincipalKind::Everyone
                    | PrincipalKind::AnyoneSignedIn,
                )
                | None => {}
            }
        }
    }
    Ok(false)
}

pub async fn domain_has_owner_user(
    domain: &PermissionDomain,
    user_ids: &[String],
    v: &Valence,
) -> anyhow::Result<bool> {
    for owner in domain
        .get_owners_record_ids(
            v,
            valence::use_!(r"When **Gauge** needs the **owners of a permission domain**, we **follow the owner edges** so the product can show owners on the domain detail or decide who may edit. Editors see that list; access checks use it only to allow or deny."),
        )
        .await?
    {
        let owner_id = owner.id().to_string();
        match principal_kind_from_record(&owner) {
            Some(PrincipalKind::User) => {
                if let Some(principal) = get_user_principal_raw(&owner_id, v).await? {
                    let principal_user_id =
                        valence::extract_id_from_record(principal.user()).unwrap_or_default();
                    if user_ids.iter().any(|id| id == &principal_user_id) {
                        return Ok(true);
                    }
                }
            }
            Some(PrincipalKind::Group) => {
                if let Some(principal) = get_group_principal_raw(&owner_id, v).await? {
                    let group_id =
                        valence::extract_id_from_record(principal.group()).unwrap_or_default();
                    if let Some(nested_owner_group) = get_group_raw(&group_id, v).await? {
                        if group_has_owner_user(&nested_owner_group, user_ids, v).await? {
                            return Ok(true);
                        }
                    }
                }
            }
            // Service users never count as people: they neither own nor inherit user checks.
            Some(PrincipalKind::ServiceUser | PrincipalKind::Everyone | PrincipalKind::AnyoneSignedIn)
            | None => {}
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::pascal_case_key;

    #[test]
    fn pascal_case_key_joins_words_happy() {
        assert_eq!(
            pascal_case_key("Approve payroll runs"),
            "ApprovePayrollRuns"
        );
        assert_eq!(pascal_case_key("  see 2fa-codes! "), "See2faCodes");
        assert_eq!(pascal_case_key("Already Pascal"), "AlreadyPascal");
    }

    #[test]
    fn pascal_case_key_of_symbols_is_empty_sad() {
        assert_eq!(pascal_case_key(" -- "), "");
    }
}
