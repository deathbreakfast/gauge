//! Reusable privacy policy rules for permission-domain Valence schemas.

use async_trait::async_trait;
use std::any::Any;
use valence::{Actor, ActorContext, Error, PolicyEvaluator, PrivacyOperation, Valence};

use crate::generated::{
    Permission, PermissionDomain, PermissionGroup, PermissionGroupPrincipal, PermissionRequest,
    PermissionUserPrincipal,
};
use crate::super_user::SUPER_USER_GROUP_ID;

/// Privacy policy allowing group update/delete for owners, including owners
/// inherited transitively through nested owner groups.
#[derive(Debug, Clone)]
pub struct GroupOwnerRecursive;

#[async_trait]
impl PolicyEvaluator for GroupOwnerRecursive {
    fn name(&self) -> &'static str {
        "perm::GROUP_OWNER_RECURSIVE"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Allow group update/delete for recursive owners")
    }

    async fn evaluate(
        &self,
        op: PrivacyOperation,
        record: &serde_json::Value,
        actor: &dyn ActorContext,
        v: &Valence,
    ) -> valence::Result<bool> {
        let actor = actor_from_context(actor)?;
        group_owner_recursive(op, record, &actor, v).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Privacy policy allowing permission update/delete for the permission's owners
/// group, including owners inherited transitively through nested owner groups.
#[derive(Debug, Clone)]
pub struct PermissionOwnerRecursive;

#[async_trait]
impl PolicyEvaluator for PermissionOwnerRecursive {
    fn name(&self) -> &'static str {
        "perm::PERMISSION_OWNER_RECURSIVE"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Allow permission update/delete for recursive owners")
    }

    async fn evaluate(
        &self,
        op: PrivacyOperation,
        record: &serde_json::Value,
        actor: &dyn ActorContext,
        v: &Valence,
    ) -> valence::Result<bool> {
        let actor = actor_from_context(actor)?;
        permission_owner_recursive(op, record, &actor, v).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Privacy policy allowing domain update/delete for owners, including owners
/// inherited transitively through nested owner groups.
#[derive(Debug, Clone)]
pub struct DomainOwnerRecursive;

#[async_trait]
impl PolicyEvaluator for DomainOwnerRecursive {
    fn name(&self) -> &'static str {
        "perm::DOMAIN_OWNER_RECURSIVE"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Allow domain update/delete for recursive owners")
    }

    async fn evaluate(
        &self,
        op: PrivacyOperation,
        record: &serde_json::Value,
        actor: &dyn ActorContext,
        v: &Valence,
    ) -> valence::Result<bool> {
        let actor = actor_from_context(actor)?;
        domain_owner_recursive(op, record, &actor, v).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Shared [`GroupOwnerRecursive`] instance for use in schema `privacy_policies` declarations.
pub const GROUP_OWNER_RECURSIVE: GroupOwnerRecursive = GroupOwnerRecursive;
/// Shared [`PermissionOwnerRecursive`] instance for use in schema `privacy_policies` declarations.
pub const PERMISSION_OWNER_RECURSIVE: PermissionOwnerRecursive = PermissionOwnerRecursive;
/// Shared [`DomainOwnerRecursive`] instance for use in schema `privacy_policies` declarations.
pub const DOMAIN_OWNER_RECURSIVE: DomainOwnerRecursive = DomainOwnerRecursive;
/// Shared [`RequestTargetMaintainer`] instance for permission-request decide updates.
pub const REQUEST_TARGET_MAINTAINER: RequestTargetMaintainer = RequestTargetMaintainer;
/// Shared [`RequestRequesterWithdraw`] instance for withdrawing your own pending request.
pub const REQUEST_REQUESTER_WITHDRAW: RequestRequesterWithdraw = RequestRequesterWithdraw;
/// Shared [`SuperUserGroupMember`] instance for use in schema `privacy_policies` declarations.
pub const SUPER_USER_GROUP_MEMBER: SuperUserGroupMember = SuperUserGroupMember;
/// Shared [`RequestNamedServiceUserPrincipal`] instance for the service-user principal read policy.
pub const REQUEST_NAMED_SERVICE_USER_PRINCIPAL: RequestNamedServiceUserPrincipal =
    RequestNamedServiceUserPrincipal;

/// Shared [`HistoryAppend`] instance for the permission-history create policy.
pub const HISTORY_APPEND: HistoryAppend = HistoryAppend;

/// How long after a group or domain is created its `created` history entry is still accepted
/// without an owner edge.
const NEW_GROUP_HISTORY_WINDOW: chrono::Duration = chrono::Duration::seconds(30);

/// Allow a history row to be appended when the actor could update its source.
///
/// A group's or domain's own `created` entry is also allowed when it is attributed to the
/// actor, the record has no owner yet and was created within [`NEW_GROUP_HISTORY_WINDOW`].
///
/// A self-removal row is also allowed: the actor dropping their own member, owner or
/// direct-grant edge, written while that edge still exists (see `self_removal_row`).
///
/// An invite claim row is also allowed: the actor swapping an `invite:<hash>` placeholder for
/// themselves on a permission's allow list or a group's owners, while that edge still exists
/// and their verified primary email hashes to `<hash>` (see `invite_claim_row`).
///
/// `defer_to_edge` evaluates the source's Update policy, and a group's or domain's creation
/// history is written inside its `create`, before the creator's owner edge exists. The
/// creator is therefore not yet an owner; the ownerless exception covers that one entry and
/// closes as soon as the first owner edge is written.
#[derive(Debug, Clone)]
pub struct HistoryAppend;

#[async_trait]
impl PolicyEvaluator for HistoryAppend {
    fn name(&self) -> &'static str {
        "perm::HISTORY_APPEND"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Allow history create when the actor can update the source, logs a new group's or domain's creation, logs the actor leaving, or logs the actor claiming an email invite sent to them")
    }

    async fn evaluate(
        &self,
        op: PrivacyOperation,
        record: &serde_json::Value,
        actor: &dyn ActorContext,
        v: &Valence,
    ) -> valence::Result<bool> {
        let actor = actor_from_context(actor)?;
        if actor.is_system() {
            return Ok(true);
        }
        if !matches!(op, PrivacyOperation::Create) {
            return Ok(false);
        }
        let Some((table, id)) = record.get("source").and_then(target_table_and_id) else {
            return Ok(false);
        };
        if self_removal_row(record, &table, &id, &actor, v).await? {
            return Ok(true);
        }
        if invite_claim_row(record, &table, &id, &actor, v).await? {
            return Ok(true);
        }
        let source = serde_json::json!({ "id": format!("{table}:{id}") });
        match table.as_str() {
            "permission_group" => {
                if group_owner_recursive(PrivacyOperation::Update, &source, &actor, v).await? {
                    return Ok(true);
                }
                if !creation_row_by_actor(record, &actor) {
                    return Ok(false);
                }
                new_ownerless_source(&table, &id, v).await
            }
            "permission" => {
                permission_owner_recursive(PrivacyOperation::Update, &source, &actor, v).await
            }
            "permission_domain" => {
                if domain_owner_recursive(PrivacyOperation::Update, &source, &actor, v).await? {
                    return Ok(true);
                }
                if !creation_row_by_actor(record, &actor) {
                    return Ok(false);
                }
                new_ownerless_source(&table, &id, v).await
            }
            _ => Ok(false),
        }
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// `true` when `record` is a `created` history row attributed to `actor`.
fn creation_row_by_actor(record: &serde_json::Value, actor: &Actor) -> bool {
    let candidates = actor_candidates(actor);
    let by_actor = record
        .get("actor")
        .and_then(target_table_and_id)
        .is_some_and(|(_, row_actor)| candidates.contains(&row_actor));
    by_actor && record.get("field_name").and_then(|f| f.as_str()) == Some("created")
}

/// `true` when the group or domain `table:id` was created within [`NEW_GROUP_HISTORY_WINDOW`]
/// and has no owner edge yet: the window in which its own `created` entry is written.
async fn new_ownerless_source(table: &str, id: &str, v: &Valence) -> valence::Result<bool> {
    let Some(row) = raw_get_json(table, id, v)
        .await
        .map_err(|e| Error::Privacy(format!("Policy lookup failed for {table}:{id}: {e}")))?
    else {
        return Ok(false);
    };
    let decode = |e: serde_json::Error| {
        Error::Privacy(format!("Policy decode failed for {table}:{id}: {e}"))
    };
    let owner_lookup = |e: anyhow::Error| {
        Error::Privacy(format!("Policy owner lookup failed for {table}:{id}: {e}"))
    };
    let now = chrono::Utc::now();
    if table == "permission_domain" {
        let domain: PermissionDomain = serde_json::from_value(row).map_err(decode)?;
        if now.signed_duration_since(*domain.created_at()) > NEW_GROUP_HISTORY_WINDOW {
            return Ok(false);
        }
        return domain_has_no_owner(&domain, v).await.map_err(owner_lookup);
    }
    let group: PermissionGroup = serde_json::from_value(row).map_err(decode)?;
    if now.signed_duration_since(*group.created_at()) > NEW_GROUP_HISTORY_WINDOW {
        return Ok(false);
    }
    group_has_no_owner(&group, v).await.map_err(owner_lookup)
}

/// Edge table behind a self-removal history row, by its source table and `field_name`.
fn self_removal_edge(table: &str, field: &str) -> Option<&'static str> {
    match (table, field) {
        ("permission_group", "member_users") => Some("permission_group_member_principal"),
        ("permission_group", "owner_users") => Some("permission_group_owner_principal"),
        ("permission", "granted_users") => Some("permission_allowed_principal"),
        _ => None,
    }
}

/// `true` when `record` logs the actor removing their own member, owner or direct-grant
/// edge, and that edge still exists. Self-removal writes its history before the edge goes,
/// so a caller can't log a removal for an edge they never held.
async fn self_removal_row(
    record: &serde_json::Value,
    table: &str,
    id: &str,
    actor: &Actor,
    v: &Valence,
) -> valence::Result<bool> {
    let field = record
        .get("field_name")
        .and_then(|f| f.as_str())
        .unwrap_or_default();
    let Some(edge) = self_removal_edge(table, field) else {
        return Ok(false);
    };
    let candidates = actor_candidates(actor);
    let removes_actor = record
        .get("old_value")
        .and_then(|o| o.as_str())
        .is_some_and(|old| candidates.iter().any(|c| c == old));
    let cleared = record
        .get("new_value")
        .and_then(|n| n.as_str())
        .is_some_and(str::is_empty);
    let by_actor = record
        .get("actor")
        .and_then(target_table_and_id)
        .is_some_and(|(_, row_actor)| candidates.contains(&row_actor));
    if !(removes_actor && cleared && by_actor) {
        return Ok(false);
    }
    let backend = v
        .backend_for_table(table)
        .map_err(|e| Error::Privacy(format!("Policy backend lookup failed for {table}: {e}")))?;
    let targets = backend
        .get_edge_targets(&valence::RecordId::new(table, id), edge)
        .await
        .map_err(|e| Error::Privacy(format!("Policy edge lookup failed for {table}:{id}: {e}")))?;
    Ok(candidates.iter().any(|c| {
        let principal = valence::RecordId::new("permission_user_principal", format!("user:{c}"));
        targets.contains(&principal)
    }))
}

/// Prefix of the `old_value` a claim history row names: `invite:<email hash>`.
pub const INVITE_CLAIM_PREFIX: &str = "invite:";

/// Table of the placeholder principal an email invite grants to.
pub const INVITE_PRINCIPAL_TABLE: &str = "permission_invite_principal";

/// Edge behind a claim history row, by its source table and `field_name`.
fn invite_claim_edge(table: &str, field: &str) -> Option<&'static str> {
    match (table, field) {
        ("permission", "granted_users") => Some("permission_allowed_principal"),
        ("permission_group", "owner_users") => Some("permission_group_owner_principal"),
        _ => None,
    }
}

/// `true` when `record` logs the actor claiming an email invite: it swaps `invite:<hash>`
/// for the actor's own id, the actor wrote it, the invite's edge on the source still exists,
/// and the actor's verified primary email hashes to `<hash>`. Claims write their history
/// before the edges change, so a caller can't log a claim for an invite that isn't theirs
/// or no longer exists.
async fn invite_claim_row(
    record: &serde_json::Value,
    table: &str,
    id: &str,
    actor: &Actor,
    v: &Valence,
) -> valence::Result<bool> {
    let field = record
        .get("field_name")
        .and_then(|f| f.as_str())
        .unwrap_or_default();
    let Some(edge) = invite_claim_edge(table, field) else {
        return Ok(false);
    };
    let Some(hash) = record
        .get("old_value")
        .and_then(|o| o.as_str())
        .and_then(|old| old.strip_prefix(INVITE_CLAIM_PREFIX))
    else {
        return Ok(false);
    };
    let candidates = actor_candidates(actor);
    let to_actor = record
        .get("new_value")
        .and_then(|n| n.as_str())
        .is_some_and(|new| candidates.iter().any(|c| c == new));
    let by_actor = record
        .get("actor")
        .and_then(target_table_and_id)
        .is_some_and(|(_, row_actor)| candidates.contains(&row_actor));
    let Some(user_id) = actor.user_id() else {
        return Ok(false);
    };
    if !(to_actor && by_actor) {
        return Ok(false);
    }
    if lepton_identity::invites::verified_primary_email_hash_raw(user_id, v)
        .await?
        .as_deref()
        != Some(hash)
    {
        return Ok(false);
    }
    let backend = v
        .backend_for_table(table)
        .map_err(|e| Error::Privacy(format!("Policy backend lookup failed for {table}: {e}")))?;
    let targets = backend
        .get_edge_targets(&valence::RecordId::new(table, id), edge)
        .await
        .map_err(|e| Error::Privacy(format!("Policy edge lookup failed for {table}:{id}: {e}")))?;
    Ok(targets.contains(&valence::RecordId::new(INVITE_PRINCIPAL_TABLE, hash)))
}

/// Allow permission-request **update** (decide) when the actor maintains the request target.
#[derive(Debug, Clone)]
pub struct RequestTargetMaintainer;

#[async_trait]
impl PolicyEvaluator for RequestTargetMaintainer {
    fn name(&self) -> &'static str {
        "perm::REQUEST_TARGET_MAINTAINER"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Allow request decide when actor maintains the target permission or group")
    }

    async fn evaluate(
        &self,
        op: PrivacyOperation,
        record: &serde_json::Value,
        actor: &dyn ActorContext,
        v: &Valence,
    ) -> valence::Result<bool> {
        let actor = actor_from_context(actor)?;
        if actor.is_system() {
            return Ok(true);
        }
        if !matches!(op, PrivacyOperation::Update) {
            return Ok(false);
        }
        let user_ids = actor_candidates(&actor);
        if user_ids.is_empty() {
            return Ok(false);
        }
        let Some(target) = record.get("target") else {
            return Ok(false);
        };
        actor_maintains_target(target, &user_ids, v).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Lets a request's requester update it while it is pending or withdrawn, so
/// [`crate::service::withdraw_request`] runs as the requester's own session.
///
/// It refuses a row that reads approved or denied, so the requester can't record a decision.
/// Approving never grants access by itself either: the grant is a separate write that needs
/// the target's maintainers.
#[derive(Debug, Clone, Copy)]
pub struct RequestRequesterWithdraw;

#[async_trait]
impl PolicyEvaluator for RequestRequesterWithdraw {
    fn name(&self) -> &'static str {
        "perm::REQUEST_REQUESTER_WITHDRAW"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Allow the requester to withdraw their own pending request")
    }

    async fn evaluate(
        &self,
        op: PrivacyOperation,
        record: &serde_json::Value,
        actor: &dyn ActorContext,
        _v: &Valence,
    ) -> valence::Result<bool> {
        if !matches!(op, PrivacyOperation::Update) {
            return Ok(false);
        }
        let actor = actor_from_context(actor)?;
        let user_ids = actor_candidates(&actor);
        if user_ids.is_empty() {
            return Ok(false);
        }
        let status = record.get("status").and_then(serde_json::Value::as_str);
        if !matches!(status, Some("PENDING" | "WITHDRAWN")) {
            return Ok(false);
        }
        let Some((table, id)) = record.get("requestor").and_then(target_table_and_id) else {
            return Ok(false);
        };
        Ok(table == "user" && user_ids.iter().any(|candidate| candidate == &id))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// `true` when `user_ids` recursively own the permission or group named by `target`
/// (a request's `target` record value). Raw reads only; no System elevate.
async fn actor_maintains_target(
    target: &serde_json::Value,
    user_ids: &[String],
    v: &Valence,
) -> valence::Result<bool> {
    let Some((table, id)) = target_table_and_id(target) else {
        return Ok(false);
    };
    match table.as_str() {
        "permission" => {
            let Some(row) = raw_get_json("permission", &id, v).await.map_err(|e| {
                Error::Privacy(format!(
                    "Policy request target permission lookup failed: {e}"
                ))
            })?
            else {
                return Ok(false);
            };
            let permission: Permission = serde_json::from_value(row).map_err(|e| {
                Error::Privacy(format!("Policy request target permission decode: {e}"))
            })?;
            let owners_group_id =
                valence::extract_id_from_record(permission.owners_group()).unwrap_or_default();
            if owners_group_id.is_empty() {
                return Ok(false);
            }
            let Some(row) = raw_get_json("permission_group", &owners_group_id, v)
                .await
                .map_err(|e| {
                    Error::Privacy(format!("Policy request target owners_group failed: {e}"))
                })?
            else {
                return Ok(false);
            };
            let owners_group: PermissionGroup = serde_json::from_value(row).map_err(|e| {
                Error::Privacy(format!("Policy request target owners_group decode: {e}"))
            })?;
            group_has_recursive_owner(&owners_group, user_ids, v)
                .await
                .map_err(|e| Error::Privacy(format!("Policy request target recursion: {e}")))
        }
        "permission_group" => {
            let Some(row) = raw_get_json("permission_group", &id, v)
                .await
                .map_err(|e| {
                    Error::Privacy(format!("Policy request target group lookup failed: {e}"))
                })?
            else {
                return Ok(false);
            };
            let group: PermissionGroup = serde_json::from_value(row)
                .map_err(|e| Error::Privacy(format!("Policy request target group decode: {e}")))?;
            group_has_recursive_owner(&group, user_ids, v)
                .await
                .map_err(|e| Error::Privacy(format!("Policy request target recursion: {e}")))
        }
        _ => Ok(false),
    }
}

fn target_table_and_id(target: &serde_json::Value) -> Option<(String, String)> {
    if let Some(s) = target.as_str() {
        let (table, id) = s.split_once(':')?;
        return Some((table.to_string(), id.to_string()));
    }
    let obj = target.as_object()?;
    let table = obj
        .get("table")
        .and_then(|v| v.as_str())
        .map(ToString::to_string)?;
    let id = if let Some(s) = obj.get("id").and_then(|v| v.as_str()) {
        s.to_string()
    } else {
        obj.get("id")
            .and_then(|v| v.as_object())
            .and_then(|inner| inner.get("String"))
            .and_then(|v| v.as_str())
            .map(ToString::to_string)?
    };
    Some((table, id))
}

/// Privacy policy allowing access for any actor in the hard-coded Super User group
/// (see [`crate::super_user`]), including membership inherited through nested groups.
#[derive(Debug, Clone)]
pub struct SuperUserGroupMember;

#[async_trait]
impl PolicyEvaluator for SuperUserGroupMember {
    fn name(&self) -> &'static str {
        "perm::SUPER_USER_GROUP_MEMBER"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Allow actors in the hard-coded Super User group")
    }

    async fn evaluate(
        &self,
        _op: PrivacyOperation,
        _record: &serde_json::Value,
        actor: &dyn ActorContext,
        v: &Valence,
    ) -> valence::Result<bool> {
        let actor = actor_from_context(actor)?;
        actor_in_super_user_group(&actor, v).await
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Allow a request target's maintainer to **read** the service user a request is for.
///
/// Allows read of a `permission_service_user_principal` when a `permission_request` whose
/// `on_behalf_of` points at this principal has a target the actor maintains. The request carries
/// the owner's consent, so the read needs neither the lepton service-user visibility nor
/// `Actor::System`.
///
/// Defence in depth: the principal read policy also allows `AUTHENTICATED`, so today this rule
/// never changes an outcome. It keeps the maintainer's read working if that rule is tightened.
/// Approval itself relies on the approve path skipping the lepton visibility check, not on this.
#[derive(Debug, Clone)]
pub struct RequestNamedServiceUserPrincipal;

#[async_trait]
impl PolicyEvaluator for RequestNamedServiceUserPrincipal {
    fn name(&self) -> &'static str {
        "perm::REQUEST_NAMED_SERVICE_USER_PRINCIPAL"
    }

    fn description(&self) -> Option<&'static str> {
        Some("Allow principal read to the maintainer of a target a request names it for")
    }

    async fn evaluate(
        &self,
        op: PrivacyOperation,
        record: &serde_json::Value,
        actor: &dyn ActorContext,
        v: &Valence,
    ) -> valence::Result<bool> {
        let actor = actor_from_context(actor)?;
        if actor.is_system() {
            return Ok(true);
        }
        if !matches!(op, PrivacyOperation::Read) {
            return Ok(false);
        }
        let user_ids = actor_candidates(&actor);
        if user_ids.is_empty() {
            return Ok(false);
        }
        let Some(principal_id) = record_id(record) else {
            return Ok(false);
        };
        let targets = request_targets_naming_principal(&principal_id, v)
            .await
            .map_err(|e| {
                Error::Privacy(format!("Policy principal-by-request lookup failed: {e}"))
            })?;
        for target in &targets {
            if actor_maintains_target(target, &user_ids, v).await? {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// The `target` record values of every request whose `on_behalf_of` names `principal_id`.
///
/// Filters on `on_behalf_of` in the query (the typed builder emits backend-correct record
/// equality), so a principal read never scans the whole request table. The typed query applies
/// `permission_request`'s read policies, none of which read principal rows, so it can't recurse
/// back into this rule.
async fn request_targets_naming_principal(
    principal_id: &str,
    v: &Valence,
) -> anyhow::Result<Vec<serde_json::Value>> {
    let bare = principal_id.rsplit(':').next().unwrap_or(principal_id);
    let principal = valence::RecordId::new(
        "permission_service_user_principal",
        format!(
            "{}{bare}",
            lepton_identity::service_users::SERVICE_USER_PREFIX
        ),
    );
    let rows = PermissionRequest::query(v, valence::use_!(r"When **Gauge** decides whether a maintainer may **read a service user's principal through an access request**, we **look up the requests filed on behalf of that service user** and check who maintains each one's target. Used only to allow or deny the read; nothing is shown."))
        .where_on_behalf_of(valence::RecordPredicate::Equals(principal))
        .await?;
    Ok(rows
        .iter()
        .map(|row| serde_json::json!(format!("{}:{}", row.target().table(), row.target().id())))
        .collect())
}

fn actor_from_context(actor: &dyn ActorContext) -> valence::Result<Actor> {
    serde_json::from_value(actor.actor_json().clone())
        .map_err(|e| Error::Internal(format!("invalid actor context: {e}")))
}

fn actor_candidates(actor: &Actor) -> Vec<String> {
    let mut out = Vec::new();
    let Some(user_id) = actor.user_id() else {
        return out;
    };
    out.push(user_id.to_string());
    if let Some((_, id)) = user_id.split_once(':') {
        out.push(id.to_string());
    }
    out.sort();
    out.dedup();
    out
}

fn model_pk_id(opt: Option<&valence::RecordId>) -> String {
    opt.and_then(|r| valence::extract_id_from_record(r).ok())
        .unwrap_or_default()
}

fn record_id(record: &serde_json::Value) -> Option<String> {
    if let Some(id) = record.get("id").and_then(|v| v.as_str()) {
        if let Some((_, bare)) = id.split_once(':') {
            return Some(bare.to_string());
        }
        return Some(id.to_string());
    }

    if let Some(obj) = record.get("id").and_then(|v| v.as_object()) {
        if let Some(thing_id) = obj.get("id") {
            if let Some(s) = thing_id.as_str() {
                return Some(s.to_string());
            }
            if let Some(inner) = thing_id.as_object() {
                if let Some(s) = inner.get("String").and_then(|v| v.as_str()) {
                    return Some(s.to_string());
                }
                if let Some(n) = inner.get("Number").and_then(serde_json::Value::as_i64) {
                    return Some(n.to_string());
                }
            }
        }
        if let Some(s) = obj.get("String").and_then(|v| v.as_str()) {
            return Some(s.to_string());
        }
    }

    None
}

async fn raw_get_json(
    table: &str,
    id: &str,
    v: &Valence,
) -> anyhow::Result<Option<serde_json::Value>> {
    let backend = v
        .backend_for_table(table)
        .map_err(|e| anyhow::anyhow!("resolve {table} backend: {e}"))?;
    valence::get_record(backend.as_ref(), table, id, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| anyhow::anyhow!("read {table}: {e}"))
}

async fn group_has_recursive_owner(
    group: &PermissionGroup,
    user_ids: &[String],
    v: &Valence,
) -> anyhow::Result<bool> {
    // Raw backend walks — same as service `group_has_owner_user` — so policy
    // evaluation does not re-enter typed privacy for principal hops.
    let mut visited = std::collections::HashSet::new();
    let mut queue = vec![group.clone()];

    while let Some(current) = queue.pop() {
        let current_id = model_pk_id(current.id());
        // On a group-seeded bundle's owners group, the admin group's members count as owners.
        if crate::bundle_admin::admin_member_counts_as_owner(&current_id, user_ids, v).await? {
            return Ok(true);
        }
        if !visited.insert(current_id) {
            continue;
        }

        for owner in current.get_owners_record_ids(v, valence::use_!(r"When **Gauge** needs the **owners of a permission group**, we **follow the owner edges** so the product can show owners on the group detail or decide who may edit. Editors see that list; access checks use it only to allow or deny.")).await? {
            let owner_id = owner.id().to_string();
            match owner.table() {
                "permission_user_principal" => {
                    if let Some(row) =
                        raw_get_json("permission_user_principal", &owner_id, v).await?
                    {
                        let principal: PermissionUserPrincipal = serde_json::from_value(row)?;
                        let owner_user_id =
                            valence::extract_id_from_record(principal.user()).unwrap_or_default();
                        if user_ids.iter().any(|id| id == &owner_user_id) {
                            return Ok(true);
                        }
                    }
                }
                "permission_group_principal" => {
                    if let Some(row) =
                        raw_get_json("permission_group_principal", &owner_id, v).await?
                    {
                        let principal: PermissionGroupPrincipal = serde_json::from_value(row)?;
                        let owner_group_id =
                            valence::extract_id_from_record(principal.group()).unwrap_or_default();
                        if let Some(row) =
                            raw_get_json("permission_group", &owner_group_id, v).await?
                        {
                            let owner_group: PermissionGroup = serde_json::from_value(row)?;
                            queue.push(owner_group);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(false)
}

async fn group_owner_recursive(
    op: PrivacyOperation,
    record: &serde_json::Value,
    actor: &Actor,
    v: &Valence,
) -> valence::Result<bool> {
    if actor.is_system() {
        return Ok(true);
    }
    if !matches!(op, PrivacyOperation::Update | PrivacyOperation::Delete) {
        return Ok(false);
    }

    let user_ids = actor_candidates(actor);
    if user_ids.is_empty() {
        return Ok(false);
    }
    let Some(group_id) = record_id(record) else {
        return Ok(false);
    };

    let Some(row) = raw_get_json("permission_group", &group_id, v)
        .await
        .map_err(|e| Error::Privacy(format!("Policy lookup failed for group {group_id}: {e}")))?
    else {
        return Ok(false);
    };
    let group: PermissionGroup = serde_json::from_value(row)
        .map_err(|e| Error::Privacy(format!("Policy group decode failed for {group_id}: {e}")))?;

    group_has_recursive_owner(&group, &user_ids, v)
        .await
        .map_err(|e| Error::Privacy(format!("Policy recursion failed for group {group_id}: {e}")))
}

async fn group_has_no_owner(group: &PermissionGroup, v: &Valence) -> anyhow::Result<bool> {
    let owners = group
        .get_owners_record_ids(v, valence::use_!(r"When **Gauge** checks whether a **new permission group has an owner yet**, we **follow its owner edges** so only the creator's first history entry is accepted. Nobody sees this check; it only allows or denies the write."))
        .await?;
    Ok(owners.is_empty())
}

async fn domain_has_no_owner(domain: &PermissionDomain, v: &Valence) -> anyhow::Result<bool> {
    let owners = domain
        .get_owners_record_ids(v, valence::use_!(r"When **Gauge** checks whether a **new permission domain has an owner yet**, we **follow its owner edges** so only the creator's first history entry is accepted. Nobody sees this check; it only allows or denies the write."))
        .await?;
    Ok(owners.is_empty())
}

async fn domain_owner_recursive(
    op: PrivacyOperation,
    record: &serde_json::Value,
    actor: &Actor,
    v: &Valence,
) -> valence::Result<bool> {
    if actor.is_system() {
        return Ok(true);
    }
    if !matches!(op, PrivacyOperation::Update | PrivacyOperation::Delete) {
        return Ok(false);
    }

    let user_ids = actor_candidates(actor);
    if user_ids.is_empty() {
        return Ok(false);
    }
    let Some(domain_id) = record_id(record) else {
        return Ok(false);
    };

    let Some(row) = raw_get_json("permission_domain", &domain_id, v)
        .await
        .map_err(|e| Error::Privacy(format!("Policy lookup failed for domain {domain_id}: {e}")))?
    else {
        return Ok(false);
    };
    let domain: PermissionDomain = serde_json::from_value(row)
        .map_err(|e| Error::Privacy(format!("Policy domain decode failed for {domain_id}: {e}")))?;

    domain_has_recursive_owner(&domain, &user_ids, v)
        .await
        .map_err(|e| {
            Error::Privacy(format!(
                "Policy recursion failed for domain {domain_id}: {e}"
            ))
        })
}

async fn domain_has_recursive_owner(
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
        match owner.table() {
            "permission_user_principal" => {
                if let Some(row) = raw_get_json("permission_user_principal", &owner_id, v).await? {
                    let principal: PermissionUserPrincipal = serde_json::from_value(row)?;
                    let owner_user_id =
                        valence::extract_id_from_record(principal.user()).unwrap_or_default();
                    if user_ids.iter().any(|id| id == &owner_user_id) {
                        return Ok(true);
                    }
                }
            }
            "permission_group_principal" => {
                if let Some(row) = raw_get_json("permission_group_principal", &owner_id, v).await? {
                    let principal: PermissionGroupPrincipal = serde_json::from_value(row)?;
                    let owner_group_id =
                        valence::extract_id_from_record(principal.group()).unwrap_or_default();
                    if let Some(row) = raw_get_json("permission_group", &owner_group_id, v).await? {
                        let owner_group: PermissionGroup = serde_json::from_value(row)?;
                        if group_has_recursive_owner(&owner_group, user_ids, v).await? {
                            return Ok(true);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

async fn permission_owner_recursive(
    op: PrivacyOperation,
    record: &serde_json::Value,
    actor: &Actor,
    v: &Valence,
) -> valence::Result<bool> {
    if actor.is_system() {
        return Ok(true);
    }
    if !matches!(op, PrivacyOperation::Update | PrivacyOperation::Delete) {
        return Ok(false);
    }

    let user_ids = actor_candidates(actor);
    if user_ids.is_empty() {
        return Ok(false);
    }
    let Some(permission_id) = record_id(record) else {
        return Ok(false);
    };

    let Some(row) = raw_get_json("permission", &permission_id, v)
        .await
        .map_err(|e| {
            Error::Privacy(format!(
                "Policy lookup failed for permission {permission_id}: {e}"
            ))
        })?
    else {
        return Ok(false);
    };
    let permission: Permission = serde_json::from_value(row).map_err(|e| {
        Error::Privacy(format!(
            "Policy permission decode failed for {permission_id}: {e}"
        ))
    })?;

    let owners_group_id =
        valence::extract_id_from_record(permission.owners_group()).unwrap_or_default();
    if owners_group_id.is_empty() {
        return Ok(false);
    }
    let Some(row) = raw_get_json("permission_group", &owners_group_id, v)
        .await
        .map_err(|e| {
            Error::Privacy(format!(
                "Policy owners_group lookup failed for permission {permission_id}: {e}"
            ))
        })?
    else {
        return Ok(false);
    };
    let owners_group: PermissionGroup = serde_json::from_value(row).map_err(|e| {
        Error::Privacy(format!(
            "Policy owners_group decode failed for permission {permission_id}: {e}"
        ))
    })?;

    group_has_recursive_owner(&owners_group, &user_ids, v)
        .await
        .map_err(|e| {
            Error::Privacy(format!(
                "Policy recursion failed for permission {permission_id}: {e}"
            ))
        })
}

async fn actor_in_super_user_group(actor: &Actor, v: &Valence) -> valence::Result<bool> {
    if actor.is_system() {
        return Ok(true);
    }
    let user_ids = actor_candidates(actor);
    if user_ids.is_empty() {
        return Ok(false);
    }

    let system = v;
    // Raw read: typed get can drop trait fields under in-memory backends.
    let backend = system
        .backend_for_table("permission_group")
        .map_err(|e| Error::Privacy(format!("Policy super-group backend resolve failed: {e}")))?;
    let Some(row) = valence::get_record(backend.as_ref(), "permission_group", SUPER_USER_GROUP_ID, valence::use_!(r"When **Gauge** needs a **permission control-plane row by id**, we **read that record from storage** so the service can continue with the right domain, group, permission, or principal. The app uses the row for that workflow."))
        .await
        .map_err(|e| Error::Privacy(format!("Policy super-group lookup failed: {e}")))?
    else {
        return Ok(false);
    };
    let group: PermissionGroup = serde_json::from_value(row)
        .map_err(|e| Error::Privacy(format!("Policy super-group decode failed: {e}")))?;

    group_has_recursive_member(&group, &user_ids, system)
        .await
        .map_err(|e| Error::Privacy(format!("Policy super-group recursion failed: {e}")))
}

async fn group_has_recursive_member(
    group: &PermissionGroup,
    user_ids: &[String],
    v: &Valence,
) -> anyhow::Result<bool> {
    // Raw walks only — typed PermissionGroup::get re-enters SUPER_USER always_allow
    // and stack-overflows.
    let mut visited = std::collections::HashSet::new();
    let mut queue = vec![group.clone()];

    while let Some(current) = queue.pop() {
        let current_id = model_pk_id(current.id());
        if !visited.insert(current_id) {
            continue;
        }

        for owner in current.get_owners_record_ids(v, valence::use_!(r"When **Gauge** needs the **owners of a permission group**, we **follow the owner edges** so the product can show owners on the group detail or decide who may edit. Editors see that list; access checks use it only to allow or deny.")).await? {
            let owner_id = owner.id().to_string();
            match owner.table() {
                "permission_user_principal" => {
                    if let Some(row) =
                        raw_get_json("permission_user_principal", &owner_id, v).await?
                    {
                        let principal: PermissionUserPrincipal = serde_json::from_value(row)?;
                        let owner_user_id =
                            valence::extract_id_from_record(principal.user()).unwrap_or_default();
                        if user_ids.iter().any(|id| id == &owner_user_id) {
                            return Ok(true);
                        }
                    }
                }
                "permission_group_principal" => {
                    if let Some(row) =
                        raw_get_json("permission_group_principal", &owner_id, v).await?
                    {
                        let principal: PermissionGroupPrincipal = serde_json::from_value(row)?;
                        let owner_group_id =
                            valence::extract_id_from_record(principal.group()).unwrap_or_default();
                        if let Some(row) =
                            raw_get_json("permission_group", &owner_group_id, v).await?
                        {
                            queue.push(serde_json::from_value(row)?);
                        }
                    }
                }
                _ => {}
            }
        }

        for member in current.get_members_record_ids(v, valence::use_!(r"When **Gauge** needs the **members of a permission group**, we **follow the member edges** so the product can show members on the group detail or decide who inherits grants. Editors see that list; access checks use it only to allow or deny.")).await? {
            let member_table = member.table();
            let member_id = member.id().to_string();
            if member_id.is_empty() {
                continue;
            }
            match member_table {
                "permission_user_principal" => {
                    if let Some(row) =
                        raw_get_json("permission_user_principal", &member_id, v).await?
                    {
                        let principal: PermissionUserPrincipal = serde_json::from_value(row)?;
                        let user_id =
                            valence::extract_id_from_record(principal.user()).unwrap_or_default();
                        if user_ids.iter().any(|id| id == &user_id) {
                            return Ok(true);
                        }
                    }
                }
                "permission_group_principal" => {
                    if let Some(row) =
                        raw_get_json("permission_group_principal", &member_id, v).await?
                    {
                        let principal: PermissionGroupPrincipal = serde_json::from_value(row)?;
                        let group_id =
                            valence::extract_id_from_record(principal.group()).unwrap_or_default();
                        if let Some(row) = raw_get_json("permission_group", &group_id, v).await? {
                            queue.push(serde_json::from_value(row)?);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    Ok(false)
}
