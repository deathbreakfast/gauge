//! Grant a permission to an email address before anyone has claimed it.
//!
//! An owner who can edit a permission (or a group's owners) can name an email instead of a
//! user. Gauge grants to a placeholder principal (`permission_invite_principal`) keyed by
//! [`normalized_email_hash`](lepton_identity::invites::normalized_email_hash) of the address,
//! without looking up whether anyone has it. The placeholder never matches a permission check.
//!
//! When a person whose verified primary email hashes to the same value signs in, Lepton runs
//! the [`InviteGrantHook`] that [`register_invite_hook`] installs, and
//! [`claim_email_invites`] swaps the placeholder for that person on every allow list and
//! owner list it is on, as that person. The claim writes its history row first; the
//! `perm::HISTORY_APPEND` rule accepts it only while the placeholder's edge still exists and
//! the person's verified email matches, so nobody else can claim it.
//!
//! The product records the Lepton side with `lepton_auth::invites::record_invite` and
//! [`GAUGE_INVITE_GRANT_KIND`], so the invitee's sign-in runs the claim.

use std::sync::Arc;

use async_trait::async_trait;
use lepton_identity::invites::{
    email_hint, is_plausible_email, normalized_email_hash, register_invite_grant_hook,
    verified_primary_email_hash_raw, InviteGrantHook, InviteHookError,
};
use valence::{Model, RecordId, Valence};

use super::access::can_edit_permission;
use super::helpers::{
    ensure_user_principal, get_group_raw, get_permission_raw, group_has_owner_principal,
    group_has_owner_user, persist_history_entry, require_model_id, require_user_id,
    user_id_candidates,
};
use crate::generated::PermissionInvitePrincipal;
use crate::privacy_policies::{INVITE_CLAIM_PREFIX, INVITE_PRINCIPAL_TABLE};
use crate::super_user::actor_is_super_user;
use crate::types::HistoryDiffItemDto;

/// The Lepton invite `grant_kind` whose hook runs [`claim_email_invites`].
pub const GAUGE_INVITE_GRANT_KIND: &str = "gauge.permission";

const ALLOWED_EDGE: &str = "permission_allowed_principal";
const OWNER_EDGE: &str = "permission_group_owner_principal";

/// A pending email invite on a permission or group: the hash that identifies it and the
/// masked address to show.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct EmailInviteRef {
    /// [`normalized_email_hash`] of the invited address; pass it back to revoke.
    pub email_hash: String,
    /// Masked address such as `a•••@example.com`.
    pub email_hint: String,
}

fn invite_rid(email_hash: &str) -> RecordId {
    RecordId::new(INVITE_PRINCIPAL_TABLE, email_hash)
}

fn history_value(email_hash: &str) -> String {
    format!("{INVITE_CLAIM_PREFIX}{email_hash}")
}

async fn raw_invite_row(
    email_hash: &str,
    v: &Valence,
) -> anyhow::Result<Option<serde_json::Value>> {
    let backend = v
        .backend_for_table(INVITE_PRINCIPAL_TABLE)
        .map_err(|e| anyhow::anyhow!("resolve {INVITE_PRINCIPAL_TABLE} backend: {e}"))?;
    valence::get_record(backend.as_ref(), INVITE_PRINCIPAL_TABLE, email_hash, valence::use_!(r"When **Gauge** shows or applies an **email invite**, we **read its placeholder row** to get the masked address or to check it still exists. Editors see the masked address on the pending invite; the invitee's claim uses it only to allow or refuse."))
        .await
        .map_err(|e| anyhow::anyhow!("read {INVITE_PRINCIPAL_TABLE}: {e}"))
}

/// The placeholder for `email`, created as the caller when it doesn't exist yet.
async fn ensure_invite_principal(email: &str, v: &Valence) -> anyhow::Result<RecordId> {
    if !is_plausible_email(email) {
        return Err(super::GaugeServiceError::validation(
            "Enter an email address like name@example.com.",
        )
        .into());
    }
    let email_hash = normalized_email_hash(email);
    if raw_invite_row(&email_hash, v).await?.is_some() {
        return Ok(invite_rid(&email_hash));
    }
    let creator = require_user_id(v)?;
    let creator_bare = creator.strip_prefix("user:").unwrap_or(&creator);
    let row = PermissionInvitePrincipal::new(
        email_hash.clone(),
        email_hint(email),
        RecordId::new("user", creator_bare),
        email_hash.clone(),
    )?;
    PermissionInvitePrincipal::upsert(&email_hash, row, v, valence::use_!(r"When an owner **invites someone by email** in **Gauge**, we **save a placeholder for that address** under a hash of it, with a masked copy to show, so the permission can be granted before the person signs in. The address itself isn't stored."))
        .await?;
    Ok(invite_rid(&email_hash))
}

async fn edge_targets(
    table: &str,
    id: &str,
    edge: &str,
    v: &Valence,
) -> anyhow::Result<Vec<RecordId>> {
    let backend = v
        .backend_for_table(table)
        .map_err(|e| anyhow::anyhow!("resolve {table} backend: {e}"))?;
    Ok(backend
        .get_edge_targets(&RecordId::new(table, id), edge)
        .await?)
}

async fn edge_sources(
    to: &RecordId,
    source_table: &str,
    edge: &str,
    v: &Valence,
) -> anyhow::Result<Vec<RecordId>> {
    let backend = v
        .backend_for_table(source_table)
        .map_err(|e| anyhow::anyhow!("resolve {source_table} backend: {e}"))?;
    Ok(backend
        .get_edge_sources(to, edge)
        .await?
        .into_iter()
        .filter(|rid| rid.table() == source_table)
        .collect())
}

async fn invite_refs(targets: Vec<RecordId>, v: &Valence) -> anyhow::Result<Vec<EmailInviteRef>> {
    let mut out = Vec::new();
    for rid in targets
        .into_iter()
        .filter(|r| r.table() == INVITE_PRINCIPAL_TABLE)
    {
        let email_hash = rid.id().to_string();
        let Some(row) = raw_invite_row(&email_hash, v).await? else {
            continue;
        };
        let email_hint = row
            .get("email_hint")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("•••")
            .to_string();
        out.push(EmailInviteRef {
            email_hash,
            email_hint,
        });
    }
    Ok(out)
}

/// Grant `permission_id` to whoever verifies `email`, as the caller (owner or super-user of
/// the permission). Records history. Granting the same address twice changes nothing.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `Validation` for a malformed address,
/// `NotFound` for a missing permission, `NotAuthorized` when the caller can't edit it.
/// Valence failures otherwise.
pub async fn grant_permission_to_email_invite(
    permission_id: &str,
    email: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let permission = get_permission_raw(permission_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission", permission_id))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }
    let principal = ensure_invite_principal(email, v).await?;
    if edge_targets("permission", permission_id, ALLOWED_EDGE, v)
        .await?
        .contains(&principal)
    {
        return Ok(());
    }
    permission
        .relate_to_allowed_principal_record(&principal, v, valence::use_!(r"When an owner **grants a permission to an email invite** in **Gauge**, we **write the allowed-principal edge** to the invite's placeholder so the person gets the grant once they sign in with that email verified. Owners see the pending invite on the permission."))
        .await?;
    persist_history_entry(
        v,
        "permission",
        permission_id.to_string(),
        "grant_invite",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "granted_invites".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(history_value(principal.id())),
        }],
    )
    .await
}

/// Withdraw the pending invite `email_hash` from `permission_id` (owner or super-user).
/// Revoking an invite the permission doesn't have changes nothing.
///
/// # Errors
///
/// As [`grant_permission_to_email_invite`].
pub async fn revoke_permission_from_email_invite(
    permission_id: &str,
    email_hash: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let permission = get_permission_raw(permission_id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission", permission_id))?;
    if !can_edit_permission(&permission, v).await? {
        return Err(super::GaugeServiceError::not_authorized("edit permission").into());
    }
    let principal = invite_rid(email_hash);
    if !edge_targets("permission", permission_id, ALLOWED_EDGE, v)
        .await?
        .contains(&principal)
    {
        return Ok(());
    }
    persist_history_entry(
        v,
        "permission",
        permission_id.to_string(),
        "revoke_invite",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "granted_invites".to_string(),
            old_value: serde_json::Value::String(history_value(email_hash)),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    permission
        .unrelate_from_allowed_principal_record(&principal, v, valence::use_!(r"When an owner **withdraws an email invite** in **Gauge**, we **delete the allowed-principal edge** to the invite's placeholder so the person won't get the grant. Owners see the updated list on the permission."))
        .await?;
    Ok(())
}

async fn owner_editable_group(
    group_id: &str,
    actor_user_id: &str,
    v: &Valence,
) -> anyhow::Result<crate::generated::PermissionGroup> {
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

/// Make whoever verifies `email` an owner of `group_id`, as the caller (an owner or
/// super-user). Records history. Adding the same address twice changes nothing.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `Validation`, `NotFound` or
/// `NotAuthorized`; Valence failures otherwise.
pub async fn add_group_owner_email_invite(
    group_id: &str,
    email: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let group = owner_editable_group(group_id, &actor_user_id, v).await?;
    let principal = ensure_invite_principal(email, v).await?;
    if group_has_owner_principal(&group, &principal, v).await? {
        return Ok(());
    }
    group
        .relate_to_owner_record(&principal, v, valence::use_!(r"When an owner **invites someone by email to co-own a group** in **Gauge**, we **write the owner edge** to the invite's placeholder so the person becomes an owner once they sign in with that email verified. Owners see the pending invite."))
        .await?;
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "add_owner_invite",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "owner_invites".to_string(),
            old_value: serde_json::Value::Null,
            new_value: serde_json::Value::String(history_value(principal.id())),
        }],
    )
    .await
}

/// Withdraw the pending owner invite `email_hash` from `group_id` (an owner or super-user).
///
/// # Errors
///
/// As [`add_group_owner_email_invite`].
pub async fn remove_group_owner_email_invite(
    group_id: &str,
    email_hash: &str,
    v: &Valence,
) -> anyhow::Result<()> {
    let actor_user_id = require_user_id(v)?;
    let group = owner_editable_group(group_id, &actor_user_id, v).await?;
    let principal = invite_rid(email_hash);
    if !group_has_owner_principal(&group, &principal, v).await? {
        return Ok(());
    }
    persist_history_entry(
        v,
        "permission_group",
        group_id.to_string(),
        "remove_owner_invite",
        Some(actor_user_id),
        vec![HistoryDiffItemDto {
            field: "owner_invites".to_string(),
            old_value: serde_json::Value::String(history_value(email_hash)),
            new_value: serde_json::Value::Null,
        }],
    )
    .await?;
    group
        .unrelate_from_owner_record(&principal, v, valence::use_!(r"When an owner **withdraws an email invite to co-own a group** in **Gauge**, we **delete the owner edge** to the invite's placeholder. Owners see the updated owners on the group."))
        .await?;
    Ok(())
}

/// Pending email invites on `permission_id`'s allow list, as masked addresses.
///
/// The caller must be signed in; gate who may see the list (for example, holders of View on
/// the resource) before calling.
///
/// # Errors
///
/// `NotFound` for a missing permission; Valence failures otherwise.
pub async fn list_permission_email_invites(
    permission_id: &str,
    v: &Valence,
) -> anyhow::Result<Vec<EmailInviteRef>> {
    require_user_id(v)?;
    if get_permission_raw(permission_id, v).await?.is_none() {
        return Err(super::GaugeServiceError::not_found("Permission", permission_id).into());
    }
    invite_refs(
        edge_targets("permission", permission_id, ALLOWED_EDGE, v).await?,
        v,
    )
    .await
}

/// Claim every grant waiting on `email_hash` for the caller.
///
/// The caller's verified primary email must hash to `email_hash`. Each permission's invite
/// becomes a direct grant and each group's owner invite an owner edge, with a history row for
/// each; then the placeholder is removed. Runs as the caller: the history rule checks the
/// email match before any edge changes.
///
/// Returns how many grants were claimed; `0` when nothing was waiting.
///
/// # Errors
///
/// `NotAuthorized` when the caller's verified primary email doesn't match; Valence failures
/// otherwise.
pub async fn claim_email_invites(email_hash: &str, v: &Valence) -> anyhow::Result<usize> {
    let user_id = require_user_id(v)?;
    let user_bare = user_id
        .strip_prefix("user:")
        .unwrap_or(&user_id)
        .to_string();
    if verified_primary_email_hash_raw(&user_bare, v)
        .await?
        .as_deref()
        != Some(email_hash)
    {
        return Err(super::GaugeServiceError::not_authorized("claim this invite").into());
    }
    let invite = invite_rid(email_hash);
    if raw_invite_row(email_hash, v).await?.is_none() {
        return Ok(0);
    }
    let principal = ensure_user_principal(&user_bare, v).await?;
    let principal_id = require_model_id(principal.id(), "principal")?;

    let mut claimed = 0;
    for (source_table, edge, field) in [
        ("permission", ALLOWED_EDGE, "granted_users"),
        ("permission_group", OWNER_EDGE, "owner_users"),
    ] {
        for source in edge_sources(&invite, source_table, edge, v).await? {
            // History first: the append rule admits a claim only while the invite edge exists.
            persist_history_entry(
                v,
                source_table,
                source.id().to_string(),
                "claim_invite",
                Some(user_id.clone()),
                vec![HistoryDiffItemDto {
                    field: field.to_string(),
                    old_value: serde_json::Value::String(history_value(email_hash)),
                    new_value: serde_json::Value::String(user_bare.clone()),
                }],
            )
            .await?;
            // The source's Update policy can't see which edge changes, so it admits only
            // owners; the claim was checked above and in the history rule. Written as the
            // invitee, never as System.
            if !edge_targets(source_table, source.id(), edge, v)
                .await?
                .contains(&principal_id)
            {
                v.relate_edge(edge, &source, &principal_id, valence::use_!(r"When a person **accepts an email invite** in **Gauge**, we **write their own allowed-principal or owner edge** in place of the invite's placeholder so the grant they were sent becomes theirs. Owners see the person on the permission or group."))
                    .await?;
            }
            v.unrelate_edge(edge, &source, &invite, valence::use_!(r"When a person **accepts an email invite** in **Gauge**, we **remove the invite placeholder's edge** so the grant isn't listed twice. Owners see the invite leave the pending list."))
                .await?;
            claimed += 1;
        }
    }
    PermissionInvitePrincipal::delete_now(email_hash, v, valence::use_!(r"Once a person **has accepted an email invite** in **Gauge**, we **delete the invite's placeholder** so nothing else can be granted to it. The invitee's own session removes it."))
        .await?;
    log::info!("gauge.claim_email_invites: claimed {claimed} invite grants");
    Ok(claimed)
}

/// Lepton [`InviteGrantHook`] for [`GAUGE_INVITE_GRANT_KIND`]: runs
/// [`claim_email_invites`] as the signed-in invitee.
pub struct GaugeInviteHook;

#[async_trait]
impl InviteGrantHook for GaugeInviteHook {
    fn grant_kind(&self) -> &'static str {
        GAUGE_INVITE_GRANT_KIND
    }

    async fn apply(
        &self,
        _payload: &str,
        email_hash: &str,
        v: &Valence,
    ) -> Result<(), InviteHookError> {
        claim_email_invites(email_hash, v)
            .await
            .map(|_| ())
            .map_err(|_| InviteHookError::new("gauge invite claim failed"))
    }
}

/// Install [`GaugeInviteHook`] with Lepton. Call once at host boot; calling again replaces it.
pub fn register_invite_hook() {
    register_invite_grant_hook(Arc::new(GaugeInviteHook));
}
