use chrono::Utc;
use lepton::generated::{ServiceUserAccount, ServiceUserAccountStatus};
use lepton_identity::service_users::{ServiceUserHandle, ServiceUserId};
use valence::{Model, RecordId, Valence};

use crate::generated::{
    PermissionHistory, PermissionRequest, PermissionRequestStatus, PermissionServiceUserPrincipal,
};
use crate::service_users::access::{
    service_user_decision, service_user_in_group, service_user_is_active,
};
use crate::service_users::SERVICE_USER_PRINCIPAL_TABLE;
use crate::super_user::actor_is_super_user;
use crate::types::{
    HistoryDiffItemDto, HistoryEntryDto, Page, PermissionRequestCreateInput,
    PermissionRequestDecision, PermissionRequestDecisionInput, PermissionRequestRowDto,
    PermissionRequestTargetKind, PrincipalKind, PrincipalRefDto,
};

use super::access::{
    actor_can_review_target, actor_is_gauge_admin, can_edit_group, can_edit_permission,
    permission_allows_user, request_target_kind_from_record, request_target_record,
};
use super::groups::add_group_member_user;
use super::helpers::{
    canonical_user_id, get_group_principal_raw, get_group_raw, get_permission_raw, get_request_raw,
    get_user_by_actor_id, get_user_principal_raw, group_has_user, map_request_status,
    principal_kind_from_record, record_pk_id, require_model_id, require_user_id,
    user_id_candidates, user_label,
};
use super::permissions::{grant_permission_to_service_user_approved, grant_permission_to_user};
use super::service_user_members::{
    add_group_member_service_user_via_request, ensure_service_user_principal,
};

/// Matches Valence `MaxLength(2000)` on `permission_request.reason`.
pub const MAX_REQUEST_REASON_CHARS: usize = 2000;

/// Refusal for an `on_behalf_of` the actor doesn't own, or that doesn't exist.
const NOT_OWNED_SERVICE_USER: &str = "You can only request access for a service user you own";

/// Rows per page of [`list_all_permission_requests`].
pub const REQUESTS_PAGE_SIZE: usize = 50;

/// Cap for [`list_history`] rows loaded from Valence and returned after ownership filtering.
pub const MAX_HISTORY_LIST_ROWS: usize = 500;

pub async fn request_row_from_model(
    request: &PermissionRequest,
    v: &Valence,
) -> anyhow::Result<PermissionRequestRowDto> {
    let system = v;
    let target = request.target();
    let target_id = valence::extract_id_from_record(target).unwrap_or_default();
    let target_kind = request_target_kind_from_record(target)
        .ok_or_else(|| anyhow::anyhow!("Unsupported request target type"))?;

    let target_label = match target_kind {
        PermissionRequestTargetKind::Permission => {
            get_permission_raw(&target_id, system).await?.map_or_else(
                || "A deleted permission".to_string(),
                |p| super::permissions::permission_display_name(&p),
            )
        }
        PermissionRequestTargetKind::Group => get_group_raw(&target_id, system)
            .await?
            .map_or_else(|| "A deleted group".to_string(), |g| g.name().clone()),
    };

    let approver_user_id = request
        .approver()
        .as_ref()
        .and_then(|t| valence::extract_id_from_record(t).ok());
    let can_review = actor_can_review_target(target, v).await?;

    let on_behalf_of = match request.on_behalf_of().as_ref() {
        Some(principal) => on_behalf_of_ref(principal, v).await?,
        None => None,
    };
    let requestor_user_id =
        valence::extract_id_from_record(request.requestor()).unwrap_or_default();
    let requester_label = user_label(&requestor_user_id, v).await;
    let decided_by_label = match &approver_user_id {
        Some(id) => Some(user_label(id, v).await),
        None => None,
    };
    let reviewer_labels = reviewer_labels(target, v).await?;

    Ok(PermissionRequestRowDto {
        id: record_pk_id(request.id()),
        target_kind,
        target_id,
        target_label,
        requestor_user_id,
        decided_by: approver_user_id.clone(),
        approver_user_id,
        reason: request.reason().clone(),
        status: map_request_status(request.status()),
        created_at: request.created_at().to_rfc3339(),
        updated_at: request.updated_at().to_rfc3339(),
        can_review,
        requester_label,
        decided_by_label,
        decided_at: request.decided_at().copied(),
        deny_reason: request.deny_reason().cloned(),
        on_behalf_of,
        reviewer_labels,
    })
}

/// Names of the people who can decide a request for `target`: the owners of a permission's
/// owners group, or of a group, following owner groups down to the people in them (the rule
/// [`actor_can_review_target`] checks). Super Users can also decide but aren't listed. Sorted,
/// without duplicates; empty for a deleted target.
///
/// Reads run on the caller's Valence, so a requester gets these names without seeing the
/// group's owners list.
async fn reviewer_labels(target: &RecordId, v: &Valence) -> anyhow::Result<Vec<String>> {
    let target_id = valence::extract_id_from_record(target).unwrap_or_default();
    let start = match target.table() {
        "permission" => match get_permission_raw(&target_id, v).await? {
            Some(permission) => {
                let owners_group_id =
                    valence::extract_id_from_record(permission.owners_group()).unwrap_or_default();
                get_group_raw(&owners_group_id, v).await?
            }
            None => None,
        },
        "permission_group" => get_group_raw(&target_id, v).await?,
        _ => None,
    };
    let mut queue: Vec<_> = start.into_iter().collect();
    let mut visited = std::collections::HashSet::new();
    let mut user_ids = std::collections::BTreeSet::new();
    while let Some(group) = queue.pop() {
        if !visited.insert(record_pk_id(group.id())) {
            continue;
        }
        for owner in group.get_owners_record_ids(v, valence::use_!(r"When someone opens **an access request** in **Gauge**, we **follow the owner edges** of the permission's owners group (or of the group asked for) to name the people who will review it. The requester and the reviewers see those names on the request.")).await? {
            let owner_id = owner.id().to_string();
            match principal_kind_from_record(&owner) {
                Some(PrincipalKind::User) => {
                    if let Some(principal) = get_user_principal_raw(&owner_id, v).await? {
                        let user_id =
                            valence::extract_id_from_record(principal.user()).unwrap_or_default();
                        if !user_id.is_empty() {
                            user_ids.insert(canonical_user_id(&user_id));
                        }
                    }
                }
                Some(PrincipalKind::Group) => {
                    if let Some(principal) = get_group_principal_raw(&owner_id, v).await? {
                        let group_id =
                            valence::extract_id_from_record(principal.group()).unwrap_or_default();
                        if let Some(nested) = get_group_raw(&group_id, v).await? {
                            queue.push(nested);
                        }
                    }
                }
                // Service users and broad principals never own groups, so they never review.
                Some(
                    PrincipalKind::ServiceUser
                    | PrincipalKind::Everyone
                    | PrincipalKind::AnyoneSignedIn,
                )
                | None => {}
            }
        }
    }
    let mut labels = Vec::with_capacity(user_ids.len());
    for user_id in &user_ids {
        labels.push(user_label(user_id, v).await);
    }
    labels.sort_by_key(|label| label.to_lowercase());
    labels.dedup();
    Ok(labels)
}

/// Build the display reference for a request's `on_behalf_of` service user: its handle as the
/// label and its owner's display label as `owner_label`. Control-plane raw reads, so the request's named service user resolves for the target's
/// maintainer deciding it, not only for the owner who filed it.
async fn on_behalf_of_ref(
    principal: &RecordId,
    v: &Valence,
) -> anyhow::Result<Option<PrincipalRefDto>> {
    let Some(row) =
        crate::actor_can_raw::raw_get_json(SERVICE_USER_PRINCIPAL_TABLE, principal.id(), v).await?
    else {
        return Ok(None);
    };
    let principal: PermissionServiceUserPrincipal = serde_json::from_value(row)?;
    let service_user_id =
        valence::extract_id_from_record(principal.service_user()).unwrap_or_default();
    if service_user_id.is_empty() {
        return Ok(None);
    }
    let Some(account_row) =
        crate::actor_can_raw::raw_get_json("service_user_account", &service_user_id, v).await?
    else {
        return Ok(None);
    };
    let account: ServiceUserAccount = serde_json::from_value(account_row)?;
    Ok(Some(PrincipalRefDto {
        kind: PrincipalKind::ServiceUser,
        id: service_user_id,
        label: account.handle().clone(),
        owner_label: super::helpers::service_user_owner_label(&account, v).await,
    }))
}

/// `true` when the service user a request names still has its principal row and is active (not
/// suspended or being deleted). Raw control-plane reads, as in the service-user access check.
async fn service_user_still_grantable(
    service_user: &ServiceUserId,
    v: &Valence,
) -> anyhow::Result<bool> {
    let principal = crate::actor_can_raw::raw_get_json(
        SERVICE_USER_PRINCIPAL_TABLE,
        &crate::service_users::service_user_principal_id(service_user),
        v,
    )
    .await?;
    Ok(principal.is_some() && service_user_is_active(v, service_user).await?)
}

/// Resolve a `permission_request.on_behalf_of` principal record to the service user it names.
fn service_user_from_on_behalf_of(principal: &RecordId) -> anyhow::Result<ServiceUserId> {
    ServiceUserId::parse(principal.id()).map_err(|_| {
        anyhow::anyhow!(
            "request on_behalf_of names an invalid service user principal: {}",
            principal.id()
        )
    })
}

/// Resolve an `on_behalf_of` input (a service user's handle or id) to its id. Raw reads only;
/// the ownership gate is the typed load the caller runs next.
async fn resolve_on_behalf_of_service_user(
    raw: &str,
    v: &Valence,
) -> anyhow::Result<ServiceUserId> {
    let trimmed = raw.trim();
    if let Ok(id) = ServiceUserId::parse(trimmed) {
        return Ok(id);
    }
    let handle = ServiceUserHandle::normalize(trimmed).map_err(|_| {
        super::GaugeServiceError::validation("That service user handle or id is not valid")
    })?;
    let backend = v
        .backend_for_table("service_user_account")
        .map_err(|e| anyhow::anyhow!("resolve service_user_account backend: {e}"))?;
    let rows = backend
        .execute_compiled_query(&valence::__internal::CompiledQuery {
            query_string: "SELECT * FROM service_user_account WHERE handle_key = $key".to_string(),
            params: vec![("key".to_string(), serde_json::json!(handle.key()))],
        })
        .await
        .map_err(|e| anyhow::anyhow!("query service user by handle: {e}"))?;
    let row = rows
        .into_iter()
        .next()
        // Same message as a service user the actor doesn't own, so the reply never reveals which
        // handles exist.
        .ok_or_else(|| super::GaugeServiceError::validation(NOT_OWNED_SERVICE_USER))?;
    let account: ServiceUserAccount = serde_json::from_value(row)?;
    let id = account
        .id()
        .and_then(|r| valence::extract_id_from_record(r).ok())
        .unwrap_or_default();
    ServiceUserId::parse(&id)
        .map_err(|_| anyhow::anyhow!("service user row has an invalid id: {id}"))
}

/// Resolve an `on_behalf_of` input and confirm the actor may request for it: the typed load
/// succeeds only for the owner or a manage-any holder, and the service user must be active.
async fn resolve_owned_active_service_user(
    raw: &str,
    v: &Valence,
) -> anyhow::Result<ServiceUserId> {
    let service_user = resolve_on_behalf_of_service_user(raw, v).await?;
    let account = ServiceUserAccount::get(service_user.as_str(), v, valence::use_!(r"When a user **files an access request on behalf of a service user**, we **load that service user** to confirm they own it (or may manage every service user) and that it is active. Only the owner's own check uses it; nothing about the service user is shown."))
        .await?
        .ok_or_else(|| {
            super::GaugeServiceError::validation(NOT_OWNED_SERVICE_USER)
        })?;
    if account.status() != &ServiceUserAccountStatus::Active {
        return Err(super::GaugeServiceError::validation(
            "That service user is paused; resume it before requesting access for it",
        )
        .into());
    }
    Ok(service_user)
}

/// Submit a new access request for a permission or group; fails if the current
/// actor already has the permission or is already a group member.
pub async fn create_permission_request(
    input: PermissionRequestCreateInput,
    v: &Valence,
) -> anyhow::Result<PermissionRequestRowDto> {
    let actor_user_id = require_user_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let system = v;
    let target_record = request_target_record(&input.target_kind, &input.target_id);

    // When the request is for a service user, the actor must own that active service user (or
    // hold manage-any); the "already has / already a member" checks then run against the service
    // user rather than the actor, and the request is stored naming its principal.
    let on_behalf_of = match input.on_behalf_of.as_deref().map(str::trim) {
        Some(raw) if !raw.is_empty() => Some(resolve_owned_active_service_user(raw, v).await?),
        _ => None,
    };

    match input.target_kind {
        PermissionRequestTargetKind::Permission => {
            let permission = get_permission_raw(&input.target_id, system)
                .await?
                .ok_or_else(|| anyhow::anyhow!("Permission not found: {}", input.target_id))?;
            if let Some(service_user) = &on_behalf_of {
                if service_user_decision(v, service_user, permission.name())
                    .await?
                    .allowed()
                {
                    return Err(super::GaugeServiceError::validation(
                        "That service user already has this permission",
                    )
                    .into());
                }
            } else if permission_allows_user(&permission, &actor_candidates, system).await? {
                anyhow::bail!("You already have this permission");
            }
        }
        PermissionRequestTargetKind::Group => {
            let group = get_group_raw(&input.target_id, system)
                .await?
                .ok_or_else(|| {
                    super::GaugeServiceError::not_found("permission_group", &input.target_id)
                })?;
            // Only the managing product's System sync can add members to a managed group, so
            // nobody could approve this request.
            super::membership::refuse_managed_member_edit(&group, v)?;
            if let Some(service_user) = &on_behalf_of {
                if service_user_in_group(v, &input.target_id, service_user).await? {
                    return Err(super::GaugeServiceError::validation(
                        "That service user is already a member of this group",
                    )
                    .into());
                }
            } else if group_has_user(&group, &actor_candidates, system).await? {
                return Err(super::GaugeServiceError::validation(
                    "You are already a member of this group",
                )
                .into());
            }
        }
    }

    let requestor = get_user_by_actor_id(&actor_user_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Actor user not found: {actor_user_id}"))?;
    let now = Utc::now();
    let reason = input.reason.trim().to_string();
    if reason.is_empty() {
        return Err(super::GaugeServiceError::validation("Reason is required").into());
    }
    if reason.chars().count() > MAX_REQUEST_REASON_CHARS {
        return Err(super::GaugeServiceError::validation(format!(
            "Reason is too long (max {MAX_REQUEST_REASON_CHARS} characters)"
        ))
        .into());
    }
    let on_behalf_of_record = match &on_behalf_of {
        Some(service_user) => {
            // The owner can see the service user here, so record its principal now; the
            // approving maintainer then adds it without needing to see the service user.
            let principal = ensure_service_user_principal(service_user, system).await?;
            Some(require_model_id(principal.id(), "on_behalf_of")?)
        }
        None => None,
    };
    let requestor_record = require_model_id(requestor.id(), "requestor")?;
    if has_pending_duplicate(
        &requestor_record,
        &target_record,
        on_behalf_of_record.as_ref(),
        v,
    )
    .await?
    {
        return Err(super::GaugeServiceError::validation(
            "A request for this access is already pending",
        )
        .into());
    }
    let request = PermissionRequest::new(
        requestor_record,
        None,
        target_record,
        reason,
        PermissionRequestStatus::Pending,
        now,
        now,
        on_behalf_of_record,
        None,
        None,
    )?;
    let created = PermissionRequest::create(request, system, valence::use_!(r"When **Gauge permissions** needs to persist work, we **save Permission Request** so the next step in that feature can continue with the latest values. People and services allowed for **Gauge permissions** use this data for that workflow—not as a general export of unrelated personal fields.")).await?;
    request_row_from_model(&created, v).await
}

/// `true` when `requestor` already has a pending request for the same target and the same
/// `on_behalf_of` (both `None` for a plain user request).
async fn has_pending_duplicate(
    requestor: &RecordId,
    target: &RecordId,
    on_behalf_of: Option<&RecordId>,
    v: &Valence,
) -> anyhow::Result<bool> {
    let pending = PermissionRequest::query(v, valence::use_!(r"When a user **files an access request**, we **list their pending Permission Requests** to refuse a duplicate for the same target and service user. Only that check uses the list; nothing from it is shown."))
        .where_requestor(valence::RecordPredicate::Equals(requestor.clone()))
        .where_status(valence::StringPredicate::Equals("PENDING".to_string()))
        .await?;
    Ok(pending
        .iter()
        .any(|r| r.target() == target && r.on_behalf_of() == on_behalf_of))
}

/// List the pending access requests that name a service user, newest first, so the UI can show
/// "requested" instead of offering the request again.
///
/// Only the service user's owner (or a manage-any holder) may ask, with the same refusal as
/// [`create_permission_request`] for a service user the actor doesn't own.
pub async fn list_pending_requests_for_service_user(
    service_user: &str,
    v: &Valence,
) -> anyhow::Result<Vec<PermissionRequestRowDto>> {
    require_user_id(v)?;
    let service_user = resolve_owned_active_service_user(service_user, v).await?;
    let principal = RecordId::new(
        SERVICE_USER_PRINCIPAL_TABLE,
        crate::service_users::service_user_principal_id(&service_user),
    );
    let rows = PermissionRequest::query(v, valence::use_!(r"When a bot's **owner opens its access page**, we **list the access requests still pending for that bot** so the page shows requested instead of offering the request again. Only the bot's owner (or someone who manages every service user) can see them."))
        .where_status(valence::StringPredicate::Equals("PENDING".to_string()))
        .where_on_behalf_of(valence::RecordPredicate::Equals(principal))
        .order_by_created_at(valence::SortDirection::Desc)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(request_row_from_model(&row, v).await?);
    }
    Ok(out)
}

/// List the current actor's own access requests, newest first.
pub async fn list_permission_requests_for_actor(
    v: &Valence,
) -> anyhow::Result<Vec<PermissionRequestRowDto>> {
    let actor_user_id = require_user_id(v)?;
    let Some(requestor) = get_user_by_actor_id(&actor_user_id, v).await? else {
        return Ok(Vec::new());
    };
    let lookup = v;
    let rows = PermissionRequest::query(lookup, valence::use_!(r"In **Gauge permissions**, we **list Permission Request** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors."))
        .where_requestor(valence::RecordPredicate::Equals(require_model_id(
            requestor.id(),
            "requestor",
        )?))
        .order_by_created_at(valence::SortDirection::Desc)
        .await?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(request_row_from_model(&row, v).await?);
    }
    Ok(out)
}

/// Every access request in Gauge, newest first, one page at a time, for the admin view.
///
/// Covers every status (pending, approved, denied, withdrawn). Pass the previous page's
/// `next_cursor` as `cursor` for the next page.
///
/// # Who may call it
///
/// Gauge admins only. Everyone else lists their own requests with
/// [`list_permission_requests_for_actor`] and their review queue with
/// [`list_permission_requests_for_review`].
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `NotAuthorized` for anyone else;
/// `Validation` for a cursor this function didn't hand out. Valence failures otherwise.
pub async fn list_all_permission_requests(
    cursor: Option<&str>,
    v: &Valence,
) -> anyhow::Result<Page<PermissionRequestRowDto>> {
    if !actor_is_gauge_admin(v).await? {
        return Err(super::GaugeServiceError::not_authorized("list every access request").into());
    }
    let offset: usize = match cursor.map(str::trim).filter(|c| !c.is_empty()) {
        Some(c) => c
            .parse()
            .map_err(|_| super::GaugeServiceError::validation("That page link is not valid"))?,
        None => 0,
    };
    // One row past the page says whether there is a next one.
    let limit = u32::try_from(offset + REQUESTS_PAGE_SIZE + 1).unwrap_or(u32::MAX);
    let rows = PermissionRequest::query(v, valence::use_!(r"When a Gauge admin opens **every access request**, **Gauge** **lists the requests**, newest first, to show who asked for what and how each was decided. Only Gauge admins see this list."))
        .order_by_created_at(valence::SortDirection::Desc)
        .limit(limit)
        .await?;
    let has_next = rows.len() > offset + REQUESTS_PAGE_SIZE;
    let mut items = Vec::with_capacity(REQUESTS_PAGE_SIZE);
    for row in rows.iter().skip(offset).take(REQUESTS_PAGE_SIZE) {
        items.push(request_row_from_model(row, v).await?);
    }
    Ok(Page {
        items,
        next_cursor: has_next.then(|| (offset + REQUESTS_PAGE_SIZE).to_string()),
    })
}

/// List pending access requests the current actor may review. Super users get an
/// empty queue here by design (see inline note) rather than every pending request.
pub async fn list_permission_requests_for_review(
    v: &Valence,
) -> anyhow::Result<Vec<PermissionRequestRowDto>> {
    if actor_is_super_user(v).await? {
        // Super users can still review requests directly, but they should not
        // receive a global review queue by default.
        return Ok(Vec::new());
    }

    let lookup = v;
    let rows = PermissionRequest::query(lookup, valence::use_!(r"In **Gauge permissions**, we **list Permission Request** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors."))
        .where_status(valence::StringPredicate::Equals("PENDING".to_string()))
        .order_by_created_at(valence::SortDirection::Desc)
        .await?;

    let mut out = Vec::new();
    for row in rows {
        if actor_can_review_target(row.target(), v).await? {
            out.push(request_row_from_model(&row, v).await?);
        }
    }
    Ok(out)
}

/// Load a single access request by id, visible only to its requestor, an eligible
/// reviewer, or a super user; `None` if it does not exist.
pub async fn get_permission_request_detail(
    id: &str,
    v: &Valence,
) -> anyhow::Result<Option<PermissionRequestRowDto>> {
    let system = v;
    let Some(request) = get_request_raw(id, system).await? else {
        return Ok(None);
    };

    if actor_is_super_user(v).await? {
        return Ok(Some(request_row_from_model(&request, v).await?));
    }

    let actor_user_id = require_user_id(v)?;
    let actor_candidates = user_id_candidates(&actor_user_id);
    let requestor_user_id =
        valence::extract_id_from_record(request.requestor()).unwrap_or_default();
    let is_requestor = actor_candidates.iter().any(|id| id == &requestor_user_id);
    let can_review = actor_can_review_target(request.target(), v).await?;
    if !is_requestor && !can_review {
        anyhow::bail!("Not authorized to view this request");
    }

    Ok(Some(request_row_from_model(&request, v).await?))
}

/// Approve or deny a pending access request (eligible reviewer or super user only).
/// On approval, grants the permission or adds the requestor to the group.
pub async fn decide_permission_request(
    input: PermissionRequestDecisionInput,
    v: &Valence,
) -> anyhow::Result<PermissionRequestRowDto> {
    if input.decision == PermissionRequestDecision::Deny {
        return Err(super::GaugeServiceError::validation(
            "Give a reason when denying a request (use deny_request)",
        )
        .into());
    }
    let actor_user_id = require_user_id(v)?;
    let system = v;
    let request = get_request_raw(&input.request_id, system)
        .await?
        .ok_or_else(|| {
            super::GaugeServiceError::not_found("Permission request", &input.request_id)
        })?;

    if !actor_can_review_target(request.target(), v).await? && !actor_is_super_user(v).await? {
        return Err(super::GaugeServiceError::not_authorized("review this request").into());
    }
    if !matches!(request.status(), PermissionRequestStatus::Pending) {
        return Err(
            super::GaugeServiceError::validation("Only pending requests can be reviewed").into(),
        );
    }

    let approver = get_user_by_actor_id(&actor_user_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Actor user not found: {actor_user_id}"))?;
    let on_behalf_of = request
        .on_behalf_of()
        .as_ref()
        .map(|principal| service_user_from_on_behalf_of(principal))
        .transpose()?;
    if let (PermissionRequestDecision::Approve, Some(service_user)) =
        (&input.decision, &on_behalf_of)
    {
        // Deleting a service user cascades to its principal but leaves this request's
        // `on_behalf_of` pointing at it; refuse before the grant would recreate the principal.
        if !service_user_still_grantable(service_user, v).await? {
            return Err(super::GaugeServiceError::validation(
                "That service user no longer exists or is paused, so access can't be granted",
            )
            .into());
        }
    }
    let new_status = match input.decision {
        PermissionRequestDecision::Approve => PermissionRequestStatus::Approved,
        PermissionRequestDecision::Deny => PermissionRequestStatus::Denied,
    };

    let write = v;
    let now = Utc::now();
    request
        .get_mutable(write, valence::use_!(r"In **Gauge permissions**, we **update this data** so later steps see the latest values for this workflow. Callers allowed for **Gauge permissions** use the updated data; this is not a public export of unrelated fields."))
        .set_approver(require_model_id(approver.id(), "approver")?)?
        .set_status(new_status)?
        .set_decided_at(now)?
        .set_updated_at(now)?
        .commit()
        .await?;

    if matches!(input.decision, PermissionRequestDecision::Approve) {
        let requestor_user_id =
            valence::extract_id_from_record(request.requestor()).unwrap_or_default();
        let target = request.target();
        let target_id = valence::extract_id_from_record(target).unwrap_or_default();
        match request_target_kind_from_record(target) {
            Some(PermissionRequestTargetKind::Permission) => match &on_behalf_of {
                Some(service_user) => {
                    grant_permission_to_service_user_approved(&target_id, service_user, v).await?;
                }
                None => grant_permission_to_user(&target_id, &requestor_user_id, v).await?,
            },
            Some(PermissionRequestTargetKind::Group) => match &on_behalf_of {
                Some(service_user) => {
                    add_group_member_service_user_via_request(&target_id, service_user, v).await?;
                }
                None => add_group_member_user(&target_id, &requestor_user_id, v).await?,
            },
            None => anyhow::bail!("Unsupported request target type"),
        }
    }

    let updated = get_request_raw(&input.request_id, system)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission request not found after update"))?;
    request_row_from_model(&updated, v).await
}

/// Deny a pending access request, with the reason the requester will see.
///
/// The reason is required: it is stored on the request, shown to the requester on the request
/// page and sent in their notification. Who may deny is who may approve: the target's
/// maintainers and super users.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `Validation` for an empty or too long
/// reason, or a request that isn't pending; `NotFound` for an unknown id; `NotAuthorized` for
/// anyone who can't review it. Valence failures otherwise.
pub async fn deny_request(
    id: &str,
    reason: &str,
    v: &Valence,
) -> anyhow::Result<PermissionRequestRowDto> {
    let actor_user_id = require_user_id(v)?;
    let reason = reason.trim();
    if reason.is_empty() {
        return Err(super::GaugeServiceError::validation("Give a reason for denying").into());
    }
    if reason.chars().count() > MAX_REQUEST_REASON_CHARS {
        return Err(super::GaugeServiceError::validation(format!(
            "Reason is too long (max {MAX_REQUEST_REASON_CHARS} characters)"
        ))
        .into());
    }
    let request = get_request_raw(id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission request", id))?;
    if !actor_can_review_target(request.target(), v).await? && !actor_is_super_user(v).await? {
        return Err(super::GaugeServiceError::not_authorized("review this request").into());
    }
    if !matches!(request.status(), PermissionRequestStatus::Pending) {
        return Err(
            super::GaugeServiceError::validation("Only pending requests can be reviewed").into(),
        );
    }
    let approver = get_user_by_actor_id(&actor_user_id, v)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Actor user not found: {actor_user_id}"))?;
    let now = Utc::now();
    request
        .get_mutable(v, valence::use_!(r"When a reviewer **denies an access request** in **Gauge**, we **save the decision, who made it, when, and their reason** so the requester sees why on the request page and in their notification."))
        .set_approver(require_model_id(approver.id(), "approver")?)?
        .set_status(PermissionRequestStatus::Denied)?
        .set_deny_reason(reason.to_string())?
        .set_decided_at(now)?
        .set_updated_at(now)?
        .commit()
        .await?;
    let updated = get_request_raw(id, v)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission request not found after update"))?;
    request_row_from_model(&updated, v).await
}

/// Withdraw your own pending access request.
///
/// Only the requester may withdraw, and only while the request is pending. The request keeps
/// its row (status `Withdrawn`, with the requester as `decided_by`), so it stays in their list
/// and in the change log.
///
/// # Errors
///
/// [`GaugeServiceError`](super::GaugeServiceError): `NotFound` for an unknown id;
/// `NotAuthorized` for anyone but the requester; `Validation` for a request that isn't pending.
/// Valence failures otherwise.
pub async fn withdraw_request(id: &str, v: &Valence) -> anyhow::Result<PermissionRequestRowDto> {
    let actor_user_id = require_user_id(v)?;
    let request = get_request_raw(id, v)
        .await?
        .ok_or_else(|| super::GaugeServiceError::not_found("Permission request", id))?;
    let requestor_user_id =
        valence::extract_id_from_record(request.requestor()).unwrap_or_default();
    if !user_id_candidates(&actor_user_id)
        .iter()
        .any(|candidate| candidate == &requestor_user_id)
    {
        return Err(
            super::GaugeServiceError::not_authorized("withdraw someone else's request").into(),
        );
    }
    if !matches!(request.status(), PermissionRequestStatus::Pending) {
        return Err(
            super::GaugeServiceError::validation("Only pending requests can be withdrawn").into(),
        );
    }
    let now = Utc::now();
    request
        .get_mutable(v, valence::use_!(r"When a requester **withdraws their own access request** in **Gauge**, we **mark it withdrawn and record when** so reviewers stop seeing it and the requester's list shows it as withdrawn."))
        .set_approver(request.requestor().clone())?
        .set_status(PermissionRequestStatus::Withdrawn)?
        .set_decided_at(now)?
        .set_updated_at(now)?
        .commit()
        .await?;
    let updated = get_request_raw(id, v)
        .await?
        .ok_or_else(|| anyhow::anyhow!("Permission request not found after update"))?;
    request_row_from_model(&updated, v).await
}

/// List audit history rows, newest first, optionally filtered by `subject_kind`
/// and/or `subject_id`.
///
/// Thin compatibility over `RecordHistory` rows. Prefer
/// `record_history_leptos::HistoryTimeline` for new UI. Requires an authenticated
/// actor. Non–super-users only see history for subjects they can edit.
///
/// Hard-caps the Valence query at [`MAX_HISTORY_LIST_ROWS`]. When both
/// `subject_kind` and `subject_id` are set, filters `source` in the query so
/// ownership checks never scan the full table.
pub async fn list_history(
    v: &Valence,
    subject_kind: Option<String>,
    subject_id: Option<String>,
) -> anyhow::Result<Vec<HistoryEntryDto>> {
    let _actor_user_id = require_user_id(v)?;
    let lookup = v;
    let mut query =
        PermissionHistory::query(lookup, valence::use_!(r"In **Gauge permissions**, we **list Permission History** so the product can show or process the matching set for this workflow. Callers allowed for **Gauge permissions** use the list; it is not a public dump of every field to anonymous visitors.")).order_by_changed_at(valence::SortDirection::Desc);
    if let (Some(ref want_kind), Some(ref want_id)) = (&subject_kind, &subject_id) {
        if !want_kind.is_empty() && !want_id.is_empty() {
            query = query.where_source(valence::RecordPredicate::Equals(valence::RecordId::new(
                want_kind.as_str(),
                want_id.as_str(),
            )));
        }
    }
    #[allow(clippy::cast_possible_truncation)] // MAX_HISTORY_LIST_ROWS is 500
    let rows = query.limit(MAX_HISTORY_LIST_ROWS as u32).await?;
    let is_super = super::access::actor_is_gauge_admin(v).await?;
    let mut out = Vec::with_capacity(rows.len().min(MAX_HISTORY_LIST_ROWS));
    for row in rows {
        let source = row.source();
        let row_kind = source.table();
        let row_subject_id = source.id().to_string();
        if let Some(ref want_kind) = subject_kind {
            if row_kind != want_kind.as_str() {
                continue;
            }
        }
        if let Some(ref want) = subject_id {
            if row_subject_id != *want {
                continue;
            }
        }
        if !is_super && !actor_can_view_history_subject(row_kind, &row_subject_id, v).await? {
            continue;
        }

        let field = row.field_name().clone();
        let old_s = row.old_value().clone();
        let new_s = row.new_value().clone();
        let action = match field.as_str() {
            "created" => "create".to_string(),
            "deleted" => "delete".to_string(),
            "name" | "description" | "owners_group" | "domain" => "update".to_string(),
            other => other.to_string(),
        };
        let diffs = vec![HistoryDiffItemDto {
            field,
            old_value: if old_s.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::String(old_s)
            },
            new_value: if new_s.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::Value::String(new_s)
            },
        }];

        out.push(HistoryEntryDto {
            id: record_pk_id(row.id()),
            subject_kind: row_kind.to_string(),
            subject_id: row_subject_id,
            actor_user_id: row.actor().map(|a| a.id().to_string()),
            action,
            changed_at: row.changed_at().to_rfc3339(),
            diffs,
        });
        if out.len() >= MAX_HISTORY_LIST_ROWS {
            break;
        }
    }
    Ok(out)
}

/// `true` when the actor may view history for `subject_kind`/`subject_id`.
///
/// Matches edit authorization: permission owners (via owners group) or group
/// owners, plus super users and Gauge admins. Used by timeline fetches so AUTHENTICATED parent
/// Read does not widen history beyond can-edit.
pub async fn actor_can_view_history_subject(
    subject_kind: &str,
    subject_id: &str,
    v: &Valence,
) -> anyhow::Result<bool> {
    let system = v;
    if super::access::actor_is_gauge_admin(v).await? {
        return Ok(true);
    }
    match subject_kind {
        "permission" => {
            let Some(permission) = get_permission_raw(subject_id, system).await? else {
                return Ok(false);
            };
            can_edit_permission(&permission, v).await
        }
        "permission_group" => {
            let Some(group) = get_group_raw(subject_id, system).await? else {
                return Ok(false);
            };
            can_edit_group(&group, v).await
        }
        _ => Ok(false),
    }
}
