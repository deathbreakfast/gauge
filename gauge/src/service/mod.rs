//! Permission domain service layer.
//!
//! This module implements the domain behavior behind `gauge-app` and other
//! runtime callers.
//!
//! ## What it handles
//!
//! - Permission/group CRUD with ownership/super-user authorization; domain
//!   taxonomy CRUD with domain owners or Super User.
//! - Principal graph management (users/groups, nested membership, owners), plus
//!   service users as group members; owner-only group creation, managed groups
//!   with a chosen id and named owner, groups owning groups, and clearing every
//!   member of a group in one call. A managed group (`managed_by` set) takes its members from
//!   the product that manages it: member edits are refused unless the caller is System.
//! - Group writes accept `Actor::System` as a super user, for jobs that start as
//!   System (boot, Chronon).
//! - Direct permission grants and revokes for service users, gated on the caller seeing the
//!   service user (grant) and editing the permission.
//! - Runtime access checks (`actor_can`, `user_can`) across direct and inherited grants.
//! - Every user holding a permission (`list_permission_holders`), for fan-out by System jobs,
//!   super users, the permission's editors, and service users granted the lookup permission.
//! - Permission request workflow (create/list/review/decide), including requests for a
//!   service user and a lookup of the ones still pending.
//! - History/audit projection for changed fields and actions.
//!
//! ## Errors
//!
//! Public functions return [`anyhow::Result`]. Classifiable failures use
//! [`GaugeServiceError`] (downcast via [`anyhow::Error::downcast_ref`]). Prefer
//! [`crate::resource_permissions::ResourcePermissionError`] at the host-wiring
//! boundary (`seed_resource_kind_catalog` / `ensure_resource_permission_bundle`).
//! Permission-check outcomes also emit Spectra rows via
//! [`crate::instrumentation`] (allow / deny / error).

mod access;
mod activity;
mod broad;
mod domains;
mod error;
mod group_membership_bulk;
mod groups;
pub(crate) mod helpers;
mod holders;
mod invites;
mod membership;
mod people;
mod permissions;
pub(crate) use permissions::matching_groups;
mod requests;
mod service_user_access_view;
mod service_user_members;

/// Privacy-safe [`actor_can`] for `PolicyEvaluator`s — see [`crate::actor_can_raw`].
pub use crate::actor_can_raw::{actor_can_raw, user_can_raw};
pub use access::{
    actor_can, actor_is_gauge_admin, can_edit_domain, can_edit_group, can_edit_permission,
    has_permission, user_can, GAUGE_ADMIN,
};
pub use activity::{
    list_activity, list_record_activity, list_resource_activity, ACTIVITY_PAGE_SIZE,
};
pub use broad::{broad_principals_on, grant_permission_to_broad, revoke_permission_from_broad};
pub use domains::{
    add_domain_owner_user, create_domain, delete_domain, get_domain_detail, list_domains,
    remove_domain_owner_user, update_domain,
};
pub use error::GaugeServiceError;
pub use group_membership_bulk::clear_group_members;
pub use groups::{
    add_group_member_group, add_group_member_user, add_group_owner_group, add_group_owner_user,
    adopt_managed_group, create_group, create_group_owner_only, create_managed_group, delete_group,
    leave_group, remove_group_member_group, remove_group_member_user, remove_group_owner_group,
    remove_group_owner_user, set_managed_group_status, update_group,
};
pub use holders::{
    count_effective_holders, list_effective_holders, list_group_access, list_permission_holders,
    MAX_HOLDER_COUNT_IDS,
};
pub use invites::{
    add_group_owner_email_invite, claim_email_invites, grant_permission_to_email_invite,
    list_permission_email_invites, register_invite_hook, remove_group_owner_email_invite,
    revoke_permission_from_email_invite, EmailInviteRef, GaugeInviteHook, GAUGE_INVITE_GRANT_KIND,
};
pub use people::{
    list_group_members, list_people, principal_access, principal_access_self, PEOPLE_PAGE_SIZE,
};
pub use permissions::{
    create_permission, delete_permission, get_group_detail, get_permission_detail,
    grant_permission_to_group, grant_permission_to_group_with_note,
    grant_permission_to_service_user_checked, grant_permission_to_service_user_with_note,
    grant_permission_to_user, grant_permission_to_user_with_note, list_groups, list_permissions,
    permission_display_name, revoke_own_permission, revoke_permission_from_group,
    revoke_permission_from_service_user, revoke_permission_from_user, search_groups,
    set_permission_display_name, update_permission, MAX_GRANT_NOTE_CHARS,
};
pub use requests::{
    actor_can_view_history_subject, create_permission_request, decide_permission_request,
    deny_request, get_permission_request_detail, list_all_permission_requests, list_history,
    list_pending_requests_for_service_user, list_permission_requests_for_actor,
    list_permission_requests_for_review, withdraw_request, MAX_HISTORY_LIST_ROWS,
    MAX_REQUEST_REASON_CHARS, REQUESTS_PAGE_SIZE,
};
pub use service_user_access_view::{list_service_user_groups, list_service_user_permissions};
pub(crate) use service_user_members::get_service_user_principal_raw;
pub use service_user_members::{
    add_group_member_service_user, can_add_group_member_service_user,
    remove_group_member_service_user,
};
