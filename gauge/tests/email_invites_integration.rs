//! Email invites: an owner grants a permission (or group ownership) to an address, and only
//! the person whose verified primary email matches can claim it, as themselves.
#![cfg(feature = "ssr")]
#![allow(missing_docs)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use chrono::Utc;
use common::{record_pk_id, seed_user, seed_user_with, test_valence};
use gauge::generated::{Permission, PermissionDomain, PermissionGroup, PermissionInvitePrincipal};
use gauge::service;
use gauge::types::PermissionGroupCreateInput;
use lepton_identity::invites::normalized_email_hash;
use valence::{Actor, Model, RecordId, Valence};

async fn system() -> Valence {
    test_valence(Actor::System {
        operation: "email_invites_test".to_string(),
    })
    .await
}

fn user(system: &Valence, id: &str) -> Valence {
    system.with_actor(Actor::User {
        user_id: id.to_string(),
    })
}

/// Olive owns a group that owns `perm_invite`.
async fn setup(system: &Valence) -> (String, String) {
    seed_user("olive", "olive@example.test", system).await;
    let olive = user(system, "olive");
    let group = service::create_group(
        PermissionGroupCreateInput {
            name: "Owners".to_string(),
            description: String::new(),
        },
        &olive,
    )
    .await
    .expect("olive creates group");
    let gid = record_pk_id(group.id());
    let now = Utc::now();
    let domain = PermissionDomain::upsert(
        "domain_invite",
        PermissionDomain::new(false, None, false, "Invite Domain".to_string(), None, now, now)
            .expect("build domain"),
        system,
        valence::use_!(r"**Test:** Fixture **Permission Domain** save for `email_invites_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await
    .expect("upsert domain");
    let permission = Permission::new(
        Some(RecordId::new("user", "olive")),
        RecordId::new("permission_group", gid.as_str()),
        domain.id().expect("domain id").clone(),
        None,
        "InvitePermission".to_string(),
        None,
        now,
        now,
    )
    .expect("build permission");
    Permission::upsert("perm_invite", permission, system, valence::use_!(r"**Test:** Fixture **Permission** save for `email_invites_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("upsert permission");
    ("perm_invite".to_string(), gid)
}

async fn allowed(system: &Valence, pid: &str) -> Vec<RecordId> {
    Permission::get(pid, system, valence::use_!(r"**Test:** Fixture **Permission** load for `email_invites_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("get")
        .expect("exists")
        .get_allowed_principals_record_ids(system, valence::use_!(r"**Test:** Fixture **allowed principals** read for `email_invites_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("edges")
}

async fn owners(system: &Valence, gid: &str) -> Vec<RecordId> {
    PermissionGroup::get(gid, system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `email_invites_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("get")
        .expect("exists")
        .get_owners_record_ids(system, valence::use_!(r"**Test:** Fixture **group owners** read for `email_invites_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await
        .expect("edges")
}

fn invite(email: &str) -> RecordId {
    RecordId::new("permission_invite_principal", normalized_email_hash(email))
}

fn user_principal(id: &str) -> RecordId {
    RecordId::new("permission_user_principal", format!("user:{id}"))
}

#[tokio::test]
async fn invitee_claims_grant_and_ownership_happy() {
    let system = system().await;
    let (pid, gid) = setup(&system).await;
    let olive = user(&system, "olive");

    service::grant_permission_to_email_invite(&pid, " Ada@Example.test", &olive)
        .await
        .expect("grant invite");
    service::add_group_owner_email_invite(&gid, "ada@example.test", &olive)
        .await
        .expect("owner invite");
    // Granting again changes nothing.
    service::grant_permission_to_email_invite(&pid, "ada@example.test", &olive)
        .await
        .expect("grant again");

    let listed = service::list_permission_email_invites(&pid, &olive)
        .await
        .expect("list");
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].email_hint, "a•••@example.test");
    assert_eq!(
        listed[0].email_hash,
        normalized_email_hash("ada@example.test")
    );
    assert!(allowed(&system, &pid)
        .await
        .contains(&invite("ada@example.test")));

    seed_user("ada", "ada@example.test", &system).await;
    let ada = user(&system, "ada");
    let claimed = service::claim_email_invites(&normalized_email_hash("ada@example.test"), &ada)
        .await
        .expect("claim");
    assert_eq!(claimed, 2);

    let allow = allowed(&system, &pid).await;
    assert!(allow.contains(&user_principal("ada")), "{allow:?}");
    assert!(!allow.contains(&invite("ada@example.test")));
    let own = owners(&system, &gid).await;
    assert!(own.contains(&user_principal("ada")), "{own:?}");
    assert!(!own.contains(&invite("ada@example.test")));
    assert!(service::list_permission_email_invites(&pid, &olive)
        .await
        .expect("list")
        .is_empty());
    assert!(
        PermissionInvitePrincipal::get(&normalized_email_hash("ada@example.test"), &system, valence::use_!(r"**Test:** Fixture **Permission Invite Principal** load for `email_invites_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await
            .expect("get")
            .is_none(),
        "placeholder removed"
    );

    // Claiming again finds nothing left.
    assert_eq!(
        service::claim_email_invites(&normalized_email_hash("ada@example.test"), &ada)
            .await
            .expect("claim again"),
        0
    );
}

#[tokio::test]
async fn the_lepton_hook_claims_as_the_invitee_happy() {
    use lepton_identity::invites::InviteGrantHook as _;

    let system = system().await;
    let (pid, _) = setup(&system).await;
    service::grant_permission_to_email_invite(&pid, "hook@example.test", &user(&system, "olive"))
        .await
        .expect("grant invite");
    seed_user("hook", "hook@example.test", &system).await;
    service::GaugeInviteHook
        .apply(
            "{}",
            &normalized_email_hash("hook@example.test"),
            &user(&system, "hook"),
        )
        .await
        .expect("hook");
    assert!(allowed(&system, &pid)
        .await
        .contains(&user_principal("hook")));
}

#[tokio::test]
async fn unverified_or_other_email_cannot_claim_sad() {
    let system = system().await;
    let (pid, _) = setup(&system).await;
    service::grant_permission_to_email_invite(&pid, "ada@example.test", &user(&system, "olive"))
        .await
        .expect("grant invite");
    let hash = normalized_email_hash("ada@example.test");

    // Same address, never verified.
    seed_user_with("eve", "ada@example.test", false, &system).await;
    assert!(service::claim_email_invites(&hash, &user(&system, "eve"))
        .await
        .is_err());
    // A verified, different address.
    seed_user("bob", "bob@example.test", &system).await;
    assert!(service::claim_email_invites(&hash, &user(&system, "bob"))
        .await
        .is_err());

    let allow = allowed(&system, &pid).await;
    assert!(allow.contains(&invite("ada@example.test")));
    assert!(!allow.contains(&user_principal("eve")));
    assert!(!allow.contains(&user_principal("bob")));
}

#[tokio::test]
async fn forged_claim_history_is_refused_sad() {
    use gauge::side_effects::history_logger::append_history_row;
    use record_history::history_field_changed;

    let system = system().await;
    let (pid, _) = setup(&system).await;
    service::grant_permission_to_email_invite(&pid, "ada@example.test", &user(&system, "olive"))
        .await
        .expect("grant invite");
    seed_user("bob", "bob@example.test", &system).await;

    let forged = append_history_row(
        RecordId::new("permission", pid.as_str()),
        history_field_changed(
            "granted_users",
            &format!("invite:{}", normalized_email_hash("ada@example.test")),
            "bob",
        ),
        Some(RecordId::new("user", "bob")),
        &user(&system, "bob"),
    )
    .await;
    assert!(forged.is_err(), "bob can't log a claim on ada's invite");
}

#[tokio::test]
async fn only_owners_grant_or_revoke_invites_sad() {
    let system = system().await;
    let (pid, gid) = setup(&system).await;
    seed_user("bob", "bob@example.test", &system).await;
    let bob = user(&system, "bob");

    assert!(
        service::grant_permission_to_email_invite(&pid, "ada@example.test", &bob)
            .await
            .is_err()
    );
    assert!(
        service::add_group_owner_email_invite(&gid, "ada@example.test", &bob)
            .await
            .is_err()
    );
    assert!(service::grant_permission_to_email_invite(
        &pid,
        "not-an-email",
        &user(&system, "olive")
    )
    .await
    .is_err());

    let olive = user(&system, "olive");
    service::grant_permission_to_email_invite(&pid, "ada@example.test", &olive)
        .await
        .expect("grant invite");
    let hash = normalized_email_hash("ada@example.test");
    assert!(
        service::revoke_permission_from_email_invite(&pid, &hash, &bob)
            .await
            .is_err()
    );
    service::revoke_permission_from_email_invite(&pid, &hash, &olive)
        .await
        .expect("revoke");
    assert!(!allowed(&system, &pid)
        .await
        .contains(&invite("ada@example.test")));
}

#[tokio::test]
async fn strangers_cannot_read_an_invite_placeholder_sad() {
    let system = system().await;
    let (pid, _) = setup(&system).await;
    service::grant_permission_to_email_invite(&pid, "ada@example.test", &user(&system, "olive"))
        .await
        .expect("grant invite");
    seed_user("bob", "bob@example.test", &system).await;
    seed_user("ada", "ada@example.test", &system).await;
    let hash = normalized_email_hash("ada@example.test");
    let read = |who: &'static str| {
        let v = user(&system, who);
        let hash = hash.clone();
        async move {
            PermissionInvitePrincipal::get(&hash, &v, valence::use_!(r"**Test:** Fixture **Permission Invite Principal** load for `email_invites_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
                .await
                .ok()
                .flatten()
                .is_some()
        }
    };
    assert!(!read("bob").await, "a stranger can't read it");
    assert!(read("ada").await, "the invitee can");
    assert!(read("olive").await, "the inviter can");
}
