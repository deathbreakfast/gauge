//! Everyone and Anyone signed in: host switches, View-only grants, checks for anonymous
//! callers, people and service users, history, Activity and who-has-access.
//!
//! The switch is process-global, so every test takes [`LOCK`] and installs its own setting.

#![cfg(feature = "ssr")]
#![allow(missing_docs)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

#[allow(clippy::unused_async)]
mod common;
#[path = "common/service_users.rs"]
mod service_users_fixtures;

use gauge::actor_can_raw::actor_can_raw;
use gauge::broad_access::{install_broad_access, BroadAccess, BroadAccessError, BroadPrincipal};
use gauge::resource_permissions::{
    permission_name, permission_record_id, remove_principal, roles::Role, set_principal_role,
    ResourceAction, ResourcePermissionError, ResourcePermissionPolicy,
};
use gauge::service::{self, GaugeServiceError};
use gauge::types::{ActivityFilter, ActivityKind, PrincipalKind};
use service_users_fixtures::{create_service_user, world, World, READ};
use valence::{Actor, JsonActorContext, PolicyEvaluator, PrivacyOperation};

static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A kind with View, Edit and Maintain, owned per resource.
const DOC: gauge::resource_permissions::ResourceKindDescriptor =
    gauge::resource_permissions::ResourceKindDescriptor {
        prefix: "test_doc",
        display_label: "Test doc",
        actions: &[
            ResourceAction::View,
            ResourceAction::Edit,
            ResourceAction::Maintain,
        ],
        umbrella: gauge::resource_permissions::UmbrellaPolicy::None,
        groups: gauge::resource_permissions::KindDefaultGroups {
            creators: "test.doc.creators",
            viewers: "test.doc.viewers",
            editors: "test.doc.editors",
            operators: "test.doc.operators",
        },
        create_permission: "CreateTestDocs",
    };

fn on(everyone: bool, anyone_signed_in: bool) -> BroadAccess {
    BroadAccess {
        everyone,
        anyone_signed_in,
        view_only_permissions: vec![READ.to_string()],
    }
}

/// The fixture world plus a doc bundle `doc_id` owned by `alice` (a plain user).
async fn world_with_doc(doc_id: &str) -> World {
    let w = world().await;
    gauge::resource_permissions::seed_resource_kind_catalog(
        &w.system,
        DOC,
        "rp_catalog_test_doc",
        "Test doc create",
        "rp_perm_create_test_docs",
    )
    .await
    .expect("seed doc catalog");
    ensure_doc(&w, doc_id).await;
    w
}

async fn ensure_doc(w: &World, doc_id: &str) {
    gauge::resource_permissions::ensure_resource_permission_bundle(
        &w.system,
        gauge::resource_permissions::ResourcePermissionSpec {
            kind: DOC,
            resource_id: doc_id.into(),
            display_name: format!("Doc {doc_id}"),
            actions: vec![],
            actor: gauge::resource_permissions::ActorId::user_for_system(&w.system, "alice")
                .expect("actor"),
        },
    )
    .await
    .expect("ensure doc bundle");
}

fn view_id(doc: &str) -> String {
    permission_record_id(DOC, doc, ResourceAction::View)
}

fn anon(w: &World) -> valence::Valence {
    w.as_actor(Actor::Anonymous)
}

async fn can(v: &valence::Valence, name: &str) -> bool {
    let typed = service::actor_can(v, name).await.expect("actor_can");
    let raw = actor_can_raw(v, name).await.expect("actor_can_raw");
    assert_eq!(typed, raw, "actor_can and actor_can_raw disagree on {name}");
    typed
}

fn broad_err(err: &anyhow::Error) -> &BroadAccessError {
    err.downcast_ref::<BroadAccessError>()
        .unwrap_or_else(|| panic!("expected BroadAccessError, got {err:#}"))
}

#[tokio::test]
async fn grant_everyone_refused_when_switch_off_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(BroadAccess::default());
    let w = world_with_doc("d1").await;
    let err = service::grant_permission_to_broad(
        &view_id("d1"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .unwrap_err();
    assert_eq!(
        broad_err(&err),
        &BroadAccessError::Disabled {
            principal: BroadPrincipal::Everyone
        }
    );
    assert!(!can(&anon(&w), &permission_name(DOC, "d1", ResourceAction::View)).await);
    let history = service::list_history(
        &w.as_user("carol"),
        Some("permission".into()),
        Some(view_id("d1")),
    )
    .await
    .expect("history");
    assert!(
        history
            .iter()
            .flat_map(|r| &r.diffs)
            .all(|d| d.field != "granted_broad"),
        "a refused grant writes no history"
    );
}

#[tokio::test]
async fn anonymous_reads_view_after_everyone_grant_happy() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d2").await;
    let view = permission_name(DOC, "d2", ResourceAction::View);
    assert!(!can(&anon(&w), &view).await, "private before the grant");

    service::grant_permission_to_broad(
        &view_id("d2"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("grant Everyone");
    // Granting again is a no-op.
    service::grant_permission_to_broad(
        &view_id("d2"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("grant Everyone again");

    assert!(can(&anon(&w), &view).await, "anonymous passes View");
    assert!(
        can(&w.as_user("dave"), &view).await,
        "a stranger passes View"
    );
    let sid = create_service_user(&w, "alice", "reader-bot").await;
    assert!(
        can(&w.as_service_user(&sid), &view).await,
        "Everyone covers service users"
    );
}

#[tokio::test]
async fn anonymous_denied_edit_and_other_permissions_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d3").await;
    ensure_doc(&w, "d3-other").await;
    service::grant_permission_to_broad(
        &view_id("d3"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("grant Everyone");
    let a = anon(&w);
    assert!(!can(&a, &permission_name(DOC, "d3", ResourceAction::Edit)).await);
    assert!(!can(&a, &permission_name(DOC, "d3", ResourceAction::Maintain)).await);
    assert!(!can(&a, &permission_name(DOC, "d3-other", ResourceAction::View)).await);
    assert!(!can(&a, READ).await);
    assert!(!can(&a, "").await);
}

#[tokio::test]
async fn anonymous_denied_after_revoke_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d4").await;
    let view = permission_name(DOC, "d4", ResourceAction::View);
    service::grant_permission_to_broad(
        &view_id("d4"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("grant");
    assert!(can(&anon(&w), &view).await);
    service::revoke_permission_from_broad(
        &view_id("d4"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("revoke");
    assert!(!can(&anon(&w), &view).await);
    // Revoking what isn't there is a no-op.
    service::revoke_permission_from_broad(
        &view_id("d4"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("revoke again");
}

#[tokio::test]
async fn everyone_grant_inert_when_switch_turned_off_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d5").await;
    let view = permission_name(DOC, "d5", ResourceAction::View);
    service::grant_permission_to_broad(
        &view_id("d5"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("grant");
    install_broad_access(BroadAccess::default());
    assert!(
        !can(&anon(&w), &view).await,
        "the grant has no effect while off"
    );
    // A host can still clean up while the switch is off.
    service::revoke_permission_from_broad(
        &view_id("d5"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("revoke while off");
    install_broad_access(on(true, false));
    assert!(!can(&anon(&w), &view).await);
}

#[tokio::test]
async fn signed_in_grant_allows_user_happy() {
    let _g = LOCK.lock().await;
    install_broad_access(on(false, true));
    let w = world_with_doc("d6").await;
    let view = permission_name(DOC, "d6", ResourceAction::View);
    assert!(!can(&w.as_user("dave"), &view).await);
    service::grant_permission_to_broad(
        &view_id("d6"),
        BroadPrincipal::AnyoneSignedIn,
        &w.as_user("alice"),
    )
    .await
    .expect("grant Anyone signed in");
    assert!(can(&w.as_user("dave"), &view).await);
    assert!(
        service::user_can(&w.system, "dave", &view)
            .await
            .expect("user_can"),
        "user_can sees the broad grant too"
    );
}

#[tokio::test]
async fn signed_in_grant_denies_anonymous_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(false, true));
    let w = world_with_doc("d7").await;
    service::grant_permission_to_broad(
        &view_id("d7"),
        BroadPrincipal::AnyoneSignedIn,
        &w.as_user("alice"),
    )
    .await
    .expect("grant");
    assert!(!can(&anon(&w), &permission_name(DOC, "d7", ResourceAction::View)).await);
}

#[tokio::test]
async fn signed_in_grant_denies_service_user_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(false, true));
    let w = world_with_doc("d8").await;
    service::grant_permission_to_broad(
        &view_id("d8"),
        BroadPrincipal::AnyoneSignedIn,
        &w.as_user("alice"),
    )
    .await
    .expect("grant");
    let sid = create_service_user(&w, "alice", "signed-in-bot").await;
    assert!(
        !can(
            &w.as_service_user(&sid),
            &permission_name(DOC, "d8", ResourceAction::View)
        )
        .await
    );
}

#[tokio::test]
async fn signed_in_refused_when_switch_off_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d9").await;
    let err = service::grant_permission_to_broad(
        &view_id("d9"),
        BroadPrincipal::AnyoneSignedIn,
        &w.as_user("alice"),
    )
    .await
    .unwrap_err();
    assert!(matches!(broad_err(&err), BroadAccessError::Disabled { .. }));
}

#[tokio::test]
async fn listed_permission_name_counts_as_view_happy() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world().await;
    let read_id = gauge::generated::Permission::query(&w.system, valence::use_!(r"**Test:** Fixture **permission** lookup in the broad access tests to find the readers permission id. CI and developers running the suite only."))
        .where_name(valence::StringPredicate::Equals(READ.into()))
        .first()
        .await
        .unwrap()
        .and_then(|p| p.id().and_then(|r| valence::extract_id_from_record(r).ok()))
        .unwrap();
    service::grant_permission_to_broad(&read_id, BroadPrincipal::Everyone, &w.as_user("carol"))
        .await
        .expect("a listed name may go to Everyone");
    assert!(can(&anon(&w), READ).await);

    // Unlisted, the same grant stops counting.
    install_broad_access(BroadAccess {
        everyone: true,
        ..BroadAccess::default()
    });
    assert!(!can(&anon(&w), READ).await);
}

#[tokio::test]
async fn everyone_on_edit_refused_not_view_only_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, true));
    let w = world_with_doc("d10").await;
    for action in [ResourceAction::Edit, ResourceAction::Maintain] {
        let id = permission_record_id(DOC, "d10", action);
        let err =
            service::grant_permission_to_broad(&id, BroadPrincipal::Everyone, &w.as_user("alice"))
                .await
                .unwrap_err();
        assert_eq!(
            broad_err(&err),
            &BroadAccessError::NotViewOnly { permission_id: id }
        );
    }
}

fn resource_broad_err(err: &ResourcePermissionError) -> &BroadAccessError {
    let ResourcePermissionError::GaugeService { source, .. } = err else {
        panic!("expected GaugeService, got {err}");
    };
    source
        .downcast_ref::<BroadAccessError>()
        .unwrap_or_else(|| panic!("expected BroadAccessError, got {source:#}"))
}

#[tokio::test]
async fn set_principal_role_everyone_view_happy() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d11").await;
    let everyone = (PrincipalKind::Everyone, "everyone");
    set_principal_role(
        &w.as_user("alice"),
        DOC,
        "d11",
        everyone.clone(),
        Role::View,
    )
    .await
    .expect("Everyone can view");
    assert!(
        can(
            &anon(&w),
            &permission_name(DOC, "d11", ResourceAction::View)
        )
        .await
    );
    assert!(
        !can(
            &anon(&w),
            &permission_name(DOC, "d11", ResourceAction::Edit)
        )
        .await
    );
    remove_principal(&w.as_user("alice"), DOC, "d11", everyone)
        .await
        .expect("make private");
    assert!(
        !can(
            &anon(&w),
            &permission_name(DOC, "d11", ResourceAction::View)
        )
        .await
    );
}

#[tokio::test]
async fn set_principal_role_everyone_edit_refused_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, true));
    let w = world_with_doc("d12").await;
    for (principal, role) in [
        ((PrincipalKind::Everyone, "everyone"), Role::Edit),
        ((PrincipalKind::Everyone, "everyone"), Role::Owner),
        (
            (PrincipalKind::AnyoneSignedIn, "anyone_signed_in"),
            Role::Edit,
        ),
    ] {
        let err = set_principal_role(&w.as_user("alice"), DOC, "d12", principal, role)
            .await
            .unwrap_err();
        assert!(matches!(
            resource_broad_err(&err),
            BroadAccessError::NotViewOnly { .. }
        ));
    }
    assert!(
        !can(
            &w.as_user("dave"),
            &permission_name(DOC, "d12", ResourceAction::Edit)
        )
        .await
    );
}

#[tokio::test]
async fn non_owner_cannot_grant_everyone_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d13").await;
    let err = service::grant_permission_to_broad(
        &view_id("d13"),
        BroadPrincipal::Everyone,
        &w.as_user("dave"),
    )
    .await
    .unwrap_err();
    assert!(
        matches!(
            err.downcast_ref::<GaugeServiceError>(),
            Some(GaugeServiceError::NotAuthorized { .. })
        ),
        "got {err:#}"
    );
    assert!(
        !can(
            &anon(&w),
            &permission_name(DOC, "d13", ResourceAction::View)
        )
        .await
    );
}

#[tokio::test]
async fn anonymous_cannot_grant_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d14").await;
    assert!(service::grant_permission_to_broad(
        &view_id("d14"),
        BroadPrincipal::Everyone,
        &anon(&w)
    )
    .await
    .is_err());
    assert!(service::revoke_permission_from_broad(
        &view_id("d14"),
        BroadPrincipal::Everyone,
        &anon(&w)
    )
    .await
    .is_err());
}

#[tokio::test]
async fn system_job_grants_everyone_happy() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d30").await;
    service::grant_permission_to_broad(&view_id("d30"), BroadPrincipal::Everyone, &w.system)
        .await
        .expect("a job that started as System may grant");
    assert!(
        can(
            &anon(&w),
            &permission_name(DOC, "d30", ResourceAction::View)
        )
        .await
    );
    service::revoke_permission_from_broad(&view_id("d30"), BroadPrincipal::Everyone, &w.system)
        .await
        .expect("and revoke");
    assert!(
        !can(
            &anon(&w),
            &permission_name(DOC, "d30", ResourceAction::View)
        )
        .await
    );
}

const fn doc_policy(
) -> ResourcePermissionPolicy<gauge::resource_permissions::ResourceKindDescriptor> {
    ResourcePermissionPolicy {
        rule_name: "test::DOC_RESOURCE",
        kind: DOC,
        id_field: "id",
    }
}

#[tokio::test]
async fn resource_policy_allows_anonymous_view_of_granted_record_happy() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d15").await;
    service::grant_permission_to_broad(
        &view_id("d15"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("grant");
    let ctx = JsonActorContext::new(serde_json::to_value(Actor::Anonymous).unwrap());
    let record = serde_json::json!({ "id": "d15" });
    let a = anon(&w);
    assert!(doc_policy()
        .evaluate(PrivacyOperation::Read, &record, &ctx, &a)
        .await
        .expect("read"));
    assert!(!doc_policy()
        .evaluate(PrivacyOperation::Update, &record, &ctx, &a)
        .await
        .expect("update"));
}

#[tokio::test]
async fn resource_policy_denies_anonymous_view_of_other_record_sad() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d16").await;
    ensure_doc(&w, "d16-private").await;
    service::grant_permission_to_broad(
        &view_id("d16"),
        BroadPrincipal::Everyone,
        &w.as_user("alice"),
    )
    .await
    .expect("grant");
    let ctx = JsonActorContext::new(serde_json::to_value(Actor::Anonymous).unwrap());
    let record = serde_json::json!({ "id": "d16-private" });
    assert!(!doc_policy()
        .evaluate(PrivacyOperation::Read, &record, &ctx, &anon(&w))
        .await
        .expect("read"));
}

#[tokio::test]
async fn everyone_grant_and_revoke_in_history_and_activity_happy() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, false));
    let w = world_with_doc("d17").await;
    let alice = w.as_user("alice");
    service::grant_permission_to_broad(&view_id("d17"), BroadPrincipal::Everyone, &alice)
        .await
        .expect("grant");
    service::revoke_permission_from_broad(&view_id("d17"), BroadPrincipal::Everyone, &alice)
        .await
        .expect("revoke");

    let history = service::list_history(
        &w.as_user("carol"),
        Some("permission".into()),
        Some(view_id("d17")),
    )
    .await
    .expect("history");
    let mut values: Vec<(String, String)> = history
        .iter()
        .flat_map(|r| &r.diffs)
        .filter(|d| d.field == "granted_broad")
        .map(|d| (d.old_value.to_string(), d.new_value.to_string()))
        .collect();
    values.sort();
    assert_eq!(
        values,
        vec![
            ("\"everyone\"".to_string(), "null".to_string()),
            ("null".to_string(), "\"everyone\"".to_string()),
        ]
    );

    let page = service::list_activity(
        ActivityFilter {
            kinds: vec![ActivityKind::BroadAccess],
            ..ActivityFilter::default()
        },
        None,
        &w.as_user("carol"),
    )
    .await
    .expect("activity");
    assert_eq!(
        page.items.len(),
        2,
        "only the two broad rows: {:?}",
        page.items
    );
    assert!(page
        .items
        .iter()
        .all(|r| r.kind == ActivityKind::BroadAccess));
    assert!(page
        .items
        .iter()
        .any(|r| r.summary.starts_with("Gave Everyone ")));
    assert!(page
        .items
        .iter()
        .any(|r| r.summary.starts_with("Took Everyone off ")));
}

#[tokio::test]
async fn effective_holders_lists_everyone_first_happy() {
    let _g = LOCK.lock().await;
    install_broad_access(on(true, true));
    let w = world_with_doc("d18").await;
    let alice = w.as_user("alice");
    set_principal_role(
        &alice,
        DOC,
        "d18",
        (PrincipalKind::User, "dave"),
        Role::View,
    )
    .await
    .expect("dave can view");
    service::grant_permission_to_broad(&view_id("d18"), BroadPrincipal::AnyoneSignedIn, &alice)
        .await
        .expect("grant signed in");
    service::grant_permission_to_broad(&view_id("d18"), BroadPrincipal::Everyone, &alice)
        .await
        .expect("grant everyone");
    let rows = service::list_effective_holders(&view_id("d18"), &alice)
        .await
        .expect("holders");
    let kinds: Vec<PrincipalKind> = rows.iter().take(2).map(|r| r.kind.clone()).collect();
    assert_eq!(
        kinds,
        vec![PrincipalKind::Everyone, PrincipalKind::AnyoneSignedIn]
    );
    assert_eq!(rows[0].label, "Everyone");
    assert!(rows.iter().any(|r| r.principal.id == "dave"));
}
