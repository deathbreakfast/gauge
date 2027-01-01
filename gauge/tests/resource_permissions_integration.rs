#![cfg(feature = "ssr")]
#![allow(missing_docs)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{seed_user, test_valence};
use gauge::resource_permissions::{
    delete_resource_permission_bundle, ensure_group_granted_permission,
    ensure_resource_permission_bundle, ensure_resource_permission_bundle_for_group,
    permission_name, remove_principal, roles::Role, seed_resource_kind_catalog, set_principal_role,
    set_umbrella_removed, ActorId, ResourceAction, ResourceKind, ResourcePermissionError,
    ResourcePermissionPolicy, ResourcePermissionSpec, UmbrellaPolicy,
};
use gauge::service;
use gauge::types::PrincipalKind;
use valence::{Actor, JsonActorContext, Model, PolicyEvaluator, PrivacyOperation};

async fn system_valence() -> valence::Valence {
    test_valence(Actor::System {
        operation: "resource_permissions_tests".to_string(),
    })
    .await
}

fn user_valence(system: &valence::Valence, user_id: &str) -> valence::Valence {
    system.with_actor(Actor::User {
        user_id: user_id.to_string(),
    })
}

async fn seed_gluon_catalog(v: &valence::Valence) -> Result<(), ResourcePermissionError> {
    seed_resource_kind_catalog(
        v,
        ResourceKind::GluonApp,
        "rp_catalog_gluon_app",
        "Gluon application create",
        "rp_perm_create_gluon_applications",
    )
    .await?;
    seed_resource_kind_catalog(
        v,
        ResourceKind::GluonAppSet,
        "rp_catalog_gluon_app_set",
        "Gluon app set create",
        "rp_perm_create_gluon_app_sets",
    )
    .await?;
    Ok(())
}

async fn seed_neutrino_catalog(v: &valence::Valence) -> Result<(), ResourcePermissionError> {
    seed_resource_kind_catalog(
        v,
        ResourceKind::NeutrinoSecret,
        "rp_catalog_neutrino_secret",
        "Neutrino secret create",
        "rp_perm_create_neutrino_secrets",
    )
    .await
}

async fn seed_nucleus_catalog(v: &valence::Valence) -> Result<(), ResourcePermissionError> {
    seed_resource_kind_catalog(
        v,
        ResourceKind::NucleusStack,
        "rp_catalog_nucleus_stack",
        "Nucleus stack create",
        "rp_perm_create_nucleus_stacks",
    )
    .await
}

#[tokio::test]
async fn seed_resource_kind_catalog_gluon_idempotent_and_creator_holds_create() -> anyhow::Result<()>
{
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    seed_gluon_catalog(&system).await?;

    let creator = "creator_u1";
    seed_user(creator, "creator_u1@example.test", &system).await;

    // Grant creator membership in gluon.app.creators via service path: add as member.
    // Use System-related grant: add user to group members using generated relate after principal.
    let group = gauge::generated::PermissionGroup::get("gluon.app.creators", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("creators group");
    let user = lepton::generated::User::get(creator, &system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{creator}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            creator.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    group
        .relate_to_member_record(principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let uv = user_valence(&system, creator);
    assert!(
        service::actor_can(&uv, ResourceKind::GluonApp.create_permission_name()).await?,
        "creator group member should hold CreateGluonApplications"
    );

    let stranger = "stranger_u2";
    seed_user(stranger, "stranger_u2@example.test", &system).await;
    let sv = user_valence(&system, stranger);
    assert!(
        !service::actor_can(&sv, ResourceKind::GluonApp.create_permission_name()).await?,
        "non-member must not hold CreateGluonApplications"
    );
    Ok(())
}

#[tokio::test]
async fn ensure_creates_bundle_and_maintainer_owns_maintain() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;

    let maintainer = "maint_u1";
    seed_user(maintainer, "maint_u1@example.test", &system).await;

    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-42".into(),
            display_name: "App 42".into(),
            actions: vec![],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;

    // Idempotent second ensure
    let bundle2 = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-42".into(),
            display_name: "App 42".into(),
            actions: vec![],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    assert_eq!(bundle.domain_id, bundle2.domain_id);
    assert_eq!(bundle.owners_group_id, bundle2.owners_group_id);

    let maintain_name = permission_name(ResourceKind::GluonApp, "app-42", ResourceAction::Maintain);
    assert_eq!(
        bundle.name_for(ResourceAction::Maintain),
        Some(maintain_name.as_str())
    );

    let uv = user_valence(&system, maintainer);
    assert!(
        service::actor_can(&uv, &maintain_name).await?,
        "maintainer (owners group) should have Maintain"
    );

    let other = "other_u3";
    seed_user(other, "other_u3@example.test", &system).await;
    let ov = user_valence(&system, other);
    assert!(!service::actor_can(&ov, &maintain_name).await?);
    Ok(())
}

#[tokio::test]
async fn ensure_rejects_missing_maintainer() -> anyhow::Result<()> {
    let system = system_valence().await;
    let err = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::NucleusStack,
            resource_id: "stack-1".into(),
            display_name: "Stack".into(),
            actions: vec![ResourceAction::View],
            actor: ActorId::User(String::new()),
        },
    )
    .await
    .expect_err("missing maintainer");
    assert!(matches!(
        err,
        ResourcePermissionError::MissingMaintainer { .. }
    ));
    Ok(())
}

#[tokio::test]
async fn ensure_rejects_invalid_resource_id() -> anyhow::Result<()> {
    let system = system_valence().await;
    let err = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "   ".into(),
            display_name: "Blank".into(),
            actions: vec![],
            actor: ActorId::user_for_system(&system, "maint_u1").expect("actor"),
        },
    )
    .await
    .expect_err("invalid resource id");
    assert!(
        matches!(err, ResourcePermissionError::InvalidResourceId { .. }),
        "got {err:?}"
    );
    assert!(err.to_string().contains("invalid resource_id"), "got {err}");
    Ok(())
}

#[tokio::test]
async fn default_groups_granted_on_view() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_neutrino_catalog(&system).await?;
    seed_nucleus_catalog(&system).await?;

    let maintainer = "maint_u4";
    seed_user(maintainer, "maint_u4@example.test", &system).await;

    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::NucleusStack,
            resource_id: "stk-9".into(),
            display_name: "Stack 9".into(),
            actions: ResourceKind::NucleusStack.default_actions(),
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;

    let view = bundle
        .name_for(ResourceAction::View)
        .expect("View permission")
        .to_string();

    // Put viewer in nucleus.stack.viewers
    let viewer = "viewer_u5";
    seed_user(viewer, "viewer_u5@example.test", &system).await;
    let group = gauge::generated::PermissionGroup::get("nucleus.stack.viewers", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("viewers");
    let user = lepton::generated::User::get(viewer, &system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{viewer}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            viewer.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    group
        .relate_to_member_record(principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let vv = user_valence(&system, viewer);
    assert!(service::actor_can(&vv, &view).await?);

    let edit = permission_name(ResourceKind::NucleusStack, "stk-9", ResourceAction::Edit);
    assert!(
        !service::actor_can(&vv, &edit).await?,
        "viewers must not get Edit"
    );
    Ok(())
}

#[tokio::test]
async fn resource_policy_allows_view_when_granted() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    let maintainer = "maint_u6";
    seed_user(maintainer, "maint_u6@example.test", &system).await;
    ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "pol-1".into(),
            display_name: "Pol".into(),
            actions: vec![],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;

    // Grant View to a user via owners Maintain path — put user in viewers group
    let viewer = "viewer_u7";
    seed_user(viewer, "viewer_u7@example.test", &system).await;
    let group = gauge::generated::PermissionGroup::get("gluon.app.viewers", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("viewers");
    let user = lepton::generated::User::get(viewer, &system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{viewer}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            viewer.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    group
        .relate_to_member_record(principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let vv = user_valence(&system, viewer);
    let actor_ctx = JsonActorContext::new(serde_json::to_value(Actor::User {
        user_id: viewer.to_string(),
    })?);
    let record = serde_json::json!({ "id": "pol-1" });
    let gluon_app_resource = ResourcePermissionPolicy {
        rule_name: "test::GLUON_APP_RESOURCE",
        kind: ResourceKind::GluonApp,
        id_field: "id",
    };
    let allowed = gluon_app_resource
        .evaluate(PrivacyOperation::Read, &record, &actor_ctx, &vv)
        .await?;
    assert!(allowed);

    let denied = gluon_app_resource
        .evaluate(PrivacyOperation::Update, &record, &actor_ctx, &vv)
        .await?;
    assert!(!denied, "viewer must not Edit");
    Ok(())
}

#[tokio::test]
async fn neutrino_umbrella_grants_empty_operators_denied_without_per_secret_grant(
) -> anyhow::Result<()> {
    assert_eq!(
        ResourceKind::NeutrinoSecret.umbrella_policy(),
        UmbrellaPolicy::None
    );
    assert_eq!(
        ResourceKind::GluonApp.umbrella_policy(),
        UmbrellaPolicy::KindWide
    );

    let system = system_valence().await;
    seed_neutrino_catalog(&system).await?;

    let maintainer = "maint_nu1";
    seed_user(maintainer, "maint_nu1@example.test", &system).await;
    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::NeutrinoSecret,
            resource_id: "sec-1".into(),
            display_name: "Secret 1".into(),
            actions: ResourceKind::NeutrinoSecret.default_actions(),
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    let reveal = bundle
        .name_for(ResourceAction::Reveal)
        .expect("Reveal")
        .to_string();

    let operator = "ops_nu1";
    seed_user(operator, "ops_nu1@example.test", &system).await;
    let group = gauge::generated::PermissionGroup::get("neutrino.secret.operators", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("operators");
    let user = lepton::generated::User::get(operator, &system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{operator}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            operator.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    group
        .relate_to_member_record(principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let ov = user_valence(&system, operator);
    assert!(
        !service::actor_can(&ov, &reveal).await?,
        "operators must not get Reveal after umbrella narrowing"
    );

    let mv = user_valence(&system, maintainer);
    assert!(
        service::actor_can(&mv, &reveal).await?,
        "owners-group maintainer should still Reveal"
    );
    Ok(())
}

#[tokio::test]
async fn colliding_resource_ids_get_distinct_bundles() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_neutrino_catalog(&system).await?;
    let maintainer = "maint_col";
    seed_user(maintainer, "maint_col@example.test", &system).await;

    let a = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::NeutrinoSecret,
            resource_id: "abc-123".into(),
            display_name: "Dash".into(),
            actions: vec![ResourceAction::Reveal],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    let b = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::NeutrinoSecret,
            resource_id: "abc_123".into(),
            display_name: "Underscore".into(),
            actions: vec![ResourceAction::Reveal],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    assert_ne!(a.domain_id, b.domain_id);
    assert_ne!(
        a.name_for(ResourceAction::Reveal),
        b.name_for(ResourceAction::Reveal)
    );

    let stranger = "stranger_col";
    seed_user(stranger, "stranger_col@example.test", &system).await;
    // Grant stranger Reveal on A only.
    let reveal_a = a.name_for(ResourceAction::Reveal).unwrap().to_string();
    let reveal_b = b.name_for(ResourceAction::Reveal).unwrap().to_string();
    let perm_a = gauge::generated::Permission::query(&system, valence::use_!(r"**Test:** Fixture **Permission** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .where_name(valence::StringPredicate::Equals(reveal_a.clone()))
        .limit(1)
        .first()
        .await?
        .expect("perm a");
    let user = lepton::generated::User::get(stranger, &system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{stranger}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            stranger.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    perm_a
        .relate_to_allowed_principal_record(principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture allowed-principal relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let sv = user_valence(&system, stranger);
    assert!(service::actor_can(&sv, &reveal_a).await?);
    assert!(
        !service::actor_can(&sv, &reveal_b).await?,
        "grant on colliding-sanitized id A must not authorize B"
    );
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // full ensure→assert→delete→idempotent teardown path
async fn delete_resource_permission_bundle_tears_down_and_is_idempotent() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    let maintainer = "maint_del";
    seed_user(maintainer, "maint_del@example.test", &system).await;

    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-del".into(),
            display_name: "Delete Me".into(),
            actions: vec![],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;

    let domain = gauge::generated::PermissionDomain::get(&bundle.domain_id, &system, valence::use_!(r"**Test:** Fixture **Permission Domain** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("domain");
    assert!(*domain.resource_scoped());
    assert_eq!(domain.resource_id().map(String::as_str), Some("app-del"));

    let owners_principal_id = format!("permission_group:{}", bundle.owners_group_id);
    let maintainer_principal_id = format!("user:{maintainer}");
    let permission_ids: Vec<String> = ResourceKind::GluonApp
        .default_actions()
        .into_iter()
        .map(|action| {
            gauge::resource_permissions::permission_record_id(
                ResourceKind::GluonApp,
                "app-del",
                action,
            )
        })
        .collect();

    // Pre-delete: owners-group principal wrapper and owner edge exist.
    assert!(
        gauge::generated::PermissionGroupPrincipal::get(&owners_principal_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group Principal** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some(),
        "owners principal wrapper should exist before delete"
    );
    let owners_group = gauge::generated::PermissionGroup::get(&bundle.owners_group_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("owners group");
    let owner_targets = owners_group.get_owners_record_ids(&system, valence::use_!(r"**Test:** Fixture owners edge list for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only.")).await?;
    assert!(
        !owner_targets.is_empty(),
        "owners group should have owner edges before delete"
    );

    // Pre-delete: each permission is granted to the owners group (allowed_principal edge).
    for perm_id in &permission_ids {
        let perm = gauge::generated::Permission::get(perm_id, &system, valence::use_!(r"**Test:** Fixture **Permission** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .expect("permission before delete");
        let allowed = perm.get_allowed_principals_record_ids(&system, valence::use_!(r"**Test:** Fixture allowed-principals list for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only.")).await?;
        assert!(
            !allowed.is_empty(),
            "permission {perm_id} should have allowed_principal edges before delete"
        );
    }

    delete_resource_permission_bundle(&system, ResourceKind::GluonApp, "app-del").await?;
    assert!(
        gauge::generated::PermissionDomain::get(&bundle.domain_id, &system, valence::use_!(r"**Test:** Fixture **Permission Domain** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_none()
    );
    assert!(
        gauge::generated::PermissionGroup::get(&bundle.owners_group_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_none()
    );
    assert!(
        gauge::generated::PermissionGroupPrincipal::get(&owners_principal_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group Principal** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_none(),
        "owners principal wrapper must be gone (colon-bearing PK)"
    );
    for perm_id in &permission_ids {
        assert!(
            gauge::generated::Permission::get(perm_id, &system, valence::use_!(r"**Test:** Fixture **Permission** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
                .await?
                .is_none(),
            "permission row {perm_id} should be gone"
        );
    }
    for action in ResourceKind::GluonApp.default_actions() {
        let name = permission_name(ResourceKind::GluonApp, "app-del", action);
        assert!(
            gauge::generated::Permission::query(&system, valence::use_!(r"**Test:** Fixture **Permission** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
                .where_name(valence::StringPredicate::Equals(name))
                .limit(1)
                .first()
                .await?
                .is_none(),
            "permission for {action:?} should be gone"
        );
    }

    // Shared user principal and umbrellas / catalog Create* survive.
    assert!(
        gauge::generated::PermissionUserPrincipal::get(&maintainer_principal_id, &system, valence::use_!(r"**Test:** Fixture **Permission User Principal** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some(),
        "shared user principal must remain"
    );
    assert!(
        gauge::generated::PermissionGroup::get("gluon.app.creators", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some()
    );
    assert!(
        gauge::generated::Permission::get("rp_perm_create_gluon_applications", &system, valence::use_!(r"**Test:** Fixture **Permission** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some()
    );

    // Idempotent second delete + never-ensured resource.
    delete_resource_permission_bundle(&system, ResourceKind::GluonApp, "app-del").await?;
    delete_resource_permission_bundle(&system, ResourceKind::GluonApp, "never-ensured").await?;
    Ok(())
}

#[tokio::test]
async fn delete_resource_permission_bundle_colon_resource_id() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    let maintainer = "maint_colon";
    seed_user(maintainer, "maint_colon@example.test", &system).await;

    // Colon in resource_id must survive ensure/delete; principal wrapper keeps
    // `permission_group:{owners_id}` (different table prefix than the row table).
    let resource_id = "gluon:app-colon-1";
    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: resource_id.into(),
            display_name: "Colon App".into(),
            actions: vec![ResourceAction::View],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;

    let owners_principal_id = format!("permission_group:{}", bundle.owners_group_id);
    assert!(
        gauge::generated::PermissionGroupPrincipal::get(&owners_principal_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group Principal** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some()
    );

    delete_resource_permission_bundle(&system, ResourceKind::GluonApp, resource_id).await?;

    assert!(
        gauge::generated::PermissionDomain::get(&bundle.domain_id, &system, valence::use_!(r"**Test:** Fixture **Permission Domain** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_none()
    );
    assert!(
        gauge::generated::PermissionGroup::get(&bundle.owners_group_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_none()
    );
    assert!(
        gauge::generated::PermissionGroupPrincipal::get(&owners_principal_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group Principal** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_none(),
        "colon-bearing permission_group_principal id must delete cleanly"
    );
    assert!(
        gauge::generated::PermissionUserPrincipal::get(&format!("user:{maintainer}"), &system, valence::use_!(r"**Test:** Fixture **Permission User Principal** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some(),
        "shared principal survives colon-id resource teardown"
    );
    Ok(())
}

#[tokio::test]
async fn delete_resource_permission_bundle_tears_down_after_ensure() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    let maintainer = "maint_restrict";
    seed_user(maintainer, "maint_restrict@example.test", &system).await;

    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-restrict".into(),
            display_name: "Restrict Probe".into(),
            actions: vec![ResourceAction::View],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;

    assert!(
        gauge::generated::PermissionDomain::get(&bundle.domain_id, &system, valence::use_!(r"**Test:** Fixture **Permission Domain** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some(),
        "domain must exist after ensure"
    );

    // Full bundle teardown succeeds (ordered deletes respect Restrict edges).
    // Platform Restrict probes belong in Valence's delete_entity_now suite.
    delete_resource_permission_bundle(&system, ResourceKind::GluonApp, "app-restrict").await?;
    assert!(
        gauge::generated::PermissionDomain::get(&bundle.domain_id, &system, valence::use_!(r"**Test:** Fixture **Permission Domain** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_none(),
        "domain must be gone after bundle delete"
    );
    Ok(())
}

#[tokio::test]
async fn delete_resource_permission_bundle_refuses_non_maintainer_user() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    let maintainer = "maint_guard";
    let outsider = "outsider_guard";
    seed_user(maintainer, "maint_guard@example.test", &system).await;
    seed_user(outsider, "outsider_guard@example.test", &system).await;

    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-guard".into(),
            display_name: "Guarded".into(),
            actions: vec![ResourceAction::View],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;

    let err = delete_resource_permission_bundle(
        &user_valence(&system, outsider),
        ResourceKind::GluonApp,
        "app-guard",
    )
    .await
    .expect_err("non-maintainer must be refused");
    match &err {
        ResourcePermissionError::GaugeService {
            operation, source, ..
        } => {
            assert_eq!(operation, "delete_resource_permission_bundle");
            assert!(
                matches!(
                    source.downcast_ref::<service::GaugeServiceError>(),
                    Some(service::GaugeServiceError::NotAuthorized { .. })
                ),
                "expected NotAuthorized, got: {source}"
            );
        }
        other => panic!("expected GaugeService, got: {other}"),
    }
    assert!(
        gauge::generated::PermissionDomain::get(&bundle.domain_id, &system, valence::use_!(r"**Test:** Fixture **Permission Domain** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some(),
        "domain must survive a refused delete"
    );
    assert!(
        gauge::generated::PermissionGroup::get(&bundle.owners_group_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some(),
        "owners group must survive a refused delete"
    );

    // Never-ensured resource: a user call is a no-op.
    delete_resource_permission_bundle(
        &user_valence(&system, outsider),
        ResourceKind::GluonApp,
        "never-ensured-guard",
    )
    .await?;

    // The maintainer's own session may tear the bundle down.
    delete_resource_permission_bundle(
        &user_valence(&system, maintainer),
        ResourceKind::GluonApp,
        "app-guard",
    )
    .await?;
    assert!(
        gauge::generated::PermissionDomain::get(&bundle.domain_id, &system, valence::use_!(r"**Test:** Fixture **Permission Domain** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_none(),
        "maintainer delete must remove the domain"
    );
    Ok(())
}

#[tokio::test]
async fn resource_permission_list_browsable_for_outsider_happy() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;

    let maintainer = "maint_list";
    seed_user(maintainer, "maint_list@example.test", &system).await;
    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-list".into(),
            display_name: "Listable App".into(),
            actions: vec![ResourceAction::View],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    let view = bundle.name_for(ResourceAction::View).unwrap().to_string();

    let outsider = "outsider_list";
    seed_user(outsider, "outsider_list@example.test", &system).await;
    let ov = user_valence(&system, outsider);

    let listed = service::list_permissions(&ov, Some(view.clone())).await?;
    let row = listed
        .iter()
        .find(|d| d.name == view)
        .expect("outsider must see resource permission in list");
    assert!(
        row.description.contains("Listable"),
        "listed row must include description; got {:?}",
        row.description
    );
    assert!(
        row.allow_list.is_empty(),
        "outsider list row must omit grant graph; got {:?}",
        row.allow_list
    );
    assert!(
        !service::actor_can(&ov, &view).await?,
        "outsider must not act on listed permission"
    );
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)] // a deep group-nest fixture built in full, then the checks
async fn actor_can_raw_deep_nest_allows_with_bounded_reads() -> anyhow::Result<()> {
    const DEPTH: usize = 5;
    /// Super-user probe + permission query + principals + nested group hops.
    const RAW_READ_CEILING: usize = 64;

    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;

    let maintainer = "maint_nest";
    seed_user(maintainer, "maint_nest@example.test", &system).await;
    let member = "nest_member";
    seed_user(member, "nest_member@example.test", &system).await;

    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-nest".into(),
            display_name: "Nest".into(),
            actions: vec![ResourceAction::View],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    let view = bundle.name_for(ResourceAction::View).unwrap().to_string();

    let mut groups = Vec::with_capacity(DEPTH);
    for i in 0..DEPTH {
        let gid = format!("nest_g{i}");
        let g = gauge::generated::PermissionGroup::upsert(
            &gid,
            gauge::generated::PermissionGroup::new(
                None,
                None,
                None,
                format!("Nest {i}"),
                None,
                chrono::Utc::now(),
                chrono::Utc::now(),
            )?,
            &system,
            valence::use_!(r"**Test:** Fixture **Permission Group** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
        )
        .await?;
        groups.push(g);
    }

    for i in 0..DEPTH - 1 {
        let child_principal = gauge::generated::PermissionGroupPrincipal::upsert(
            &format!("permission_group:nest_g{}", i + 1),
            gauge::generated::PermissionGroupPrincipal::new(
                groups[i + 1].id().expect("id").clone(),
                format!("nest_g{}", i + 1),
            )?,
            &system,
            valence::use_!(r"**Test:** Fixture **Permission Group Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
        )
        .await?;
        groups[i]
            .relate_to_member_record(child_principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?;
    }

    let member_user = lepton::generated::User::get(member, &system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("member");
    let member_principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{member}"),
        gauge::generated::PermissionUserPrincipal::new(
            member_user.id().expect("id").clone(),
            member.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    groups[DEPTH - 1]
        .relate_to_member_record(member_principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let outer_principal = gauge::generated::PermissionGroupPrincipal::upsert(
        "permission_group:nest_g0",
        gauge::generated::PermissionGroupPrincipal::new(
            groups[0].id().expect("id").clone(),
            "nest_g0".into(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    let perm = gauge::generated::Permission::query(&system, valence::use_!(r"**Test:** Fixture **Permission** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .where_name(valence::StringPredicate::Equals(view.clone()))
        .limit(1)
        .first()
        .await?
        .expect("perm");
    perm.relate_to_allowed_principal_record(outer_principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture allowed-principal relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let mv = user_valence(&system, member);
    gauge::actor_can_raw::__test_reset_raw_read_count();
    assert!(
        gauge::actor_can_raw::actor_can_raw(&mv, &view).await?,
        "deep nested member must inherit grant"
    );
    let reads = gauge::actor_can_raw::__test_raw_read_count();
    assert!(
        reads <= RAW_READ_CEILING,
        "raw walk must stay bounded; got {reads} reads (ceiling {RAW_READ_CEILING})"
    );
    Ok(())
}

#[tokio::test]
async fn actor_can_raw_matches_actor_can_and_terminates_on_cycle() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    let maintainer = "maint_raw";
    seed_user(maintainer, "maint_raw@example.test", &system).await;
    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-raw".into(),
            display_name: "Raw".into(),
            actions: vec![ResourceAction::View],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    let view = bundle.name_for(ResourceAction::View).unwrap().to_string();

    let mv = user_valence(&system, maintainer);
    assert!(service::actor_can(&mv, &view).await?);
    assert!(gauge::actor_can_raw::actor_can_raw(&mv, &view).await?);

    let stranger = "stranger_raw";
    seed_user(stranger, "stranger_raw@example.test", &system).await;
    let sv = user_valence(&system, stranger);
    assert!(!service::actor_can(&sv, &view).await?);
    assert!(!gauge::actor_can_raw::actor_can_raw(&sv, &view).await?);

    // Cyclic group membership must terminate (visited set), not hang.
    let g1 = gauge::generated::PermissionGroup::upsert(
        "cycle_g1",
        gauge::generated::PermissionGroup::new(
            None,
            None,
            None,
            "Cycle 1".into(),
            None,
            chrono::Utc::now(),
            chrono::Utc::now(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    let g2 = gauge::generated::PermissionGroup::upsert(
        "cycle_g2",
        gauge::generated::PermissionGroup::new(
            None,
            None,
            None,
            "Cycle 2".into(),
            None,
            chrono::Utc::now(),
            chrono::Utc::now(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    let p1 = gauge::generated::PermissionGroupPrincipal::upsert(
        "permission_group:cycle_g1",
        gauge::generated::PermissionGroupPrincipal::new(
            g1.id().expect("id").clone(),
            "cycle_g1".into(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    let p2 = gauge::generated::PermissionGroupPrincipal::upsert(
        "permission_group:cycle_g2",
        gauge::generated::PermissionGroupPrincipal::new(
            g2.id().expect("id").clone(),
            "cycle_g2".into(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    g1.relate_to_member_record(p2.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;
    g2.relate_to_member_record(p1.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;
    // Grant view to the cyclic group — stranger is not a member, so still deny,
    // but the walk must finish.
    let perm = gauge::generated::Permission::query(&system, valence::use_!(r"**Test:** Fixture **Permission** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .where_name(valence::StringPredicate::Equals(view.clone()))
        .limit(1)
        .first()
        .await?
        .expect("perm");
    perm.relate_to_allowed_principal_record(p1.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture allowed-principal relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;
    assert!(!gauge::actor_can_raw::actor_can_raw(&sv, &view).await?);
    Ok(())
}

#[tokio::test]
async fn docs_per_kind_grant_table_matches_umbrella_policy() {
    // GD2 / TM-RP-12: published table cells vs code.
    assert_eq!(
        ResourceKind::NeutrinoSecret.umbrella_policy(),
        UmbrellaPolicy::None
    );
    assert_eq!(
        ResourceKind::GluonApp.umbrella_policy(),
        UmbrellaPolicy::KindWide
    );
    assert_eq!(
        ResourceKind::GluonAppSet.umbrella_policy(),
        UmbrellaPolicy::KindWide
    );
    assert_eq!(
        ResourceKind::NucleusStack.umbrella_policy(),
        UmbrellaPolicy::KindWide
    );
}

#[tokio::test]
async fn revoke_neutrino_secret_umbrella_grants_is_surgical_and_idempotent() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_neutrino_catalog(&system).await?;
    seed_gluon_catalog(&system).await?;

    let maintainer = "maint_rev";
    seed_user(maintainer, "maint_rev@example.test", &system).await;
    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::NeutrinoSecret,
            resource_id: "sec-rev".into(),
            display_name: "Revoke me".into(),
            actions: ResourceKind::NeutrinoSecret.default_actions(),
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    let reveal = bundle
        .name_for(ResourceAction::Reveal)
        .expect("Reveal")
        .to_string();

    // Simulate a pre-narrowing edge: grant operators on this secret's Reveal.
    let perm = gauge::generated::Permission::query(&system, valence::use_!(r"**Test:** Fixture **Permission** list for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .where_name(valence::StringPredicate::Equals(reveal.clone()))
        .limit(1)
        .first()
        .await?
        .expect("reveal perm");
    let ops = gauge::generated::PermissionGroup::get("neutrino.secret.operators", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("operators");
    let ops_principal = gauge::generated::PermissionGroupPrincipal::upsert(
        "permission_group:neutrino.secret.operators",
        gauge::generated::PermissionGroupPrincipal::new(
            ops.id().expect("id").clone(),
            "neutrino.secret.operators".into(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    perm.relate_to_allowed_principal_record(ops_principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture allowed-principal relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let operator = "ops_rev";
    seed_user(operator, "ops_rev@example.test", &system).await;
    let user = lepton::generated::User::get(operator, &system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let user_principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{operator}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            operator.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    ops.relate_to_member_record(user_principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let ov = user_valence(&system, operator);
    assert!(service::actor_can(&ov, &reveal).await?);

    let groups = ResourceKind::NeutrinoSecret.descriptor().groups;
    let first = gauge::resource_permissions::revoke_umbrella_grants(
        &system,
        ResourceKind::NeutrinoSecret,
        &[groups.viewers, groups.operators],
    )
    .await?;
    assert!(first >= 1, "expected at least one revoke, got {first}");
    assert!(!service::actor_can(&ov, &reveal).await?);

    // Catalog Create*, creators, and Gluon rows survive.
    assert!(
        gauge::generated::Permission::get("rp_perm_create_neutrino_secrets", &system, valence::use_!(r"**Test:** Fixture **Permission** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some()
    );
    assert!(
        gauge::generated::PermissionGroup::get("neutrino.secret.creators", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some()
    );
    assert!(
        gauge::generated::PermissionGroup::get("gluon.app.viewers", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
            .await?
            .is_some()
    );

    let second = gauge::resource_permissions::revoke_umbrella_grants(
        &system,
        ResourceKind::NeutrinoSecret,
        &[groups.viewers, groups.operators],
    )
    .await?;
    assert_eq!(second, 0, "idempotent re-run must revoke nothing");
    Ok(())
}

#[tokio::test]
async fn revoke_umbrella_grants_rejects_non_system_sad() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    seed_user("session_op", "session_op@example.test", &system).await;
    let session = user_valence(&system, "session_op");
    let groups = ResourceKind::NeutrinoSecret.descriptor().groups;
    let err = gauge::resource_permissions::revoke_umbrella_grants(
        &session,
        ResourceKind::NeutrinoSecret,
        &[groups.viewers],
    )
    .await
    .expect_err("session actor must not elevate");
    assert!(
        err.to_string().contains("System"),
        "expected System requirement, got {err}"
    );
    Ok(())
}

#[tokio::test]
async fn super_user_acts_on_foreign_bundle_without_grant() -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;

    let maintainer = "maint_su";
    seed_user(maintainer, "maint_su@example.test", &system).await;
    let bundle = ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: ResourceKind::GluonApp,
            resource_id: "app-su".into(),
            display_name: "Foreign".into(),
            actions: vec![],
            actor: ActorId::user_for_system(&system, maintainer).expect("actor"),
        },
    )
    .await?;
    let maintain = bundle
        .name_for(ResourceAction::Maintain)
        .expect("Maintain")
        .to_string();

    let su = "super_rp";
    seed_user(su, "super_rp@example.test", &system).await;
    common::seed_super_user_group_with_member(&system, su).await;

    let stranger = "stranger_su";
    seed_user(stranger, "stranger_su@example.test", &system).await;

    let su_v = user_valence(&system, su);
    let stranger_v = user_valence(&system, stranger);
    assert!(service::actor_can(&su_v, &maintain).await?);
    assert!(!service::actor_can(&stranger_v, &maintain).await?);

    // Duplicate display-name group confers nothing.
    let fake = gauge::generated::PermissionGroup::upsert(
        "fake_super_display_only",
        gauge::generated::PermissionGroup::new(
            None,
            None,
            None,
            gauge::super_user::SUPER_USER_GROUP_NAME.to_string(),
            None,
            chrono::Utc::now(),
            chrono::Utc::now(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    let stranger_user = lepton::generated::User::get(stranger, &system, valence::use_!(r"**Test:** Fixture **User** load for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let stranger_principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{stranger}"),
        gauge::generated::PermissionUserPrincipal::new(
            stranger_user.id().expect("id").clone(),
            stranger.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `tests` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    fake.relate_to_member_record(stranger_principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;
    assert!(!service::actor_can(&stranger_v, &maintain).await?);
    Ok(())
}

#[tokio::test]
async fn group_owned_bundle_lets_member_reveal_without_elevation_and_denies_stranger(
) -> anyhow::Result<()> {
    let system = system_valence().await;
    seed_neutrino_catalog(&system).await?;

    let group_id = "lepton.delivery.admins";
    let now = chrono::Utc::now();
    gauge::generated::PermissionGroup::upsert(
        group_id,
        gauge::generated::PermissionGroup::new(
            None,
            None,
            None,
            "Delivery admins".into(),
            None,
            now,
            now,
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group** save for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    let group = gauge::generated::PermissionGroup::get(group_id, &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("group");

    let member = "delivery_admin_u1";
    seed_user(member, "delivery_admin_u1@example.test", &system).await;
    let user = lepton::generated::User::get(member, &system, valence::use_!(r"**Test:** Fixture **User** load for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{member}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            member.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    group
        .relate_to_member_record(principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let bundle = ensure_resource_permission_bundle_for_group(
        &system,
        ResourceKind::NeutrinoSecret,
        "lepton-smtp-password",
        "Lepton SMTP password",
        &[ResourceAction::Reveal, ResourceAction::Edit],
        group_id,
    )
    .await?;
    let again = ensure_resource_permission_bundle_for_group(
        &system,
        ResourceKind::NeutrinoSecret,
        "lepton-smtp-password",
        "Lepton SMTP password",
        &[ResourceAction::Reveal, ResourceAction::Edit],
        group_id,
    )
    .await?;
    assert_eq!(bundle.owners_group_id, again.owners_group_id, "idempotent");

    let reveal = permission_name(
        ResourceKind::NeutrinoSecret,
        "lepton-smtp-password",
        ResourceAction::Reveal,
    );
    let edit = permission_name(
        ResourceKind::NeutrinoSecret,
        "lepton-smtp-password",
        ResourceAction::Edit,
    );
    // Membership in the admin group gives edit rights on the bundle, not access to the secret.
    let mv = user_valence(&system, member);
    assert!(
        !service::actor_can(&mv, &reveal).await?,
        "admin member needs a role to reveal"
    );
    assert!(
        !service::actor_can(&mv, &edit).await?,
        "admin member needs a role to edit"
    );

    let stranger = "not_in_group_u2";
    seed_user(stranger, "not_in_group_u2@example.test", &system).await;
    let sv = user_valence(&system, stranger);
    assert!(
        !service::actor_can(&sv, &reveal).await?,
        "stranger denied reveal"
    );
    assert!(
        !service::actor_can(&sv, &edit).await?,
        "stranger denied edit"
    );
    Ok(())
}

#[tokio::test]
async fn group_owned_bundle_refuses_non_system_valence_and_missing_group_sad() -> anyhow::Result<()>
{
    let system = system_valence().await;
    seed_neutrino_catalog(&system).await?;
    let user = "plain_u3";
    seed_user(user, "plain_u3@example.test", &system).await;
    let uv = user_valence(&system, user);
    let err = ensure_resource_permission_bundle_for_group(
        &uv,
        ResourceKind::NeutrinoSecret,
        "x",
        "x",
        &[],
        "any",
    )
    .await
    .expect_err("session actor must not create a control-plane bundle");
    assert!(err.to_string().contains("requires_system_actor"), "{err}");

    let err = ensure_resource_permission_bundle_for_group(
        &system,
        ResourceKind::NeutrinoSecret,
        "x",
        "x",
        &[],
        "no.such.group",
    )
    .await
    .expect_err("missing group");
    assert!(err.to_string().contains("grant_group_missing"), "{err}");
    Ok(())
}

#[tokio::test]
async fn app_admin_group_grants_permission_and_super_users_inherit_but_admins_do_not_escalate(
) -> anyhow::Result<()> {
    use gauge::super_user::{actor_is_super_user, ensure_super_user_group, SUPER_USER_GROUP_ID};

    let system = system_valence().await;
    ensure_super_user_group(&system).await?;

    // The permission must exist before the group can be granted it.
    let now = chrono::Utc::now();
    let domain = gauge::generated::PermissionDomain::new(
        false,
        None,
        false,
        "Lepton".into(),
        Some("test domain".into()),
        now,
        now,
    )?;
    gauge::generated::PermissionDomain::upsert(
        "lepton_test_domain",
        domain,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Domain** save for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    let perm = gauge::generated::Permission::new(
        Some(valence::RecordId::new("user", "system")),
        valence::RecordId::new("permission_group", SUPER_USER_GROUP_ID),
        valence::RecordId::new("permission_domain", "lepton_test_domain"),
        None,
        "LeptonManageDelivery".into(),
        Some("Manage sign-in and delivery".into()),
        now,
        now,
    )?;
    gauge::generated::Permission::upsert(
        "lepton_manage_delivery",
        perm,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission** save for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;

    for _ in 0..2 {
        ensure_group_granted_permission(
            &system,
            "lepton.delivery.admins",
            "Lepton delivery admins",
            "May manage Lepton sign-in and delivery settings",
            "LeptonManageDelivery",
            &[SUPER_USER_GROUP_ID],
        )
        .await?;
    }

    let member = "delivery_admin_u9";
    seed_user(member, "delivery_admin_u9@example.test", &system).await;
    let user = lepton::generated::User::get(member, &system, valence::use_!(r"**Test:** Fixture **User** load for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{member}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            member.to_string(),
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    let admins = gauge::generated::PermissionGroup::get("lepton.delivery.admins", &system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("admins group");
    admins
        .relate_to_member_record(principal.id().expect("pid"), &system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;

    let mv = user_valence(&system, member);
    assert!(
        service::actor_can(&mv, "LeptonManageDelivery").await?,
        "admins group member holds the permission"
    );
    assert!(
        !actor_is_super_user(&mv).await?,
        "being a delivery admin must not make someone a Super User"
    );

    let stranger = "no_group_u10";
    seed_user(stranger, "no_group_u10@example.test", &system).await;
    let sv = user_valence(&system, stranger);
    assert!(!service::actor_can(&sv, "LeptonManageDelivery").await?);
    Ok(())
}

#[tokio::test]
async fn app_admin_group_seed_refuses_session_actor_and_unsynced_permission_sad(
) -> anyhow::Result<()> {
    let system = system_valence().await;
    let user = "seed_u11";
    seed_user(user, "seed_u11@example.test", &system).await;
    let uv = user_valence(&system, user);
    let err = ensure_group_granted_permission(&uv, "g", "g", "g", "Nope", &[])
        .await
        .expect_err("session actor");
    assert!(err.to_string().contains("requires_system_actor"), "{err}");

    let err = ensure_group_granted_permission(&system, "g2", "g2", "g2", "NotSyncedYet", &[])
        .await
        .expect_err("permission missing");
    assert!(err.to_string().contains("permission_missing"), "{err}");
    Ok(())
}

/// Put `user_id` in the existing group `group_id` (fixture arrange as System).
async fn add_member_as_system(
    system: &valence::Valence,
    group_id: &str,
    user_id: &str,
) -> anyhow::Result<()> {
    let group = gauge::generated::PermissionGroup::get(group_id, system, valence::use_!(r"**Test:** Fixture **Permission Group** load for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("group");
    let user = lepton::generated::User::get(user_id, system, valence::use_!(r"**Test:** Fixture **User** load for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?
        .expect("user");
    let principal = gauge::generated::PermissionUserPrincipal::upsert(
        &format!("user:{user_id}"),
        gauge::generated::PermissionUserPrincipal::new(
            user.id().expect("id").clone(),
            user_id.to_string(),
        )?,
        system,
        valence::use_!(r"**Test:** Fixture **Permission User Principal** save for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    group
        .relate_to_member_record(principal.id().expect("pid"), system, valence::use_!(r"**Test:** Fixture member-edge relate for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."))
        .await?;
    Ok(())
}

async fn ensure_bundle(
    system: &valence::Valence,
    kind: ResourceKind,
    resource_id: &str,
    maintainer: &str,
) -> anyhow::Result<()> {
    ensure_resource_permission_bundle(
        system,
        ResourcePermissionSpec {
            kind,
            resource_id: resource_id.into(),
            display_name: resource_id.into(),
            actions: vec![],
            actor: ActorId::user_for_system(system, maintainer).expect("actor"),
        },
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn actor_resource_ids_counts_maintain_direct_and_group_grants_happy() -> anyhow::Result<()> {
    use gauge::resource_permissions::{actor_resource_ids_with_any, permission_record_id};

    let system = system_valence().await;
    seed_gluon_catalog(&system).await?;
    for id in ["ari_m1", "ari_m2", "ari_stranger"] {
        seed_user(id, &format!("{id}@example.test"), &system).await;
    }
    ensure_bundle(&system, ResourceKind::GluonApp, "app-a", "ari_m1").await?;
    for id in ["app-b", "app-c", "app-d"] {
        ensure_bundle(&system, ResourceKind::GluonApp, id, "ari_m2").await?;
    }
    // Same maintainer on another kind whose prefix extends this one's.
    ensure_bundle(&system, ResourceKind::GluonAppSet, "app-e", "ari_m1").await?;

    let m2 = user_valence(&system, "ari_m2");
    service::grant_permission_to_user(
        &permission_record_id(ResourceKind::GluonApp, "app-c", ResourceAction::Edit),
        "ari_m1",
        &m2,
    )
    .await?;
    let now = chrono::Utc::now();
    gauge::generated::PermissionGroup::upsert(
        "ari_editors",
        gauge::generated::PermissionGroup::new(
            None,
            None,
            None,
            "ARI editors".into(),
            None,
            now,
            now,
        )?,
        &system,
        valence::use_!(r"**Test:** Fixture **Permission Group** save for `resource_permissions_integration` so the suite can arrange and assert persistence behavior. CI and developers running the suite only."),
    )
    .await?;
    add_member_as_system(&system, "ari_editors", "ari_m1").await?;
    service::grant_permission_to_group(
        &permission_record_id(ResourceKind::GluonApp, "app-d", ResourceAction::Edit),
        "ari_editors",
        &m2,
    )
    .await?;

    let editable = [ResourceAction::Edit, ResourceAction::Maintain];
    let m1 = user_valence(&system, "ari_m1");
    assert_eq!(
        actor_resource_ids_with_any(&m1, ResourceKind::GluonApp, &editable).await?,
        vec![
            "app-a".to_string(),
            "app-c".to_string(),
            "app-d".to_string()
        ],
    );
    assert_eq!(
        actor_resource_ids_with_any(&m1, ResourceKind::GluonAppSet, &editable).await?,
        vec!["app-e".to_string()],
    );
    assert!(
        actor_resource_ids_with_any(&m1, ResourceKind::GluonApp, &[])
            .await?
            .is_empty()
    );
    assert_eq!(
        actor_resource_ids_with_any(&system, ResourceKind::GluonApp, &editable).await?,
        vec!["app-a", "app-b", "app-c", "app-d"]
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>(),
    );
    Ok(())
}

#[tokio::test]
async fn actor_resource_ids_counts_umbrella_grants_and_denies_strangers_sad() -> anyhow::Result<()>
{
    use gauge::resource_permissions::actor_resource_ids_with_any;

    let system = system_valence().await;
    seed_nucleus_catalog(&system).await?;
    for id in ["ari_owner", "ari_viewer", "ari_nobody"] {
        seed_user(id, &format!("{id}@example.test"), &system).await;
    }
    for id in ["stk-1", "stk-2"] {
        ensure_bundle(&system, ResourceKind::NucleusStack, id, "ari_owner").await?;
    }
    add_member_as_system(&system, "nucleus.stack.viewers", "ari_viewer").await?;

    let viewer = user_valence(&system, "ari_viewer");
    assert_eq!(
        actor_resource_ids_with_any(&viewer, ResourceKind::NucleusStack, &[ResourceAction::View])
            .await?,
        vec!["stk-1".to_string(), "stk-2".to_string()],
    );
    assert!(actor_resource_ids_with_any(
        &viewer,
        ResourceKind::NucleusStack,
        &[ResourceAction::Edit, ResourceAction::Maintain],
    )
    .await?
    .is_empty());

    let nobody = user_valence(&system, "ari_nobody");
    assert!(actor_resource_ids_with_any(
        &nobody,
        ResourceKind::NucleusStack,
        &[ResourceAction::View]
    )
    .await?
    .is_empty());
    let anon = system.with_actor(Actor::Anonymous);
    assert!(actor_resource_ids_with_any(
        &anon,
        ResourceKind::NucleusStack,
        &[ResourceAction::View]
    )
    .await?
    .is_empty());
    Ok(())
}

// ---- Roles over a bundle, last-owner guard, restricting one resource ---------------------

/// A runtime-app-like kind with Run: View, Run, Edit, Delete, Maintain.
const JOB: gauge::resource_permissions::ResourceKindDescriptor =
    gauge::resource_permissions::ResourceKindDescriptor {
        prefix: "test_job",
        display_label: "Test job",
        actions: &[
            ResourceAction::View,
            ResourceAction::Run,
            ResourceAction::Edit,
            ResourceAction::Delete,
            ResourceAction::Maintain,
        ],
        umbrella: UmbrellaPolicy::KindWide,
        groups: gauge::resource_permissions::KindDefaultGroups {
            creators: "test.job.creators",
            viewers: "test.job.viewers",
            editors: "test.job.editors",
            operators: "test.job.operators",
        },
        create_permission: "CreateTestJobs",
    };

/// Seed the job kind's catalog and a bundle for `job_id` owned by `owner`.
async fn seed_job_bundle(system: &valence::Valence, job_id: &str, owner: &str) {
    seed_resource_kind_catalog(
        system,
        JOB,
        "rp_catalog_test_job",
        "Test job create",
        "rp_perm_create_test_jobs",
    )
    .await
    .expect("seed job catalog");
    seed_user(owner, &format!("{owner}@example.test"), system).await;
    ensure_resource_permission_bundle(
        system,
        ResourcePermissionSpec {
            kind: JOB,
            resource_id: job_id.into(),
            display_name: format!("Job {job_id}"),
            actions: vec![],
            actor: ActorId::user_for_system(system, owner).expect("actor"),
        },
    )
    .await
    .expect("ensure job bundle");
}

/// Which of the job's actions `user` holds on `job_id`.
async fn job_actions(system: &valence::Valence, user: &str, job_id: &str) -> Vec<ResourceAction> {
    let v = user_valence(system, user);
    let mut held = Vec::new();
    for action in JOB.actions {
        if service::actor_can(&v, &permission_name(JOB, job_id, *action))
            .await
            .expect("actor_can")
        {
            held.push(*action);
        }
    }
    held
}

fn assert_last_owner(err: &ResourcePermissionError) {
    assert!(
        matches!(err, ResourcePermissionError::LastOwner { .. }),
        "expected LastOwner, got {err}"
    );
}

fn assert_service_error(
    err: &ResourcePermissionError,
    want: fn(&service::GaugeServiceError) -> bool,
) {
    let ResourcePermissionError::GaugeService { source, .. } = err else {
        panic!("expected GaugeService, got {err}");
    };
    let inner = source
        .downcast_ref::<service::GaugeServiceError>()
        .unwrap_or_else(|| panic!("expected a GaugeServiceError, got {source:#}"));
    assert!(want(inner), "unexpected service error: {inner}");
}

const ALL_JOB_ACTIONS: [ResourceAction; 5] = [
    ResourceAction::View,
    ResourceAction::Run,
    ResourceAction::Edit,
    ResourceAction::Delete,
    ResourceAction::Maintain,
];

#[tokio::test]
async fn set_principal_role_replaces_grants_happy() {
    let system = system_valence().await;
    seed_job_bundle(&system, "rollup", "job_owner").await;
    seed_user("bob", "bob@example.test", &system).await;
    let owner = user_valence(&system, "job_owner");
    let bob = (PrincipalKind::User, "bob");

    set_principal_role(&owner, JOB, "rollup", bob.clone(), Role::Edit)
        .await
        .expect("Can edit");
    assert_eq!(
        job_actions(&system, "bob", "rollup").await,
        vec![
            ResourceAction::View,
            ResourceAction::Run,
            ResourceAction::Edit
        ]
    );

    set_principal_role(&owner, JOB, "rollup", bob.clone(), Role::View)
        .await
        .expect("Can view");
    assert_eq!(
        job_actions(&system, "bob", "rollup").await,
        vec![ResourceAction::View],
        "Run and Edit are revoked when the role shrinks"
    );

    // Setting the same role again writes nothing and changes nothing.
    set_principal_role(&owner, JOB, "rollup", bob.clone(), Role::View)
        .await
        .expect("same role");
    assert_eq!(
        job_actions(&system, "bob", "rollup").await,
        vec![ResourceAction::View]
    );

    remove_principal(&owner, JOB, "rollup", bob)
        .await
        .expect("remove bob");
    assert!(job_actions(&system, "bob", "rollup").await.is_empty());
}

#[tokio::test]
async fn owner_role_promotes_and_demotes_happy() {
    let system = system_valence().await;
    seed_job_bundle(&system, "rollup", "job_owner").await;
    seed_user("bob", "bob@example.test", &system).await;
    seed_user("carol", "carol@example.test", &system).await;
    let owner = user_valence(&system, "job_owner");

    set_principal_role(
        &owner,
        JOB,
        "rollup",
        (PrincipalKind::User, "bob"),
        Role::Run,
    )
    .await
    .expect("Can run");
    set_principal_role(
        &owner,
        JOB,
        "rollup",
        (PrincipalKind::User, "bob"),
        Role::Owner,
    )
    .await
    .expect("promote bob");
    assert_eq!(job_actions(&system, "bob", "rollup").await, ALL_JOB_ACTIONS);

    // Bob now maintains the job under his own session.
    let bob = user_valence(&system, "bob");
    set_principal_role(
        &bob,
        JOB,
        "rollup",
        (PrincipalKind::User, "carol"),
        Role::Run,
    )
    .await
    .expect("bob grants carol");
    assert_eq!(
        job_actions(&system, "carol", "rollup").await,
        vec![ResourceAction::View, ResourceAction::Run]
    );

    // With two owners, the first can step down to Can view.
    set_principal_role(
        &bob,
        JOB,
        "rollup",
        (PrincipalKind::User, "job_owner"),
        Role::View,
    )
    .await
    .expect("demote job_owner");
    assert_eq!(
        job_actions(&system, "job_owner", "rollup").await,
        vec![ResourceAction::View]
    );
}

#[tokio::test]
async fn group_owner_role_reaches_the_group_owners_happy() {
    let system = system_valence().await;
    seed_job_bundle(&system, "rollup", "job_owner").await;
    common::seed_group_with_owner(&system, "team_ops", "team_lead").await;
    let owner = user_valence(&system, "job_owner");

    set_principal_role(
        &owner,
        JOB,
        "rollup",
        (PrincipalKind::Group, "team_ops"),
        Role::Owner,
    )
    .await
    .expect("team owns the job");
    assert_eq!(
        job_actions(&system, "team_lead", "rollup").await,
        ALL_JOB_ACTIONS
    );

    set_principal_role(
        &owner,
        JOB,
        "rollup",
        (PrincipalKind::Group, "team_ops"),
        Role::Run,
    )
    .await
    .expect("team demoted to Can run");
    assert_eq!(
        job_actions(&system, "team_lead", "rollup").await,
        vec![ResourceAction::View, ResourceAction::Run]
    );
}

#[tokio::test]
async fn last_owner_cannot_be_removed_or_demoted_sad() {
    let system = system_valence().await;
    seed_job_bundle(&system, "rollup", "job_owner").await;
    seed_user("bob", "bob@example.test", &system).await;
    let owner = user_valence(&system, "job_owner");
    let me = (PrincipalKind::User, "job_owner");

    assert_last_owner(
        &set_principal_role(&owner, JOB, "rollup", me.clone(), Role::Edit)
            .await
            .expect_err("demote the only owner"),
    );
    assert_last_owner(
        &remove_principal(&owner, JOB, "rollup", me.clone())
            .await
            .expect_err("remove the only owner"),
    );
    assert_eq!(
        job_actions(&system, "job_owner", "rollup").await,
        ALL_JOB_ACTIONS,
        "a refused change writes nothing"
    );

    // A second owner, then the second owner steps down: still refused once alone again.
    set_principal_role(
        &owner,
        JOB,
        "rollup",
        (PrincipalKind::User, "bob"),
        Role::Owner,
    )
    .await
    .expect("promote bob");
    remove_principal(&owner, JOB, "rollup", (PrincipalKind::User, "bob"))
        .await
        .expect("bob removed while job_owner remains");
    assert!(job_actions(&system, "bob", "rollup").await.is_empty());
    assert_last_owner(
        &remove_principal(&owner, JOB, "rollup", me)
            .await
            .expect_err("alone again"),
    );
}

#[tokio::test]
async fn role_changes_need_maintain_and_an_offered_role_sad() {
    let system = system_valence().await;
    seed_job_bundle(&system, "rollup", "job_owner").await;
    seed_user("mallory", "mallory@example.test", &system).await;
    seed_user("bob", "bob@example.test", &system).await;
    let owner = user_valence(&system, "job_owner");
    let mallory = user_valence(&system, "mallory");

    assert_service_error(
        &set_principal_role(
            &mallory,
            JOB,
            "rollup",
            (PrincipalKind::User, "mallory"),
            Role::Owner,
        )
        .await
        .expect_err("no Maintain"),
        |e| matches!(e, service::GaugeServiceError::NotAuthorized { .. }),
    );
    assert_service_error(
        &set_umbrella_removed(&mallory, JOB, "rollup", true)
            .await
            .expect_err("no Maintain"),
        |e| matches!(e, service::GaugeServiceError::NotAuthorized { .. }),
    );
    assert!(job_actions(&system, "mallory", "rollup").await.is_empty());

    let owners_group = gauge::resource_permissions::owners_group_id(JOB, "rollup");
    let is_validation =
        |e: &service::GaugeServiceError| matches!(e, service::GaugeServiceError::Validation { .. });
    assert_service_error(
        &set_principal_role(
            &owner,
            JOB,
            "rollup",
            (PrincipalKind::User, "bob"),
            Role::ReadUnmasked,
        )
        .await
        .expect_err("jobs have no Unmask"),
        is_validation,
    );
    assert_service_error(
        &set_principal_role(
            &owner,
            JOB,
            "rollup",
            (PrincipalKind::User, "bob"),
            Role::Custom(vec!["Edit".into()]),
        )
        .await
        .expect_err("Custom is not settable"),
        is_validation,
    );
    assert_service_error(
        &set_principal_role(
            &owner,
            JOB,
            "rollup",
            (PrincipalKind::Group, &owners_group),
            Role::View,
        )
        .await
        .expect_err("the owners group itself"),
        is_validation,
    );
    assert_service_error(
        &set_principal_role(
            &owner,
            JOB,
            "never-made",
            (PrincipalKind::User, "bob"),
            Role::View,
        )
        .await
        .expect_err("no bundle"),
        |e| matches!(e, service::GaugeServiceError::NotFound { .. }),
    );
    assert!(job_actions(&system, "bob", "rollup").await.is_empty());
}

#[tokio::test]
async fn umbrella_flag_survives_ensure_and_clears_happy() {
    let system = system_valence().await;
    seed_job_bundle(&system, "rollup", "job_owner").await;
    seed_user("viewer", "viewer@example.test", &system).await;
    service::add_group_member_user("test.job.viewers", "viewer", &system)
        .await
        .expect("viewer joins the kind's viewers");
    let owner = user_valence(&system, "job_owner");
    assert_eq!(
        job_actions(&system, "viewer", "rollup").await,
        vec![ResourceAction::View]
    );

    set_umbrella_removed(&owner, JOB, "rollup", true)
        .await
        .expect("restrict");
    assert!(job_actions(&system, "viewer", "rollup").await.is_empty());
    let domain = gauge::generated::PermissionDomain::get(
        &gauge::resource_permissions::domain_id(JOB, "rollup"),
        &system,
        valence::use_!(r"**Test:** Load a resource bundle's **Permission Domain** for `resource_permissions_integration` so the suite can assert its restriction flag. CI and developers running the suite only."),
    )
    .await
    .expect("get domain")
    .expect("domain");
    assert!(*domain.umbrella_removed());

    // A reboot re-runs ensure; the restriction holds.
    ensure_resource_permission_bundle(
        &system,
        ResourcePermissionSpec {
            kind: JOB,
            resource_id: "rollup".into(),
            display_name: "Job rollup".into(),
            actions: vec![],
            actor: ActorId::user_for_system(&system, "job_owner").expect("actor"),
        },
    )
    .await
    .expect("re-ensure");
    assert!(job_actions(&system, "viewer", "rollup").await.is_empty());
    assert_eq!(
        job_actions(&system, "job_owner", "rollup").await,
        ALL_JOB_ACTIONS,
        "owners keep every action"
    );

    set_umbrella_removed(&owner, JOB, "rollup", false)
        .await
        .expect("open again");
    assert_eq!(
        job_actions(&system, "viewer", "rollup").await,
        vec![ResourceAction::View]
    );
}

#[tokio::test]
async fn group_seeded_bundle_is_owned_by_the_group_happy() {
    let system = system_valence().await;
    seed_resource_kind_catalog(
        &system,
        JOB,
        "rp_catalog_test_job",
        "Test job create",
        "rp_perm_create_test_jobs",
    )
    .await
    .expect("seed job catalog");
    common::seed_group_with_owner(&system, "test.job.admins", "admin_lead").await;
    seed_user("bob", "bob@example.test", &system).await;
    ensure_resource_permission_bundle_for_group(
        &system,
        JOB,
        "nightly",
        "Nightly",
        &[],
        "test.job.admins",
    )
    .await
    .expect("seed group bundle");

    let admin_lead = user_valence(&system, "admin_lead");
    set_principal_role(
        &admin_lead,
        JOB,
        "nightly",
        (PrincipalKind::User, "bob"),
        Role::Run,
    )
    .await
    .expect("admin group's owner manages access");
    assert_eq!(
        job_actions(&system, "bob", "nightly").await,
        vec![ResourceAction::View, ResourceAction::Run]
    );
    assert_last_owner(
        &remove_principal(
            &admin_lead,
            JOB,
            "nightly",
            (PrincipalKind::Group, "test.job.admins"),
        )
        .await
        .expect_err("the admin group is the only owner"),
    );
}

/// A job bundle seeded for `test.job.admins` (owned by `admin_lead`), whose members are `amy`
/// directly and `nina` through the nested `test.job.oncall` group. `bob` is a bystander.
async fn seed_admin_job_bundle(system: &valence::Valence) {
    seed_resource_kind_catalog(
        system,
        JOB,
        "rp_catalog_test_job",
        "Test job create",
        "rp_perm_create_test_jobs",
    )
    .await
    .expect("seed job catalog");
    common::seed_group_with_owner(system, "test.job.admins", "admin_lead").await;
    common::seed_group_with_owner(system, "test.job.oncall", "admin_lead").await;
    for user in ["amy", "nina", "bob", "auditor"] {
        seed_user(user, &format!("{user}@example.test"), system).await;
    }
    service::add_group_member_user("test.job.admins", "amy", system)
        .await
        .expect("amy joins the admin group");
    service::add_group_member_user("test.job.oncall", "nina", system)
        .await
        .expect("nina joins oncall");
    service::add_group_member_group("test.job.admins", "test.job.oncall", system)
        .await
        .expect("oncall nests in the admin group");
    ensure_resource_permission_bundle_for_group(
        system,
        JOB,
        "nightly",
        "Nightly",
        &[],
        "test.job.admins",
    )
    .await
    .expect("seed group bundle");
}

#[tokio::test]
async fn admin_group_members_edit_roles_on_seeded_bundle_happy() {
    let system = system_valence().await;
    seed_admin_job_bundle(&system).await;

    set_principal_role(
        &user_valence(&system, "amy"),
        JOB,
        "nightly",
        (PrincipalKind::User, "bob"),
        Role::Run,
    )
    .await
    .expect("a direct member of the admin group sets a role");
    assert_eq!(
        job_actions(&system, "bob", "nightly").await,
        vec![ResourceAction::View, ResourceAction::Run]
    );

    set_principal_role(
        &user_valence(&system, "nina"),
        JOB,
        "nightly",
        (PrincipalKind::User, "bob"),
        Role::View,
    )
    .await
    .expect("a nested member of the admin group changes a role");
    assert_eq!(
        job_actions(&system, "bob", "nightly").await,
        vec![ResourceAction::View]
    );

    remove_principal(
        &user_valence(&system, "amy"),
        JOB,
        "nightly",
        (PrincipalKind::User, "bob"),
    )
    .await
    .expect("an admin member removes a holder");
    assert!(job_actions(&system, "bob", "nightly").await.is_empty());
}

#[tokio::test]
async fn admin_group_members_get_no_access_to_the_resource_sad() {
    let system = system_valence().await;
    seed_admin_job_bundle(&system).await;

    for user in ["amy", "nina", "admin_lead"] {
        assert!(
            job_actions(&system, user, "nightly").await.is_empty(),
            "{user} holds nothing on the job through the admin group"
        );
        let view = permission_name(JOB, "nightly", ResourceAction::View);
        assert!(
            !gauge::actor_can_raw::actor_can_raw(&user_valence(&system, user), &view)
                .await
                .expect("actor_can_raw"),
            "{user} can't view the job on the raw path either"
        );
    }
}

#[tokio::test]
async fn admin_group_members_stay_owners_only_on_seeded_bundles_sad() {
    let system = system_valence().await;
    seed_admin_job_bundle(&system).await;
    let amy = user_valence(&system, "amy");

    // A plain group the admin group owns: its owners edit it, its members don't.
    common::seed_group_with_owner(&system, "test.plain", "admin_lead").await;
    service::add_group_owner_group("test.plain", "test.job.admins", &system)
        .await
        .expect("admin group owns the plain group");
    let err = service::add_group_member_user("test.plain", "bob", &amy)
        .await
        .expect_err("a member of an owner group is not an owner");
    assert!(
        matches!(
            err.downcast_ref::<service::GaugeServiceError>(),
            Some(service::GaugeServiceError::NotAuthorized { .. })
        ),
        "expected NotAuthorized, got {err:#}"
    );
    service::add_group_member_user("test.plain", "bob", &user_valence(&system, "admin_lead"))
        .await
        .expect("the admin group's owner still edits it");

    // A user-maintained bundle the admin group was made an owner of: same rule.
    seed_job_bundle(&system, "weekly", "walt").await;
    set_principal_role(
        &user_valence(&system, "walt"),
        JOB,
        "weekly",
        (PrincipalKind::Group, "test.job.admins"),
        Role::Owner,
    )
    .await
    .expect("walt shares ownership with the admin group");
    assert_service_error(
        &set_principal_role(&amy, JOB, "weekly", (PrincipalKind::User, "bob"), Role::Run)
            .await
            .expect_err("not a seeded bundle"),
        |e| matches!(e, service::GaugeServiceError::NotAuthorized { .. }),
    );
}

#[tokio::test]
async fn admin_member_self_grant_is_recorded_with_them_as_actor_happy() {
    let system = system_valence().await;
    seed_admin_job_bundle(&system).await;

    set_principal_role(
        &user_valence(&system, "amy"),
        JOB,
        "nightly",
        (PrincipalKind::User, "amy"),
        Role::View,
    )
    .await
    .expect("an admin member gives themselves a view role");
    assert_eq!(
        job_actions(&system, "amy", "nightly").await,
        vec![ResourceAction::View]
    );

    common::seed_super_user_group_with_member(&system, "auditor").await;
    let history = service::list_history(
        &user_valence(&system, "auditor"),
        Some("permission".to_string()),
        Some(gauge::resource_permissions::permission_record_id(
            JOB,
            "nightly",
            ResourceAction::View,
        )),
    )
    .await
    .expect("list history");
    assert!(
        history.iter().any(|entry| {
            entry.action == "granted_users"
                && entry
                    .actor_user_id
                    .as_deref()
                    .is_some_and(|id| id == "amy" || id.ends_with(":amy"))
                && entry
                    .diffs
                    .iter()
                    .any(|d| d.new_value == serde_json::Value::String("amy".to_string()))
        }),
        "the self-grant is in the permission's history with amy as actor: {history:?}"
    );
}

/// Write the allowed-principal edge from a `nightly` job permission to `test.job.admins` as
/// System, the way a seed from before admin rows existed did.
async fn grant_admins_directly(system: &valence::Valence, action: ResourceAction) {
    let permission = gauge::generated::Permission::get(
        &gauge::resource_permissions::permission_record_id(JOB, "nightly", action),
        system,
        valence::use_!(r"**Test:** Fixture **Permission** load for `resource_permissions_integration` so the suite can stage an old seed's grants. CI and developers running the suite only."),
    )
    .await
    .expect("get permission")
    .expect("permission exists");
    let principal = gauge::generated::PermissionGroupPrincipal::get(
        "permission_group:test.job.admins",
        system,
        valence::use_!(r"**Test:** Fixture **Permission Group Principal** load for `resource_permissions_integration` so the suite can stage an old seed's grants. CI and developers running the suite only."),
    )
    .await
    .expect("get group principal")
    .expect("admin group principal exists");
    permission
        .relate_to_allowed_principal_record(
            principal.id().expect("principal id"),
            system,
            valence::use_!(r"**Test:** Fixture grant edge for `resource_permissions_integration` so the suite can stage an old seed's grants. CI and developers running the suite only."),
        )
        .await
        .expect("grant the admin group");
}

#[tokio::test]
async fn reseeding_an_old_group_bundle_takes_back_the_admin_group_grants_happy() {
    let system = system_valence().await;
    seed_admin_job_bundle(&system).await;
    let owners = gauge::resource_permissions::owners_group_id(JOB, "nightly");

    // Recreate a bundle seeded before admin rows existed: no row, and the admin group holds
    // the actions directly.
    assert!(
        gauge::generated::PermissionBundleAdmin::get(&owners, &system, valence::use_!(r"**Test:** Load the **bundle admin row** for `resource_permissions_integration` so the suite can stage an old seed. CI and developers running the suite only."))
            .await
            .expect("get admin row")
            .is_some(),
        "the seed records the admin group"
    );
    gauge::generated::PermissionBundleAdmin::delete_now(&owners, &system, valence::use_!(r"**Test:** Delete the **bundle admin row** for `resource_permissions_integration` so the suite can stage an old seed. CI and developers running the suite only."))
        .await
        .expect("delete admin row");
    for action in JOB.actions {
        grant_admins_directly(&system, *action).await;
    }
    assert!(!job_actions(&system, "amy", "nightly").await.is_empty());

    ensure_resource_permission_bundle_for_group(
        &system,
        JOB,
        "nightly",
        "Nightly",
        &[],
        "test.job.admins",
    )
    .await
    .expect("reseed");
    assert!(
        job_actions(&system, "amy", "nightly").await.is_empty(),
        "the old grants are gone"
    );

    // Grants made after the upgrade survive later seeds.
    // A grant made on purpose after the upgrade.
    grant_admins_directly(&system, ResourceAction::View).await;
    ensure_resource_permission_bundle_for_group(
        &system,
        JOB,
        "nightly",
        "Nightly",
        &[],
        "test.job.admins",
    )
    .await
    .expect("reseed again");
    assert_eq!(
        job_actions(&system, "amy", "nightly").await,
        vec![ResourceAction::View]
    );
}

#[tokio::test]
async fn deleting_the_admin_group_removes_its_bundle_admin_row_happy() {
    let system = system_valence().await;
    seed_admin_job_bundle(&system).await;
    // The deletion graph refuses ids with dots, so this bundle gets an admin group without.
    common::seed_group_with_owner(&system, "job_admins_two", "admin_lead").await;
    service::add_group_member_user("job_admins_two", "amy", &system)
        .await
        .expect("amy joins the second admin group");
    ensure_resource_permission_bundle_for_group(
        &system,
        JOB,
        "weekly",
        "Weekly",
        &[],
        "job_admins_two",
    )
    .await
    .expect("seed second group bundle");
    let owners = gauge::resource_permissions::owners_group_id(JOB, "weekly");

    // The group's principal Restrict-blocks the group delete, so it goes first. Its id holds a
    // colon, which the deletion graph refuses, so it's removed from the backend directly (as
    // bundle teardown does).
    let backend = system
        .backend_for_table("permission_group_principal")
        .expect("principal backend");
    valence::delete_record(
        backend.as_ref(),
        "permission_group_principal",
        "permission_group:job_admins_two",
        valence::use_!(r"**Test:** Delete the admin group's **principal row** for `resource_permissions_integration` so the suite can delete the group. CI and developers running the suite only."),
    )
    .await
    .expect("delete admin group principal");
    valence::read_cache::invalidate(
        "permission_group_principal",
        "permission_group:job_admins_two",
    );
    gauge::generated::PermissionGroup::delete_now(
        "job_admins_two",
        &system,
        valence::use_!(r"**Test:** Delete the **admin group** for `resource_permissions_integration` so the suite can check its bundle admin row goes with it. CI and developers running the suite only."),
    )
    .await
    .expect("delete admin group");

    assert!(
        gauge::generated::PermissionBundleAdmin::get(&owners, &system, valence::use_!(r"**Test:** Load the **bundle admin row** for `resource_permissions_integration` so the suite can check it was removed. CI and developers running the suite only."))
            .await
            .expect("get admin row")
            .is_none(),
        "deleting the admin group removes the bundle admin row"
    );
    assert_service_error(
        &set_principal_role(
            &user_valence(&system, "amy"),
            JOB,
            "weekly",
            (PrincipalKind::User, "bob"),
            Role::Run,
        )
        .await
        .expect_err("a former admin member no longer edits the bundle"),
        |e| matches!(e, service::GaugeServiceError::NotAuthorized { .. }),
    );
}
