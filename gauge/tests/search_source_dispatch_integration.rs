#![cfg(feature = "ssr")]
#![allow(missing_docs)]
#![allow(clippy::expect_used, clippy::unwrap_used)]

mod common;

use common::{seed_user, test_valence};
use gauge::service;
use gauge::types::PermissionGroupCreateInput;
use valence::Actor;

#[tokio::test]
async fn search_registry_dispatches_to_registered_sources() {
    let system = test_valence(Actor::System {
        operation: "search_source_dispatch_test".to_string(),
    })
    .await;

    seed_user("u1", "alice@example.com", &system).await;
    let owner_ctx = system.with_actor(Actor::User {
        user_id: "u1".to_string(),
    });
    let group = service::create_group(
        PermissionGroupCreateInput {
            name: "Platform Team".to_string(),
            description: "Platform maintainers".to_string(),
        },
        &owner_ctx,
    )
    .await
    .expect("create group");
    let group_id = group
        .id()
        .and_then(|t| valence::extract_id_from_record(t).ok())
        .expect("group id");

    let registry = uf_search_core::SearchSourceRegistry::auto_discover();
    let keys = vec![
        gauge::search_sources::PermissionSearchSourceId::User.into(),
        gauge::search_sources::PermissionSearchSourceId::PermissionGroup.into(),
    ];

    let items = registry
        .query_many(&keys, &system, "Platform", 10)
        .await
        .expect("query search sources");

    assert!(
        items
            .iter()
            .any(|item| item.source_id == "permission_group_search_source" && item.id == group_id),
        "expected group source item to be returned"
    );
}

#[tokio::test]
async fn search_registry_no_match_returns_empty_sad() {
    let system = test_valence(Actor::System {
        operation: "search_source_no_match_test".to_string(),
    })
    .await;

    seed_user("u1", "alice@example.com", &system).await;
    let owner_ctx = system.with_actor(Actor::User {
        user_id: "u1".to_string(),
    });
    service::create_group(
        PermissionGroupCreateInput {
            name: "Platform Team".to_string(),
            description: "Platform maintainers".to_string(),
        },
        &owner_ctx,
    )
    .await
    .expect("create group");

    let registry = uf_search_core::SearchSourceRegistry::auto_discover();
    let keys = vec![
        gauge::search_sources::PermissionSearchSourceId::User.into(),
        gauge::search_sources::PermissionSearchSourceId::PermissionGroup.into(),
    ];

    let items = registry
        .query_many(&keys, &system, "zzz-no-such-principal-needle", 10)
        .await
        .expect("query with no match");

    assert!(
        items.is_empty(),
        "no-match query must return empty vec, got {items:?}"
    );
}

/// Seeds `fillers` groups named `Filler group NNN`, then one more group that
/// sorts last and is created last, so it sits past any fixed row window.
async fn seed_many_groups(owner_ctx: &valence::Valence, fillers: usize) -> String {
    for n in 0..fillers {
        service::create_group(
            PermissionGroupCreateInput {
                name: format!("Filler group {n:03}"),
                description: "Seeded filler".to_string(),
            },
            owner_ctx,
        )
        .await
        .expect("create filler group");
    }
    let last = service::create_group(
        PermissionGroupCreateInput {
            name: "Zebra Crossing Squad".to_string(),
            description: "Covers the Night Shift rota".to_string(),
        },
        owner_ctx,
    )
    .await
    .expect("create last group");
    last.id()
        .and_then(|t| valence::extract_id_from_record(t).ok())
        .expect("group id")
}

#[tokio::test]
async fn group_search_finds_a_group_past_250_by_name_and_description_happy() {
    let system = test_valence(Actor::System {
        operation: "group_search_window_test".to_string(),
    })
    .await;
    seed_user("u1", "alice@example.com", &system).await;
    let owner_ctx = system.with_actor(Actor::User {
        user_id: "u1".to_string(),
    });
    let last_id = seed_many_groups(&owner_ctx, 260).await;

    let registry = uf_search_core::SearchSourceRegistry::auto_discover();
    let keys = vec![gauge::search_sources::PermissionSearchSourceId::PermissionGroup.into()];
    for needle in ["crossing", "NIGHT shift"] {
        let items = registry
            .query_many(&keys, &owner_ctx, needle, 10)
            .await
            .expect("query search source");
        assert_eq!(
            items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            vec![last_id.as_str()],
            "{needle}: {items:?}"
        );
    }

    let by_service = service::search_groups(&owner_ctx, Some("night shift"), Some(20))
        .await
        .expect("search groups");
    assert_eq!(by_service.len(), 1, "{by_service:?}");
    assert_eq!(by_service[0].name, "Zebra Crossing Squad");
}

#[tokio::test]
async fn group_search_sorts_by_name_and_honours_the_limit_happy() {
    let system = test_valence(Actor::System {
        operation: "group_search_order_test".to_string(),
    })
    .await;
    seed_user("u1", "alice@example.com", &system).await;
    let owner_ctx = system.with_actor(Actor::User {
        user_id: "u1".to_string(),
    });
    seed_many_groups(&owner_ctx, 30).await;

    let registry = uf_search_core::SearchSourceRegistry::auto_discover();
    let keys = vec![gauge::search_sources::PermissionSearchSourceId::PermissionGroup.into()];
    let items = registry
        .query_many(&keys, &owner_ctx, "filler", 5)
        .await
        .expect("query search source");
    let titles: Vec<_> = items.iter().map(|i| i.title.as_str()).collect();
    assert_eq!(
        titles,
        vec![
            "Filler group 000",
            "Filler group 001",
            "Filler group 002",
            "Filler group 003",
            "Filler group 004"
        ]
    );

    let first = service::search_groups(&owner_ctx, None, Some(3))
        .await
        .expect("empty search");
    let names: Vec<_> = first.iter().map(|g| g.name.as_str()).collect();
    assert_eq!(
        names,
        vec!["Filler group 000", "Filler group 001", "Filler group 002"]
    );
}
