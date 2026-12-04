#[allow(unused_imports)]
use crate::side_effects::permission_request_notifier::PermissionRequestNotifier;
use crate::privacy_policies::{
    REQUEST_REQUESTER_WITHDRAW, REQUEST_TARGET_MAINTAINER, SUPER_USER_GROUP_MEMBER,
};
use valence::prelude::*;
use valence::privacy_policies::common::{AUTHENTICATED, SYSTEM_ONLY};

valence_schema! {
    PermissionRequest {
        repository: "https://github.com/unified-field-dev/gauge",
        table: "permission_request",
        version: "0.2.2",
        database: crate::embedded_surreal::DEFAULT_STORAGE,
        description: "Request from a user to gain access to a permission or permission group",

        policies: {
            // Authenticated may read; service filters requestor/reviewer visibility.
            read: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [AUTHENTICATED],
            },
            create: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [AUTHENTICATED],
            },
            // Decide: target maintainers or Super User; withdraw: the requester while pending.
            // Session actor — no System elevate.
            update: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [REQUEST_TARGET_MAINTAINER, REQUEST_REQUESTER_WITHDRAW],
            },
            // Only the user-erase cascade removes a request (it runs as System); no session
            // actor can delete one.
            delete: {
                allow: [SYSTEM_ONLY],
            },
        },

        fields: [
            id: {
                r#type: FieldType::String,
                primary_key: true,
                required: true,
            },
            requestor: {
                r#type: FieldType::Record("user"),
                required: true,
            },
            approver: {
                r#type: FieldType::Record("user"),
                required: false,
            },
            target: {
                r#type: FieldType::Record("permission"),
                required: true,
            },
            reason: {
                r#type: FieldType::String,
                required: true,
                validations: [Validator::MinLength(1), Validator::MaxLength(2000)],
            },
            status: {
                r#type: FieldType::Enum(&["PENDING", "APPROVED", "DENIED", "WITHDRAWN"]),
                required: true,
            },
            created_at: {
                r#type: FieldType::DateTime,
                required: true,
            },
            updated_at: {
                r#type: FieldType::DateTime,
                required: true,
            },
            // Set when the request is for a service user the requestor owns; holds the
            // service user's Gauge principal (`svc:<id>`). Absent for a plain user request.
            on_behalf_of: {
                r#type: FieldType::Record("permission_service_user_principal"),
                required: false,
            },
            // Why the reviewer denied the request; shown to the requester. Set only on DENIED.
            deny_reason: {
                r#type: FieldType::String,
                required: false,
                validations: [Validator::MaxLength(2000)],
            },
            // When the request was approved, denied or withdrawn. `approver` holds who decided.
            decided_at: {
                r#type: FieldType::DateTime,
                required: false,
            },
        ],

        connections: [
            requestor: {
                table: "user",
                cardinality: HasOne,
                required: true,
                on_delete: Cascade,
                model: "lepton::generated::User",
            },
            approver: {
                table: "user",
                cardinality: HasOne,
                required: false,
                on_delete: SetNull,
                model: "lepton::generated::User",
            },
            target: {
                table: "permission",
                cardinality: HasOne,
                required: true,
                on_delete: Restrict,
                model: "crate::generated::Permission",
                target_trait: "PermissionShared",
            },
            on_behalf_of: {
                table: "permission_service_user_principal",
                cardinality: HasOne,
                required: false,
                on_delete: Restrict,
                model: "crate::generated::PermissionServiceUserPrincipal",
            },
        ],

        side_effects: [PermissionRequestNotifier]
    }
}
