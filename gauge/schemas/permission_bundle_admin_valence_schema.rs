use valence::prelude::*;
use valence::privacy_policies::common::{AUTHENTICATED, SYSTEM_ONLY};
use crate::privacy_policies::SUPER_USER_GROUP_MEMBER;

valence_schema! {
    PermissionBundleAdmin {
        repository: "https://github.com/unified-field-dev/gauge",
        table: "permission_bundle_admin",
        version: "0.1.0",
        database: crate::embedded_surreal::DEFAULT_STORAGE,
        description: "Admin group of a group-seeded resource permission bundle, whose members may edit the bundle's roles",

        policies: {
            read: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [AUTHENTICATED, SYSTEM_ONLY],
            },
            // Only `ensure_resource_permission_bundle_for_group` (System) writes these rows:
            // a row hands edit rights on the bundle to a whole group's members.
            create: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [SYSTEM_ONLY],
            },
            update: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [SYSTEM_ONLY],
            },
            delete: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [SYSTEM_ONLY],
            },
        },

        fields: [
            // The bundle's owners group id (`rp_owners_*`).
            id: {
                r#type: FieldType::String,
                primary_key: true,
                required: true,
            },
            // The owners group this row belongs to (same id as the row).
            owners_group: {
                r#type: FieldType::Record("permission_group"),
                required: true,
            },
            // Group whose members (nested member groups included) count as owners of the
            // owners group for edits. Membership grants no access to the resource itself.
            admin_group: {
                r#type: FieldType::Record("permission_group"),
                required: true,
            },
        ],

        // Deleting either group removes the row, so a later group or bundle that reuses the
        // id never inherits the old admin group's edit rights.
        connections: [
            owners_group: {
                table: "permission_group",
                cardinality: HasOne,
                required: true,
                on_delete: Cascade,
                model: "crate::generated::PermissionGroup",
            },
            admin_group: {
                table: "permission_group",
                cardinality: HasOne,
                required: true,
                on_delete: Cascade,
                model: "crate::generated::PermissionGroup",
            },
        ],
    }
}
