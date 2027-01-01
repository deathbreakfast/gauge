use valence::prelude::*;
use valence::privacy_policies::common::SYSTEM_ONLY;
use valence::privacy_policies::owner::OWNER_BY_USER_FIELD;
use lepton_identity::invites::INVITE_EMAIL_HOLDER;
use crate::privacy_policies::SUPER_USER_GROUP_MEMBER;

valence_schema! {
    PermissionInvitePrincipal {
        repository: "https://github.com/unified-field-dev/gauge",
        table: "permission_invite_principal",
        version: "0.1.0",
        database: crate::embedded_surreal::DEFAULT_STORAGE,
        description: "Placeholder principal for an email invite: whoever verifies the invited address claims its grants; keyed by a hash of the address",

        traits: [PermissionPrincipal],

        privacy: {
            gdpr_compliant: true,
        },

        // The person who first invited the address (`user`) and the invitee (whose verified
        // primary email hashes to `email_hash`) can read or remove it. Nobody edits it.
        policies: {
            read: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [OWNER_BY_USER_FIELD, INVITE_EMAIL_HOLDER, SYSTEM_ONLY],
            },
            create: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [OWNER_BY_USER_FIELD, SYSTEM_ONLY],
            },
            update: {
                always_allow: [],
                allow: [SYSTEM_ONLY],
            },
            delete: {
                always_allow: [SUPER_USER_GROUP_MEMBER],
                allow: [OWNER_BY_USER_FIELD, INVITE_EMAIL_HOLDER, SYSTEM_ONLY],
            },
        },

        fields: [
            id: {
                r#type: FieldType::String,
                primary_key: true,
                required: true,
            },
            email_hash: {
                r#type: FieldType::String,
                required: true,
            },
            // Masked address (`a•••@example.com`) for showing the pending invite.
            email_hint: {
                r#type: FieldType::String,
                required: true,
            },
            // Who first invited this address.
            user: {
                r#type: FieldType::Record("user"),
                required: true,
            },
        ],

        connections: [
            user: {
                table: "user",
                cardinality: HasOne,
                required: true,
                // Invites go with the person who sent them; the deletion DAG then drops every
                // allowed-principal and owner edge that points at the placeholder.
                on_delete: Cascade,
                model: "lepton::generated::User",
            },
        ],
    }
}
