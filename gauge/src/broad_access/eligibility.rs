//! Which permissions may go to a broad principal.

use super::current;

/// `true` when a permission may be given to Everyone or Anyone signed in.
///
/// Two kinds qualify: a resource bundle's View action (record id `rp_perm_{kind}_{id}_view`,
/// name ending `.View`), and a permission whose name the host listed in
/// [`super::BroadAccess::view_only_permissions`]. Everything else needs a person, a service
/// user or a group.
#[must_use]
pub fn is_view_eligible(permission_id: &str, permission_name: &str) -> bool {
    is_view_eligible_in(
        permission_id,
        permission_name,
        &current().view_only_permissions,
    )
}

pub fn is_view_eligible_in(
    permission_id: &str,
    permission_name: &str,
    view_only_permissions: &[String],
) -> bool {
    let id = permission_id
        .strip_prefix("permission:")
        .unwrap_or(permission_id);
    let bundle_view =
        id.starts_with("rp_perm_") && id.ends_with("_view") && permission_name.ends_with(".View");
    bundle_view
        || view_only_permissions
            .iter()
            .any(|listed| listed == permission_name)
}

#[cfg(test)]
mod tests {
    use super::is_view_eligible_in;

    #[test]
    fn bundle_view_and_listed_names_qualify_happy() {
        let listed = vec!["FinanceView".to_string()];
        assert!(is_view_eligible_in(
            "rp_perm_finance_organization_org_1_ab12cd34_view",
            "finance_organization.org_1_ab12cd34.View",
            &listed
        ));
        assert!(is_view_eligible_in(
            "permission:rp_perm_x_y_view",
            "x.y.View",
            &listed
        ));
        assert!(is_view_eligible_in("finance_view", "FinanceView", &listed));
    }

    #[test]
    fn edit_maintain_and_unlisted_names_refused_sad() {
        let listed = vec!["FinanceView".to_string()];
        assert!(!is_view_eligible_in(
            "rp_perm_x_y_edit",
            "x.y.Edit",
            &listed
        ));
        assert!(!is_view_eligible_in(
            "rp_perm_x_y_maintain",
            "x.y.Maintain",
            &listed
        ));
        // A name that only looks like View is not enough without the bundle id.
        assert!(!is_view_eligible_in("custom", "Reports.View", &listed));
        assert!(!is_view_eligible_in("finance_edit", "FinanceEdit", &listed));
        assert!(!is_view_eligible_in("finance_view", "FinanceView", &[]));
    }
}
