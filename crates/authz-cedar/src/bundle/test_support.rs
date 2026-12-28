use std::collections::HashMap;

use authz_types::{
    AccessAssignmentMode, AccessAssignmentPolicySpec, ActionDefinition, ConfigurationModel,
    Permission, PermissionActionRef, PermissionId, ResourceType, Role, RoleActionRef,
    RolePermission, Scope,
};

pub(crate) fn permanent_assignment_policy() -> AccessAssignmentPolicySpec {
    AccessAssignmentPolicySpec {
        assignment_mode: AccessAssignmentMode::PermanentOrTemporary,
        maximum_duration_seconds: None,
    }
}

/// A model with one resource type, `document`.
pub(crate) fn document_model(
    actions: &[&str],
    permissions: Vec<Permission>,
    roles: Vec<Role>,
) -> ConfigurationModel {
    ConfigurationModel {
        resource_types: vec![ResourceType {
            id: "document".into(),
            name: "Document".into(),
            description: None,
            actions: actions
                .iter()
                .map(|name| ActionDefinition {
                    name: (*name).into(),
                    description: None,
                })
                .collect(),
            context_schema: None,
        }],
        permissions,
        roles,
        scope_mappings: Vec::new(),
        description: None,
        authn_providers: Vec::new(),
        step_up_rules: Vec::new(),
        step_up_config: HashMap::new(),
        default_step_up_rule: None,
    }
}

pub(crate) fn document_permission(id: &str, actions: &[&str], not_actions: &[&str]) -> Permission {
    let action_refs = |names: &[&str]| {
        names
            .iter()
            .map(|name| PermissionActionRef {
                resource_type: "document".into(),
                action_name: (*name).into(),
            })
            .collect()
    };
    Permission {
        id: id.into(),
        name: id.into(),
        description: None,
        actions: action_refs(actions),
        not_actions: action_refs(not_actions),
    }
}

/// A role that holds each permission at the scopes beside it.
pub(crate) fn role(id: &str, grants: &[(&str, &[Scope])]) -> Role {
    Role {
        id: id.into(),
        name: id.into(),
        description: None,
        permissions: grants
            .iter()
            .map(|(permission_id, scopes)| RolePermission {
                permission_id: PermissionId::new(*permission_id).expect("permission id"),
                scopes: scopes.to_vec(),
            })
            .collect(),
        actions: Vec::new(),
        not_actions: Vec::new(),
        assignment_policy: permanent_assignment_policy(),
    }
}

pub(crate) fn document_action(name: &str, scope: Scope) -> RoleActionRef {
    RoleActionRef {
        resource_type: "document".into(),
        action_name: name.into(),
        scopes: vec![scope],
    }
}
