use std::{collections::HashMap, str::FromStr};

use authz_types::{
    AcrLevel, CONTEXT_INTERNAL_KEY, Scope, StepUpConfig, StepUpRule, ValidatedConfigurationModel,
};
use cedar_policy::{
    EntityId, EntityTypeName, EntityUid, Policy, PolicyId, PolicySet, SlotId, Template,
};

use crate::{
    CedarError, PUBLIC_READ_ACTION,
    constants::{ORG_SCOPE_GUARD, PUBLIC_SCOPE_GUARD},
    schema::to_pascal_case,
};

/// What a generated policy does. A deny belongs to the role alone, so only a
/// permit names the authority that a key must carry to use it.
#[derive(Clone, Copy)]
enum PolicyRule<'a> {
    Permit(TokenAuthority<'a>),
    Forbid,
}

impl PolicyRule<'_> {
    const fn effect(self) -> &'static str {
        match self {
            Self::Permit(_) => "permit",
            Self::Forbid => "forbid",
        }
    }
}

/// The authority that a key must carry for a permit to apply to it.
#[derive(Clone, Copy)]
enum TokenAuthority<'a> {
    Permission(&'a str),
    RoleAction,
    PublicRead,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct StaticPolicyEntry {
    pub(crate) policy_id: String,
    pub(crate) policy_text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TemplateLinkEntry {
    pub(crate) policy_id: String,
    pub(crate) role_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TemplateGroup {
    pub(crate) template_id: String,
    pub(crate) template_text: String,
    pub(crate) links: Vec<TemplateLinkEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PolicyDocument {
    pub(crate) static_policies: Vec<StaticPolicyEntry>,
    pub(crate) template_groups: Vec<TemplateGroup>,
}

impl PolicyDocument {
    fn empty() -> Self {
        Self {
            static_policies: Vec::new(),
            template_groups: Vec::new(),
        }
    }

    pub(crate) fn as_json_string(&self) -> Result<String, CedarError> {
        let mut policy_set = PolicySet::new();

        for policy in &self.static_policies {
            let policy_id = PolicyId::new(policy.policy_id.clone());
            let parsed = Policy::parse(Some(policy_id), &policy.policy_text)
                .map_err(|_| CedarError::policy_generation("policy syntax is invalid"))?;
            policy_set
                .add(parsed)
                .map_err(|_| CedarError::policy_generation("policy set rejected a policy"))?;
        }

        let role_type = EntityTypeName::from_str("Authz::Role")
            .map_err(|_| CedarError::policy_generation("role entity type is invalid"))?;
        for group in &self.template_groups {
            let template_id = PolicyId::new(group.template_id.clone());
            let template = Template::parse(Some(template_id.clone()), &group.template_text)
                .map_err(|_| CedarError::policy_generation("policy template syntax is invalid"))?;
            policy_set
                .add_template(template)
                .map_err(|_| CedarError::policy_generation("policy set rejected a template"))?;

            for link in &group.links {
                let vals = HashMap::from([(
                    SlotId::principal(),
                    EntityUid::from_type_name_and_id(
                        role_type.clone(),
                        EntityId::new(link.role_id.clone()),
                    ),
                )]);
                policy_set
                    .link(
                        template_id.clone(),
                        PolicyId::new(link.policy_id.clone()),
                        vals,
                    )
                    .map_err(|_| {
                        CedarError::policy_generation("policy template link is invalid")
                    })?;
            }
        }

        let json = policy_set
            .to_json()
            .map_err(|_| CedarError::policy_generation("policy set serialization failed"))?;
        serde_json::to_string(&json)
            .map_err(|_| CedarError::policy_generation("policy JSON serialization failed"))
    }
}

struct PolicyDocumentBuilder {
    document: PolicyDocument,
    group_by_template_text: HashMap<String, usize>,
    next_policy_idx: usize,
}

impl PolicyDocumentBuilder {
    fn new() -> Self {
        Self {
            document: PolicyDocument::empty(),
            group_by_template_text: HashMap::new(),
            next_policy_idx: 0,
        }
    }

    fn build(self) -> PolicyDocument {
        self.document
    }

    fn add_role_policy(&mut self, role_id: &str, template_text: String) {
        let policy_id = self.next_policy_id();
        let groups = &mut self.document.template_groups;
        let group_idx = match self.group_by_template_text.get(&template_text) {
            Some(group_idx) => *group_idx,
            None => {
                let group_idx = groups.len();
                groups.push(TemplateGroup {
                    template_id: format!("tpl_{group_idx}"),
                    template_text: template_text.clone(),
                    links: Vec::new(),
                });
                self.group_by_template_text.insert(template_text, group_idx);
                group_idx
            }
        };
        groups[group_idx].links.push(TemplateLinkEntry {
            policy_id,
            role_id: role_id.to_string(),
        });
    }

    fn add_static_policy(&mut self, policy_text: String) {
        let policy_id = self.next_policy_id();
        self.document.static_policies.push(StaticPolicyEntry {
            policy_id,
            policy_text,
        });
    }

    fn next_policy_id(&mut self) -> String {
        let policy_id = format!("pol_{}", self.next_policy_idx);
        self.next_policy_idx += 1;
        policy_id
    }
}

/// Generate static Cedar policies from the configuration model.
///
/// Emits RBAC policies for roles/permissions/scopes.
pub fn generate_static_policies(
    config: &ValidatedConfigurationModel,
) -> Result<String, CedarError> {
    build_policy_document(config, None)?.as_json_string()
}

/// Generate static policies for a single resource type only.
pub fn generate_static_policies_for_resource(
    config: &ValidatedConfigurationModel,
    resource_type: &str,
) -> Result<String, CedarError> {
    build_policy_document(config, Some(resource_type))?.as_json_string()
}

pub(crate) fn generate_policy_document_for_resource(
    config: &ValidatedConfigurationModel,
    resource_type: &str,
) -> Result<PolicyDocument, CedarError> {
    build_policy_document(config, Some(resource_type))
}

fn build_policy_document(
    config: &ValidatedConfigurationModel,
    resource_filter: Option<&str>,
) -> Result<PolicyDocument, CedarError> {
    let step_up = StepUpPolicyLookup::new(config);
    let permissions = config
        .permissions
        .iter()
        .map(|permission| (permission.id.as_str(), permission))
        .collect::<HashMap<_, _>>();
    let is_selected =
        |resource_type: &str| resource_filter.is_none_or(|selected| selected == resource_type);
    let mut builder = PolicyDocumentBuilder::new();

    for role in &config.roles {
        for permission_entry in &role.permissions {
            let permission_id = permission_entry.permission_id.as_str();
            let permission = permissions.get(permission_id).ok_or_else(|| {
                CedarError::policy_generation(format!("permission not found: {permission_id}"))
            })?;
            let permit = PolicyRule::Permit(TokenAuthority::Permission(permission_id));
            for (rule, action_refs) in [
                (permit, &permission.actions),
                (PolicyRule::Forbid, &permission.not_actions),
            ] {
                for action_ref in action_refs {
                    if is_selected(&action_ref.resource_type) {
                        append_scoped_policies(
                            &mut builder,
                            &role.id,
                            rule,
                            &action_ref.resource_type,
                            &action_ref.action_name,
                            permission_entry.scopes.as_slice(),
                            &step_up,
                        );
                    }
                }
            }
        }

        for (rule, action_refs) in [
            (
                PolicyRule::Permit(TokenAuthority::RoleAction),
                &role.actions,
            ),
            (PolicyRule::Forbid, &role.not_actions),
        ] {
            for action_ref in action_refs {
                if is_selected(&action_ref.resource_type) {
                    append_scoped_policies(
                        &mut builder,
                        &role.id,
                        rule,
                        &action_ref.resource_type,
                        &action_ref.action_name,
                        action_ref.scopes.as_slice(),
                        &step_up,
                    );
                }
            }
        }
    }

    for resource_type in &config.resource_types {
        if !is_selected(&resource_type.id)
            || !resource_type
                .actions
                .iter()
                .any(|action| action.name == PUBLIC_READ_ACTION)
        {
            continue;
        }
        let mut conditions = vec![
            PUBLIC_SCOPE_GUARD.to_string(),
            token_guard_expr(TokenAuthority::PublicRead),
        ];
        conditions.extend(step_up.guard_expr(&resource_type.id, PUBLIC_READ_ACTION));
        builder.add_static_policy(policy_text(
            "permit",
            "principal",
            &resource_type.id,
            PUBLIC_READ_ACTION,
            &conditions,
        ));
    }

    Ok(builder.build())
}

fn append_scoped_policies(
    builder: &mut PolicyDocumentBuilder,
    role_id: &str,
    rule: PolicyRule<'_>,
    resource_type: &str,
    action_name: &str,
    scopes: &[Scope],
    step_up: &StepUpPolicyLookup<'_>,
) {
    for scope in scopes {
        let mut conditions = Vec::with_capacity(3);
        conditions.extend(scope_guard_expr(rule, scope, role_id));
        if let PolicyRule::Permit(authority) = rule {
            conditions.push(token_guard_expr(authority));
            conditions.extend(step_up.guard_expr(resource_type, action_name));
        }
        builder.add_role_policy(
            role_id,
            policy_text(
                rule.effect(),
                "principal in ?principal",
                resource_type,
                action_name,
                &conditions,
            ),
        );
    }
}

fn policy_text(
    effect: &str,
    principal_clause: &str,
    resource_type: &str,
    action_name: &str,
    conditions: &[String],
) -> String {
    let action = cedar_string_literal(&format!("{resource_type}:{action_name}"));
    let resource_entity = to_pascal_case(resource_type);
    let condition_clause = condition_clause(conditions);
    format!(
        r#"{effect}(
  {principal_clause},
  action == Authz::Action::{action},
  resource is Authz::{resource_entity}
){condition_clause};"#
    )
}

/// The condition under which an entry's scope covers the resource, or nothing
/// for a tenant-wide entry.
///
/// A deny also holds when the resource lacks the attribute that decides the
/// scope: what cannot be ruled out is refused. `DenyScopeFacts` in
/// `authz-runtime` applies the same rule before Cedar runs.
fn scope_guard_expr(rule: PolicyRule<'_>, scope: &Scope, role_id: &str) -> Option<String> {
    let (attribute, guard) = match scope {
        Scope::Tenant => return None,
        Scope::Resource { .. } => return Some(resource_scope_guard_expr(role_id)),
        Scope::Org => ("org_id", ORG_SCOPE_GUARD),
        Scope::Public => ("is_public", PUBLIC_SCOPE_GUARD),
    };
    let mut alternatives = Vec::with_capacity(3);
    if matches!(rule, PolicyRule::Forbid) {
        alternatives.push(format!("!(resource has {attribute})"));
    }
    alternatives.push(format!("({guard})"));
    // The principal's orgs come from its org membership. A role granted on
    // this exact resource also satisfies its own org scope there; that grant
    // is per role, so it never widens another role's org scope.
    if matches!(scope, Scope::Org) {
        alternatives.push(resource_scope_guard_expr(role_id));
    }
    Some(balanced_boolean_expr(&alternatives, "||"))
}

fn condition_clause(conditions: &[String]) -> String {
    if conditions.is_empty() {
        return String::new();
    }
    format!(" when {{ {} }}", balanced_boolean_expr(conditions, "&&"))
}

pub(super) fn balanced_boolean_expr(expressions: &[String], operator: &str) -> String {
    let mut expression = String::with_capacity(
        expressions.iter().map(String::len).sum::<usize>()
            + expressions.len().saturating_sub(1) * (operator.len() + 4),
    );
    append_balanced_boolean_expr(&mut expression, expressions, operator);
    expression
}

fn append_balanced_boolean_expr(output: &mut String, expressions: &[String], operator: &str) {
    match expressions {
        [] => {}
        [expression] => output.push_str(expression),
        _ => {
            let midpoint = expressions.len() / 2;
            output.push('(');
            append_balanced_boolean_expr(output, &expressions[..midpoint], operator);
            output.push(' ');
            output.push_str(operator);
            output.push(' ');
            append_balanced_boolean_expr(output, &expressions[midpoint..], operator);
            output.push(')');
        }
    }
}

fn authz_ctx_field(field: &str) -> String {
    format!("context.{}.{}", CONTEXT_INTERNAL_KEY, field)
}

fn cedar_string_literal(value: &str) -> String {
    let mut literal = String::with_capacity(value.len() + 2);
    literal.push('"');
    for character in value.chars() {
        match character {
            '"' => literal.push_str("\\\""),
            '\\' => literal.push_str("\\\\"),
            character => literal.extend(character.escape_default()),
        }
    }
    literal.push('"');
    literal
}

fn token_guard_expr(authority: TokenAuthority<'_>) -> String {
    let token_present = authz_ctx_field("token_present");
    let token_valid = authz_ctx_field("token_valid");
    let token_filter_enabled = authz_ctx_field("token_resource_filter_enabled");
    let token_filter = authz_ctx_field("token_resource_filter");
    let token_org_present = authz_ctx_field("token_org_id_present");
    let token_org_id = authz_ctx_field("token_org_id");
    let token_owner_orgs = authz_ctx_field("token_owner_org_ids");
    let resource_filter_guard = format!("(!{token_filter_enabled} || resource in {token_filter})");
    let org_match = balanced_boolean_expr(
        &[
            "resource has org_id".to_string(),
            format!("resource.org_id == {token_org_id}"),
            format!("{token_owner_orgs}.contains({token_org_id})"),
        ],
        "&&",
    );
    let org_guard = format!("(!{token_org_present} || {org_match})");
    let token_required = balanced_boolean_expr(
        &[
            token_valid,
            resource_filter_guard,
            org_guard,
            token_authority_expr(authority),
        ],
        "&&",
    );
    balanced_boolean_expr(&[format!("!{token_present}"), token_required], "||")
}

/// A key uses a permit only through the authority that the permit came from.
/// Naming the permission keeps the scope of one permission from serving a key
/// that holds only another permission with the same action.
fn token_authority_expr(authority: TokenAuthority<'_>) -> String {
    match authority {
        TokenAuthority::Permission(permission_id) => format!(
            "({} || {}.contains({}))",
            authz_ctx_field("token_is_full_access"),
            authz_ctx_field("token_permission_ids"),
            cedar_string_literal(permission_id)
        ),
        TokenAuthority::RoleAction => authz_ctx_field("token_is_full_access"),
        TokenAuthority::PublicRead => authz_ctx_field("token_allows_public_read"),
    }
}

fn resource_scope_guard_expr(role_id: &str) -> String {
    let resource_scopes = authz_ctx_field("resource_scopes");
    format!(
        "{resource_scopes}.contains({{ role: Authz::Role::{role_literal}, resource: resource }})",
        role_literal = cedar_string_literal(role_id)
    )
}

fn step_up_guard_expr(rule: &StepUpRule) -> String {
    let session_present = authz_ctx_field("session_present");
    let session_acr = authz_ctx_field("session_acr");
    let session_amr = authz_ctx_field("session_amr");
    let auth_age_present = authz_ctx_field("session_auth_age_present");
    let auth_age_seconds = authz_ctx_field("session_auth_age_seconds");
    let mfa_age_present = authz_ctx_field("session_mfa_age_present");
    let mfa_age_seconds = authz_ctx_field("session_mfa_age_seconds");

    let mut clauses = vec![session_present];
    let required_acr = rule.required_acr as i64;
    let acr_clause = if matches!(rule.required_acr, AcrLevel::RecentAuth) {
        format!("{session_acr} == {required_acr}")
    } else if matches!(rule.required_acr, AcrLevel::None) {
        format!("{session_acr} >= {required_acr}")
    } else {
        let recent_acr = AcrLevel::RecentAuth as i64;
        format!("({session_acr} >= {required_acr} && {session_acr} != {recent_acr})")
    };
    clauses.push(acr_clause);

    if let Some(max_age) = rule.max_auth_age_seconds {
        clauses.push(format!(
            "{auth_age_present} && {auth_age_seconds} <= {max_age}"
        ));
    }

    if let Some(max_age) = rule.max_mfa_age_seconds {
        clauses.push(format!(
            "{mfa_age_present} && {mfa_age_seconds} <= {max_age}"
        ));
    }

    if !rule.required_amr.is_empty() {
        let checks = rule
            .required_amr
            .iter()
            .map(|amr| format!("{session_amr}.contains({})", cedar_string_literal(amr)))
            .collect::<Vec<_>>();
        clauses.push(balanced_boolean_expr(&checks, "||"));
    }

    let session_ok = balanced_boolean_expr(&clauses, "&&");
    // Capacity accounting meters an action that is authorized, with step-up,
    // where it runs, so no step-up rule holds it (LIMITS-STEPUP-1).
    let capacity_accounting = authz_ctx_field("capacity_accounting");
    if rule.applies_to_api_keys {
        balanced_boolean_expr(&[capacity_accounting, session_ok], "||")
    } else {
        // Only the subject's own API key is exempt. A delegated service token
        // authenticates the calling PEP, so the subject's session still has
        // to satisfy the rule.
        let subject_credential = authz_ctx_field("token_is_subject_credential");
        let token_valid = authz_ctx_field("token_valid");
        let valid_subject_key = balanced_boolean_expr(&[subject_credential, token_valid], "&&");
        balanced_boolean_expr(&[capacity_accounting, valid_subject_key, session_ok], "||")
    }
}

struct StepUpPolicyLookup<'a> {
    rules: HashMap<&'a str, &'a StepUpRule>,
    resource_config: &'a HashMap<String, StepUpConfig>,
    default_rule: Option<&'a str>,
}

impl<'a> StepUpPolicyLookup<'a> {
    fn new(config: &'a ValidatedConfigurationModel) -> Self {
        let rules = config
            .step_up_rules
            .iter()
            .map(|r| (r.rule_id.as_str(), r))
            .collect();
        Self {
            rules,
            resource_config: &config.step_up_config,
            default_rule: config.default_step_up_rule.as_deref(),
        }
    }

    fn guard_expr(&self, resource_type: &str, action: &str) -> Option<String> {
        let rule_id = self.find_rule_id(resource_type, action)?;
        Some(
            self.rules
                .get(rule_id)
                .map(|rule| step_up_guard_expr(rule))
                .unwrap_or_else(|| "false".to_string()),
        )
    }

    fn find_rule_id(&self, resource_type: &str, action: &str) -> Option<&'a str> {
        if let Some(cfg) = self.resource_config.get(resource_type) {
            if let Some(rule_id) = cfg.action_rules.get(action) {
                return Some(rule_id.as_str());
            }
            if let Some(rule_id) = &cfg.default_rule {
                return Some(rule_id.as_str());
            }
        }
        self.default_rule
    }
}
