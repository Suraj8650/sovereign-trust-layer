
package trust

import rego.v1

# ---------------------------------------------------------
# PROMPT TRUST POLICY
# ---------------------------------------------------------

default decision := {
    "allow": false,
    "reasons": ["missing_required_input"],
}

valid_input if {
    is_object(input)
    is_string(input.tenant_id)
    trim_space(input.tenant_id) != ""
    is_string(input.jurisdiction)
    trim_space(input.jurisdiction) != ""
    is_string(input.prompt)
    trim_space(input.prompt) != ""
}

supported_jurisdiction if {
    input.jurisdiction == "IN-DPDP"
}

supported_jurisdiction if {
    input.jurisdiction == "EU-GDPR"
}

sensitive_terms := {
    "password",
    "api_key",
    "secret_key",
    "credit card number",
    "social security number",
}

deny_reasons contains "unsupported_jurisdiction" if {
    not supported_jurisdiction
}

deny_reasons contains "sensitive_data_indicator" if {
    prompt := lower(input.prompt)
    some term in sensitive_terms
    contains(prompt, term)
}

decision := {
    "allow": count(deny_reasons) == 0,
    "reasons": sort(deny_reasons),
} if {
    valid_input
}

# ---------------------------------------------------------
# ACTION AUTHORIZATION POLICY
# ---------------------------------------------------------

ACTION_POLICY_VERSION := "0.2.0"

default action_decision := {
    "decision": "deny",
    "requires_approval": false,
    "reasons": ["invalid_or_missing_action_input"],
    "policy_version": ACTION_POLICY_VERSION,
}

valid_permission(permission) if {
    is_object(permission)

    is_string(permission.tenant_id)
    trim_space(permission.tenant_id) != ""

    is_string(permission.agent_id)
    trim_space(permission.agent_id) != ""

    is_string(permission.action)
    trim_space(permission.action) != ""

    is_string(permission.resource)
    trim_space(permission.resource) != ""

    is_boolean(permission.allow_high_risk)
}

valid_permissions if {
    is_array(input.permissions)

    every permission in input.permissions {
        valid_permission(permission)
    }
}

valid_action_input if {
    is_object(input)

    is_string(input.tenant_id)
    trim_space(input.tenant_id) != ""

    is_string(input.agent_id)
    trim_space(input.agent_id) != ""

    is_string(input.action)
    trim_space(input.action) != ""

    is_string(input.resource)
    trim_space(input.resource) != ""

    is_string(input.jurisdiction)
    trim_space(input.jurisdiction) != ""

    input.risk_level in {
        "low",
        "medium",
        "high",
        "critical",
    }

    supported_jurisdiction
    valid_permissions
}

permission_matches(permission) if {
    permission.tenant_id == input.tenant_id
    permission.agent_id == input.agent_id
    permission.action == input.action
    permission.resource == input.resource
}

permission_matches(permission) if {
    permission.tenant_id == input.tenant_id
    permission.agent_id == input.agent_id
    permission.action == input.action
    permission.resource == "*"
}

has_permission if {
    some permission in input.permissions
    permission_matches(permission)
}

high_risk_explicitly_allowed if {
    some permission in input.permissions
    permission_matches(permission)
    permission.allow_high_risk == true
}

# Critical risk is always denied by this policy.
action_decision := {
    "decision": "deny",
    "requires_approval": false,
    "reasons": ["critical_risk_blocked"],
    "policy_version": ACTION_POLICY_VERSION,
} if {
    valid_action_input
    input.risk_level == "critical"
}

# No active matching permission means deny.
action_decision := {
    "decision": "deny",
    "requires_approval": false,
    "reasons": ["no_matching_permission"],
    "policy_version": ACTION_POLICY_VERSION,
} if {
    valid_action_input
    input.risk_level != "critical"
    not has_permission
}

# Low and medium risk with an explicit permission.
action_decision := {
    "decision": "allow",
    "requires_approval": false,
    "reasons": ["explicit_permission_granted"],
    "policy_version": ACTION_POLICY_VERSION,
} if {
    valid_action_input
    input.risk_level in {"low", "medium"}
    has_permission
}

# High risk with explicit high-risk permission.
action_decision := {
    "decision": "allow",
    "requires_approval": false,
    "reasons": ["explicit_high_risk_permission_granted"],
    "policy_version": ACTION_POLICY_VERSION,
} if {
    valid_action_input
    input.risk_level == "high"
    high_risk_explicitly_allowed
}

# High risk without explicit high-risk permission:
# require human approval.
action_decision := {
    "decision": "require_approval",
    "requires_approval": true,
    "reasons": ["human_approval_required"],
    "policy_version": ACTION_POLICY_VERSION,
} if {
    valid_action_input
    input.risk_level == "high"
    has_permission
    not high_risk_explicitly_allowed
}


