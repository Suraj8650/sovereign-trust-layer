


package trust

import rego.v1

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

# ACTION AUTHORIZATION POLICY

default action_decision := {
    "decision": "deny",
    "requires_approval": false,
    "reasons": ["invalid_or_missing_action_input"],
    "policy_version": "0.2.0",
}

valid_action_input if {
    is_object(input)
    is_string(input.tenant_id)
    input.tenant_id != ""
    is_string(input.agent_id)
    input.agent_id != ""
    is_string(input.action)
    input.action != ""
    is_string(input.resource)
    input.resource != ""
    is_string(input.jurisdiction)
    is_string(object.get(input, "purpose", ""))
    is_array(input.permissions)
    input.risk_level in {"low", "medium", "high", "critical"}
    supported_jurisdiction
}

permission_purpose_matches(permission) if {
    object.get(permission, "purpose", "") == ""
}

permission_purpose_matches(permission) if {
    object.get(permission, "purpose", "") == input.purpose
}

permission_matches(permission) if {
    permission.tenant_id == input.tenant_id
    permission.agent_id == input.agent_id
    permission.action == input.action
    permission.resource == input.resource
    permission_purpose_matches(permission)
}

permission_matches(permission) if {
    permission.tenant_id == input.tenant_id
    permission.agent_id == input.agent_id
    permission.action == input.action
    permission.resource == "*"
    permission_purpose_matches(permission)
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

action_decision := {
    "decision": "deny",
    "requires_approval": false,
    "reasons": ["critical_risk_blocked"],
    "policy_version": "0.2.0",
} if {
    valid_action_input
    input.risk_level == "critical"
}

action_decision := {
    "decision": "deny",
    "requires_approval": false,
    "reasons": ["no_matching_permission"],
    "policy_version": "0.2.0",
} if {
    valid_action_input
    input.risk_level != "critical"
    not has_permission
}

action_decision := {
    "decision": "allow",
    "requires_approval": false,
    "reasons": ["explicit_permission_granted"],
    "policy_version": "0.2.0",
} if {
    valid_action_input
    input.risk_level in {"low", "medium"}
    has_permission
}

action_decision := {
    "decision": "allow",
    "requires_approval": false,
    "reasons": ["explicit_high_risk_permission_granted"],
    "policy_version": "0.2.0",
} if {
    valid_action_input
    input.risk_level == "high"
    high_risk_explicitly_allowed
}

action_decision := {
    "decision": "require_approval",
    "requires_approval": true,
    "reasons": ["human_approval_required"],
    "policy_version": "0.2.0",
} if {
    valid_action_input
    input.risk_level == "high"
    has_permission
    not high_risk_explicitly_allowed
}



