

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


