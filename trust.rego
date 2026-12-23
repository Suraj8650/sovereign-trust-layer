
package trust

import rego.v1

default decision := {
    "allow": false,
    "reasons": ["policy_evaluation_failed"]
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
    "social security number"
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
    "reasons": sort(deny_reasons)
} if {
    input.tenant_id != ""
    input.prompt != ""
    input.jurisdiction != ""
}

decision := {
    "allow": false,
    "reasons": ["missing_required_input"]
} if {
    not is_object(input)
}

decision := {
    "allow": false,
    "reasons": ["missing_required_input"]
} if {
    is_object(input)
    not input.tenant_id
}

decision := {
    "allow": false,
    "reasons": ["missing_required_input"]
} if {
    is_object(input)
    not input.prompt
}

decision := {
    "allow": false,
    "reasons": ["missing_required_input"]
} if {
    is_object(input)
    not input.jurisdiction
}

