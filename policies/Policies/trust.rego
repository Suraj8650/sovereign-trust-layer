
package trust

import rego.v1

default decision := {"allow": false, "reason": "policy_no_match"}

supported_jurisdictions := {"IN-DPDP", "EU-GDPR"}

sensitive_markers := {
    "password",
    "api key",
    "secret key",
    "social security number",
    "credit card number",
}

decision := {"allow": false, "reason": "missing_tenant_id"} if {
    trim_space(input.tenant_id) == ""
}

decision := {"allow": false, "reason": "unsupported_jurisdiction"} if {
    not input.jurisdiction in supported_jurisdictions
}

decision := {"allow": false, "reason": "sensitive_marker_detected"} if {
    prompt := lower(input.prompt)
    some marker in sensitive_markers
    contains(prompt, marker)
}

decision := {"allow": true, "reason": "policy_allowed"} if {
    trim_space(input.tenant_id) != ""
    input.jurisdiction in supported_jurisdictions
    prompt := lower(input.prompt)
    not contains_any_sensitive_marker(prompt)
}

contains_any_sensitive_marker(prompt) if {
    some marker in sensitive_markers
    contains(prompt, marker)
}
