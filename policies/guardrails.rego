package ai.guardrails

import rego.v1

# Fail-closed by default (ADR-003)
default decision := "BLOCK"

default block_reason := "policy_denied"

permitted if {
	input.route_allowed == true
	input.mandatory_ok == true
	input.block_findings == 0
	input.mask_findings == 0
}

maskable if {
	input.route_allowed == true
	input.mandatory_ok == true
	input.block_findings == 0
	input.mask_findings > 0
	input.mask_supported == true
}

# Precedence: BLOCK > MASK > ALLOW
decision := "ALLOW" if {
	permitted
}

decision := "MASK" if {
	not permitted
	maskable
}

block_reason := "route_not_allowed" if {
	not input.route_allowed == true
} else := "mandatory_scanner_failed" if {
	not input.mandatory_ok == true
} else := "block_finding_detected" if {
	input.block_findings > 0
} else := "mask_unsupported_for_finding" if {
	input.mask_findings > 0
	not input.mask_supported == true
}
