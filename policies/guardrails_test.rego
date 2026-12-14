package ai.guardrails_test

import data.ai.guardrails
import rego.v1

test_allow_when_clean_and_authorized if {
	res := guardrails.decision with input as {
		"route_allowed": true,
		"mandatory_ok": true,
		"block_findings": 0,
		"mask_findings": 0,
		"mask_supported": true,
	}
	res == "ALLOW"
}

test_mask_when_mask_findings_and_supported if {
	res := guardrails.decision with input as {
		"route_allowed": true,
		"mandatory_ok": true,
		"block_findings": 0,
		"mask_findings": 2,
		"mask_supported": true,
	}
	res == "MASK"
}

test_block_precedence_over_mask if {
	res := guardrails.decision with input as {
		"route_allowed": true,
		"mandatory_ok": true,
		"block_findings": 1,
		"mask_findings": 2,
		"mask_supported": true,
	}
	res == "BLOCK"
}

test_block_when_route_disallowed if {
	res := guardrails.decision with input as {
		"route_allowed": false,
		"mandatory_ok": true,
		"block_findings": 0,
		"mask_findings": 0,
		"mask_supported": true,
	}
	res == "BLOCK"
}

test_block_when_mandatory_scanner_failed if {
	res := guardrails.decision with input as {
		"route_allowed": true,
		"mandatory_ok": false,
		"block_findings": 0,
		"mask_findings": 0,
		"mask_supported": true,
	}
	res == "BLOCK"
}

test_block_when_mask_unsupported if {
	res := guardrails.decision with input as {
		"route_allowed": true,
		"mandatory_ok": true,
		"block_findings": 0,
		"mask_findings": 1,
		"mask_supported": false,
	}
	res == "BLOCK"
}

test_default_deny_on_empty_input if {
	res := guardrails.decision with input as {}
	res == "BLOCK"
}
