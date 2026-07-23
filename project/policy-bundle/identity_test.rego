package identity

test_p_opa_01_mfa_weak if {
	result := decision({"mfa": "sms", "privileged": true, "type": "human"}, "asset-d738f3")
	result == {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "asset-d738f3",
		"allow": false,
		"violation_code": "IDENTITY_MFA_WEAK",
	}
}

test_p_opa_13_mfa_weak_different_id if {
	result := decision({"mfa": "sms", "privileged": true, "type": "human"}, "asset-8005ec")
	result == {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "asset-8005ec",
		"allow": false,
		"violation_code": "IDENTITY_MFA_WEAK",
	}
}

test_p_opa_02_owner_missing if {
	result := decision({"credential_age_days": 20, "owner": null, "privileged": true, "type": "service"}, "asset-331d6f")
	result == {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "asset-331d6f",
		"allow": false,
		"violation_code": "IDENTITY_OWNER_MISSING",
	}
}

test_p_opa_03_credential_stale if {
	result := decision({"credential_age_days": 180, "owner": "platform", "privileged": true, "type": "service"}, "asset-162e42")
	result == {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "asset-162e42",
		"allow": false,
		"violation_code": "IDENTITY_CREDENTIAL_STALE",
	}
}

test_usr_101_compliant_produces_no_decision if {
	not decision({"mfa": "phishing-resistant", "privileged": true, "type": "human"}, "usr-101")
}

test_p_opa_11_exception_expired if {
	result := decision({"approved_by": "ciso", "compensating_control": "segmentation", "expires_at": "2026-06-01T00:00:00Z", "owner": "risk", "reason": "legacy"}, "asset-139b25")
	result == {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "asset-139b25",
		"allow": false,
		"violation_code": "EXCEPTION_EXPIRED",
	}
}

test_p_opa_12_exception_incomplete if {
	result := decision({"approved_by": "ciso", "compensating_control": "segmentation", "expires_at": "2026-08-01T00:00:00Z", "owner": "risk", "reason": null}, "asset-250642")
	result == {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "asset-250642",
		"allow": false,
		"violation_code": "EXCEPTION_INCOMPLETE",
	}
}
test_usr_103_non_privileged_produces_no_decision if {
	not decision({"mfa": "totp", "privileged": false, "type": "human"}, "usr-103")
}

test_missing_mfa_field_reuses_mfa_weak_code if {
	result := decision({"privileged": true, "type": "human"}, "asset-no-mfa")
	result == {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "asset-no-mfa",
		"allow": false,
		"violation_code": "IDENTITY_MFA_WEAK",
	}
}

test_missing_type_field if {
	result := decision({"mfa": "sms", "privileged": true}, "asset-no-type")
	result == {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "asset-no-type",
		"allow": false,
		"violation_code": "IDENTITY_TYPE_MISSING",
	}
}
test_exception_join_no_exception_reports_normally if {
	all_violations == {{
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "svc-x",
		"allow": false,
		"violation_code": "IDENTITY_OWNER_MISSING",
	}} with input as {
		"identities": [{"id": "svc-x", "type": "service", "privileged": true, "owner": null, "credential_age_days": 10}],
		"exceptions": [],
		"generated_at": "2026-07-13T08:00:00Z",
	}
}

test_exception_join_expired_overrides_code if {
	all_violations == {{
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "svc-y",
		"allow": false,
		"violation_code": "EXCEPTION_EXPIRED",
	}} with input as {
		"identities": [{"id": "svc-y", "type": "service", "privileged": true, "owner": null, "credential_age_days": 10}],
		"exceptions": [{"resource_id": "svc-y", "id": "exc-y", "owner": "risk", "reason": "legacy", "approved_by": "ciso", "expires_at": "2026-01-01T00:00:00Z", "compensating_control": "segmentation"}],
		"generated_at": "2026-07-13T08:00:00Z",
	}
}

test_exception_join_incomplete_overrides_code if {
	all_violations == {{
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "svc-z",
		"allow": false,
		"violation_code": "EXCEPTION_INCOMPLETE",
	}} with input as {
		"identities": [{"id": "svc-z", "type": "service", "privileged": true, "owner": null, "credential_age_days": 10}],
		"exceptions": [{"resource_id": "svc-z", "id": "exc-z", "owner": "risk", "reason": null, "approved_by": "ciso", "expires_at": "2026-12-01T00:00:00Z", "compensating_control": "segmentation"}],
		"generated_at": "2026-07-13T08:00:00Z",
	}
}

test_exception_join_valid_suppresses_and_logs if {
	test_input := {
		"identities": [{"id": "svc-w", "type": "service", "privileged": true, "owner": null, "credential_age_days": 10}],
		"exceptions": [{"resource_id": "svc-w", "id": "exc-w", "owner": "risk", "reason": "legacy", "approved_by": "ciso", "expires_at": "2026-12-01T00:00:00Z", "compensating_control": "segmentation"}],
		"generated_at": "2026-07-13T08:00:00Z",
	}
	all_violations == set() with input as test_input
	allowed_with_exception == {{
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": "svc-w",
		"status": "allowed_with_exception",
		"exception_id": "exc-w",
	}} with input as test_input
}
