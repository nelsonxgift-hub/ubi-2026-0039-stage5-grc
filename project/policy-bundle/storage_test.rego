package storage

test_p_opa_04_storage_public if {
	result := public_violation({"classification": "restricted", "encryption": "customer-managed", "log_sink": "audit-main", "public": true}, "asset-131b99")
	result == {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": "asset-131b99",
		"allow": false,
		"violation_code": "STORAGE_PUBLIC",
	}
}
test_p_opa_16_storage_public_different_id if {
	result := public_violation({"classification": "restricted", "encryption": "customer-managed", "log_sink": "audit-main", "public": true}, "asset-71ce8b")
	result == {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": "asset-71ce8b",
		"allow": false,
		"violation_code": "STORAGE_PUBLIC",
	}
}
test_p_opa_05_storage_unencrypted if {
	result := encryption_violation({"classification": "confidential", "encryption": "none", "log_sink": "audit-main", "public": false}, "asset-c776f0")
	result == {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": "asset-c776f0",
		"allow": false,
		"violation_code": "STORAGE_UNENCRYPTED",
	}
}

test_p_opa_17_storage_unencrypted_different_id if {
	result := encryption_violation({"classification": "confidential", "encryption": "none", "log_sink": "audit-main", "public": false}, "asset-d76d96")
	result == {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": "asset-d76d96",
		"allow": false,
		"violation_code": "STORAGE_UNENCRYPTED",
	}
}
test_p_opa_06_storage_log_missing if {
	result := log_sink_violation({"classification": "restricted", "encryption": "customer-managed", "log_sink": null, "public": false}, "asset-ea13c7", [{"id": "audit-main", "immutable": true}])
	result == {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": "asset-ea13c7",
		"allow": false,
		"violation_code": "STORAGE_LOG_MISSING",
	}
}

test_p_opa_18_storage_log_missing_different_id if {
	result := log_sink_violation({"classification": "restricted", "encryption": "customer-managed", "log_sink": null, "public": false}, "asset-f3b038", [{"id": "audit-main", "immutable": true}])
	result == {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": "asset-f3b038",
		"allow": false,
		"violation_code": "STORAGE_LOG_MISSING",
	}
}
test_log_sink_non_immutable_fails if {
	result := log_sink_violation({"classification": "restricted", "encryption": "customer-managed", "log_sink": "audit-legacy", "public": false}, "asset-legacy-ref", [{"id": "audit-legacy", "immutable": false}])
	result == {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": "asset-legacy-ref",
		"allow": false,
		"violation_code": "STORAGE_LOG_MISSING",
	}
}

test_log_sink_dangling_reference_fails if {
	result := log_sink_violation({"classification": "restricted", "encryption": "customer-managed", "log_sink": "audit-nonexistent", "public": false}, "asset-dangling-ref", [{"id": "audit-main", "immutable": true}])
	result == {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": "asset-dangling-ref",
		"allow": false,
		"violation_code": "STORAGE_LOG_MISSING",
	}
}
test_bucket_a_compliant_produces_no_violations if {
	resource := {"classification": "restricted", "public": false, "encryption": "customer-managed", "log_sink": "audit-main"}
	not public_violation(resource, "bucket-a")
	not encryption_violation(resource, "bucket-a")
	not log_sink_violation(resource, "bucket-a", [{"id": "audit-main", "immutable": true}])
}
test_archive_c_out_of_scope_produces_no_decision if {
	resource := {"classification": "internal", "public": false, "encryption": "none", "log_sink": "audit-main"}
	not public_violation(resource, "archive-c")
	not encryption_violation(resource, "archive-c")
	not log_sink_violation(resource, "archive-c", [{"id": "audit-main", "immutable": true}])
}
