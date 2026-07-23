package endpoint

test_p_opa_07_endpoint_unmanaged if {
	result := managed_violation({"disk_encrypted": true, "edr_healthy": true, "last_seen": "2026-07-13T07:00:00Z", "managed": false}, "asset-dff441")
	result == {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": "asset-dff441",
		"allow": false,
		"violation_code": "ENDPOINT_UNMANAGED",
	}
}
test_p_opa_08_endpoint_disk_unencrypted if {
	result := disk_violation({"disk_encrypted": false, "edr_healthy": true, "last_seen": "2026-07-13T07:00:00Z", "managed": true}, "asset-1241d7")
	result == {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": "asset-1241d7",
		"allow": false,
		"violation_code": "ENDPOINT_DISK_UNENCRYPTED",
	}
}
test_p_opa_09_endpoint_edr_unhealthy if {
	result := edr_violation({"disk_encrypted": true, "edr_healthy": false, "last_seen": "2026-07-13T07:00:00Z", "managed": true}, "asset-1217fb")
	result == {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": "asset-1217fb",
		"allow": false,
		"violation_code": "ENDPOINT_EDR_UNHEALTHY",
	}
}
test_p_opa_10_endpoint_stale if {
	result := stale_violation({"disk_encrypted": true, "edr_healthy": true, "last_seen": "2026-07-01T07:00:00Z", "managed": true}, "asset-9ab9be", "2026-07-13T08:00:00Z")
	result == {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": "asset-9ab9be",
		"allow": false,
		"violation_code": "ENDPOINT_STALE",
	}
}
test_recency_within_24h_produces_no_violation if {
	not stale_violation({"disk_encrypted": true, "edr_healthy": true, "last_seen": "2026-07-12T18:04:00Z", "managed": false}, "dev-302", "2026-07-13T08:00:00Z")
}
test_dev_302_expired_exception_does_not_suppress if {
	exc_input := {
		"identities": [],
		"exceptions": [{"id": "exc-01", "resource_id": "dev-302", "owner": "engineering-director", "reason": "legacy hardware", "approved_by": "risk-owner", "expires_at": "2026-06-30T23:59:59Z", "compensating_control": "restricted VLAN"}],
		"generated_at": "2026-07-13T08:00:00Z",
	}
	exc := find_exception("dev-302") with input as exc_input
	exception_complete(exc) with input as exc_input
	exception_expired(exc, "2026-07-13T08:00:00Z") with input as exc_input
}
