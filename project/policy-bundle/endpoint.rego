package endpoint

managed_violation(resource, resource_id) := result if {
	resource.managed == false
	result := {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "ENDPOINT_UNMANAGED",
	}
}
disk_violation(resource, resource_id) := result if {
	resource.disk_encrypted == false
	result := {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "ENDPOINT_DISK_UNENCRYPTED",
	}
}
edr_violation(resource, resource_id) := result if {
	resource.edr_healthy == false
	result := {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "ENDPOINT_EDR_UNHEALTHY",
	}
}
default reference_time := "2026-07-13T08:00:00Z"

reference_time := input.generated_at if {
	input.generated_at
}

stale_violation(resource, resource_id, ref_time) := result if {
	seen_ns := time.parse_rfc3339_ns(resource.last_seen)
	now_ns := time.parse_rfc3339_ns(ref_time)
	now_ns - seen_ns > (24 * 60 * 60 * 1000000000)
	result := {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "ENDPOINT_STALE",
	}
}
exception_expired(exc, ref_time) if {
	time.parse_rfc3339_ns(exc.expires_at) < time.parse_rfc3339_ns(ref_time)
}

exception_complete(exc) if {
	object.get(exc, "owner", null) != null
	object.get(exc, "reason", null) != null
	object.get(exc, "approved_by", null) != null
	object.get(exc, "compensating_control", null) != null
	object.get(exc, "expires_at", null) != null
}

find_exception(resource_id) := exc if {
	some exc in input.exceptions
	exc.resource_id == resource_id
}
all_violations contains result if {
	some resource in input.endpoints
	result := managed_violation(resource, resource.id)
	not exception_applies(resource.id)
}

all_violations contains result if {
	some resource in input.endpoints
	result := disk_violation(resource, resource.id)
	not exception_applies(resource.id)
}

all_violations contains result if {
	some resource in input.endpoints
	result := edr_violation(resource, resource.id)
	not exception_applies(resource.id)
}

all_violations contains result if {
	some resource in input.endpoints
	result := stale_violation(resource, resource.id, reference_time)
	not exception_applies(resource.id)
}

exception_applies(resource_id) if {
	exc := find_exception(resource_id)
	exception_complete(exc)
	not exception_expired(exc, reference_time)
}
