package endpoint

# NF.ENDPOINT.MANAGED_HEALTH
#
# Design notes (see decision-log.md, DL-10 through DL-14, DL-11 being
# the single most important decision in this project):
#   - managed is a required condition, NOT a scope filter (DL-10).
#   - Every entry in input.endpoints is in scope by default (DL-14).
#   - All time comparisons use reference_time, which prefers
#     input.generated_at when available and falls back to a default
#     only for isolated standalone tests (mirrors identity.rego).
#   - dev-302's exception (exc-01) is complete but EXPIRED relative to
#     generated_at. An expired exception must NOT suppress the three
#     real violations it would otherwise mask (DL-11).
#   - A resource can fail more than one condition at once (dev-302
#     fails managed, disk_encrypted, and edr_healthy simultaneously),
#     so each condition is checked independently, same pattern used in
#     identity.rego and storage.rego to avoid function-conflict bugs.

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

# ---- array wrapper against control-state.json -----------------------------

exception_applies(resource_id) if {
	exc := find_exception(resource_id)
	exception_complete(exc)
	not exception_expired(exc, reference_time)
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

# ---- audit trail for validly exception-covered violations (DL-09) ---------
# Mirrors identity.rego's allowed_with_exception. Does not affect today's
# real data (exc-01 is expired, not valid), but without this rule, a
# hidden fixture with a genuinely valid endpoint exception would
# silently vanish with zero audit trail.

violated(resource) if {
	resource.managed == false
}

violated(resource) if {
	resource.disk_encrypted == false
}

violated(resource) if {
	resource.edr_healthy == false
}

violated(resource) if {
	stale_violation(resource, resource.id, reference_time)
}

allowed_with_exception contains result if {
	some resource in input.endpoints
	violated(resource)
	exc := find_exception(resource.id)
	exception_complete(exc)
	not exception_expired(exc, reference_time)
	result := {
		"control_id": "NF.ENDPOINT.MANAGED_HEALTH",
		"resource_id": resource.id,
		"status": "allowed_with_exception",
		"exception_id": object.get(exc, "id", "UNKNOWN"),
	}
}
