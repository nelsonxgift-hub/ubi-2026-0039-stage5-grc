package storage

storage_scope(resource) if {
	resource.classification == "restricted"
}

storage_scope(resource) if {
	resource.classification == "confidential"
}

public_violation(resource, resource_id) := result if {
	storage_scope(resource)
	resource.public == true
	result := {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "STORAGE_PUBLIC",
	}
}
encryption_violation(resource, resource_id) := result if {
	storage_scope(resource)
	resource.encryption == "none"
	result := {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "STORAGE_UNENCRYPTED",
	}
}
log_sink_valid(log_sink_id, logging) if {
	some sink in logging
	sink.id == log_sink_id
	sink.immutable == true
}

log_sink_violation(resource, resource_id, logging) := result if {
	storage_scope(resource)
	sink_id := object.get(resource, "log_sink", null)
	sink_id != null
	not log_sink_valid(sink_id, logging)
	result := {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "STORAGE_LOG_MISSING",
	}
}

log_sink_violation(resource, resource_id, logging) := result if {
	storage_scope(resource)
	object.get(resource, "log_sink", null) == null
	result := {
		"control_id": "NF.STORAGE.RESTRICTED_PROTECTION",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "STORAGE_LOG_MISSING",
	}
}
all_violations contains result if {
	some resource in input.storage
	result := public_violation(resource, resource.id)
}

all_violations contains result if {
	some resource in input.storage
	result := encryption_violation(resource, resource.id)
}

all_violations contains result if {
	some resource in input.storage
	result := log_sink_violation(resource, resource.id, input.logging)
}
