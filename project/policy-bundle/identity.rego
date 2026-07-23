package identity

phishing_resistant_methods := {"phishing-resistant", "webauthn", "fido2", "platform"}

# ---- standalone decision(): proven against public-fixtures.json ----------
# Unchanged from the version that passed all 10 prior tests. NOT called
# for service identities inside all_violations below, since a real
# service identity (svc-201) can fail BOTH the owner and credential-age
# conditions at once, which this single-valued function cannot
# represent for one (resource, resource_id) pair without a conflict.

decision(resource, resource_id) := result if {
	resource.type == "human"
	resource.privileged == true
	not object.get(resource, "mfa", "MISSING") in phishing_resistant_methods
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "IDENTITY_MFA_WEAK",
	}
}

decision(resource, resource_id) := result if {
	resource.type == "service"
	resource.privileged == true
	owner := object.get(resource, "owner", null)
	owner == null
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "IDENTITY_OWNER_MISSING",
	}
}

decision(resource, resource_id) := result if {
	resource.type == "service"
	resource.privileged == true
	object.get(resource, "credential_age_days", 0) > 90
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "IDENTITY_CREDENTIAL_STALE",
	}
}

default reference_time := "2026-07-13T08:00:00Z"

reference_time := input.generated_at if {
	input.generated_at
}

decision(resource, resource_id) := result if {
	not resource.type
	resource.expires_at
	exception_expired(resource, reference_time)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "EXCEPTION_EXPIRED",
	}
}

decision(resource, resource_id) := result if {
	not resource.type
	resource.expires_at
	not exception_expired(resource, reference_time)
	not exception_complete(resource)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "EXCEPTION_INCOMPLETE",
	}
}

decision(resource, resource_id) := result if {
	object.get(resource, "type", "MISSING") == "MISSING"
	not resource.expires_at
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": resource_id,
		"allow": false,
		"violation_code": "IDENTITY_TYPE_MISSING",
	}
}

exception_expired(resource, ref_time) if {
	time.parse_rfc3339_ns(resource.expires_at) < time.parse_rfc3339_ns(ref_time)
}

exception_complete(resource) if {
	object.get(resource, "owner", null) != null
	object.get(resource, "reason", null) != null
	object.get(resource, "approved_by", null) != null
	object.get(resource, "compensating_control", null) != null
	object.get(resource, "expires_at", null) != null
}

# ---- array wrapper against control-state.json -----------------------------

find_exception(resource_id) := exc if {
	some exc in input.exceptions
	exc.resource_id == resource_id
}

service_owner_missing(identity) if {
	identity.type == "service"
	identity.privileged == true
	object.get(identity, "owner", null) == null
}

service_credential_stale(identity) if {
	identity.type == "service"
	identity.privileged == true
	object.get(identity, "credential_age_days", 0) > 90
}

# -- human branch, routed through the proven decision() function -----------

all_violations contains result if {
	some identity in input.identities
	identity.type == "human"
	base := decision(identity, identity.id)
	not find_exception(identity.id)
	result := base
}

all_violations contains result if {
	some identity in input.identities
	identity.type == "human"
	decision(identity, identity.id)
	exc := find_exception(identity.id)
	not exception_complete(exc)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"allow": false,
		"violation_code": "EXCEPTION_INCOMPLETE",
	}
}

all_violations contains result if {
	some identity in input.identities
	identity.type == "human"
	decision(identity, identity.id)
	exc := find_exception(identity.id)
	exception_complete(exc)
	exception_expired(exc, reference_time)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"allow": false,
		"violation_code": "EXCEPTION_EXPIRED",
	}
}

# -- service branch: owner missing, independent of credential age ----------

all_violations contains result if {
	some identity in input.identities
	service_owner_missing(identity)
	not find_exception(identity.id)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"allow": false,
		"violation_code": "IDENTITY_OWNER_MISSING",
	}
}

all_violations contains result if {
	some identity in input.identities
	service_owner_missing(identity)
	exc := find_exception(identity.id)
	not exception_complete(exc)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"allow": false,
		"violation_code": "EXCEPTION_INCOMPLETE",
	}
}

all_violations contains result if {
	some identity in input.identities
	service_owner_missing(identity)
	exc := find_exception(identity.id)
	exception_complete(exc)
	exception_expired(exc, reference_time)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"allow": false,
		"violation_code": "EXCEPTION_EXPIRED",
	}
}

# -- service branch: credential age, independent of owner ------------------

all_violations contains result if {
	some identity in input.identities
	service_credential_stale(identity)
	not find_exception(identity.id)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"allow": false,
		"violation_code": "IDENTITY_CREDENTIAL_STALE",
	}
}

all_violations contains result if {
	some identity in input.identities
	service_credential_stale(identity)
	exc := find_exception(identity.id)
	not exception_complete(exc)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"allow": false,
		"violation_code": "EXCEPTION_INCOMPLETE",
	}
}

all_violations contains result if {
	some identity in input.identities
	service_credential_stale(identity)
	exc := find_exception(identity.id)
	exception_complete(exc)
	exception_expired(exc, reference_time)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"allow": false,
		"violation_code": "EXCEPTION_EXPIRED",
	}
}

# -- type-missing branch ------------------------------------------------------

all_violations contains result if {
	some identity in input.identities
	object.get(identity, "type", "MISSING") == "MISSING"
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": object.get(identity, "id", "UNKNOWN"),
		"allow": false,
		"violation_code": "IDENTITY_TYPE_MISSING",
	}
}

# -- audit trail for validly exception-covered violations (DL-09) ----------

allowed_with_exception contains result if {
	some identity in input.identities
	identity.type == "human"
	decision(identity, identity.id)
	exc := find_exception(identity.id)
	exception_complete(exc)
	not exception_expired(exc, reference_time)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"status": "allowed_with_exception",
		"exception_id": object.get(exc, "id", "UNKNOWN"),
	}
}

allowed_with_exception contains result if {
	some identity in input.identities
	service_owner_missing(identity)
	exc := find_exception(identity.id)
	exception_complete(exc)
	not exception_expired(exc, reference_time)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"status": "allowed_with_exception",
		"exception_id": object.get(exc, "id", "UNKNOWN"),
	}
}

allowed_with_exception contains result if {
	some identity in input.identities
	service_credential_stale(identity)
	exc := find_exception(identity.id)
	exception_complete(exc)
	not exception_expired(exc, reference_time)
	result := {
		"control_id": "NF.IDENTITY.PRIVILEGED_ASSURANCE",
		"resource_id": identity.id,
		"status": "allowed_with_exception",
		"exception_id": object.get(exc, "id", "UNKNOWN"),
	}
}
