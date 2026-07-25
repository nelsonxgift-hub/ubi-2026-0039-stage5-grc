import json
import hashlib
import datetime


def sha256_file(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def load_json_field(path, field):
    with open(path) as f:
        data = json.load(f)
    return data.get(field, [])


identity_violations = load_json_field("project/generated/identity-decisions-final.json", "all_violations")
storage_violations = load_json_field("project/generated/storage-decisions-final.json", "all_violations")
endpoint_violations = load_json_field("project/generated/endpoint-decisions-final.json", "all_violations")
all_violations = identity_violations + storage_violations + endpoint_violations
all_violations.sort(key=lambda v: (v["resource_id"], v["violation_code"]))

identity_exceptions = load_json_field("project/generated/identity-decisions-final.json", "allowed_with_exception")
endpoint_exceptions = load_json_field("project/generated/endpoint-decisions-final.json", "allowed_with_exception")
all_allowed_with_exception = identity_exceptions + endpoint_exceptions
all_allowed_with_exception.sort(key=lambda v: (v["resource_id"],))

report = {
    "generated_at_utc": datetime.datetime.utcnow().isoformat() + "Z",
    "source_input_file": "project/input/control-state.json",
    "source_input_sha256": sha256_file("project/input/control-state.json"),
    "policy_bundle_hashes": {
        "identity.rego": sha256_file("project/policy-bundle/identity.rego"),
        "storage.rego": sha256_file("project/policy-bundle/storage.rego"),
        "endpoint.rego": sha256_file("project/policy-bundle/endpoint.rego"),
    },
    "total_violations": len(all_violations),
    "violations": all_violations,
    "total_allowed_with_exception": len(all_allowed_with_exception),
    "allowed_with_exception": all_allowed_with_exception,
}

with open("compliance-report.json", "w") as f:
    json.dump(report, f, indent=2)

print(f"compliance-report.json written with {len(all_violations)} total violations "
      f"and {len(all_allowed_with_exception)} allowed_with_exception entries")
