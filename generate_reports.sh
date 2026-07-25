#!/bin/bash
opa eval --format=pretty --data project/policy-bundle --input project/input/control-state.json 'data.identity' > project/generated/identity-decisions.json
opa eval --format=pretty --data project/policy-bundle --input project/input/control-state.json 'data.storage' > project/generated/storage-decisions.json
opa eval --format=pretty --data project/policy-bundle --input project/input/control-state.json 'data.endpoint' > project/generated/endpoint-decisions.json
echo "All three decision files generated"
ls -la project/generated/