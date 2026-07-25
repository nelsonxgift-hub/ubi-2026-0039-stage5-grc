# UBI-2026-0039 - Policy as Code Under Constraint

## Variant
D3 (private overlay, evidence marker UBI-A5-47892DF5E76D)
 
## Environment
- OS: Parrot Security 6.4
- OPA: 1.18.2
- Python: 3.11.2
- Memory: 2.4Gi

## Reproduction order
1. opa fmt --fail project/policy-bundle
2. opa test project/policy-bundle -v > project/reports/opa-test-output.txt
3. bash generate_reports.sh
4. python3 generate_compliance_report.py

##
30/30 tests passing across identity.rego, storage.rego endpoint.rego.
compliance-report.json: 9 total violations, 0 allowed_with_exception
(exc-01 is expired, not valid).

## Archive note
Case Desk delivered 15 individual files rather than a single archive
The archive referenced in the private overlay was separetely located
via the Advanced Dashborad, hash-verified, and extracted; see
decision-log.md for full reconcilation notes.
