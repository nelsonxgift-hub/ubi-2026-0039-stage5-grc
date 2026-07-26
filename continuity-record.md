# Continuity Record

Project: UBI-2026-0039, Variant D3
Evidence marker: UBI-A5-47892DF5E76D
Prepared by: Rosemary Gift Nelson

## 1. Previous-stage commit and exact component reused

Not applicable. This is Project 1 of the Advanced Stage GRC track, the first of the five Advanced Stage projects. There is no earlier Advanced Stage component to reuse, since this project itself establishes the typed control, exception, evidence, and decision model that the track progression describes as flowing forward through vendor assurance, audit, technical treatment, and breach governance in the later projects.

## 2. Interface consumed and any backward-compatible extension

Not applicable, for the same reason as item 1. No prior Advanced Stage interface exists to consume or extend.

## 3. Evidence that prior raw-to-result provenance remains intact

Not applicable. There is no prior Advanced Stage raw-to-result chain to preserve. The raw-to-result provenance established within this project itself, from control-state.json through policy-bundle/ to compliance-report.json, is documented in assessment-manifest.json and evidence-index.csv.

## 4. Migration record for every incompatible change

Not applicable. No incompatible change from a prior stage was made, since there is no prior Advanced Stage component.

## 5. Component, schema, evidence, or decision record handed to the next stage

This project hands the following forward to Project 2:

**Schema.** project/schemas/control-state.schema.json defines the versioned shape for identities, storage, endpoints, logging, and exceptions. Any later project consuming a similar infrastructure state fixture can extend this schema rather than defining a new one from scratch, so long as the extension is backward compatible with the fields this project depends on.

**Control identifiers and violation codes.** The three control outcomes NF.IDENTITY.PRIVILEGED_ASSURANCE, NF.STORAGE.RESTRICTED_PROTECTION, and NF.ENDPOINT.MANAGED_HEALTH, and their associated violation codes (IDENTITY_MFA_WEAK, IDENTITY_OWNER_MISSING, IDENTITY_CREDENTIAL_STALE, IDENTITY_TYPE_MISSING, STORAGE_PUBLIC, STORAGE_UNENCRYPTED, STORAGE_LOG_MISSING, ENDPOINT_UNMANAGED, ENDPOINT_DISK_UNENCRYPTED, ENDPOINT_EDR_UNHEALTHY, ENDPOINT_STALE, EXCEPTION_EXPIRED, EXCEPTION_INCOMPLETE) are documented in control-mapping.csv and can be extended with new control outcomes in later projects without renaming or altering these.

**Exception logic model.** The five required exception fields (owner, reason, approved_by, expires_at, compensating_control), the completeness check pattern (explicit object.get comparisons rather than bare truthiness, per DL-17), and the expiry check pattern (evaluated against input.generated_at at decision time, never the real clock, per DL-11) are proven correct against a real expired exception (exc-01, tied to dev-302) and are available as a reusable pattern for any later project that needs to validate exception records.

**Decision ledger.** decision-log.md records 19 numbered decisions (DL-01 through DL-19) covering scope exclusion, multi-violation handling, exception validity, and two real bugs found and fixed during the build. This ledger format, one numbered entry per decision with context, options considered, decision, rationale, and verification, is available as a template for later projects' own decision logs.

**Evidence grading pattern.** evidence-index.csv's structure, one row per material claim with an exact locator, what it proves, what it does not prove, a confidence rating, and one alternative considered, is available as a reusable evidence standard for later projects.

## Anti-shortcut confirmation

No candidate ID, flag, expected verdict, exact count, case marker, or private indicator from this project's assignment is embedded in any schema, control identifier, or code intended to carry forward. The three control identifiers and their violation codes are the only elements explicitly intended for reuse, and none of them contain project-specific or variant-specific values.
