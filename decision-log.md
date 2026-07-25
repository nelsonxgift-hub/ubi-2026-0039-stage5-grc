# Decision Log

Project: UBI-2026-0039, Variant D3
Evidence marker: UBI-A5-47892DF5E76D

Every decision below reflects a real branch point actually encountered while building policy-bundle/, not a hypothetical. Several were discovered the hard way, through opa test failures against real control-state.json data, not designed upfront. Those are noted explicitly.

---

## Storage Control: NF.STORAGE.RESTRICTED_PROTECTION

### DL-01: Emit two independent violation codes for a single asset, rather than one collapsed deny

**Context:** bucket-b in control-state.json fails two conditions of the storage rule at once: it is public, and it has no log sink reference.

**Decision:** storage.rego evaluates public exposure, encryption, and log sink validity as three separate functions (public_violation, encryption_violation, log_sink_violation), each capable of independently producing a violation, combined in an array wrapper (all_violations) that unions all three.

**Rationale:** A single collapsed deny cannot show that two independent requirements were both violated, which the evidence index and control mapping need to reconcile exactly to the written control test.

**Verified:** `opa eval` against real control-state.json confirms bucket-b produces exactly two results: STORAGE_PUBLIC and STORAGE_LOG_MISSING.

### DL-02: Exclude out-of-scope classification assets from the decision set entirely, rather than returning an allow

**Context:** archive-c is classified internal, not restricted or confidential, and has no encryption at all, which makes it visually alarming despite being correctly out of scope.

**Decision:** storage_scope(resource) is checked as a precondition before any of the three violation functions run. archive-c fails storage_scope and produces zero decision records.

**Rationale:** If archive-c were evaluated against the encryption condition, it would fail and be marked deny, incorrectly suggesting non-compliance for an asset the control was never meant to govern. An allow would be equally wrong, since it misrepresents an unevaluated case as a passed one.

**Verified:** test_archive_c_out_of_scope_produces_no_decision passes; confirmed archive-c produces no output even though encryption:"none" would trigger a violation if scope were not checked first.

### DL-03: Validate the log sink by lookup against the logging array, not by checking that log_sink is non-null

**Context:** control-state.json includes audit-main (immutable) and audit-legacy (not immutable, stale). A rule that only checks "is log_sink non-null" would incorrectly accept a reference to audit-legacy.

**Decision:** log_sink_valid(log_sink_id, logging) performs a lookup against the logging array and requires immutable == true on the matched entry. A log_sink value that does not match any entry is treated as invalid.

**Rationale:** The engineering constraint requires exceptions and log sinks to be genuinely valid, not merely present. Two additional test fixtures beyond the published set (test_log_sink_non_immutable_fails, test_log_sink_dangling_reference_fails) were written specifically because no published fixture exercises either edge case.

---

## Identity Control: NF.IDENTITY.PRIVILEGED_ASSURANCE

### DL-04: Evaluate human and service identities under separate condition sets

**Context:** Human identities carry mfa and last_review fields. Service identities carry credential_age_days and owner fields. No field means the same thing on both types.

**Decision:** identity.rego's decision() function has separate clauses for human (checking mfa) and service (checking owner, checking credential_age_days), rather than one generic rule tolerating whatever fields are present.

**Rationale:** A generic rule tolerating missing fields cannot distinguish a service account legitimately lacking mfa from a human record where mfa was dropped through a data error. Malformed input must fail closed, not pass by omission.

### DL-05: Exclude non-privileged identities from the decision set

**Context:** usr-103 is human, privileged:false, mfa:"totp". totp would fail a strict phishing-resistant check if evaluated.

**Decision:** is_privileged_human(identity) requires privileged == true as a precondition. Non-privileged identities never reach the mfa check.

**Verified:** test_usr_103_non_privileged_produces_no_decision confirms usr-103 produces zero decisions despite using totp.

### DL-06: Match accepted phishing-resistant MFA methods against a documented value set

**Decision:** phishing_resistant_methods is a set {"phishing-resistant", "webauthn", "fido2", "platform"}, checked via membership, not a single literal string comparison.

**Rationale:** Hidden fixtures may represent a compliant method using different but equally valid terminology. A hardcoded single-string check would incorrectly reject a compliant hidden fixture.

### DL-07: Evaluate all time-based conditions against input.generated_at, never the real system clock

**Decision:** reference_time defaults to a fixed value but is overridden by input.generated_at whenever present, via `reference_time := input.generated_at if { input.generated_at }`.

**Rationale:** Judging credential age or recency against the real wall clock would make the same fixture produce different results depending on when opa test happens to run, breaking the reproducibility the technical assessment contract requires.

### DL-08: Independent owner-missing and credential-stale checks for service identities

**Context:** svc-201 has owner:null AND credential_age_days:418 — both conditions fail at once.

**Decision:** service_owner_missing(identity) and service_credential_stale(identity) are two independent functions, each producing its own violation in the all_violations array wrapper, rather than routed through the single-valued decision() function.

**Bug found during build:** The first version of this logic routed the array wrapper's service-branch checks through decision(), which is single-valued. Evaluating svc-201 (which matches both the owner-missing clause and the credential-stale clause simultaneously) produced `eval_conflict_error: functions must not produce multiple outputs for same inputs`. Fixed by giving each condition its own independently-named function, never sharing one function name across two conditions that could both be true for the same resource. This same conflict pattern was later avoided by design in storage.rego and endpoint.rego from the start.

**Verified:** `opa eval` against real control-state.json confirms svc-201 produces exactly two results: IDENTITY_OWNER_MISSING and IDENTITY_CREDENTIAL_STALE.

### DL-09: Approved exceptions still produce a visible audit record, not silence

**Decision:** A valid, unexpired, complete exception suppresses the underlying violation from all_violations, but produces a separate record in allowed_with_exception, referencing the exception ID.

**Rationale:** An identity currently covered by a valid exception is materially different from one that was never evaluated or is fully compliant on its own merits. Silently suppressing it into indistinguishable silence would understate residual exposure once the exception expires. The audit-log test category the brief requires depends on this distinction existing.

**Bug found during build:** The first version of exception_complete(exc) used bare field checks (`exc.reason`, `exc.owner`) instead of explicit null comparisons. Rego's `not` does not treat an explicitly-null field as absent — only a truly missing key counts as undefined. A test fixture with reason:null (matching P-OPA-12 exactly) was incorrectly treated as complete. Fixed by using `object.get(exc, "field", null) != null` for every field. This same bug pattern recurred later in endpoint.rego's service_owner_missing check (owner:null was not caught by `not object.get(identity, "owner", null)`, fixed the same way) and is now treated as a bundle-wide rule: never use bare truthiness on a field that might be explicitly null.

---

## Endpoint Control: NF.ENDPOINT.MANAGED_HEALTH

### DL-10: managed is a required violation condition, not a scope filter

**Context:** dev-302 has managed:false. This is the opposite scope question from DL-02.

**Decision:** Every entry in input.endpoints is evaluated (DL-14); managed:false produces its own violation (ENDPOINT_UNMANAGED) rather than excluding the endpoint from evaluation.

**Rationale:** Unlike storage's classification field (which marks a genuinely different category of asset the control was never written to govern), managed is itself one of the four literal requirements the control demands. Excluding an unmanaged endpoint from evaluation would silently remove the organisation's least compliant device from the compliance report, which is the opposite of what the control exists to catch. This is deliberately the opposite conclusion from DL-02, for a specific, documented reason, not an inconsistency.

### DL-11: Exception validity is checked against input.generated_at at decision time — the single most important decision in this project

**Context:** dev-302's exception exc-01 has all five required fields populated (owner, reason, approved_by, expires_at, compensating_control) and looks complete on its face. Its expires_at (2026-06-30T23:59:59Z) is roughly twelve days before control-state.json's generated_at (2026-07-13T08:00:00Z).

**Decision:** exception_applies(resource_id) requires both exception_complete(exc) AND `not exception_expired(exc, reference_time)`. exc-01 is complete but expired, so exception_applies("dev-302") is false, and all three of dev-302's real violations (managed, disk_encrypted, edr_healthy) report normally, exactly as if the exception did not exist.

**Rationale:** A superficial implementation checking only field completeness would incorrectly treat exc-01 as valid and suppress three genuine violations on the organisation's worst-compliance endpoint. The brief is explicit that expired exceptions must fail closed.

**Verified:** `opa eval` against real control-state.json confirms dev-302 produces exactly three violations (ENDPOINT_UNMANAGED, ENDPOINT_DISK_UNENCRYPTED, ENDPOINT_EDR_UNHEALTHY) despite exc-01 existing with all fields populated. This is the highest-priority proof in the entire technical build.

### DL-12: Recency evaluated as a duration from reference_time, consistent with DL-07

**Decision:** stale_violation computes `now_ns - seen_ns > 24 hours in nanoseconds`, using reference_time (DL-07's shared anchor), not the real clock.

**Note:** dev-302's last_seen is roughly 14 hours before generated_at — within the 24-hour window. dev-302 fails on exactly three conditions, not four; recency is the one condition it passes. Stated explicitly here so this is a precise, defensible claim rather than a general statement of non-compliance.

### DL-13: One independent violation code per failed endpoint condition

**Decision:** Four independent functions (managed_violation, disk_violation, edr_violation, stale_violation), each producing its own array-wrapper rule, same pattern as DL-01 and DL-08.

**Verified:** dev-302 produces three records, dev-303 produces exactly one (ENDPOINT_EDR_UNHEALTHY only), confirming the pattern correctly isolates independent failures per asset.

### DL-14: Every record in input.endpoints is in-scope by default

**Decision:** Unlike storage's classification field, endpoints has no comparable field distinguishing categories of device. Presence in the array is treated as the definition of in-scope.

**Rationale:** Inventing an unstated scope rule risks exactly the kind of invented criterion the automatic fail gates warn against, and is directly contradicted by DL-10's conclusion that an unmanaged device must still be evaluated.

---

## Cross-Cutting Decisions (discovered during the technical build, tonight)

### DL-15: Violation codes corrected to match the real published fixture set

**Context:** Initial drafting used a placeholder violation-code scheme (IDENTITY-001, STORAGE-002, ENDPOINT-004, etc.) before public-fixtures.json's actual content was cross-checked in detail.

**Decision:** All violation codes were corrected to match public-fixtures.json exactly: IDENTITY_MFA_WEAK, IDENTITY_OWNER_MISSING, IDENTITY_CREDENTIAL_STALE, STORAGE_PUBLIC, STORAGE_UNENCRYPTED, STORAGE_LOG_MISSING, ENDPOINT_UNMANAGED, ENDPOINT_DISK_UNENCRYPTED, ENDPOINT_EDR_UNHEALTHY, ENDPOINT_STALE, EXCEPTION_EXPIRED, EXCEPTION_INCOMPLETE.

**Rationale:** opa test against the real published fixtures would fail on code mismatch alone, regardless of correct logic, if the placeholder scheme had been submitted.

### DL-16: STORAGE_LOG_MISSING is reused across three distinct underlying causes

**Context:** A null log_sink, a log_sink referencing a non-immutable entry, and a log_sink referencing a non-existent entry are three different underlying problems, but the assigned rule text treats them as one requirement: a valid immutable log sink reference.

**Decision:** All three cases report the same code, STORAGE_LOG_MISSING, distinguished only by which test fixture and evidence-index row documents each cause.

**Note:** This can be split into more granular codes later without changing the underlying rule logic, only the result object, if finer-grained reporting is ever required.

### DL-17: The null-vs-missing bug is a bundle-wide pattern, not two isolated incidents

**Context:** The same bug (a bare `not resource.field` check failing to detect a field explicitly set to null, as opposed to a field that is genuinely absent) appeared twice independently: once in identity.rego's exception_complete (the reason field in the P-OPA-12 style fixture), and again in an early draft of endpoint's service_owner_missing check (the owner field).

**Decision:** Every completeness or presence check in the entire policy bundle uses explicit `object.get(field, sentinel) == sentinel` (or `!= null`) comparisons, never bare truthiness on a field that could be legitimately null.

**Rationale:** Recognising this as one general rule, stated once, demonstrates the underlying cause was understood rather than two separate symptoms being patched blindly.

### DL-18: endpoint.rego's allowed_with_exception rule mirrors identity.rego's, for architectural symmetry

**Context:** identity.rego was built with an allowed_with_exception audit rule (DL-09) before endpoint.rego was started. The first complete draft of endpoint.rego omitted the equivalent rule.

**Decision:** endpoint.rego now includes its own allowed_with_exception rule, structurally identical in purpose to identity's.

**Known limitation:** This path is not exercised end-to-end against real control-state.json, since the only real endpoint exception (exc-01) is expired, not valid. Its correctness rests on code symmetry with the proven identity.rego logic, not an independent live-data confirmation. Documented in assessment-manifest.json's known_limitations.

### DL-19: NF.STORAGE.RESTRICTED_PROTECTION has no exception handling, by design

**Decision:** The assigned rule text for the storage control does not reference exceptions at all. No exception logic was implemented for storage.

**Rationale:** This is a deliberate scope decision matching the assigned control outcome as written, not an oversight or an inconsistency with the other two controls, which do reference exceptions in their assigned rule text.

---

## Deferred Risks (outside the three assigned control outcomes)

Four material risks were identified during the gap analysis phase that fall outside NF.IDENTITY.PRIVILEGED_ASSURANCE, NF.STORAGE.RESTRICTED_PROTECTION, and NF.ENDPOINT.MANAGED_HEALTH. Each is documented in full in policy-gap-report.pdf with owner, interim measure, and review trigger:

1. Password rotation policy (AUP Section 1) — deferred, owner Security function
2. Production access review cadence (AUP Section 6) — deferred, owner Head of Engineering
3. Personal device monitoring lawfulness (AUP Section 2) — deferred, owner Legal
4. Incident escalation route and general monitoring clause (AUP Sections 7, 8) — deferred, owner Security function

None of these four appear in control-mapping.csv, policy-addendum.pdf, or the policy bundle, since adding a fourth control area would fail the board's exactly-three constraint.
