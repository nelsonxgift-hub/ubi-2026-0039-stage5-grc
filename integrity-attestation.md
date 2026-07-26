# Stage Integrity Attestation

Project: UBI-2026-0039, Variant D3
Evidence marker: UBI-A5-47892DF5E76D
Name: Rosemary Gift Nelson

## Setup and archive verification

The Case Desk initially delivered 15 individual files (evidence-pack.pdf, control-state.json, public-fixtures.json, control-mapping.csv, and supporting templates) rather than the single archive named in my private overlay, grc-stage-5-shared-b1.tar.gz. I was not able to perform archive-level hash verification against the published SHA-256 at that point, since the archive link was not visible on my dashboard.

I reported this to programme support (Somto) the same day I discovered it, rather than working around it silently. Programme support confirmed the individual Case Desk files are valid supporting resources but do not replace the assigned archive, and identified that the archive download was available under the Advanced Dashboard, Stage 5, next to Enter project and Submission, rather than inside the project Case Desk itself.

I subsequently downloaded and verified the archive before extraction:

- Filename: grc-stage-5-shared-b1.tar.gz
- SHA-256: 35401db7422c5a289692ad33b8d0a69d2abcd668379709caa6bfbf38e9948ccb, which I confirmed matches the private overlay's published hash exactly
- I extracted the contents (evidence/SCHEDULE.md, evidence/assignment.json, evidence/brief.md, evidence/public-fixtures.json) into project/input/archive-extracted and hashed each file individually, recorded in project/input/archive-extracted-hashes.txt
- I confirmed evidence/public-fixtures.json is byte-identical to the version I had already obtained from the Case Desk, via diff and matching SHA-256 (7bed7d159472188dbf7407244382d994e2896f8b29e9025adbe7e904ca5165d7)

I retained the per-file hashes I recorded before locating the archive, in project/input/download-hashes.txt and downloads/all-downloads-hashes.txt, as supporting chain of custody evidence, per programme support's guidance, rather than discarding them once the archive hash became my controlling baseline.

## Variant and marker discrepancy, noted and resolved

The archive's own evidence/assignment.json shows marker UBI-A5-SHARED-B1 and variant V1. I identified this as the shared base template's generic label, common to every candidate on this track, and distinct from my private overlay's controlling assignment. The dashboard's assignment brief header separately shows V3, which I identified as the revision number of the written brief document itself, not a data variant label.

My controlling variant for this entire submission is D3, and my controlling evidence marker is UBI-A5-47892DF5E76D, both taken from my private assignment overlay, per its own stated instruction that the overlay controls wherever it differs from the shared base pack. I did not use UBI-A5-SHARED-B1, V1, or V3 anywhere in my policy bundle, reports, or mapping documents as if they were my own variant.

## Source artifact integrity

I recorded SHA-256 hashes before opening my assigned pack. I made source artifacts under project/input/ and downloads/ read only (chmod a-w) immediately after verification, and I have not modified them since. My derived and generated files live in separate directories (project/generated/, compliance-report.json, project/reports/), clearly distinguished from source material throughout my submission.

I produced three leftover CRLF-corrupted duplicate files during an intermediate report-generation attempt (project/generated/endpoint-decisions.json, identity-decisions.json, storage-decisions.json, each with a trailing carriage return in the filename). I removed these once I identified them, rather than leaving them in the repository to create ambiguity about which file is authoritative.

## Assistance declaration

I built this submission with the assistance of Claude (Anthropic), used for: explaining Rego syntax and OPA concepts to me, scaffolding initial versions of policy-bundle/identity.rego, storage.rego, and endpoint.rego, drafting written deliverables (policy-gap-report.pdf, policy-addendum.pdf, decision-log.md, control-mapping.csv, evidence-index.csv, README.md, assessment-manifest.json) from my own analysis and decisions, and helping me diagnose test failures during development, including two real bugs I encountered: a function-conflict error when a single resource failed two conditions at once (svc-201, later bucket-b), and a null-versus-missing field detection error that recurred twice (in identity.rego's exception_complete, then again in an early draft of endpoint.rego's service_owner_missing).

I independently generated every test result, hash, and violation count in this submission by running opa test, opa eval, and my report-generation scripts on my own machine, rather than asserting them from memory or copying them from an example. Where assistance produced a first draft of Rego logic, I ran it myself, read the failures myself, and worked through the fix with assistance rather than accepting unverified code. I am responsible for every claim in this submission and am prepared to reproduce any result live during defense, including rerunning opa test, tracing a violation back to its source in control-state.json, and explaining the reasoning behind any decision recorded in my decision-log.md.

Assistance is not authorship. I used no hidden assistance beyond what I have declared here, and I used no other candidate's work, credentials, or private materials at any point.

## Integrity commitments

I confirm that:

- I have not used fabricated, altered, borrowed, or untraceable evidence.
- I have not hard-coded any asset IDs, fixture answers, or expected verdicts in my policy source; all my decision logic operates on structural fields (type, privileged, classification, managed, and so on), not specific identifiers.
- I have not backdated any git commit in this repository.
- I have not replaced, supplemented, or substituted my three assigned control outcomes, NF.IDENTITY.PRIVILEGED_ASSURANCE, NF.STORAGE.RESTRICTED_PROTECTION, and NF.ENDPOINT.MANAGED_HEALTH, at any point.
- I have documented all four material risks I identified outside my three assigned outcomes as explicit deferrals in policy-gap-report.pdf, rather than silently dropping them or implementing them without authorisation.

## Signature

Rosemary Gift Nelson
UBI-2026-0039
Evidence marker: UBI-A5-47892DF5E76D
Date: 26 July 2026
