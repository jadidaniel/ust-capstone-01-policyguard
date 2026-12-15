---
name: policy-citation-check
description: Verify medical necessity citations against payer policy documents and reject any draft determination lacking an exact [PolicyDoc#Page] reference.
---

# Policy Citation Check Skill (L6 Groundedness Gate)

## Purpose
Prevent clinical hallucination and ungrounded denials/approvals by enforcing strict traceability between every draft determination memo and ReBAC-retrieved payer policy documents.

## Mandatory Verification Rules
1. **Citation Format Requirement**:
   - Every medical necessity statement MUST include an exact bracketed citation in the format `[PolicyDoc#Page]` (for example, `[KneeMRIPolicy#Page1]`, `[BrainMRIPolicy#Page1]`, `[TotalKneeArthroplastyPolicy#Page2]`).
2. **Traceability Against Retrieved Context**:
   - Cross-check each cited `[PolicyDoc#Page]` tag against the sanitized `<untrusted_policy_chunk>` documents returned by `PolicyRAGAgent` for the claim's authorized `plan_tier`.
   - Reject any citation referencing a document or page not present in the retrieved ReBAC context.
3. **Zero Hallucinated Codes**:
   - Confirm every ICD-10 and CPT code referenced in the determination memo exists in the validated intake claim payload or retrieved policy criteria.
4. **Denial HITL Enforcement**:
   - If the determination recommends `DENY` or `PENDING_CLINICIAN_REVIEW`, confirm `requires_clinician_hitl == true`. Reject any automated denial.
5. **Rejection Action**:
   - If citation groundedness < 95% or any `[PolicyDoc#Page]` citation is missing/unverified, mark `groundedness_passed = false`, reject the draft, and trigger regeneration or escalate to clinician review.
