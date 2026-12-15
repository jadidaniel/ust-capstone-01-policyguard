---
name: policy-citation-check
description: Verify medical-necessity citations in a draft determination against retrieved payer policy chunks. Rejects any draft lacking an exact [PolicyDoc#Page] reference.
---
# policy-citation-check
1. Collect the retrieved chunks (`app.agents.policy_rag.run_policy_rag`) as `Document` objects.
2. Run `app.guardrails.middleware.groundedness(draft_text, docs)` -> `(score, invalid_citations, uncited_claims)`.
3. REJECT the draft if `invalid_citations > 0`, `uncited_claims > 0`, or `score < 0.95`. List each offending sentence.
4. REJECT any ICD-10/CPT code (`extract_codes`) that is not in the source claim or the retrieved chunks.
5. Citations must be in the exact form `[PolicyDoc#Page]`, e.g. `[BCBS-MRI#3]`.
