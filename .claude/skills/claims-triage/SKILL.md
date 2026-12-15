---
name: claims-triage
description: Extract ICD-10, CPT and urgency from a claim JSON, validate code formats, mask patient identifiers, and output structured triage JSON. Use when triaging a claim bundle.
---
# claims-triage
Only ever use synthetic claims (see `data/fhir/`).

1. Run `python -c "import json,sys; from app.agents.intake import run_intake; r=run_intake(json.load(open(sys.argv[1]))); print(json.dumps({'claim_id':r.claim_id,'subject_id':r.subject_id,'icd10':r.icd10_codes,'cpt':r.cpt_codes,'urgency':r.urgency,'missing_codes':r.missing_codes,'invalid_codes':r.invalid_codes,'masked':True,'phi_entities_masked':r.phi_entities_masked}, indent=2))" <claim.json>`
2. `run_intake` validates ICD-10/CPT formats (`ICD10_RE`, `CPT_RE` from `app/guardrails/middleware.py`), drops identity fields (pseudonymised to `PT-xxxx`) and masks free text through the PII vault.
3. Report missing/invalid codes; never guess or invent a code.
4. Never print the raw claim file. Only the masked triage JSON may be shown.
