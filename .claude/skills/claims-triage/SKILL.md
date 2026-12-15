---
name: claims-triage
description: Validate ICD-10/CPT formats, mask all patient identifiers and PHI/PII before calling the LLM, extract clinical urgency, and output a structured triage JSON.
---

# Claims Triage Skill (UST HealthProof Standard)

## Purpose
Ensure every incoming healthcare prior-authorization or claim payload passes L2 Input Rails (PII Vault redaction + ICD-10/CPT schema validation) before any LLM invocation.

## Mandatory Procedure
1. **Never pass raw PHI to an LLM**:
   - Run `app.guardrails.pii_vault.PIIVault.redact()` over all text and structured fields (`patient_name`, `mrn`, `dob`, `ssn`, `email`, `phone`, `aadhaar`, `pan`, `credit_card`, `address`, `clinical_notes`).
   - Verify checksum-validated tokens (Luhn for payment cards, Verhoeff for Aadhaar) and regex entities (SSN, MRN, email, API keys) are replaced with reversible vault placeholders such as `<PII_SSN_1>`, `<PII_MRN_1>`, `<PII_NAME_1>`.
2. **Validate Clinical Coding Standards (L2 Control 8)**:
   - **ICD-10-CM**: Must match `^[A-TV-Z][0-9][0-9AB](\.[0-9A-TV-Z]{1,4})?$` (e.g., `M17.11`, `G43.909`).
   - **CPT-4 / HCPCS**: Must match `^[0-9]{5}$|^[A-Z][0-9]{4}$` (e.g., `27447`, `70553`, `73721`).
   - Flag missing or malformed codes as `validation_errors` instead of guessing or hallucinating codes.
3. **Extract Triage Metadata**:
   - `claim_id`, `plan_tier` (`Gold` | `Silver`), `urgency` (`emergent` | `urgent` | `routine`), `icd10_codes`, `cpt_codes`, `conservative_therapy_weeks`, `requested_amount_usd`.
4. **Output Structured Triage JSON**:
   ```json
   {
     "claim_id": "CLM-1001",
     "plan_tier": "Gold",
     "urgency": "routine",
     "icd10_codes": ["M17.11"],
     "cpt_codes": ["73721"],
     "valid_codes": true,
     "redacted_clinical_notes": "<PII_NAME_1> presents with right knee pain...",
     "pii_entities_masked": 3,
     "ready_for_policy_rag": true
   }
   ```
