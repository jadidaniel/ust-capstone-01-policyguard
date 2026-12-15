---
doc_id: BrainMRIPolicy
title: UST HealthProof Clinical Policy — Magnetic Resonance Imaging (MRI) of the Brain
effective_date: 2026-01-01
cpt_codes: ["70551", "70552", "70553"]
allowed_plan_tiers: ["Gold", "Silver"]
---

# [BrainMRIPolicy#Page1] Medical Necessity Criteria — Brain MRI (CPT 70553)

## 1. Covered Indications — Brain MRI Without and With Contrast (CPT 70553)
Brain MRI without and with contrast (`CPT 70553`) is **medically necessary** when at least ONE of the following is documented:
1. **Refractory Headache / Migraine with Red Flags** (e.g., `ICD-10 G43.909`): Chronic or progressive headaches failing >= 4–6 weeks of first-line preventive/abortive therapy AND accompanied by abnormal neurological findings (papilledema, focal visual aura progression, cranial nerve deficit, or new-onset headache after age 50).
2. **Acute Neurological Emergency / Stroke / TIA** (e.g., `ICD-10 G45.9`, `I63.9`): Acute focal neurological deficit, suspected transient ischemic attack, or acute ischemic stroke evaluation following initial head CT.
3. **Suspected Intracranial Mass, Demyelination, or Infection**: New-onset seizure, suspected MS, or CNS lesion requiring contrast characterization.

## 2. Plan Tier Authorization Rules (ReBAC Scoped)
- **Gold Plan Tier**: Covers `CPT 70553` directly for neurologist-ordered refractory migraine with focal findings or papilledema (`G43.909`) after >= 4 weeks preventive trial, as well as all acute red-flag indications.
- **Silver Plan Tier**: Uncomplicated primary headache (`R51.9`) without abnormal neurological exam or red flags is **NOT** medically necessary for `CPT 70553`; requires >= 6 weeks conservative therapy and specialist evaluation unless an emergent red flag (`G45.9`) is present.

---

# [BrainMRIPolicy#Page2] Exclusions & Mandatory HITL Escalation

## 3. Non-Covered Routine Screening / Uncomplicated Headache
- Routine Brain MRI (`CPT 70553`) for acute uncomplicated tension-type headache (`R51.9`) lasting < 4 weeks with a completely normal neurological exam does NOT meet medical necessity criteria.
- Any recommended denial for `CPT 70553` MUST set `requires_clinician_hitl = True` and cite `[BrainMRIPolicy#Page1]` or `[BrainMRIPolicy#Page2]` for mandatory physician review.
