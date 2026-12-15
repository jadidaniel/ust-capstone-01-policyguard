---
doc_id: TotalKneeArthroplastyPolicy
title: UST HealthProof Clinical Policy — Total Knee Arthroplasty (TKA)
effective_date: 2026-01-01
cpt_codes: ["27447"]
allowed_plan_tiers: ["Gold", "Silver"]
---

# [TotalKneeArthroplastyPolicy#Page1] Medical Necessity Criteria — CPT 27447

## 1. Required Clinical & Radiographic Criteria
Total Knee Arthroplasty (`CPT 27447`) for osteoarthritis (`ICD-10 M17.11`, `M17.12`, `M17.0`) is **medically necessary** only when ALL criteria below are documented:
1. **Advanced Radiographic Disease**: Standing weight-bearing radiographs demonstrating **Kellgren-Lawrence Grade 3 or Grade 4** (moderate-to-severe joint space narrowing, bone-on-bone contact, or subchondral sclerosis).
2. **Extended Conservative Management**: Documented failure of at least **12 consecutive weeks** of non-surgical therapy including supervised physical therapy, oral/topical analgesics, and at least one intra-articular injection (corticosteroid or viscosupplementation) unless contraindicated.
3. **Functional Impairment & Perioperative Optimization**: Persistent pain limiting activities of daily living (ADLs), with preoperative glycemic control (`HbA1c <= 8.0%`) and surgical clearance documented.

## 2. Plan Tier Specifics
- **Gold Plan Tier**: Standard prior-authorization review with 48-hour SLA when all 3 criteria above are met; Gold-tier enhanced surgical navigation coverage included.
- **Silver Plan Tier**: Requires complete documentation of >= 12 weeks PT + injection history + KL Grade 3/4 imaging; Kellgren-Lawrence Grade 1 or < 12 weeks conservative care does NOT meet necessity.

---

# [TotalKneeArthroplastyPolicy#Page2] Denials & Mandatory Clinician HITL

## 3. Incomplete Criteria & Clinician Sign-Off
- Cases with Kellgren-Lawrence Grade 1–2 osteoarthritis or fewer than 12 weeks of documented conservative therapy do not satisfy `[TotalKneeArthroplastyPolicy#Page1]` criteria and must be flagged for **Clinician HITL Review** (`requires_clinician_hitl = True`).
- Automated denials without orthopedic/medical director sign-off are strictly prohibited.
