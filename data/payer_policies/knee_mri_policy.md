---
doc_id: KneeMRIPolicy
title: UST HealthProof Clinical Policy — Magnetic Resonance Imaging (MRI) of the Knee
effective_date: 2026-01-01
cpt_codes: ["73721", "73722", "73723"]
allowed_plan_tiers: ["Gold", "Silver"]
---

# [KneeMRIPolicy#Page1] Medical Necessity Criteria — Knee MRI (CPT 73721)

## 1. Covered Indications & Conservative Therapy Requirement
Knee MRI without contrast (`CPT 73721`) is considered **medically necessary** for non-acute, atraumatic knee pain (e.g., `ICD-10 M17.11`, `M17.12`, `M25.561`) ONLY when ALL of the following criteria are documented:
1. **Conservative Therapy**: Failure of at least **6 consecutive weeks** of documented conservative management (supervised physical therapy, home exercise program, activity modification, and/or oral NSAIDs/analgesics unless medically contraindicated).
2. **Prior Plain Radiography**: Weight-bearing plain radiographs (AP and lateral views) obtained within the past 6 months to exclude fracture, loose body, or advanced osteoarthritis.
3. **Focused Physical Exam**: Documented physical examination demonstrating joint-line tenderness, effusion, positive McMurray/Lachman/Apley test, or functional instability.

## 2. Plan Tier Coverage Rules
- **Gold Plan Tier**: Covers standard outpatient `CPT 73721` after >= 6 weeks conservative therapy and plain radiographs; expedites orthopedic specialist orders within 24 hours.
- **Silver Plan Tier**: Strictly requires documented >= 6 weeks supervised physical therapy AND prior plain radiographs before `CPT 73721` approval; missing radiography or < 6 weeks therapy requires clinician peer-to-peer review (`requires_clinician_hitl = True`).

---

# [KneeMRIPolicy#Page2] Red-Flag Exceptions & Non-Covered Scenarios

## 3. Acute Red-Flag Exceptions (Conservative Therapy Waived)
The 6-week conservative therapy requirement is **WAIVED** when any of the following acute red flags are documented:
- **Mechanical Locked Knee / Bucket-Handle Meniscal Tear** (`ICD-10 S83.241A` or acute inability to extend knee with acute effusion/hemarthrosis).
- **Acute Ligamentous / Tendon Disruption** (suspected ACL/PCL/patellar tendon rupture following acute trauma with instability).
- **Suspected Infection, Tumor, or Osteonecrosis** (fever, unexplained night pain, history of malignancy, or acute septic arthritis workup).

## 4. Mandatory Clinician Human-in-the-Loop (HITL) Governance
- Requests failing conservative therapy duration (< 6 weeks without red flags) or lacking plain radiographs MUST NOT be auto-denied by AI; they must be routed to a licensed clinician (`requires_clinician_hitl = True`) with exact `[KneeMRIPolicy#Page1]` or `[KneeMRIPolicy#Page2]` citations.
