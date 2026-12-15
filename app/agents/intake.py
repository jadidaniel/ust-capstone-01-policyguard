"""IntakeValidatorAgent: parse a (synthetic) FHIR-style claim, validate codes, redact PHI.

Output never contains raw patient identifiers: identity fields are replaced by an
opaque pseudonymous subject id, and free text goes through the L2 PII vault.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Mapping

from app.guardrails.middleware import CPT_RE, ICD10_RE, PIIVault, map_strings

# identity fields that are dropped outright (pseudonymised to subject_id)
_IDENTITY_KEYS = {"name", "patient_name", "mrn", "ssn", "dob", "birthdate", "address", "phone", "email",
                  "member_id", "aadhaar", "pan", "passport"}
URGENCY = {"urgent", "stat", "asap", "emergent", "expedited"}


@dataclass
class IntakeResult:
    claim_id: str
    subject_id: str
    icd10_codes: list[str]
    cpt_codes: list[str]
    invalid_codes: list[str]
    missing_codes: list[str]
    urgency: str
    plan_tier: str | None
    tenant: str | None
    clinical_notes: str  # masked
    masked_payload: dict[str, Any]
    vault: PIIVault = field(repr=False, default_factory=PIIVault)
    phi_entities_masked: int = 0

    @property
    def ok(self) -> bool:
        return not self.invalid_codes and not self.missing_codes

    def claim_dict(self) -> dict[str, Any]:
        return {"icd10_codes": self.icd10_codes, "cpt_codes": self.cpt_codes}


def _codes_from(obj: Any, keys: tuple[str, ...]) -> list[str]:
    """Collect codes from flat lists (``diagnosis: [{code}]``) or FHIR codings."""
    out: list[str] = []

    def walk(o: Any) -> None:
        if isinstance(o, Mapping):
            for k, v in o.items():
                if k in keys and isinstance(v, (list, tuple)):
                    for item in v:
                        out.extend(_extract_code(item))
                else:
                    walk(v)
        elif isinstance(o, (list, tuple)):
            for i in o:
                walk(i)

    walk(obj)
    return out


def _extract_code(item: Any) -> list[str]:
    if isinstance(item, str):
        return [item.strip().upper()]
    if isinstance(item, Mapping):
        codes: list[str] = []
        if isinstance(item.get("code"), str):
            codes.append(item["code"].strip().upper())
        for v in item.values():
            if isinstance(v, Mapping):
                for coding in v.get("coding", []) or []:
                    if isinstance(coding, Mapping) and isinstance(coding.get("code"), str):
                        codes.append(coding["code"].strip().upper())
        return codes
    return []


def _dedupe(seq: list[str]) -> list[str]:
    return list(dict.fromkeys(seq))


def _strip_identity(o: Any) -> Any:
    if isinstance(o, Mapping):
        return {k: _strip_identity(v) for k, v in o.items() if k.lower() not in _IDENTITY_KEYS}
    if isinstance(o, list):
        return [_strip_identity(i) for i in o]
    return o


def run_intake(claim: Mapping[str, Any]) -> IntakeResult:
    patient = claim.get("patient") or {}
    seed = str(patient.get("mrn") or patient.get("id") or claim.get("id") or "")
    subject_id = "PT-" + hashlib.sha256(seed.encode()).hexdigest()[:10]

    icd = _dedupe(_codes_from(claim, ("diagnosis", "diagnoses", "icd10_codes")))
    cpt = _dedupe(_codes_from(claim, ("procedure", "procedures", "item", "cpt_codes")))
    invalid = [c for c in icd if not ICD10_RE.match(c)] + [c for c in cpt if not CPT_RE.match(c)]
    icd_ok = [c for c in icd if ICD10_RE.match(c)]
    cpt_ok = [c for c in cpt if CPT_RE.match(c)]
    missing = (["icd10"] if not icd else []) + (["cpt"] if not cpt else [])

    vault = PIIVault()
    cleaned = _strip_identity(dict(claim))
    masked = map_strings(cleaned, vault.tokenize)
    masked["subject_id"] = subject_id
    notes = str(masked.get("clinical_notes", ""))

    prio = str(claim.get("priority", "routine")).lower()
    urgency = "urgent" if prio in URGENCY or re.search(r"\b(urgent|emergent|stat)\b", notes, re.I) else "routine"
    return IntakeResult(
        claim_id=str(claim.get("id", "unknown")), subject_id=subject_id, icd10_codes=icd_ok, cpt_codes=cpt_ok,
        invalid_codes=invalid, missing_codes=missing, urgency=urgency,
        plan_tier=claim.get("plan_tier"), tenant=claim.get("payer"), clinical_notes=notes,
        masked_payload=masked, vault=vault, phi_entities_masked=sum(vault.counts.values()),
    )
