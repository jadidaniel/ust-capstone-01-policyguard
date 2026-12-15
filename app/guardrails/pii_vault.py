"""
L2 Control 4 — PII & Secret Redaction Vault (16+ entity types, Luhn/Verhoeff checksums).

Replaces PHI/PII with reversible pseudonym tokens (`<PII_SSN_1>`, `<PII_MRN_1>`, etc.)
before any external LLM or log emission. Supports authorized clinician restoration
and DPDP/GDPR Right-to-Erasure (`erase_subject`).
"""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass, field
from typing import Optional


def luhn_valid(number_str: str) -> bool:
    """Validate payment card numbers using the Luhn checksum algorithm."""
    digits = [int(c) for c in re.sub(r"\D", "", number_str)]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, d in enumerate(digits):
        if idx % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def verhoeff_valid(number_str: str) -> bool:
    """Validate 12-digit India Aadhaar numbers using the Verhoeff checksum."""
    digits = re.sub(r"\D", "", number_str)
    if len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for i, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def iban_valid(iban: str) -> bool:
    """Validate IBAN via mod-97 checksum."""
    cleaned = re.sub(r"\s+", "", iban).upper()
    if not re.match(r"^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$", cleaned):
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(ord(c) - 55) if c.isalpha() else c for c in rearranged)
    return int(numeric) % 97 == 1


@dataclass
class RedactionResult:
    redacted_text: str
    masked_count: int
    entity_types: list[str]
    session_id: str
    token_map: dict[str, str] = field(default_factory=dict)


class PIIVault:
    """
    Pseudonymisation vault detecting 16+ PII/PHI/Secret entity types:
    1. API_KEY (sk-ant-, sk-, ghp_)
    2. AWS_KEY (AKIA...)
    3. SSN (XXX-XX-XXXX)
    4. MRN (MRN-XXXXXX)
    5. AADHAAR (12 digits, Verhoeff validated)
    6. PAN (India 5-alpha 4-digit 1-alpha)
    7. CREDIT_CARD (13-19 digits, Luhn validated)
    8. IBAN (mod-97 validated)
    9. EMAIL
    10. PHONE
    11. DOB (YYYY-MM-DD / MM/DD/YYYY in DOB/birth context or explicit)
    12. IP_ADDRESS
    13. PASSPORT
    14. NPI (10-digit provider identifier when labelled)
    15. STREET_ADDRESS
    16. PATIENT_NAME (explicitly registered or labelled Patient <Name>)
    """

    ENTITY_PATTERNS: list[tuple[str, re.Pattern[str], Optional[str]]] = [
        ("API_KEY", re.compile(r"\b(?:sk-ant-[A-Za-z0-9\-_]{8,}|sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,})\b"), None),
        ("AWS_KEY", re.compile(r"\bAKIA[0-9A-Z]{16}\b"), None),
        ("SSN", re.compile(r"\b\d{3}-\d{2}-\d{4}\b"), None),
        ("MRN", re.compile(r"\bMRN[-_:]?\d{4,10}\b", re.IGNORECASE), None),
        ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
        ("PAN", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b"), None),
        ("IBAN", re.compile(r"\b[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}\b"), "iban"),
        ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]*?){13,19}\b"), "luhn"),
        ("AADHAAR", re.compile(r"\b[2-9]\d{3}[ -]?\d{4}[ -]?\d{4}\b"), "verhoeff"),
        ("PHONE", re.compile(r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}(?!\w)"), None),
        ("DOB", re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b|\b(?:0[1-9]|1[0-2])/(?:0[1-9]|[12]\d|3[01])/(?:19|20)\d{2}\b"), None),
        ("IP_ADDRESS", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"), None),
        ("PASSPORT", re.compile(r"\b(?:PASSPORT[-_:\s#]*)([A-Z]\d{7,8})\b", re.IGNORECASE), None),
        ("NPI", re.compile(r"\b(?:NPI[-_:\s#]*)(\d{10})\b", re.IGNORECASE), None),
        ("STREET_ADDRESS", re.compile(r"\b\d{1,5}\s+[A-Z][a-zA-Z0-9\s]{2,25}\s+(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Drive|Dr|Lane|Ln)\b"), None),
    ]

    def __init__(self) -> None:
        # session_id -> {token: original_value}
        self._sessions: dict[str, dict[str, str]] = {}
        # subject_id (claim_id / mrn) -> set of session_ids for Right-to-Erasure
        self._subject_sessions: dict[str, set[str]] = {}

    def redact(
        self,
        text: str,
        session_id: Optional[str] = None,
        subject_id: Optional[str] = None,
        known_names: Optional[list[str]] = None,
        known_identifiers: Optional[list[tuple[str, str]]] = None,
    ) -> RedactionResult:
        sid = session_id or f"vault-{uuid.uuid4().hex[:12]}"
        token_map = self._sessions.setdefault(sid, {})
        if subject_id:
            self._subject_sessions.setdefault(subject_id, set()).add(sid)

        counter: dict[str, int] = {}
        found_types: list[str] = []
        working = text

        def _make_token(entity_type: str, raw_val: str) -> str:
            for existing_tok, existing_val in token_map.items():
                if existing_val == raw_val and f"PII_{entity_type}_" in existing_tok:
                    return existing_tok
            counter[entity_type] = counter.get(entity_type, 0) + 1
            tok = f"<PII_{entity_type}_{counter[entity_type]}>"
            while tok in token_map:
                counter[entity_type] += 1
                tok = f"<PII_{entity_type}_{counter[entity_type]}>"
            token_map[tok] = raw_val
            if entity_type not in found_types:
                found_types.append(entity_type)
            return tok

        # 1. Replace explicitly known patient names and identifiers first
        for name in (known_names or []):
            clean_name = name.strip()
            if len(clean_name) >= 2 and clean_name in working:
                tok = _make_token("PATIENT_NAME", clean_name)
                working = working.replace(clean_name, tok)

        for entity_type, raw_val in (known_identifiers or []):
            clean_val = (raw_val or "").strip()
            if clean_val and clean_val in working:
                tok = _make_token(entity_type, clean_val)
                working = working.replace(clean_val, tok)

        # 2. Labelled patient names in free text (e.g. "Patient John Doe")
        labelled_name_re = re.compile(r"\bPatient\s+([A-Z][a-z]+(?:\s+[A-Z][a-zA-Z'-]+){1,2})\b")
        for match in list(labelled_name_re.finditer(working)):
            full_name = match.group(1)
            if "<PII_" not in full_name:
                tok = _make_token("PATIENT_NAME", full_name)
                working = working.replace(full_name, tok)

        # 3. Pattern + checksum validation scan
        for entity_type, pattern, validator in self.ENTITY_PATTERNS:
            def _replace(m: re.Match[str], et: str = entity_type, val: Optional[str] = validator) -> str:
                raw = m.group(0)
                if "<PII_" in raw:
                    return raw
                if val == "luhn" and not luhn_valid(raw):
                    return raw
                if val == "verhoeff" and not verhoeff_valid(raw):
                    return raw
                if val == "iban" and not iban_valid(raw):
                    return raw
                return _make_token(et, raw)

            working = pattern.sub(_replace, working)

        return RedactionResult(
            redacted_text=working,
            masked_count=len(token_map),
            entity_types=found_types,
            session_id=sid,
            token_map=dict(token_map),
        )

    def restore(self, text: str, session_id: str, caller_role: str) -> str:
        """Restore pseudonymized tokens ONLY for authorized clinician/admin roles."""
        if caller_role not in ("clinician", "admin"):
            return text
        token_map = self._sessions.get(session_id, {})
        restored = text
        for tok, orig in token_map.items():
            restored = restored.replace(tok, orig)
        return restored

    def contains_raw_pii(self, text: str) -> list[str]:
        """Detect if any raw sensitive entity remains unmasked (used by Output DLP & hooks)."""
        hits: list[str] = []
        for entity_type, pattern, validator in self.ENTITY_PATTERNS:
            for match in pattern.finditer(text):
                raw = match.group(0)
                if validator == "luhn" and not luhn_valid(raw):
                    continue
                if validator == "verhoeff" and not verhoeff_valid(raw):
                    continue
                if validator == "iban" and not iban_valid(raw):
                    continue
                # Allow benign localhost IPs in technical metadata if needed, flag private/external SSN/MRN/API keys
                if entity_type == "IP_ADDRESS" and raw == "127.0.0.1":
                    continue
                hits.append(entity_type)
                break
        return hits

    def erase_subject(self, subject_id: str) -> int:
        """L3 Control 11: DPDP/GDPR Right-to-Erasure for a subject's vault entries."""
        sids = self._subject_sessions.pop(subject_id, set())
        erased = 0
        for sid in sids:
            if sid in self._sessions:
                erased += len(self._sessions.pop(sid))
        return erased


pii_vault = PIIVault()
