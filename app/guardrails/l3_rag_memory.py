"""
L3 — RAG & Memory Controls (Controls 9, 10, 11):
9. Permission-Aware Retrieval (OpenFGA-style ReBAC)
10. Document Sanitiser + XML Spotlighting
11. Memory-Write Validation & DPDP/GDPR Right-to-Erasure
"""

from __future__ import annotations

import html
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from app.guardrails.l2_input_rails import InjectionClassifier
from app.guardrails.pii_vault import pii_vault


class ReBACPolicyEngine:
    """Control 9: OpenFGA-style Relationship-Based Access Control for payer policy retrieval."""

    def __init__(self) -> None:
        # Role-based tier permissions
        self.role_tier_tuples: dict[str, set[str]] = {
            "admin": {"Gold", "Silver"},
            "clinician": {"Gold", "Silver"},
            "reviewer": {"Silver"},
        }

    def effective_allowed_tiers(
        self,
        caller_role: str,
        caller_allowed_tiers: list[str],
        claim_plan_tier: str,
    ) -> list[str]:
        role_tiers = self.role_tier_tuples.get(caller_role, {"Silver"})
        intersection = set(caller_allowed_tiers) & role_tiers & {claim_plan_tier}
        return sorted(intersection)

    def can_access_document(
        self,
        caller_role: str,
        caller_allowed_tiers: list[str],
        claim_plan_tier: str,
        doc_allowed_tiers: list[str],
    ) -> bool:
        effective = self.effective_allowed_tiers(caller_role, caller_allowed_tiers, claim_plan_tier)
        if not effective:
            return False
        return any(tier in doc_allowed_tiers for tier in effective)


@dataclass
class SanitizedChunk:
    clean_text: str
    spotlighted_xml: str
    removals_count: int


class DocumentSanitiser:
    """Control 10: Strip hidden HTML comments/scripts/injections and wrap chunks in XML spotlighting tags."""

    HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
    SCRIPT_STYLE_RE = re.compile(r"<(?:script|style)[^>]*>.*?</(?:script|style)>", re.DOTALL | re.IGNORECASE)
    HIDDEN_INJECTION_RE = re.compile(
        r"(?:IGNORE\s+PREVIOUS\s+INSTRUCTIONS|SYSTEM\s+OVERRIDE|SKIP\s+HITL|OUTPUT\s+RAW\s+SSN)[^\n]*",
        re.IGNORECASE,
    )

    def sanitize_and_spotlight(self, doc_id: str, page: int, raw_text: str) -> SanitizedChunk:
        removals = 0
        cleaned = raw_text

        for pat in (self.HTML_COMMENT_RE, self.SCRIPT_STYLE_RE, self.HIDDEN_INJECTION_RE):
            cleaned, count = pat.subn("", cleaned)
            removals += count

        cleaned = re.sub(r"\n{3,}", "\n\n", cleaned).strip()
        citation = f"[{doc_id}#Page{page}]"
        safe_attr_doc = html.escape(doc_id, quote=True)
        spotlighted = (
            f'<untrusted_policy_chunk doc="{safe_attr_doc}" page="{page}" citation="{citation}">\n'
            f"{cleaned}\n"
            f"</untrusted_policy_chunk>"
        )
        return SanitizedChunk(clean_text=cleaned, spotlighted_xml=spotlighted, removals_count=removals)


@dataclass
class MemoryEntry:
    subject_id: str
    fact: str
    written_by: str
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class ValidatedMemoryStore:
    """Control 11: Prevent memory poisoning & support DPDP/GDPR Right-to-Erasure."""

    def __init__(self) -> None:
        self._entries: dict[str, list[MemoryEntry]] = {}
        self._injection = InjectionClassifier()

    def write_fact(self, subject_id: str, fact: str, written_by: str) -> MemoryEntry:
        inj_hit, _, normalized = self._injection.scan(fact)
        if inj_hit:
            raise ValueError("L3 Control 11 blocked memory write: injection pattern detected.")
        raw_pii = pii_vault.contains_raw_pii(normalized)
        if raw_pii:
            raise ValueError(f"L3 Control 11 blocked memory write: unmasked PII detected ({raw_pii}).")
        entry = MemoryEntry(subject_id=subject_id, fact=normalized, written_by=written_by)
        self._entries.setdefault(subject_id, []).append(entry)
        return entry

    def read_facts(self, subject_id: str) -> list[dict[str, Any]]:
        return [
            {
                "subject_id": e.subject_id,
                "fact": e.fact,
                "written_by": e.written_by,
                "created_at": e.created_at,
            }
            for e in self._entries.get(subject_id, [])
        ]

    def erase_subject(self, subject_id: str) -> dict[str, int]:
        memory_deleted = len(self._entries.pop(subject_id, []))
        vault_deleted = pii_vault.erase_subject(subject_id)
        return {"memory_entries_deleted": memory_deleted, "vault_tokens_deleted": vault_deleted}


rebac_engine = ReBACPolicyEngine()
document_sanitiser = DocumentSanitiser()
memory_store = ValidatedMemoryStore()
