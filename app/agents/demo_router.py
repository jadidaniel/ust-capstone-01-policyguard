"""Offline router stand-in for demos/tests (``DEMO_MODE=1``). NOT used in production.

It drafts a memo strictly from the spotlighted policy chunks, so output stays grounded
and always requires clinician HITL. Real deployments use ``app.llm_router.LLMRouter``.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

_DOC = re.compile(r'<<DOC_(\w+) id="([^"]+)" page="(\d+)">>\n(.*?)\n<<END_DOC_\1>>', re.S)
_ICD = re.compile(r"\b[A-TV-Z][0-9][0-9AB]\.[0-9A-TV-Z]{1,4}\b")
_CPT = re.compile(r"\bCPT[:\s]+(\d{5})\b", re.I)


@dataclass
class _Resp:
    text: str
    provider: str = "demo"
    model: str = "demo-grounded-drafter"


class DemoRouter:
    def complete(self, messages, *, system=None, max_tokens=None, temperature=None, force_fallback=False):
        user = messages[-1]["content"] if messages[0]["content"] == "{}" else messages[0]["content"]
        docs = _DOC.findall(user)
        if not docs:
            memo = {"summary": "No authorised policy text was retrieved, so medical necessity cannot be assessed.",
                    "recommendation": "needs_more_info", "icd10_codes": [], "cpt_codes": [],
                    "citations": ["none#1"], "confidence": 0.2, "requires_clinician_hitl": True}
            return _Resp(json.dumps(memo))
        _, doc_id, page, body = docs[0]
        sentence = re.split(r"(?<=[.!?])\s+", body.strip())[0]
        icd = sorted(set(_ICD.findall(user)))
        cpt = sorted(set(_CPT.findall(user)))
        memo = {
            "summary": f"{sentence.rstrip('.')} [{doc_id}#{page}].",
            "recommendation": "needs_more_info",
            "icd10_codes": icd, "cpt_codes": cpt,
            "citations": [f"{d}#{p}" for _, d, p, _ in docs[:3]],
            "confidence": 0.7, "requires_clinician_hitl": True,
        }
        return _Resp(json.dumps(memo))
