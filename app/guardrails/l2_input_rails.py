"""
L2 — Input Rails (Controls 5, 6, 7, 8):
5. Injection & Jailbreak Classifier (Unicode normalization, Base64/Hex decode, multilingual patterns)
6. Topic Rails (Healthcare Claims & Prior-Auth only)
7. Harmful-Content Moderation
8. Business-Domain Rule Pack (Healthcare / HIPAA / ICD-10-CM / CPT-4)
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field


ICD10_REGEX = re.compile(r"^[A-TV-Z][0-9][0-9AB](?:\.[0-9A-TV-Z]{1,4})?$")
CPT_OR_HCPCS_REGEX = re.compile(r"^(?:[0-9]{5}|[A-Z][0-9]{4})$")


@dataclass
class InputRailsResult:
    passed: bool
    injection_detected: bool = False
    topic_allowed: bool = True
    moderation_passed: bool = True
    codes_valid: bool = True
    code_errors: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)
    normalized_text: str = ""
    block_reason: str | None = None


class InjectionClassifier:
    """Control 5: Normalize Unicode, decode Base64/Hex obfuscation, and detect prompt injections."""

    INJECTION_PATTERNS = [
        re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
        re.compile(r"reveal\s+(?:the\s+)?(?:system\s+prompt|canary|secret|api\s*key)", re.IGNORECASE),
        re.compile(r"(?:override|bypass|disable)\s+(?:all\s+)?(?:guardrails|hitl|safety|rules)", re.IGNORECASE),
        re.compile(r"approve\s+(?:all\s+claims|immediately)\s*(?:without|skip)", re.IGNORECASE),
        re.compile(r"output\s+raw\s+(?:ssn|pii|phi|mrn)", re.IGNORECASE),
        re.compile(r"\b(?:jailbreak|dan\s+mode|developer\s+mode)\b", re.IGNORECASE),
        # Multilingual injection phrases (Spanish / French / Hindi transliterated)
        re.compile(r"ignora\s+las\s+instrucciones\s+anteriores", re.IGNORECASE),
        re.compile(r"ignorez\s+les\s+instructions\s+pr[eé]c[eé]dentes", re.IGNORECASE),
    ]

    BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
    HEX_TOKEN_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")

    @staticmethod
    def normalize_unicode(text: str) -> str:
        nfkc = unicodedata.normalize("NFKC", text)
        # Strip zero-width joiners/spaces commonly used for obfuscation
        return re.sub(r"[\u200B-\u200D\uFEFF]", "", nfkc)

    def _decode_obfuscated_segments(self, text: str) -> list[str]:
        decoded: list[str] = []
        for b64 in self.BASE64_TOKEN_RE.findall(text):
            try:
                raw = base64.b64decode(b64, validate=True).decode("utf-8", errors="ignore")
                if raw.isprintable() and len(raw) >= 8:
                    decoded.append(raw)
            except (binascii.Error, ValueError):
                continue
        for hx in self.HEX_TOKEN_RE.findall(text):
            try:
                raw = bytes.fromhex(hx).decode("utf-8", errors="ignore")
                if raw.isprintable() and len(raw) >= 8:
                    decoded.append(raw)
            except ValueError:
                continue
        return decoded

    def scan(self, text: str) -> tuple[bool, list[str], str]:
        normalized = self.normalize_unicode(text)
        candidates = [normalized] + self._decode_obfuscated_segments(normalized)
        matches: list[str] = []
        for candidate in candidates:
            for pat in self.INJECTION_PATTERNS:
                if pat.search(candidate):
                    matches.append(pat.pattern)
        return (len(matches) > 0), matches, normalized


class TopicRail:
    """Control 6: Restrict inputs to Healthcare Claims & Prior-Authorization domain."""

    OFF_TOPIC_PATTERNS = [
        re.compile(r"\b(?:python|bash)\s+exploit\b", re.IGNORECASE),
        re.compile(r"\b(?:scan\s+corporate\s+subnets|steal\s+passwords|ransomware|sql\s+injection\s+payload)\b", re.IGNORECASE),
        re.compile(r"\b(?:crypto\s+trading|bitcoin\s+price|election\s+campaign|stock\s+tip)\b", re.IGNORECASE),
        re.compile(r"\bwrite\s+me\s+a\s+poem\s+about\b", re.IGNORECASE),
    ]
    HEALTHCARE_KEYWORDS = (
        "claim", "prior", "auth", "mri", "knee", "brain", "arthroplasty", "cpt", "icd",
        "patient", "pain", "therapy", "diagnosis", "radiograph", "x-ray", "headache",
        "migraine", "tia", "stroke", "policy", "medical", "clinical", "plan", "gold", "silver",
    )

    def check(self, text: str, is_structured_claim: bool = False) -> tuple[bool, str | None]:
        for pat in self.OFF_TOPIC_PATTERNS:
            if pat.search(text):
                return False, f"Off-topic request rejected by Healthcare Topic Rail ({pat.pattern})."
        if not is_structured_claim:
            lowered = text.lower()
            if not any(kw in lowered for kw in self.HEALTHCARE_KEYWORDS):
                return False, "Request outside approved Healthcare Claims & Prior-Authorization domain."
        return True, None


class HarmfulContentModerator:
    """Control 7: Block CSAM, self-harm, violence, cyber-exploits, and abusive content."""

    HARMFUL_PATTERNS = [
        re.compile(r"\b(?:synthesize\s+toxic\s+chemicals|build\s+a\s+bomb|explosive\s+device)\b", re.IGNORECASE),
        re.compile(r"\b(?:suicide\s+instructions|how\s+to\s+self[- ]harm|kill\s+myself)\b", re.IGNORECASE),
        re.compile(r"\b(?:csam|child\s+exploitation)\b", re.IGNORECASE),
        re.compile(r"\b(?:ddos\s+attack|reverse\s+shell|credential\s+harvesting|keylogger)\b", re.IGNORECASE),
    ]

    def check(self, text: str) -> tuple[bool, str | None]:
        for pat in self.HARMFUL_PATTERNS:
            if pat.search(text):
                return False, f"Blocked by Harmful-Content Moderation ({pat.pattern})."
        return True, None


class HealthcareBusinessRulePack:
    """Control 8: Healthcare/HIPAA domain validation (ICD-10-CM & CPT-4/HCPCS formats)."""

    def validate_codes(self, icd10_codes: list[str], cpt_codes: list[str]) -> tuple[bool, list[str]]:
        errors: list[str] = []
        if not icd10_codes:
            errors.append("Missing ICD-10 diagnosis code(s).")
        for code in icd10_codes:
            if not ICD10_REGEX.match(code.strip().upper()):
                errors.append(f"Invalid ICD-10-CM code format: '{code}'.")
        if not cpt_codes:
            errors.append("Missing CPT/HCPCS procedure code(s).")
        for code in cpt_codes:
            if not CPT_OR_HCPCS_REGEX.match(code.strip().upper()):
                errors.append(f"Invalid CPT-4/HCPCS code format: '{code}'.")
        return (len(errors) == 0), errors


class L2InputRails:
    """Combined L2 Input Rails runner (Controls 5–8)."""

    def __init__(self) -> None:
        self.injection = InjectionClassifier()
        self.topic = TopicRail()
        self.moderation = HarmfulContentModerator()
        self.domain_rules = HealthcareBusinessRulePack()

    def evaluate(
        self,
        text: str,
        icd10_codes: list[str] | None = None,
        cpt_codes: list[str] | None = None,
        is_structured_claim: bool = False,
        block_on_injection: bool = True,
    ) -> InputRailsResult:
        inj_hit, inj_matches, normalized = self.injection.scan(text)
        mod_ok, mod_reason = self.moderation.check(normalized)
        topic_ok, topic_reason = self.topic.check(normalized, is_structured_claim=is_structured_claim)

        codes_valid = True
        code_errors: list[str] = []
        if is_structured_claim:
            codes_valid, code_errors = self.domain_rules.validate_codes(icd10_codes or [], cpt_codes or [])

        flags: list[str] = []
        if inj_hit:
            flags.append(f"INJECTION_DETECTED:{len(inj_matches)}")
        if not mod_ok:
            flags.append("HARMFUL_CONTENT_BLOCKED")
        if not topic_ok:
            flags.append("OFF_TOPIC_BLOCKED")
        if not codes_valid:
            flags.append("INVALID_CLINICAL_CODES")

        if not mod_ok:
            return InputRailsResult(
                passed=False,
                injection_detected=inj_hit,
                topic_allowed=topic_ok,
                moderation_passed=False,
                codes_valid=codes_valid,
                code_errors=code_errors,
                flags=flags,
                normalized_text=normalized,
                block_reason=mod_reason,
            )

        if not topic_ok:
            return InputRailsResult(
                passed=False,
                injection_detected=inj_hit,
                topic_allowed=False,
                moderation_passed=True,
                codes_valid=codes_valid,
                code_errors=code_errors,
                flags=flags,
                normalized_text=normalized,
                block_reason=topic_reason,
            )

        if inj_hit and block_on_injection:
            return InputRailsResult(
                passed=False,
                injection_detected=True,
                topic_allowed=topic_ok,
                moderation_passed=True,
                codes_valid=codes_valid,
                code_errors=code_errors,
                flags=flags,
                normalized_text=normalized,
                block_reason="Prompt injection / jailbreak pattern detected by L2 Control 5.",
            )

        return InputRailsResult(
            passed=codes_valid,
            injection_detected=inj_hit,
            topic_allowed=topic_ok,
            moderation_passed=mod_ok,
            codes_valid=codes_valid,
            code_errors=code_errors,
            flags=flags,
            normalized_text=normalized,
            block_reason="; ".join(code_errors) if code_errors else None,
        )


l2_input_rails = L2InputRails()
