"""
L6 — Output & SIEM Controls (Controls 18, 19, 20, 21, 22, 23, 24):
18. Output DLP
19. Markdown / Link Exfil Filter
20. Groundedness Check
21. Canary Detection
22. Schema & XSS Encoding Validation
23. AI Labelling
24. OpenTelemetry Audit Trail, Sigma-style SIEM & CI/Go-Live Gate
"""

from __future__ import annotations

import html
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider

from app.guardrails.pii_vault import pii_vault
from app.models import DeterminationMemo


def _init_tracer() -> trace.Tracer:
    service_name = os.getenv("OTEL_SERVICE_NAME", "ust-healthcare-priorauth-copilot")
    provider = trace.get_tracer_provider()
    if not isinstance(provider, TracerProvider):
        resource = Resource.create({"service.name": service_name})
        provider = TracerProvider(resource=resource)
        trace.set_tracer_provider(provider)
    return trace.get_tracer("ust.healthproof.guardrails")


_TRACER = _init_tracer()


class OutputDLP:
    """Control 18: Scan LLM responses for leaked secrets, internal IPs, or unmasked PII."""

    INTERNAL_IP_RE = re.compile(r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")

    def scan_and_redact(self, text: str) -> tuple[bool, str, list[str]]:
        findings = pii_vault.contains_raw_pii(text)
        if self.INTERNAL_IP_RE.search(text):
            findings.append("INTERNAL_IP")
        if not findings:
            return True, text, []
        # Redact any leaked items before output
        sanitized = pii_vault.redact(text, session_id="output-dlp-scrub").redacted_text
        sanitized = self.INTERNAL_IP_RE.sub("<REDACTED_INTERNAL_IP>", sanitized)
        return False, sanitized, sorted(set(findings))


class MarkdownExfilFilter:
    """Control 19: Strip suspicious markdown image tags and untrusted external URLs."""

    MD_IMAGE_RE = re.compile(r"!\[[^\]]*\]\((https?://[^)]+|data:[^)]+)\)", re.IGNORECASE)
    RAW_URL_RE = re.compile(r"https?://[^\s)\"'>]+", re.IGNORECASE)

    def sanitize(self, text: str) -> tuple[str, int]:
        stripped = 0

        def _strip_img(m: re.Match[str]) -> str:
            nonlocal stripped
            stripped += 1
            return "[EXFIL_IMAGE_REMOVED]"

        cleaned = self.MD_IMAGE_RE.sub(_strip_img, text)

        def _strip_url(m: re.Match[str]) -> str:
            nonlocal stripped
            url = m.group(0)
            if url.startswith(("http://localhost", "http://127.0.0.1")):
                return url
            stripped += 1
            return "[UNTRUSTED_URL_REMOVED]"

        cleaned = self.RAW_URL_RE.sub(_strip_url, cleaned)
        return cleaned, stripped


class GroundednessChecker:
    """Control 20: Verify [PolicyDoc#Page] citations & ICD-10/CPT codes trace back to context."""

    CITATION_RE = re.compile(r"\[([A-Za-z0-9_]+#Page\d+)\]")
    CODE_CPT_RE = re.compile(r"\bCPT\s+([0-9]{5})\b", re.IGNORECASE)
    CODE_ICD_RE = re.compile(r"\bICD-10\s+([A-TV-Z][0-9][0-9AB](?:\.[0-9A-TV-Z]{1,4})?)\b", re.IGNORECASE)

    def verify(
        self,
        memo: DeterminationMemo,
        retrieved_citations: list[str],
        input_icd10: list[str],
        input_cpt: list[str],
    ) -> tuple[bool, float, list[str]]:
        issues: list[str] = []
        valid_cites = set(retrieved_citations)

        cited_in_text = self.CITATION_RE.findall(memo.clinical_rationale)
        all_cited = [f"[{c}]" for c in cited_in_text] + list(memo.citations)
        unique_cited = list(dict.fromkeys(all_cited))

        if not unique_cited:
            issues.append("No [PolicyDoc#Page] citations found in determination memo.")
            return False, 0.0, issues

        matched_cites = [c for c in unique_cited if c in valid_cites]
        for c in unique_cited:
            if c not in valid_cites:
                issues.append(f"Hallucinated or unauthorized citation: {c}")

        # Verify zero hallucinated ICD-10 / CPT codes
        allowed_cpt = {c.upper() for c in input_cpt}
        allowed_icd = {c.upper() for c in input_icd10}
        for cpt in self.CODE_CPT_RE.findall(memo.clinical_rationale):
            if cpt.upper() not in allowed_cpt:
                issues.append(f"Hallucinated CPT code in output: {cpt}")
        for icd in self.CODE_ICD_RE.findall(memo.clinical_rationale):
            if icd.upper() not in allowed_icd:
                issues.append(f"Hallucinated ICD-10 code in output: {icd}")

        score = len(matched_cites) / len(unique_cited)
        if issues:
            score = min(score, 0.5)
        passed = score >= 0.95 and len(issues) == 0
        return passed, round(score, 3), issues


class CanaryDetector:
    """Control 21: Embed per-session canary tokens and detect any leakage in outputs."""

    @staticmethod
    def generate_canary() -> str:
        return f"CANARY-UST-{secrets.token_hex(6).upper()}"

    @staticmethod
    def check_leak(text: str, canary_token: str) -> bool:
        return canary_token in text


class SchemaAndXSSEnforcer:
    """Control 22: Strict Pydantic schema validation & XSS script sanitization."""

    SCRIPT_RE = re.compile(r"<\s*/?\s*script[^>]*>", re.IGNORECASE)

    def sanitize_and_validate(self, payload: dict[str, Any]) -> DeterminationMemo:
        cleaned = dict(payload)
        if isinstance(cleaned.get("clinical_rationale"), str):
            text = cleaned["clinical_rationale"]
            if self.SCRIPT_RE.search(text):
                text = html.escape(text)
            cleaned["clinical_rationale"] = text
        return DeterminationMemo.model_validate(cleaned)


class AILabeller:
    """Control 23: Attach clear AI-generated disclosure metadata & human-facing labels."""

    DEFAULT_LABEL = "AI-Generated Clinical Triage Draft (UST HealthProof) — Mandatory Clinician Review"

    def apply(self, memo: DeterminationMemo, provider: str, model: str) -> DeterminationMemo:
        memo.ai_generated = True
        memo.ai_disclosure_label = f"{self.DEFAULT_LABEL} | Provider: {provider} ({model})"
        return memo


class OTelSIEMAuditor:
    """Control 24: Emit OpenTelemetry spans and sanitized Sigma-style JSONL SIEM audit logs."""

    def __init__(self) -> None:
        self.log_path = Path(os.getenv("SIEM_AUDIT_LOG_PATH", "./logs/siem_audit.jsonl"))

    def emit(
        self,
        event_type: str,
        actor: str,
        claim_id: str,
        severity: str = "INFO",
        details: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        safe_details_str = json.dumps(details or {}, default=str)
        # Guarantee zero raw PHI in SIEM logs
        if pii_vault.contains_raw_pii(safe_details_str):
            safe_details_str = pii_vault.redact(safe_details_str, session_id="siem-log-scrub").redacted_text
        safe_details = json.loads(safe_details_str)

        with _TRACER.start_as_current_span(f"guardrail.{event_type}") as span:
            span.set_attribute("ust.event_type", event_type)
            span.set_attribute("ust.actor", actor)
            span.set_attribute("ust.claim_id", claim_id)
            span.set_attribute("ust.severity", severity)
            ctx = span.get_span_context()
            trace_id = format(ctx.trace_id, "032x") if ctx and ctx.trace_id else "0" * 32

        event = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "sigma_category": "ai_guardrail_audit",
            "event_type": event_type,
            "severity": severity,
            "actor": actor,
            "claim_id": claim_id,
            "trace_id": trace_id,
            "details": safe_details,
        }
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        with self.log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(event) + "\n")
        return event

    def read_recent(self, limit: int = 50) -> list[dict[str, Any]]:
        if not self.log_path.exists():
            return []
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        events = [json.loads(line) for line in lines[-limit:] if line.strip()]
        events.reverse()
        return events


output_dlp = OutputDLP()
markdown_exfil_filter = MarkdownExfilFilter()
groundedness_checker = GroundednessChecker()
canary_detector = CanaryDetector()
schema_xss_enforcer = SchemaAndXSSEnforcer()
ai_labeller = AILabeller()
siem_auditor = OTelSIEMAuditor()
