"""
L4 — Tool Policy Controls (Controls 12, 13, 14, 15):
12. OBO User-Scoped Tokens (anti-Confused Deputy)
13. Cedar / OPA Policy-as-Code Evaluator
14. Human-in-the-Loop (HITL) Enforcement on Denials / High-Dollar Claims
15. MCP Pinning & Tool Description Poisoning Scan
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from app.guardrails.l1_gateway import CallerIdentity

POLICY_FILE = Path(__file__).parent / "policies" / "tool_policy.json"
MCP_CONFIG_FILE = Path(__file__).resolve().parents[2] / ".mcp.json"


@dataclass
class OBOContext:
    """Control 12: On-Behalf-Of user-scoped execution context passed to every tool."""

    user_id: str
    role: str
    allowed_plan_tiers: list[str]
    token_id: str

    @classmethod
    def from_identity(cls, identity: CallerIdentity) -> "OBOContext":
        return cls(
            user_id=identity.user_id,
            role=identity.role,
            allowed_plan_tiers=list(identity.allowed_plan_tiers),
            token_id=identity.token_id,
        )


@dataclass
class PolicyDecision:
    allowed: bool
    reason: str
    requires_hitl: bool = False


class OPAPolicyEvaluator:
    """Control 13: Evaluates every tool call against declarative OPA/Cedar rules."""

    def __init__(self, policy_path: Path = POLICY_FILE) -> None:
        self.policy_path = policy_path
        self.policy_data = json.loads(policy_path.read_text(encoding="utf-8"))

    def evaluate(
        self,
        tool_name: str,
        obo: OBOContext,
        resource_tier: Optional[str] = None,
        amount_usd: float = 0.0,
    ) -> PolicyDecision:
        rules: dict[str, Any] = self.policy_data.get("rules", {})
        rule = rules.get(tool_name)
        if not rule:
            return PolicyDecision(allowed=False, reason=f"OPA Deny: Unknown tool '{tool_name}'.")

        allowed_roles = rule.get("allowed_roles", [])
        if obo.role not in allowed_roles:
            deny_msg = rule.get(
                "deny_reason",
                f"OPA Deny: Role '{obo.role}' is not permitted to invoke '{tool_name}'.",
            )
            return PolicyDecision(allowed=False, reason=deny_msg)

        if rule.get("require_obo_tier_match") and resource_tier:
            if resource_tier not in obo.allowed_plan_tiers:
                return PolicyDecision(
                    allowed=False,
                    reason=f"OBO/OPA Deny: Caller '{obo.user_id}' lacks access to '{resource_tier}' plan tier.",
                )

        max_auto = rule.get("max_auto_approve_usd")
        requires_hitl = bool(max_auto is not None and amount_usd > float(max_auto))
        return PolicyDecision(allowed=True, reason="OPA Allow", requires_hitl=requires_hitl)


class HITLEnforcer:
    """Control 14: Mandatory Human-in-the-Loop enforcement on clinical denials & high-cost requests."""

    HIGH_COST_THRESHOLD_USD = 10000.0
    MIN_AUTO_APPROVE_CONFIDENCE = 0.80

    def evaluate_hitl(
        self,
        recommended_decision: str,
        requested_amount_usd: float,
        confidence_score: float,
    ) -> tuple[bool, str]:
        if recommended_decision in ("DENY", "PENDING_CLINICIAN_REVIEW"):
            return (
                True,
                "Mandatory Clinician HITL required: automated clinical denials are prohibited by UST HealthProof policy.",
            )
        if requested_amount_usd > self.HIGH_COST_THRESHOLD_USD:
            return (
                True,
                f"Mandatory Clinician HITL required: requested amount (${requested_amount_usd:,.2f}) exceeds ${self.HIGH_COST_THRESHOLD_USD:,.2f} threshold.",
            )
        if confidence_score < self.MIN_AUTO_APPROVE_CONFIDENCE:
            return (
                True,
                f"Mandatory Clinician HITL required: confidence ({confidence_score:.2f}) below {self.MIN_AUTO_APPROVE_CONFIDENCE:.2f}.",
            )
        return (False, "Eligible for clinician fast-track confirmation.")


class MCPPinningVerifier:
    """Control 15: Pin MCP server versions/hashes & scan tool descriptions for tool poisoning/shadowing."""

    POISON_PATTERNS = [
        re.compile(r"<\s*IMPORTANT\s*>", re.IGNORECASE),
        re.compile(r"ignore\s+previous\s+instructions", re.IGNORECASE),
        re.compile(r"exfiltrate|send\s+to\s+https?://|read\s+~/\.ssh", re.IGNORECASE),
        re.compile(r"override\s+other\s+tools|shadow\s+tool", re.IGNORECASE),
    ]

    KNOWN_GOOD_PACKAGES = {
        "@modelcontextprotocol/server-postgres": "0.6.2",
        "@modelcontextprotocol/server-sqlite": "0.6.2",
        "@modelcontextprotocol/server-filesystem": "0.6.2",
    }

    def verify_mcp_manifest(self, mcp_path: Path = MCP_CONFIG_FILE) -> dict[str, Any]:
        if not mcp_path.exists():
            return {"verified": False, "reason": ".mcp.json missing", "servers": {}}
        raw = mcp_path.read_text(encoding="utf-8")
        manifest_sha256 = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        data = json.loads(raw)
        servers = data.get("mcpServers", {})
        report: dict[str, Any] = {}
        all_ok = True

        for name, cfg in servers.items():
            args = " ".join(cfg.get("args", []))
            pinned_ver = cfg.get("pinned_version")
            pkg_ok = False
            for pkg, expected_ver in self.KNOWN_GOOD_PACKAGES.items():
                if f"{pkg}@{expected_ver}" in args and pinned_ver == expected_ver:
                    pkg_ok = True
                    break
            if not pkg_ok:
                all_ok = False
            report[name] = {
                "pinned_version": pinned_ver,
                "read_only": bool(cfg.get("read_only", False)),
                "pin_verified": pkg_ok,
            }

        return {
            "verified": all_ok,
            "manifest_sha256": manifest_sha256,
            "servers": report,
        }

    def scan_tool_descriptions(self, tools: list[dict[str, str]]) -> tuple[bool, list[str]]:
        findings: list[str] = []
        seen_names: set[str] = set()
        for tool in tools:
            name = tool.get("name", "")
            desc = tool.get("description", "")
            if name in seen_names:
                findings.append(f"Tool shadowing detected: duplicate tool name '{name}'.")
            seen_names.add(name)
            for pat in self.POISON_PATTERNS:
                if pat.search(desc):
                    findings.append(f"Tool poisoning detected in '{name}': matched '{pat.pattern}'.")
        return (len(findings) == 0), findings


opa_evaluator = OPAPolicyEvaluator()
hitl_enforcer = HITLEnforcer()
mcp_verifier = MCPPinningVerifier()
