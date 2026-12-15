"""
Claude Code PostToolUse Hook (.*):
Emits a sanitized OpenTelemetry / SIEM audit event for every tool invocation.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.guardrails.l6_output_siem import siem_auditor


def main() -> int:
    tool_name = os.getenv("CLAUDE_TOOL_NAME", "claude_tool_hook")
    siem_auditor.emit(
        event_type="claude_post_tool_use",
        actor=os.getenv("USER", os.getenv("USERNAME", "claude_code")),
        claim_id="HOOK-EVENT",
        severity="INFO",
        details={"tool_name": tool_name},
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
