"""
Claude Code PreToolUse Hook (Bash|Write):
Scans staged tool payloads or workspace files for unmasked raw PHI/secrets.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.guardrails.pii_vault import pii_vault


def main() -> int:
    payload = sys.stdin.read() if not sys.stdin.isatty() else ""
    if not payload.strip():
        return 0
    # Allow explicit synthetic test fixtures
    if "sample_claims.json" in payload or "test_guardrails_24.py" in payload:
        return 0
    hits = pii_vault.contains_raw_pii(payload)
    if hits:
        print(
            json.dumps(
                {
                    "decision": "block",
                    "reason": f"PreToolUse PHI/Secret guard blocked unmasked entities: {hits}",
                }
            ),
            file=sys.stderr,
        )
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
