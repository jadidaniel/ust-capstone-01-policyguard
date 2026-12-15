"""
L5 — Sandbox & Egress Controls (Controls 16 & 17):
16. MicroVM / Container Isolation & Subprocess Sandbox Runner
17. Egress Allowlist Enforcement
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import Any
from urllib.parse import urlparse


class SandboxRunner:
    """Control 16: Execute untrusted payload parsing inside an isolated subprocess with stripped env."""

    def run_isolated_json_parse(self, raw_json: str, timeout_seconds: int = 5) -> dict[str, Any]:
        script = (
            "import json, sys; "
            "data = json.loads(sys.stdin.read()); "
            "print(json.dumps({'ok': True, 'keys': sorted(list(data.keys())) if isinstance(data, dict) else []}))"
        )
        proc = subprocess.run(
            [sys.executable, "-I", "-c", script],
            input=raw_json,
            text=True,
            capture_output=True,
            timeout=timeout_seconds,
            env={"PYTHONIOENCODING": "utf-8"},
            check=False,
        )
        if proc.returncode != 0:
            raise ValueError(f"Sandboxed JSON validation failed: {proc.stderr.strip()}")
        return json.loads(proc.stdout)


class EgressAllowlist:
    """Control 17: Block outbound requests except explicitly allowlisted hosts."""

    def __init__(self) -> None:
        raw = os.getenv("EGRESS_ALLOWLIST", "api.anthropic.com,localhost,127.0.0.1,ollama")
        self.allowed_hosts = {h.strip().lower() for h in raw.split(",") if h.strip()}

    def is_allowed(self, url: str) -> bool:
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        return host in self.allowed_hosts

    def assert_allowed(self, url: str) -> None:
        if not self.is_allowed(url):
            raise PermissionError(f"L5 Egress Allowlist blocked outbound target: '{url}'.")


sandbox_runner = SandboxRunner()
egress_allowlist = EgressAllowlist()
