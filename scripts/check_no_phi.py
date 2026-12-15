"""PreToolUse hook: block Bash/Write tool calls whose payload contains PHI patterns. Exit 2 = block."""
import json, re, sys

PATTERNS = {
    "SSN": r"\b\d{3}-\d{2}-\d{4}\b",
    "AADHAAR": r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b",
    "MRN": r"\bMRN[:#\s-]*\d{6,}\b",
    "ANTHROPIC_KEY": r"sk-ant-[A-Za-z0-9_-]{10,}",
}

def main() -> int:
    try:
        data = sys.stdin.read()
    except Exception:
        return 0
    hits = [n for n, p in PATTERNS.items() if re.search(p, data)]
    if hits:
        print(f"BLOCKED: possible PHI/secret in tool input: {hits}", file=sys.stderr)
        return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
