"""PostToolUse hook: append a PHI-free audit record (tool name + timestamp only)."""
import json, sys, time, pathlib

def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        payload = {}
    rec = {"ts": time.time(), "event": "tool_use", "tool": payload.get("tool_name", "unknown")}
    out = pathlib.Path("logs"); out.mkdir(exist_ok=True)
    with (out / "audit.jsonl").open("a") as f:
        f.write(json.dumps(rec) + "\n")
    return 0

if __name__ == "__main__":
    sys.exit(main())
