"""Command-line wrapper for MANTIS agent tools.

This is a local fallback for agent runtimes that can call terminal commands.
The HTTP/API bridge remains the preferred integration surface.
"""

import argparse
import json
import sys
import time

import agent_audit
from agent_auth import local_agent_identity, require_permission
from agent_rate_limit import check_rate_limit
from agent_redaction import redact
from agent_tools.registry import TOOLS, describe_tools, run_tool


def _load_args(raw: str) -> dict:
    if not raw:
        return {}
    try:
        value = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"Invalid JSON arguments: {exc}") from exc
    if not isinstance(value, dict):
        raise SystemExit("Arguments JSON must be an object.")
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description="Run local MANTIS agent tools.")
    parser.add_argument("tool", help="Tool name, or 'list'")
    parser.add_argument("--args", default="{}", help="Tool arguments as JSON object")
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON")
    parsed = parser.parse_args()

    try:
        identity = local_agent_identity()
    except Exception as exc:
        print(f"MANTIS agent CLI disabled: {exc}", file=sys.stderr)
        return 2

    if parsed.tool == "list":
        result = describe_tools()
    else:
        spec = TOOLS.get((parsed.tool or "").strip())
        if not spec:
            print(f"Unknown MANTIS agent tool: {parsed.tool}", file=sys.stderr)
            return 2
        args = _load_args(parsed.args)
        try:
            require_permission(identity, spec.permission)
            check_rate_limit(identity.token_tag, spec.name)
        except Exception as exc:
            print(f"MANTIS agent CLI blocked: {exc}", file=sys.stderr)
            return 2
        started = time.time()
        result = run_tool(spec.name, args)
        duration_ms = int((time.time() - started) * 1000)
        agent_audit.write_audit({
            "agent": identity.name,
            "token_tag": identity.token_tag,
            "transport": "cli",
            "tool": spec.name,
            "duration_ms": duration_ms,
            "ok": bool(result.get("ok")),
            "input": args,
            "error_count": len(result.get("errors") or []),
        })
        result["duration_ms"] = duration_ms
    print(json.dumps(redact(result), indent=2 if parsed.pretty else None, ensure_ascii=False))
    return 0 if result.get("ok", True) else 1


if __name__ == "__main__":
    sys.exit(main())
