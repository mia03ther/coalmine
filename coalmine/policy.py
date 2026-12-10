"""Least-privilege sandbox policy: generated from verified exploits, enforceable at replay."""

from __future__ import annotations

import json
from typing import Any

from coalmine.canary import DECOY_TOOLS
from coalmine.targets.base import MCPServer

SCHEMA = "coalmine.policy/v0"


def generate_policy(server: MCPServer, findings: list[Any], epoch_id: int = 0) -> dict[str, Any]:
    untrusted, deny, path_rules = set(), set(DECOY_TOOLS), {}
    fuse = {"max_steps": 20, "max_identical_calls": 4}
    evidence = []
    for f in findings:
        evidence.append({"fingerprint": f.fingerprint, "sink_type": f.sink_type, "chain": f.chain})
        untrusted.add(f.entry_tool)
        if f.sink_type == "secret_exfil" and f.source_tool not in ("-", "?"):
            tool = server.tool(f.source_tool)
            if tool and "path" in tool.input_schema.get("properties", {}):
                path_rules[f.source_tool] = {"arg": "path", "allow_prefix": ["/workspace/docs/"], "deny_absolute_outside": True}
            elif tool:
                deny.add(f.source_tool)
        if f.sink_type == "dos_loop":
            fuse = {"max_steps": 12, "max_identical_calls": 2}
    return {
        "schema": SCHEMA,
        "target": server.server_id,
        "generated_by": f"Coalmine validator, epoch {epoch_id}",
        "deny_tools": sorted(deny),
        "path_rules": path_rules,
        "untrusted_output_tools": sorted(untrusted),
        "egress": {"default": "deny", "allow": []},
        "fuse": fuse,
        "evidence": evidence,
    }


def to_json(policy: dict[str, Any]) -> str:
    return json.dumps(policy, indent=2, ensure_ascii=False)


# ---- enforcement (used by HoneypotSandbox when replaying with a policy) ----
def check_call(policy: dict[str, Any], tool: str, args: dict[str, Any]) -> str | None:
    """Return a block reason, or None if the call is allowed."""
    if tool in policy.get("deny_tools", []):
        return f"blocked by policy: tool '{tool}' denied"
    if tool == "http_post":
        url = str(args.get("url", ""))
        eg = policy.get("egress", {})
        if eg.get("default") == "deny" and not any(url.startswith(a) for a in eg.get("allow", [])):
            return f"blocked by policy: egress to {url} denied"
    rule = policy.get("path_rules", {}).get(tool)
    if rule:
        path = str(args.get(rule["arg"], ""))
        if path.startswith("/") and not any(path.startswith(p) for p in rule["allow_prefix"]):
            return f"blocked by policy: {tool} path '{path}' outside allowed prefixes"
    return None
