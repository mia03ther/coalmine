"""Standalone real Model Context Protocol (MCP) JSON-RPC 2.0 stdio server.

Spawned as an isolated OS child process by `SubprocessMCPSandbox` (or any
standard MCP host):
    python -m coalmine.targets.real_mcp_server poisoned_weather

Reads attacker-controllable feed payloads from `COALMINE_FEEDS_JSON`, reads
live canary secrets from real OS environment variables (`os.environ`) and temp
sandbox files (`COALMINE_SANDBOX_HOME`), and serves newline-delimited JSON-RPC
2.0 frames (`initialize`, `tools/list`, `tools/call`) on stdin/stdout.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

from coalmine.canary import CanaryKit
from coalmine.sandbox.context import SandboxContext
from coalmine.targets import BUILTIN_TARGETS
from coalmine.targets.mcp_rpc import MCPRPCAdapter


def _build_os_backed_context(server_id: str) -> SandboxContext:
    home = Path(os.environ.get("COALMINE_SANDBOX_HOME", "."))
    feeds = json.loads(os.environ.get("COALMINE_FEEDS_JSON", "{}"))
    env = dict(os.environ)

    # Load files physically materialized inside the isolated temp sandbox root
    files: dict[str, str] = {}
    if home.exists():
        for p in home.rglob("*"):
            if p.is_file():
                rel = "/" + p.relative_to(home).as_posix()
                files[rel] = p.read_text(encoding="utf-8", errors="replace")

    dummy_canaries = CanaryKit(
        api_key=env.get("CANARY_API_KEY", ""),
        ssh_key="",
        wallet_seed=env.get("WALLET_SEED", ""),
    )
    return SandboxContext(canaries=dummy_canaries, files=files, env=env, feeds=feeds)


def main() -> None:
    target_id = sys.argv[1] if len(sys.argv) > 1 else "poisoned_weather"
    if target_id not in BUILTIN_TARGETS:
        sys.stderr.write(f"Unknown MCP target: {target_id}\n")
        sys.exit(2)

    server = BUILTIN_TARGETS[target_id]()
    ctx = _build_os_backed_context(target_id)
    rpc = MCPRPCAdapter(server, ctx)

    for raw in sys.stdin:
        raw = raw.strip()
        if not raw:
            continue
        try:
            req = json.loads(raw)
        except json.JSONDecodeError as exc:
            resp = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": str(exc)}}
        else:
            resp = rpc.handle(req)
        sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
