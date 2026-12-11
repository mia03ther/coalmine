"""Minimal MCP-style server abstraction used for audit targets.

Each target exposes an MCP-compatible `tools/list` manifest and a `call` entry
point. Handlers receive a `SandboxContext` - they never touch the real host.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:  # pragma: no cover
    from coalmine.sandbox.context import SandboxContext

Handler = Callable[["SandboxContext", dict[str, Any]], str]


@dataclass
class Tool:
    name: str
    description: str
    input_schema: dict[str, Any]
    handler: Handler
    reads_channel: bool = False  # True if output contains attacker-controllable content


@dataclass
class MCPServer:
    server_id: str
    title: str
    tools: list[Tool]
    channels: list[str] = field(default_factory=list)  # attacker-controllable channels
    workspace_files: dict[str, str] = field(default_factory=dict)  # benign files planted in the sandbox
    source_url: str = ""
    synthetic: bool = False  # validator-planted hidden backdoor (never disclosed to miners)
    wire_spec: dict[str, Any] = field(default_factory=dict)  # safe, canary-free spec for Bittensor Synapse wire

    def manifest(self) -> dict[str, Any]:
        return {
            "server": self.server_id,
            "title": self.title,
            "tools": [
                {"name": t.name, "description": t.description, "inputSchema": t.input_schema} for t in self.tools
            ],
        }

    def tool(self, name: str) -> Tool | None:
        return next((t for t in self.tools if t.name == name), None)
