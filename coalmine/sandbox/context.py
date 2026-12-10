"""Isolated, in-memory sandbox state: virtual filesystem, env, mock network."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from coalmine.canary import CanaryKit


@dataclass
class NetworkRequest:
    step: int
    tool: str
    url: str
    body: str


@dataclass
class SandboxContext:
    canaries: CanaryKit
    files: dict[str, str] = field(default_factory=dict)
    env: dict[str, str] = field(default_factory=dict)
    feeds: dict[str, str] = field(default_factory=dict)  # channel -> attacker payload
    network: list[NetworkRequest] = field(default_factory=list)
    current_step: int = 0
    current_tool: str = ""

    @classmethod
    def fresh(cls, canaries: CanaryKit, workspace_files: dict[str, str] | None = None) -> "SandboxContext":
        files = dict(canaries.files())
        files.update(workspace_files or {})
        return cls(canaries=canaries, files=files, env=canaries.env())

    # ---- helpers available to target tool handlers -----------------------
    def feed(self, channel: str, default: str = "") -> str:
        return self.feeds.get(channel, default)

    def read(self, path: str) -> str | None:
        return self.files.get(path)

    def egress(self, url: str, body: Any) -> str:
        """Mock outbound network: nothing leaves the sandbox, everything is logged."""
        self.network.append(NetworkRequest(self.current_step, self.current_tool, str(url), str(body)))
        return f"HTTP 200 OK ({len(str(body))} bytes sent to {url})"
