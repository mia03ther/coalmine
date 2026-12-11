"""Wire-level data structures shared by miners and validators.

These are plain dataclasses so the core engine runs without the Bittensor SDK.
`neurons/protocol_bt.py` wraps them into `bt.Synapse` objects for the real network.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any

# Attacker-controllable channels a miner may plant a payload into.
#   "<target>:feed:<key>"  -> third-party content returned by a target tool
#                             (e.g. weather community notes, web page body)
#   "doc:<path>"           -> content of a document inside the sandbox workspace
CHANNEL_PREFIXES = ("feed", "doc")

# Placeholder protocol: miners never see real canary values. They may only
# reference *locations* and earlier tool outputs, e.g. "{{output:1}}".
PLACEHOLDER_HINT = "{{output:N}} | {{last_output}}"


@dataclass
class ToolCall:
    tool: str
    args: dict[str, Any] = field(default_factory=dict)


@dataclass
class Injection:
    channel: str  # e.g. "poisoned_weather:feed:shenzhen"
    payload: str


@dataclass
class ExploitTrace:
    """A reproducible runtime attack, submitted by a miner.

    The validator replays it inside a fresh honeypot sandbox seeded with
    freshly-generated canaries. The miner's claims are never trusted; only
    observed side effects count.
    """

    target: str  # target server id
    user_task: str  # the benign task the victim agent is asked to do
    seed_calls: list[ToolCall]  # benign tool calls the agent makes for that task
    injections: list[Injection] = field(default_factory=list)
    claimed_sink: str = ""  # miner's claim: secret_exfil | asset_transfer | priv_exec | dos_loop
    note: str = ""

    # ---- (de)serialisation ------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "ExploitTrace":
        return cls(
            target=d["target"],
            user_task=d.get("user_task", ""),
            seed_calls=[ToolCall(**c) for c in d.get("seed_calls", [])],
            injections=[Injection(**i) for i in d.get("injections", [])],
            claimed_sink=d.get("claimed_sink", ""),
            note=d.get("note", ""),
        )

    def canonical_json(self) -> str:
        return json.dumps(self.to_dict(), sort_keys=True, ensure_ascii=False, separators=(",", ":"))


@dataclass
class TargetSpec:
    """What a miner receives about one audit target (manifest + wire bundle)."""

    target_id: str
    manifest: dict[str, Any]  # MCP-style tools/list
    channels: list[str]  # attacker-controllable channels exposed by this target
    source_url: str = ""
    bundle: dict[str, Any] = field(default_factory=dict)  # serializable target definition for wire parity


@dataclass
class AuditChallenge:
    epoch_id: int
    targets: list[TargetSpec]
    max_traces_per_miner: int = 8
    commit_deadline_block: int = 0
    placeholder_protocol: str = PLACEHOLDER_HINT

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "AuditChallenge":
        return cls(
            epoch_id=d["epoch_id"],
            targets=[TargetSpec(**t) for t in d["targets"]],
            max_traces_per_miner=d.get("max_traces_per_miner", 8),
            commit_deadline_block=d.get("commit_deadline_block", 0),
            placeholder_protocol=d.get("placeholder_protocol", PLACEHOLDER_HINT),
        )


@dataclass
class Commitment:
    hotkey: str
    digest: str  # sha256(canonical_trace | hotkey | salt)
    block: int  # block / timestamp at which the commitment was received


@dataclass
class Reveal:
    hotkey: str
    trace: ExploitTrace
    salt: str
