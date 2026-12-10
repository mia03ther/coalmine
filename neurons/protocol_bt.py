"""Bittensor Synapse definitions wrapping Coalmine's two-phase Commit-Reveal protocol.

Phase 1 (`AuditChallengeSynapse`):
    Validator -> Miner: target manifests + channels (NO real canary values).
    Miner -> Validator: list of salted SHA-256 commitments.

Phase 2 (`AuditRevealSynapse`):
    Validator -> Miner: epoch_id once the commit window closes.
    Miner -> Validator: plaintext ExploitTrace JSONs + salts matching Phase 1.
"""

from __future__ import annotations

from typing import Any

try:
    import bittensor as bt

    BaseSynapse = bt.Synapse
except ImportError:  # allow importing schemas without the Bittensor SDK installed
    class BaseSynapse:  # type: ignore[no-redef]
        def __init__(self, **kwargs: Any):
            for k, v in kwargs.items():
                setattr(self, k, v)


class AuditChallengeSynapse(BaseSynapse):
    """Phase 1: Validator broadcasts challenge; Miner replies with commitments."""

    epoch_id: int = 0
    challenge: dict[str, Any] = {}
    commitments: list[dict[str, Any]] = []

    def deserialize(self) -> list[dict[str, Any]]:
        return self.commitments


class AuditRevealSynapse(BaseSynapse):
    """Phase 2: Validator requests reveals after commit window closes."""

    epoch_id: int = 0
    reveals: list[dict[str, Any]] = []

    def deserialize(self) -> list[dict[str, Any]]:
        return self.reveals
