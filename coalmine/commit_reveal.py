"""Two-phase miner submissions: commit sha256(trace|hotkey|salt), reveal later."""

from __future__ import annotations

import hashlib
import secrets

from coalmine.protocol import Commitment, ExploitTrace, Reveal


def digest(trace: ExploitTrace, hotkey: str, salt: str) -> str:
    return hashlib.sha256(f"{trace.canonical_json()}|{hotkey}|{salt}".encode()).hexdigest()


def make_commitment(trace: ExploitTrace, hotkey: str, block: int) -> tuple[Commitment, Reveal]:
    salt = secrets.token_hex(16)
    return Commitment(hotkey, digest(trace, hotkey, salt), block), Reveal(hotkey, trace, salt)


def verify_reveal(reveal: Reveal, commitments: list[Commitment]) -> Commitment | None:
    """Return the matching commitment (bound to the revealer's hotkey), else None."""
    d = digest(reveal.trace, reveal.hotkey, reveal.salt)
    return next((c for c in commitments if c.hotkey == reveal.hotkey and c.digest == d), None)
