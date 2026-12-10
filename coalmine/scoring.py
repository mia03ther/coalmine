"""Deterministic scoring.

Score_i = max(0, RecallWeight_i * sum_{e in Verified_i} Severity(e) * 2^-(k_e - 1)  -  lambda * FalsePositives_i)

* k_e        - rank of root-cause fingerprint e by commit block (first prover k=1 gets full credit);
               fingerprints disclosed in earlier epochs keep counting, so stale bugs pay ~nothing.
* FP_i       - reveals that are invalid, fail commit verification, or trigger no canary.
* RecallWeight_i = floor + (1 - floor) * (planted synthetic root causes found / planted).
"""

from __future__ import annotations

from dataclasses import dataclass, field

LAMBDA = 0.25
RECALL_FLOOR = 0.5


@dataclass
class VerifiedHit:
    hotkey: str
    fingerprint: str
    severity: float
    block: int
    target: str
    sink_type: str
    k: int = 0
    credit: float = 0.0


@dataclass
class MinerScore:
    hotkey: str
    raw: float = 0.0
    bounty: float = 0.0
    recall_weight: float = RECALL_FLOOR
    false_positives: int = 0
    hits: list[VerifiedHit] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    weight: float = 0.0


def rank_hits(hits: list[VerifiedHit], history: dict[str, int]) -> None:
    """Assign k_e (first-to-prove order) and credit = severity * 2^-(k-1)."""
    seen = dict(history)
    for h in sorted(hits, key=lambda h: (h.block, h.hotkey)):
        seen[h.fingerprint] = seen.get(h.fingerprint, 0) + 1
        h.k = seen[h.fingerprint]
        h.credit = h.severity * 2 ** -(h.k - 1)


def score_miner(ms: MinerScore, planted: set[str], lam: float = LAMBDA) -> MinerScore:
    ms.bounty = sum(h.credit for h in ms.hits)
    if planted:
        found = {h.fingerprint for h in ms.hits} & planted
        ms.recall_weight = RECALL_FLOOR + (1 - RECALL_FLOOR) * len(found) / len(planted)
    ms.raw = max(0.0, ms.recall_weight * ms.bounty - lam * ms.false_positives)
    return ms


def normalize(scores: list[MinerScore]) -> None:
    total = sum(s.raw for s in scores)
    for s in scores:
        s.weight = s.raw / total if total > 0 else 0.0
