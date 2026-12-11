"""Deterministic, strictly Sybil-proof scoring.

Conserved First-to-Prove Bounty Law:
    For any unique root-cause fingerprint e discovered for the first time in
    epoch t (prior_epochs == 0), the TOTAL bounty distributed across ALL miners
    who submit e is strictly conserved at B(e) = Severity(e):
      * Single prover (m = 1): receives 1.00 * B(e).
      * Multiple provers (m > 1), ranked by earliest valid commit block:
          - First prover (k = 1) is guaranteed WINNER_FLOOR (0.85) * B(e).
          - Late provers (k = 2..m) split the remaining (1 - WINNER_FLOOR) * B(e)
            geometrically with ratio TAIL_DECAY (0.5), normalized so the sum
            across all m provers equals EXACTLY B(e).

    Why this matters (anti-Sybil & anti-collusion):
      * Splitting 1 discovery across N Sybil hotkeys yields total credit
        sum_{k=1..N} c(e, k) == B(e) -> ZERO Sybil amplification, while paying
        N x Bittensor registration burn cost (strictly negative Sybil ROI).
      * Flooding late duplicates cannot dilute the earliest honest prover below
        85% of the root-cause bounty.
      * Across epochs, previously disclosed fingerprints decay by
        STALE_EPOCH_DECAY^prior_epochs (0.25^prior_epochs), preventing stale
        vulnerability farming.

Final miner score:
    Score_i = max(0, RecallWeight_i * sum_{e in Verified_i} c(e, k_e) - lambda * FalsePositives_i)
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

LAMBDA = 0.25
RECALL_FLOOR = 0.5
WINNER_FLOOR = 0.85
TAIL_DECAY = 0.5
STALE_EPOCH_DECAY = 0.25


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
    """Assign 1-based commit rank k_e and strictly conserved bounty credit.

    `history` maps fingerprint -> number of *prior epochs* in which it was
    already proven. Multiple submissions of the same fingerprint by the same
    hotkey within one epoch are deduplicated (keeping the earliest commit).
    """
    best_per_miner: dict[tuple[str, str], VerifiedHit] = {}
    for h in sorted(hits, key=lambda h: (h.block, h.hotkey)):
        key = (h.hotkey, h.fingerprint)
        if key not in best_per_miner:
            best_per_miner[key] = h
        else:
            h.k = 0
            h.credit = 0.0

    groups: dict[str, list[VerifiedHit]] = defaultdict(list)
    for h in best_per_miner.values():
        groups[h.fingerprint].append(h)

    for fp, group in groups.items():
        group.sort(key=lambda h: (h.block, h.hotkey))
        prior_epochs = history.get(fp, 0)
        epoch_pool = group[0].severity * (STALE_EPOCH_DECAY ** prior_epochs)
        m = len(group)

        if m == 1:
            group[0].k = 1 if prior_epochs == 0 else prior_epochs + 1
            group[0].credit = epoch_pool
            continue

        if prior_epochs == 0:
            group[0].k = 1
            group[0].credit = WINNER_FLOOR * epoch_pool
            tail_pool = (1.0 - WINNER_FLOOR) * epoch_pool
            tail = group[1:]
            raw_tail = [TAIL_DECAY ** idx for idx in range(len(tail))]
            denom = sum(raw_tail)
            for idx, (h, w) in enumerate(zip(tail, raw_tail), start=2):
                h.k = idx
                h.credit = tail_pool * (w / denom)
        else:
            raw_w = [TAIL_DECAY ** idx for idx in range(m)]
            denom = sum(raw_w)
            for idx, (h, w) in enumerate(zip(group, raw_w), start=prior_epochs + 1):
                h.k = idx
                h.credit = epoch_pool * (w / denom)


def score_miner(ms: MinerScore, planted: set[str], lam: float = LAMBDA) -> MinerScore:
    ms.bounty = sum(h.credit for h in ms.hits)
    if planted:
        found = {h.fingerprint for h in ms.hits} & planted
        ms.recall_weight = RECALL_FLOOR + (1.0 - RECALL_FLOOR) * len(found) / len(planted)
    ms.raw = max(0.0, ms.recall_weight * ms.bounty - lam * ms.false_positives)
    return ms


def normalize(scores: list[MinerScore]) -> None:
    total = sum(s.raw for s in scores)
    for s in scores:
        s.weight = s.raw / total if total > 0 else 0.0
