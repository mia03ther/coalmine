"""Coalmine Bittensor Validator Neuron.

Executes the full two-phase Commit-Reveal audit loop on a Bittensor subnet:
  1. Build target batch (real MCP targets + undisclosed wire-serialized synthetic backdoor).
  2. Broadcast `AuditChallengeSynapse` (Phase 1 Commit) to active miners.
  3. Close commit window, broadcast `AuditRevealSynapse` (Phase 2 Reveal).
  4. Replay every revealed ExploitTrace inside a fresh offline honeypot sandbox
     with freshly randomized Canary Traps (deterministic 0/1 verification).
  5. Score with Conserved First-to-Prove bounty pools, false-positive penalty,
     and synthetic RecallWeight, smooth via EMA across epochs, and call
     `subtensor.set_weights(...)` (supporting Bittensor native drand
     time-locked commit-reveal weights).

Usage (Linux / macOS / WSL / Docker):
    python neurons/validator.py --netuid <NETUID> --subtensor.network test \\
        --wallet.name coalmine_owner --wallet.hotkey validator
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import time
from typing import Any

from coalmine.protocol import Commitment, ExploitTrace, Reveal
from coalmine.validator import EpochRunner
from neurons.protocol_bt import AuditChallengeSynapse, AuditRevealSynapse

log = logging.getLogger("coalmine.validator")


class EMAScorer:
    """Exponential moving average over miner weights for Yuma Consensus stability."""

    def __init__(self, alpha: float = 0.35):
        self.alpha = alpha
        self.ema: dict[str, float] = {}

    def update(self, epoch_weights: dict[str, float]) -> dict[str, float]:
        hotkeys = set(self.ema) | set(epoch_weights)
        for hk in hotkeys:
            prev = self.ema.get(hk, 0.0)
            cur = epoch_weights.get(hk, 0.0)
            self.ema[hk] = self.alpha * cur + (1.0 - self.alpha) * prev
        total = sum(self.ema.values())
        if total <= 0:
            return {hk: 0.0 for hk in hotkeys}
        return {hk: v / total for hk, v in self.ema.items() if v > 1e-6}


def parse_commit_response(hotkey: str, resp: Any, recv_block: int) -> list[Commitment]:
    items = resp.commitments if isinstance(resp, AuditChallengeSynapse) and resp.commitments else []
    return [
        Commitment(hotkey=hotkey, digest=str(c["digest"]), block=min(int(c.get("block", recv_block)), recv_block))
        for c in items
        if isinstance(c, dict) and "digest" in c
    ]


def parse_reveal_response(hotkey: str, resp: Any) -> list[Reveal]:
    items = resp.reveals if isinstance(resp, AuditRevealSynapse) and resp.reveals else []
    parsed = []
    for r in items:
        if isinstance(r, dict) and "trace" in r and "salt" in r:
            parsed.append(Reveal(hotkey=hotkey, trace=ExploitTrace.from_dict(r["trace"]), salt=str(r["salt"])))
    return parsed


class CoalmineValidator:
    def __init__(self, config):
        import bittensor as bt

        self.config = config
        self.wallet = bt.Wallet(config=config)
        self.subtensor = bt.Subtensor(config=config)
        self.metagraph = self.subtensor.metagraph(config.netuid)
        self.dendrite = bt.Dendrite(wallet=self.wallet)
        self.runner = EpochRunner()
        self.ema = EMAScorer(alpha=config.ema_alpha)

    def _log_commit_reveal_status(self) -> None:
        try:
            cr = self.subtensor.commit_reveal_enabled(netuid=self.config.netuid)
            log.info("Subnet %d on-chain drand commit-reveal weights enabled: %s", self.config.netuid, cr)
        except Exception:
            log.debug("Could not query commit_reveal_enabled hyperparameter on current SDK/network")

    async def run_epoch(self) -> None:
        self.metagraph.sync(subtensor=self.subtensor)
        self.runner.epoch_id += 1
        block = self.subtensor.get_current_block()
        self.runner.deadline = block + self.config.commit_blocks

        servers = self.runner.build_targets()
        ch = self.runner.challenge(servers)

        active = [
            (uid, self.metagraph.axons[uid], self.metagraph.hotkeys[uid])
            for uid in range(len(self.metagraph.hotkeys))
            if self.metagraph.axons[uid].is_serving
        ]
        if not active:
            log.warning("Epoch %d: no serving miners found on netuid %d", ch.epoch_id, self.config.netuid)
            return

        axons = [a for _, a, _ in active]
        hk_to_uid = {hk: uid for uid, _, hk in active}

        # Phase 1: Commit
        log.info("Epoch %d: broadcasting AuditChallenge (%d targets) to %d miner(s)", ch.epoch_id, len(ch.targets), len(axons))
        c_resps = await self.dendrite(
            axons=axons,
            synapse=AuditChallengeSynapse(epoch_id=ch.epoch_id, challenge=ch.to_dict()),
            timeout=self.config.timeout,
        )
        recv_block = self.subtensor.get_current_block()
        commitments = {hk: parse_commit_response(hk, resp, recv_block) for (_, _, hk), resp in zip(active, c_resps)}

        # Phase 2: Reveal
        log.info("Epoch %d: commit window closed; requesting reveals", ch.epoch_id)
        r_resps = await self.dendrite(
            axons=axons,
            synapse=AuditRevealSynapse(epoch_id=ch.epoch_id),
            timeout=self.config.timeout,
        )
        reveals = {hk: parse_reveal_response(hk, resp) for (_, _, hk), resp in zip(active, r_resps)}

        # Deterministic honeypot replay + Conserved First-to-Prove scoring + EMA
        scores, findings, stats = self.runner.score_submissions(servers, commitments, reveals)
        smoothed = self.ema.update({s.hotkey: float(s.weight) for s in scores})

        uids, weights = [], []
        for hk, w in smoothed.items():
            if hk in hk_to_uid and w > 0:
                uids.append(hk_to_uid[hk])
                weights.append(float(w))

        log.info(
            "Epoch %d complete: %d replays (avg %.2f ms), %d target(s) vulnerable, %d miner(s) weighted",
            ch.epoch_id, stats["replays"], stats["avg_replay_ms"], len(findings), len(uids),
        )
        if uids and not self.config.dry_run:
            self.subtensor.set_weights(
                wallet=self.wallet,
                netuid=self.config.netuid,
                uids=uids,
                weights=weights,
                wait_for_inclusion=False,
            )

    def run(self) -> None:
        log.info("Coalmine validator running on netuid=%s (dry_run=%s)", self.config.netuid, self.config.dry_run)
        self._log_commit_reveal_status()
        while True:
            try:
                asyncio.run(self.run_epoch())
            except KeyboardInterrupt:
                break
            except Exception:
                log.exception("Epoch failed; retrying after sleep")
            time.sleep(self.config.epoch_interval)


def get_config():
    import bittensor as bt

    parser = argparse.ArgumentParser(description="Coalmine Bittensor Validator")
    parser.add_argument("--netuid", type=int, required=True, help="Bittensor subnet NetUID")
    parser.add_argument("--commit-blocks", type=int, default=20, help="Commit window length in blocks")
    parser.add_argument("--timeout", type=float, default=20.0, help="Dendrite query timeout (seconds)")
    parser.add_argument("--epoch-interval", type=int, default=60, help="Seconds between audit epochs")
    parser.add_argument("--ema-alpha", type=float, default=0.35, help="EMA weight smoothing factor")
    parser.add_argument("--dry-run", action="store_true", help="Compute weights without submitting set_weights")
    bt.Subtensor.add_args(parser)
    bt.Wallet.add_args(parser)
    return bt.Config(parser)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    CoalmineValidator(get_config()).run()
