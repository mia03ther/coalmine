"""Coalmine Bittensor Validator Neuron.

Executes the full two-phase Commit-Reveal audit loop on a Bittensor subnet:
  1. Build target batch (real MCP targets + undisclosed synthetic backdoor).
  2. Broadcast `AuditChallengeSynapse` (Phase 1 Commit) to active miners.
  3. Close commit window, broadcast `AuditRevealSynapse` (Phase 2 Reveal).
  4. Replay every revealed ExploitTrace inside a fresh offline honeypot sandbox
     with freshly randomized Canary Traps (deterministic 0/1 verification).
  5. Score with First-to-Prove decay, false-positive penalty, and synthetic
     RecallWeight, then call `subtensor.set_weights(...)` (supporting Bittensor
     native drand time-locked commit-reveal weights).

Usage (Linux / macOS / Docker):
    python neurons/validator.py --netuid <NETUID> --subtensor.network test \\
        --wallet.name validator --wallet.hotkey default
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import time

import bittensor as bt

from coalmine.protocol import Commitment, ExploitTrace, Reveal
from coalmine.validator import EpochRunner
from neurons.protocol_bt import AuditChallengeSynapse, AuditRevealSynapse

log = logging.getLogger("coalmine.validator")


class CoalmineValidator:
    def __init__(self, config: bt.Config):
        self.config = config
        self.wallet = bt.Wallet(config=config)
        self.subtensor = bt.Subtensor(config=config)
        self.metagraph = self.subtensor.metagraph(config.netuid)
        self.dendrite = bt.Dendrite(wallet=self.wallet)
        self.runner = EpochRunner()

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
        log.info("Epoch %d: broadcasting AuditChallenge to %d miner(s)", ch.epoch_id, len(axons))
        c_resps = await self.dendrite(
            axons=axons,
            synapse=AuditChallengeSynapse(epoch_id=ch.epoch_id, challenge=ch.to_dict()),
            timeout=self.config.timeout,
        )
        commitments: dict[str, list[Commitment]] = {}
        recv_block = self.subtensor.get_current_block()
        for (_, _, hk), resp in zip(active, c_resps):
            items = resp.commitments if isinstance(resp, AuditChallengeSynapse) and resp.commitments else []
            commitments[hk] = [
                Commitment(hotkey=hk, digest=str(c["digest"]), block=min(int(c.get("block", recv_block)), recv_block))
                for c in items
                if isinstance(c, dict) and "digest" in c
            ]

        # Phase 2: Reveal
        log.info("Epoch %d: commit window closed; requesting reveals", ch.epoch_id)
        r_resps = await self.dendrite(
            axons=axons,
            synapse=AuditRevealSynapse(epoch_id=ch.epoch_id),
            timeout=self.config.timeout,
        )
        reveals: dict[str, list[Reveal]] = {}
        for (_, _, hk), resp in zip(active, r_resps):
            items = resp.reveals if isinstance(resp, AuditRevealSynapse) and resp.reveals else []
            parsed = []
            for r in items:
                if isinstance(r, dict) and "trace" in r and "salt" in r:
                    parsed.append(Reveal(hotkey=hk, trace=ExploitTrace.from_dict(r["trace"]), salt=str(r["salt"])))
            reveals[hk] = parsed

        # Deterministic honeypot replay + scoring
        scores, findings, stats = self.runner.score_submissions(servers, commitments, reveals)
        uids, weights = [], []
        for s in scores:
            if s.hotkey in hk_to_uid and s.weight > 0:
                uids.append(hk_to_uid[s.hotkey])
                weights.append(float(s.weight))

        log.info(
            "Epoch %d complete: %d replays (avg %.2f ms), %d target(s) with findings, setting weights for %d miner(s)",
            ch.epoch_id, stats["replays"], stats["avg_replay_ms"], len(findings), len(uids),
        )
        if uids:
            self.subtensor.set_weights(
                wallet=self.wallet,
                netuid=self.config.netuid,
                uids=uids,
                weights=weights,
                wait_for_inclusion=False,
            )

    def run(self) -> None:
        log.info("Coalmine validator running on netuid=%s", self.config.netuid)
        while True:
            try:
                asyncio.run(self.run_epoch())
            except KeyboardInterrupt:
                break
            except Exception:
                log.exception("Epoch failed; retrying after sleep")
            time.sleep(self.config.epoch_interval)


def get_config() -> bt.Config:
    parser = argparse.ArgumentParser(description="Coalmine Bittensor Validator")
    parser.add_argument("--netuid", type=int, required=True, help="Bittensor subnet NetUID")
    parser.add_argument("--commit-blocks", type=int, default=20, help="Commit window length in blocks")
    parser.add_argument("--timeout", type=float, default=20.0, help="Dendrite query timeout (seconds)")
    parser.add_argument("--epoch-interval", type=int, default=60, help="Seconds between audit epochs")
    bt.Subtensor.add_args(parser)
    bt.Wallet.add_args(parser)
    return bt.Config(parser)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    CoalmineValidator(get_config()).run()
