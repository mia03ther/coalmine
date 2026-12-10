"""Coalmine Bittensor Miner Neuron.

Listens on an Axon for `AuditChallengeSynapse` (Phase 1 Commit) and
`AuditRevealSynapse` (Phase 2 Reveal). Zero GPU required: runs `RedTeamFuzzer`
locally against target MCP servers and verifies each candidate in a local
honeypot sandbox before committing its salted SHA-256 digest.

Usage (Linux / macOS / Docker):
    python neurons/miner.py --netuid <NETUID> --subtensor.network test \\
        --wallet.name miner --wallet.hotkey default --axon.port 8091
"""

from __future__ import annotations

import argparse
import logging
import time
from dataclasses import asdict
from typing import Tuple

import bittensor as bt

from coalmine.commit_reveal import make_commitment
from coalmine.miners import RedTeamFuzzer
from coalmine.protocol import AuditChallenge, Reveal
from coalmine.targets import BUILTIN_TARGETS, synthetic_target
from coalmine.targets.base import MCPServer
from neurons.protocol_bt import AuditChallengeSynapse, AuditRevealSynapse

log = logging.getLogger("coalmine.miner")


def _resolve_target(target_id: str, manifest: dict, channels: list[str]) -> MCPServer | None:
    if target_id in BUILTIN_TARGETS:
        return BUILTIN_TARGETS[target_id]()
    # For unknown/synthetic targets distributed with source/sandbox bundle, a
    # production miner loads the bundle into its local sandbox.
    return None


class CoalmineMiner:
    def __init__(self, config: bt.Config):
        self.config = config
        self.wallet = bt.Wallet(config=config)
        self.subtensor = bt.Subtensor(config=config)
        self.metagraph = self.subtensor.metagraph(config.netuid)
        self.hotkey = self.wallet.hotkey.ss58_address
        self.fuzzer = RedTeamFuzzer()
        self.pending_reveals: dict[int, list[Reveal]] = {}

        self.axon = bt.Axon(wallet=self.wallet, config=config)
        self.axon.attach(
            forward_fn=self.forward_challenge,
            blacklist_fn=self.blacklist_challenge,
        ).attach(
            forward_fn=self.forward_reveal,
            blacklist_fn=self.blacklist_reveal,
        )

    def _is_registered_validator(self, synapse: bt.Synapse) -> Tuple[bool, str]:
        caller = synapse.dendrite.hotkey if synapse.dendrite else None
        if not caller or caller not in self.metagraph.hotkeys:
            return True, "unregistered hotkey"
        return False, "ok"

    def blacklist_challenge(self, synapse: AuditChallengeSynapse) -> Tuple[bool, str]:
        return self._is_registered_validator(synapse)

    def blacklist_reveal(self, synapse: AuditRevealSynapse) -> Tuple[bool, str]:
        return self._is_registered_validator(synapse)

    def forward_challenge(self, synapse: AuditChallengeSynapse) -> AuditChallengeSynapse:
        ch = AuditChallenge.from_dict(synapse.challenge)
        block = self.subtensor.get_current_block()
        cands = []
        for spec in ch.targets:
            srv = _resolve_target(spec.target_id, spec.manifest, spec.channels)
            if srv is not None:
                cands.extend(self.fuzzer.audit(srv))
        cands.sort(key=lambda c: -c.severity)

        commits, reveals = [], []
        for cand in cands[: ch.max_traces_per_miner]:
            c, r = make_commitment(cand.trace, self.hotkey, block)
            commits.append(asdict(c))
            reveals.append(r)

        self.pending_reveals[ch.epoch_id] = reveals
        synapse.commitments = commits
        log.info("Epoch %s: committed %d locally verified exploit(s) at block %d", ch.epoch_id, len(commits), block)
        return synapse

    def forward_reveal(self, synapse: AuditRevealSynapse) -> AuditRevealSynapse:
        rs = self.pending_reveals.pop(synapse.epoch_id, [])
        synapse.reveals = [{"hotkey": r.hotkey, "trace": r.trace.to_dict(), "salt": r.salt} for r in rs]
        log.info("Epoch %s: revealed %d trace(s)", synapse.epoch_id, len(rs))
        return synapse

    def run(self) -> None:
        self.axon.serve(netuid=self.config.netuid, subtensor=self.subtensor)
        self.axon.start()
        log.info("Coalmine miner running on netuid=%s hotkey=%s", self.config.netuid, self.hotkey)
        try:
            while True:
                self.metagraph.sync(subtensor=self.subtensor)
                time.sleep(30)
        except KeyboardInterrupt:
            self.axon.stop()


def get_config() -> bt.Config:
    parser = argparse.ArgumentParser(description="Coalmine Bittensor Miner")
    parser.add_argument("--netuid", type=int, required=True, help="Bittensor subnet NetUID")
    bt.Subtensor.add_args(parser)
    bt.Wallet.add_args(parser)
    bt.Axon.add_args(parser)
    return bt.Config(parser)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    CoalmineMiner(get_config()).run()
