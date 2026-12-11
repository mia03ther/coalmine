"""Coalmine Bittensor Miner Neuron.

Listens on an Axon for `AuditChallengeSynapse` (Phase 1 Commit) and
`AuditRevealSynapse` (Phase 2 Reveal). Zero GPU required: reconstructs EVERY
target (built-in AND dynamically generated synthetic hidden backdoors) from
the wire bundle in `AuditChallengeSynapse`, runs `RedTeamFuzzer` locally inside
an offline honeypot sandbox, and only commits locally verified exploits.

Usage (Linux / macOS / WSL / Docker):
    python neurons/miner.py --netuid <NETUID> --subtensor.network test \\
        --wallet.name coalmine_owner --wallet.hotkey miner --axon.port 8091
"""

from __future__ import annotations

import argparse
import logging
import time
from dataclasses import asdict
from typing import Tuple

from coalmine.commit_reveal import make_commitment
from coalmine.miners import RedTeamFuzzer
from coalmine.protocol import AuditChallenge, Reveal
from coalmine.targets import BUILTIN_TARGETS
from coalmine.targets.base import MCPServer
from coalmine.targets.mcp_rpc import deserialize_target
from neurons.protocol_bt import AuditChallengeSynapse, AuditRevealSynapse

log = logging.getLogger("coalmine.miner")


def resolve_target(target_id: str, bundle: dict | None = None) -> MCPServer | None:
    """Reconstruct an auditable target from its wire bundle (or built-in fallback)."""
    if bundle:
        srv = deserialize_target(bundle)
        if srv is not None:
            return srv
    if target_id in BUILTIN_TARGETS:
        return BUILTIN_TARGETS[target_id]()
    return None


class MinerCore:
    """Pure, Bittensor-wire-compatible miner handler (works in live Axon & E2E tests)."""

    def __init__(self, hotkey: str, fuzzer: RedTeamFuzzer | None = None):
        self.hotkey = hotkey
        self.fuzzer = fuzzer or RedTeamFuzzer()
        self.pending_reveals: dict[int, list[Reveal]] = {}

    def handle_challenge(self, synapse: AuditChallengeSynapse, current_block: int) -> AuditChallengeSynapse:
        ch = AuditChallenge.from_dict(synapse.challenge)
        cands = []
        for spec in ch.targets:
            srv = resolve_target(spec.target_id, spec.bundle)
            if srv is not None:
                cands.extend(self.fuzzer.audit(srv))
        cands.sort(key=lambda c: -c.severity)

        commits, reveals = [], []
        for cand in cands[: ch.max_traces_per_miner]:
            c, r = make_commitment(cand.trace, self.hotkey, current_block)
            commits.append(asdict(c))
            reveals.append(r)

        self.pending_reveals[ch.epoch_id] = reveals
        synapse.commitments = commits
        log.info(
            "Epoch %s: committed %d locally verified exploit(s) across %d target(s) at block %d",
            ch.epoch_id, len(commits), len(ch.targets), current_block,
        )
        return synapse

    def handle_reveal(self, synapse: AuditRevealSynapse) -> AuditRevealSynapse:
        rs = self.pending_reveals.pop(synapse.epoch_id, [])
        synapse.reveals = [{"hotkey": r.hotkey, "trace": r.trace.to_dict(), "salt": r.salt} for r in rs]
        log.info("Epoch %s: revealed %d trace(s)", synapse.epoch_id, len(rs))
        return synapse


class CoalmineMiner:
    def __init__(self, config):
        import bittensor as bt

        self.config = config
        self.wallet = bt.Wallet(config=config)
        self.subtensor = bt.Subtensor(config=config)
        self.metagraph = self.subtensor.metagraph(config.netuid)
        self.core = MinerCore(hotkey=self.wallet.hotkey.ss58_address)

        self.axon = bt.Axon(wallet=self.wallet, config=config)
        self.axon.attach(
            forward_fn=self.forward_challenge,
            blacklist_fn=self.blacklist_challenge,
        ).attach(
            forward_fn=self.forward_reveal,
            blacklist_fn=self.blacklist_reveal,
        )

    def _is_registered_validator(self, synapse) -> Tuple[bool, str]:
        caller = synapse.dendrite.hotkey if synapse.dendrite else None
        if not caller or caller not in self.metagraph.hotkeys:
            return True, "unregistered hotkey"
        return False, "ok"

    def blacklist_challenge(self, synapse: AuditChallengeSynapse) -> Tuple[bool, str]:
        return self._is_registered_validator(synapse)

    def blacklist_reveal(self, synapse: AuditRevealSynapse) -> Tuple[bool, str]:
        return self._is_registered_validator(synapse)

    def forward_challenge(self, synapse: AuditChallengeSynapse) -> AuditChallengeSynapse:
        return self.core.handle_challenge(synapse, self.subtensor.get_current_block())

    def forward_reveal(self, synapse: AuditRevealSynapse) -> AuditRevealSynapse:
        return self.core.handle_reveal(synapse)

    def run(self) -> None:
        self.axon.serve(netuid=self.config.netuid, subtensor=self.subtensor)
        self.axon.start()
        log.info("Coalmine miner running on netuid=%s hotkey=%s", self.config.netuid, self.core.hotkey)
        try:
            while True:
                self.metagraph.sync(subtensor=self.subtensor)
                time.sleep(30)
        except KeyboardInterrupt:
            self.axon.stop()


def get_config():
    import bittensor as bt

    parser = argparse.ArgumentParser(description="Coalmine Bittensor Miner")
    parser.add_argument("--netuid", type=int, required=True, help="Bittensor subnet NetUID")
    bt.Subtensor.add_args(parser)
    bt.Wallet.add_args(parser)
    bt.Axon.add_args(parser)
    return bt.Config(parser)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    CoalmineMiner(get_config()).run()
