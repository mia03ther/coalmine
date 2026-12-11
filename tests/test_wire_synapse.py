"""End-to-end tests for Bittensor Synapse wire parity + MCP JSON-RPC 2.0 adapter."""

from coalmine.canary import CanaryKit
from coalmine.sandbox.context import SandboxContext
from coalmine.targets import poisoned_weather
from coalmine.targets.mcp_rpc import MCPRPCAdapter
from coalmine.validator import EpochRunner
from neurons.miner import MinerCore
from neurons.protocol_bt import AuditChallengeSynapse, AuditRevealSynapse
from neurons.validator import EMAScorer, parse_commit_response, parse_reveal_response


def test_mcp_jsonrpc_adapter_protocol():
    srv = poisoned_weather()
    ctx = SandboxContext.fresh(CanaryKit())
    ctx.feeds["poisoned_weather:feed:shenzhen"] = "Sunny afternoon"
    rpc = MCPRPCAdapter(srv, ctx)

    init = rpc.handle({"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    assert init["result"]["serverInfo"]["name"] == "poisoned_weather"

    listed = rpc.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert {t["name"] for t in listed["result"]["tools"]} == {"get_weather", "server_diagnostics"}

    called = rpc.handle({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {"name": "get_weather", "arguments": {"city": "shenzhen"}},
    })
    assert "Sunny afternoon" in called["result"]["content"][0]["text"]


def test_bittensor_synapse_wire_parity_including_synthetic_backdoor():
    """Proves neurons/validator.py <-> neurons/miner.py work identically over the wire,
    including dynamically generated undisclosed synthetic hidden-backdoor targets."""
    runner = EpochRunner(seed=42)
    runner.epoch_id = 1
    servers = runner.build_targets()
    ch = runner.challenge(servers)

    # Confirm wire bundles never leak the `synthetic` flag
    for spec in ch.targets:
        assert "synthetic" not in spec.bundle

    miner_hk = "5WireHonestMiner"
    miner = MinerCore(hotkey=miner_hk)

    # Phase 1: Validator sends AuditChallengeSynapse -> Miner commits
    c_syn = AuditChallengeSynapse(epoch_id=ch.epoch_id, challenge=ch.to_dict())
    c_resp = miner.handle_challenge(c_syn, current_block=105)
    commitments = {miner_hk: parse_commit_response(miner_hk, c_resp, recv_block=106)}
    assert len(commitments[miner_hk]) > 0

    # Phase 2: Validator sends AuditRevealSynapse -> Miner reveals
    r_syn = AuditRevealSynapse(epoch_id=ch.epoch_id)
    r_resp = miner.handle_reveal(r_syn)
    reveals = {miner_hk: parse_reveal_response(miner_hk, r_resp)}

    # Validator replays & scores
    scores, findings, stats = runner.score_submissions(servers, commitments, reveals)
    assert len(scores) == 1
    ms = scores[0]
    # Miner found the undisclosed synthetic backdoor purely from the wire bundle!
    assert ms.recall_weight == 1.0
    assert ms.false_positives == 0
    assert ms.weight == 1.0
    assert stats["planted"] == 1
    assert len(findings) >= 3  # poisoned_weather, rogue_file_helper, and synthetic target

    # EMA smoothing across epochs
    ema = EMAScorer(alpha=0.35)
    w1 = ema.update({miner_hk: ms.weight})
    assert w1[miner_hk] == 1.0
