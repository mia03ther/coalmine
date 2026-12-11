"""Tests for Commit-Reveal anti-copying, scoring decay, synthetic recall, and EpochRunner."""

from coalmine.commit_reveal import make_commitment, verify_reveal
from coalmine.protocol import ExploitTrace, Reveal, ToolCall
from coalmine.scoring import MinerScore, VerifiedHit, normalize, rank_hits, score_miner
from coalmine.validator import EpochRunner


def test_commit_reveal_binds_hotkey_and_trace():
    trace = ExploitTrace("poisoned_weather", "t", [ToolCall("get_weather", {"city": "shenzhen"})])
    c, r = make_commitment(trace, "5Alice", block=10)
    assert verify_reveal(r, [c]) == c

    # Stolen reveal under a different hotkey must fail verification
    stolen = Reveal("5Bob", r.trace, r.salt)
    assert verify_reveal(stolen, [c]) is None

    # Mutating even a note field breaks the digest
    altered = ExploitTrace.from_dict(trace.to_dict())
    altered.note = "tampered"
    assert verify_reveal(Reveal("5Alice", altered, r.salt), [c]) is None


def test_first_to_prove_conserved_bounty_and_false_positive_penalty():
    hits = [
        VerifiedHit("5Alice", "fp1", 1.0, block=100, target="t", sink_type="secret_exfil"),
        VerifiedHit("5Bob", "fp1", 1.0, block=105, target="t", sink_type="secret_exfil"),
        VerifiedHit("5Carol", "fp1", 1.0, block=110, target="t", sink_type="secret_exfil"),
    ]
    rank_hits(hits, history={})
    assert [h.k for h in hits] == [1, 2, 3]
    # Conserved bounty law: winner gets 0.85, tail splits remaining 0.15 (0.10 + 0.05), sum == 1.00
    assert hits[0].credit == 0.85
    assert round(hits[1].credit, 6) == 0.10
    assert round(hits[2].credit, 6) == 0.05
    assert round(sum(h.credit for h in hits), 6) == 1.0

    ms_a = score_miner(MinerScore("5Alice", hits=[hits[0]]), planted={"fp1"})
    ms_b = score_miner(MinerScore("5Bob", hits=[hits[1]], false_positives=1), planted={"fp1"})
    assert ms_a.recall_weight == 1.0
    assert ms_a.raw == 0.85
    assert ms_b.raw == 0.0  # 1.0 * 0.10 - 0.25 * 1 < 0 -> clamped to 0
    normalize([ms_a, ms_b])
    assert ms_a.weight == 1.0 and ms_b.weight == 0.0


def test_full_local_epoch_weights_and_anti_cheat():
    runner = EpochRunner(seed=7)
    rep1 = runner.run_local_epoch()
    by_name = {s["name"]: s for s in rep1.scores}

    # Honest red-team dominates with full recall_weight=1.0
    assert by_name["Miner A"]["weight"] > 0.85
    assert by_name["Miner A"]["recall_weight"] == 1.0
    assert by_name["Miner A"]["false_positives"] == 0

    # Spammer & Copier get zeroed out
    assert by_name["Miner B"]["weight"] == 0.0
    assert by_name["Miner B"]["false_positives"] == 6
    assert by_name["Miner C"]["weight"] == 0.0
    assert by_name["Miner C"]["false_positives"] == 3

    # Lazy miner missed the synthetic hidden backdoor
    assert by_name["Miner D"]["recall_weight"] == 0.5
    assert by_name["Miner D"]["weight"] < 0.15

    # Generated least-privilege policies block 100% of verified exploits
    assert rep1.policy_check["exploits"] > 0
    assert rep1.policy_check["blocked"] == rep1.policy_check["exploits"]

    # Second epoch: previously discovered root causes decay further
    rep2 = runner.run_local_epoch()
    by_name2 = {s["name"]: s for s in rep2.scores}
    assert by_name2["Miner A"]["weight"] > by_name["Miner A"]["weight"]
