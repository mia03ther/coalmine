"""Adversarial game-theory tests proving Sybil, collusion, flood, and stale-bug resistance."""

import math

from scripts.stress_test import run_stress_tests


def test_sybil_splitting_has_zero_amplification():
    res = run_stress_tests()
    for n, weight in res["sybil_split_total_weight"].items():
        assert math.isclose(weight, 0.5, rel_tol=1e-9), f"Sybil N={n} amplified weight to {weight}"


def test_late_duplicate_flood_cannot_dilute_first_prover():
    lf = run_stress_tests()["late_flood_50"]
    assert lf["honest_first_prover_credit"] >= lf["floor_guarantee"]
    assert math.isclose(lf["total_bounty_conserved"], 1.0, rel_tol=1e-9)


def test_collusion_has_zero_inflation_and_strong_defection_incentive():
    cp = run_stress_tests()["collusion_prisoners_dilemma"]
    assert math.isclose(cp["collusion_total_conserved"], 2.0, rel_tol=1e-9)
    assert cp["front_run_defector_credit"] > cp["solo_each_credit"] > cp["betrayed_partner_credit"]


def test_stale_bugs_decay_below_one_percent_by_epoch_5():
    decay = run_stress_tests()["stale_bug_decay"]
    assert decay["epoch_1"] == 1.0
    assert decay["epoch_2"] == 0.25
    assert decay["epoch_5"] < 0.01
