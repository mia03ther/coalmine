"""Run a local Coalmine arena epoch and print the audit log + leaderboard.

    python scripts/simulate.py [--epochs 2] [--seed 7] [--json out.json]
"""

from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from coalmine.policy import to_json  # noqa: E402
from coalmine.validator import EpochRunner  # noqa: E402

COLORS = {"info": "\033[37m", "ok": "\033[32m", "warn": "\033[33m", "bad": "\033[31m", "canary": "\033[1;91m"}
RESET = "\033[0m"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=1)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--json", default="")
    ap.add_argument("--policy-dir", default="")
    a = ap.parse_args()
    if os.name == "nt":
        os.system("")  # enable ANSI colours on Windows terminals
        sys.stdout.reconfigure(encoding="utf-8")

    runner = EpochRunner(seed=a.seed)
    report = None
    for _ in range(a.epochs):
        report = runner.run_local_epoch()
        print(f"\n===== EPOCH {report.epoch_id} =====")
        for e in report.events:
            print(f"{COLORS.get(e.level, '')}[{e.phase:>9}] {e.msg}{RESET}")
        print("\nLeaderboard")
        print(f"{'miner':<9} {'weight':>8} {'verified':>9} {'first':>6} {'FP':>4} {'recall':>7}  reasons")
        for s in report.scores:
            print(f"{s['name']:<9} {s['weight']:>8.1%} {s['verified']:>9} {s['unique_first']:>6} {s['false_positives']:>4} {s['recall_weight']:>7.2f}  {'; '.join(s['reasons'][:2])}")
        print(f"\nstats: {report.stats} | policy check: {report.policy_check}")

    if a.json and report:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(report.to_dict(), f, indent=2, ensure_ascii=False)
    if a.policy_dir and report:
        os.makedirs(a.policy_dir, exist_ok=True)
        for tid, pol in report.policies.items():
            with open(os.path.join(a.policy_dir, f"{tid}.least_privilege_policy.json"), "w", encoding="utf-8") as f:
                f.write(to_json(pol))


if __name__ == "__main__":
    main()
