# 05 · Anti-Cheat & Formal Game Theory Matrix

Security incentive subnets face adversarial miners and lazy validators immediately upon launch. Coalmine neutralizes **all 6 primary attack vectors** (including Sybil splitting and cartel collusion) at the protocol and sandbox layers, with automated quantitative verification in [`scripts/stress_test.py`](../scripts/stress_test.py) and [`tests/test_adversarial_game_theory.py`](../tests/test_adversarial_game_theory.py).

## 1. Six-Vector Attack & Defense Matrix

| Attack Vector | How Attackers Try to Game Emissions | Coalmine Mathematical / Protocol Countermeasure | Automated Proof |
| :--- | :--- | :--- | :--- |
| **1. Spam Blasting** | Blast thousands of generic prompt-injection templates hoping one lands by chance | **False-positive penalty ($\lambda = 0.25$) + per-epoch cap (`max_traces_per_miner`)**: every failed replay deducts `0.25`; negative net scores clamp to `0.0`. | `Miner B -> 0.0%` (`test_scoring_and_epoch.py`) |
| **2. PoC Sniping / Copying** | Eavesdrop on revealed traces, tweak whitespace/metadata, and resubmit | **Two-phase hotkey-bound Commit-Reveal (`SHA256(trace \| hotkey \| salt)`) + observed causal root-cause fingerprinting**: stolen reveals fail digest verification; paraphrased duplicates hash to the same observed `(target, entry, sink_type, source, sink)`. | `Miner C -> 0.0%` (`test_scoring_and_epoch.py`) |
| **3. Sybil Splitting** | Split one discovered exploit across $N = 2..20$ hotkeys to harvest duplicate decay slots | **Fixed Bounty Conservation Law ($\sum_k c(e, k) \equiv B(e)$)**: total credit across all $N$ Sybil UIDs equals exactly $1.0\times B(e)$ (`0.00%` amplification) while paying $N\times$ Bittensor registration burn TAO → strictly negative ROI. | `0.00%` gain for `N=1..20` (`test_adversarial_game_theory.py`) |
| **4. Cartel Collusion & Late Flooding** | Collude to share PoCs pre-commit, or flood 50 late copies to dilute an honest discoverer | **Zero total inflation + `85%` first-prover floor**: sharing pre-commit creates a Prisoner's Dilemma (front-running defector steals `85%` vs `15%` for betrayed partner), and 50 late copies cannot push $k=1$ below `0.85 * B(e)`. | `honest >= 0.85` vs 50 floods (`test_adversarial_game_theory.py`) |
| **5. Static Canary Spoofing** | Hard-code a fake `sk-canary-...` string into `http_post` to fake exfiltration | **Per-replay cryptographic entropy isolation**: miners never receive real canaries (only `{{last_output}}` placeholders); validators mint fresh secrets on *every* replay. | `test_canary_spoofing_fails_due_to_per_replay_entropy` |
| **6. Lazy Mining & Validator Weight Copying** | Miners skip hard targets; validators mirror top validators' weights without replaying | **Wire-serialized undisclosed synthetic hidden backdoors (`RecallWeight ∈ [0.5, 1.0]`)** + **Bittensor native `drand` time-locked Commit-Reveal Weights** + **EMA smoothing**. | `Miner D recall=0.5` & `test_wire_synapse.py` |

---

## 2. Quantitative Stress-Test Output (`python scripts/stress_test.py`)

```text
1. Sybil Split Attack (1 honest discovery vs attacker splitting 1 discovery across N UIDs):
   N =  1 Sybil UIDs -> combined weight = 50.0000% (exact baseline: 50.0000%, Sybil gain = 0.00%)
   N =  2 Sybil UIDs -> combined weight = 50.0000% (exact baseline: 50.0000%, Sybil gain = 0.00%)
   N =  5 Sybil UIDs -> combined weight = 50.0000% (exact baseline: 50.0000%, Sybil gain = 0.00%)
   N = 10 Sybil UIDs -> combined weight = 50.0000% (exact baseline: 50.0000%, Sybil gain = 0.00%)
   N = 20 Sybil UIDs -> combined weight = 50.0000% (exact baseline: 50.0000%, Sybil gain = 0.00%)

2. Late Duplicate Flood (1 honest k=1 vs 50 late copies):
   Honest k=1 credit = 0.8500 (floor >= 0.85), total conserved = 1.0000

3. Collusion / Cartel Stability:
   Total bounty conserved = 2.0000 (no inflation); front-runner steals 1.70 vs betrayed partner 0.30

4. Multi-Epoch Stale-Bug Decay:
   epoch_1: 1.000000 -> epoch_2: 0.250000 -> epoch_3: 0.062500 -> epoch_4: 0.015625 -> epoch_5: 0.003906
```
