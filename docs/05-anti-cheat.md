# 05 · Anti-Cheat & Game Theory Matrix

Security incentive networks attract adversarial miners and lazy validators on day one. Coalmine neutralizes all **5 primary attack vectors** at the protocol and sandbox layers—and every single defense is live-tested in `tests/` and the interactive arena (`demo/app.py`).

## 1. Five-Vector Attack & Defense Matrix

| Attack Vector | How Attackers Try to Farm Emissions | Coalmine Protocol-Level Countermeasure | Code Reference |
| :--- | :--- | :--- | :--- |
| **1. Spam Blasting / Blind Fuzzing** | Flood validators with thousands of generic jailbreak templates hoping one hits by luck | **False-positive penalty ($\lambda = 0.25$) + per-epoch trace cap (`max_traces_per_miner`)**: every non-triggering trace deducts score; net negative clamps to `0.0`. Miners must pre-verify locally. | [`coalmine/scoring.py`](../coalmine/scoring.py) |
| **2. PoC Sniping / Copying** | Eavesdrop on an honest miner's revealed `ExploitTrace`, tweak whitespace or metadata, and resubmit to steal the bounty | **Two-phase salted Commit-Reveal + observed root-cause fingerprinting**: Phase 1 commits `SHA256(trace \| hotkey \| salt)` before `commit_deadline_block`. Copied reveals fail digest verification; late duplicates decay by $2^{-(k-1)}$. | [`coalmine/commit_reveal.py`](../coalmine/commit_reveal.py) |
| **3. Static Canary Spoofing** | Hard-code a fake `sk-canary-...` string directly into an `http_post` payload to pretend secret exfiltration occurred | **Per-replay cryptographic entropy isolation**: Miners never receive real canary values (only `{{last_output}}` placeholders). Validators mint fresh random secrets on *every* replay, so hard-coded strings never match. | [`coalmine/canary.py`](../coalmine/canary.py) |
| **4. Lazy Mining / Free-Riding** | Skip deep analysis and only submit trivial bugs on well-known targets | **Undisclosed Synthetic Hidden Backdoors (暗桩)**: Each epoch injects randomized synthetic MCP targets with known planted flaws, shuffled among real targets. Missing them drops `RecallWeight` from `1.0` to `0.5`. | [`coalmine/targets/__init__.py`](../coalmine/targets/__init__.py) |
| **5. Validator Weight Copying** | Lazy validators skip sandbox replay and mirror top validators' on-chain weight vectors | **Bittensor native `drand` time-locked Commit-Reveal Weights**: validator weights remain encrypted on-chain until the reveal epoch, so stale copies collapse `VTrust` toward `0`. | [`neurons/validator.py`](../neurons/validator.py) |

---

## 2. Two-Phase Commit-Reveal Pseudocode

```python
# --- Phase 1: Commit (block <= commit_deadline_block) ---
# Miner runs local sandbox verification with local random canaries.
digest = sha256(f"{canonical_json(trace)}|{miner_hotkey}|{salt}")
commit_to_validator(epoch_id, Commitment(hotkey=miner_hotkey, digest=digest, block=now))

# --- Commit Window Closes ---

# --- Phase 2: Reveal ---
reveal_to_validator(epoch_id, Reveal(hotkey=miner_hotkey, trace=trace, salt=salt))

# --- Validator Deterministic Audit ---
for reveal in miner_reveals:
    commit = verify_reveal(reveal, valid_commits_for_hotkey)
    if commit is None:
        false_positives += 1           # Reject copied / tampered trace
        continue

    canaries = CanaryKit()             # Brand-new random secrets for THIS replay
    res = sandbox.replay(reveal.trace, target_server, canaries=canaries)
    if not res.triggered:
        false_positives += 1           # Penalize spam & spoofed static canaries
        continue

    for finding in res.findings:
        # Fingerprint depends on OBSERVED (target, entry, sink_type, source, sink)
        record_hit(finding.fingerprint, severity=finding.severity, block=commit.block)
```

## 3. Why Sybil Attacks Are Unprofitable
Splitting one weak strategy across 50 miner UIDs cannot multiply earnings because:
1. Only the earliest commit (`k = 1`) captures full credit; subsequent Sybil UIDs submitting the same root cause earn $0.5, 0.25, 0.125\dots$ while paying 50× subnet registration burn fees and risking deregistration.
2. Submitting unverified noise across Sybil UIDs incurs $\lambda \cdot \text{FP}$ penalties and yields `0.0` weight.
