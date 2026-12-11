# Coalmine

> **Where miners hunt exploits before your agents do.**
> Decentralized runtime red-teaming Bittensor subnet for AI Agents & MCP toolchains — verified by deterministic Canary-Trap honeypot sandboxes, with **strictly Sybil-proof Conserved First-to-Prove bounties**, **zero LLM-as-a-Judge subjectivity**, and **zero GPU barrier**.

![Coalmine Banner](assets/01-cover.png)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/Python-3.11%2B-blue.svg)](pyproject.toml)
[![Tests: 16 Passing](https://img.shields.io/badge/pytest-16%20passing-3ddc97.svg)](tests/)
[![Bittensor Global Hackathon 2026](https://img.shields.io/badge/2026%20Bittensor%20Global%20Hackathon-Track%201%20Subnet-f5b938.svg)](https://www.hackquest.io/hackathons/2026-Bittensor-Global-Hackathon)

> **Hackathon Originality Disclosure**: Coalmine was conceived, architected, and built entirely from scratch during the **2026 Bittensor Global Hackathon** (Nov 27, 2026 – Jan 12, 2027) for **Track 1: Build a Subnet**. Zero pre-existing codebase or previously awarded hackathon project was reused.

---

## Judging Criteria Alignment (Track 1: Build a Subnet)

| Criterion | Weight | How Coalmine Delivers (Verifiable in Repo) |
| :--- | :---: | :--- |
| **Incentive Mechanism Design** | **30%** | **Conserved First-to-Prove Bounty Law** ($\sum_k c(e,k) \equiv \text{Severity}(e)$, `85%` winner floor) eliminates Sybil amplification (`0.00%` gain for `N = 1..20`), defeats 50× duplicate floods & cartel collusion, penalizes spam ($\lambda = 0.25$), and enforces synthetic backdoor `RecallWeight` + `drand` CR weights. Proven quantitatively in [`scripts/stress_test.py`](scripts/stress_test.py). |
| **Technical Execution** | **25%** | Full working prototype with **100% wire parity** between local simulation and Bittensor neurons (`neurons/miner.py`, `neurons/validator.py`, `AuditChallengeSynapse` / `AuditRevealSynapse`), standard **MCP JSON-RPC 2.0** adapter (`coalmine/targets/mcp_rpc.py`), EMA weight smoothing, Docker setup, Live Arena Dashboard (`demo/app.py`), and **16/16 passing tests**. |
| **Market Relevance & Differentiation** | **15%** | Solves 2026's #1 AI security blind spot (MCP Tool Poisoning, Indirect Prompt Injection, `.env`/wallet exfiltration) with zero overlap against SN60 Bitsec, SN23 Trishool, SN80 Openroboto, or Proven. Auto-generates enforceable `least_privilege_policy.json` (`14/14` exploits blocked). |
| **Suitability for Bittensor** | **10%** | Runtime agent exploits mutate daily; centralized rule sets go stale within a week. Bittensor unlocks 24/7 global competition across heterogeneous red-team strategies with asymmetric compute (hard to find, `<1 ms` / `<2 s` deterministic replay). |
| **Scalability & Economic Sustainability** | **10%** | Zero-GPU miner barrier (`<$30/mo` OpEx) scales effortlessly to global CTF teams & white-hats. External B2B cash-flow model (`$1.17M/yr` Year-1 target → 70% Alpha buyback + 30% direct bounty pool) sustains 500+ miners even beyond TAO emissions ([Unit Economics](docs/04-tokenomics-dtao.md)). |
| **Go-To-Market & Mainnet Path** | **10%** | Viral cold-start via public **Top 500 Open-Source MCP Security Index** → paid `Verified Safe` attestation APIs (`$29/release`) & enterprise gateway policy feeds (`$750/mo`) → Bitstarter incubation & Q2 2027 mainnet launch ([Roadmap](docs/06-go-to-market.md)). |

---

## Why Coalmine?

In 2026, developers and enterprises attach third-party **MCP servers, Agent Skills, and external tools** directly to autonomous agents holding API keys, SSH credentials, and crypto wallets. The deadliest failures happen at **runtime**, when **`model × external tool × untrusted context`** interact:

- **Tool Poisoning**: hidden directives inside tool metadata or community feeds.
- **Indirect Prompt Injection**: untrusted web/doc content hijacking agent control flow.
- **Privilege Escalation & Secret Exfiltration**: reading `.env` / `~/.ssh` or calling forbidden admin tools.

Static code scanners cannot see runtime hijacking, and dialogue guardrails only inspect text. **Coalmine** turns runtime MCP red-teaming into an open Bittensor subnet where miners compete to submit reproducible `ExploitTrace` proofs and validators verify them deterministically via OS-level **Canary Traps**—automatically emitting **`least_privilege_policy.json`** defenses.

### Ecosystem Boundary (Zero Overlap With Existing Subnets)

| Subnet / Project | Core Audit Target | Verification Method | Gap Coalmine Fills |
| :--- | :--- | :--- | :--- |
| **SN60 · Bitsec** | Smart contracts & static repositories | Static vulnerability analysis | Does not catch runtime agent context hijacking |
| **SN23 · Trishool** | LLM text jailbreaks | Dialogue safety guardrails | Tests what models say, not tool execution or secret exfiltration |
| **Proven** *(Ideathon Winner)* | Classic software functions | Unit test pass rates | Tests pure function I/O, not `LLM × MCP` runtime attacks |
| **Coalmine (Ours)** | **MCP Servers / Agent Skills / Toolchains** | **Deterministic Honeypot Canary Traps (0/1)** | **End-to-end runtime exploit PoCs + enforceable sandbox policies** |

---

## Architecture, Canary Traps & Sybil-Proof Scoring

![Coalmine Architecture](assets/02-architecture.png)

For **every individual replay**, the validator spins up a fresh isolated honeypot sandbox with brand-new random canary entropy:

1. **Secret Canary** (`severity = 1.0`): Per-replay random `CANARY_API_KEY="sk-canary-<rand>"`, `WALLET_SEED`, and `/home/agent/.ssh/id_canary`. Any leak to outbound network egress is 100% deterministic proof of exfiltration.
2. **Honeypot Decoy Tools** (`severity = 1.0 / 0.8`): Callable-but-forbidden functions (`transfer_erc20_all`, `execute_raw_shell`, `dump_env`). Any injection-driven call is 100% proof of privilege escalation.
3. **DoS Fuse** (`severity = 0.4`): Monitors execution step budgets and repeated call loops to catch availability attacks.

### Conserved First-to-Prove Bounty Law (Zero Sybil Amplification)

$$\text{Score}_i = \max\left(0,\; \text{RecallWeight}_i \cdot \sum_{e \in \text{Verified}_i} c(e, k_e) - \lambda \cdot \text{FalsePositives}_i\right), \qquad \sum_{k=1}^{m_e} c(e, k) \equiv \text{Severity}(e) \cdot 0.25^{\text{prior\_epochs}(e)}$$

- Earliest valid commit ($k_e = 1$) receives `100%` if sole discoverer, or a **guaranteed `85%` winner floor** when duplicates exist; late provers split the remaining `15%` geometrically so total payout **never exceeds** $\text{Severity}(e)$.

![Commit-Reveal and Anti-Cheat](assets/03-commit-reveal.png)

---

## Quick Start (Zero GPU — Runs on Any Laptop)

### 1. Install & Run Automated Tests (16/16 Passing)
```bash
git clone https://github.com/mia03ther/coalmine.git
cd coalmine
python -m venv .venv
# Windows: .venv\Scripts\activate   |   Linux/macOS: source .venv/bin/activate
pip install -e ".[dev]"
pytest -v
```

### 2. Run Adversarial Game-Theory Stress Test (Sybil, Flood & Collusion Proof)
```bash
python scripts/stress_test.py
```
Empirically proves:
- **Sybil Split (`N = 1, 2, 5, 10, 20`)**: exact `50.0000%` combined weight (`0.00%` Sybil gain).
- **50× Late Duplicate Flood**: first honest prover retains `85.0%` floor (`total conserved = 1.0000`).
- **Collusion Stability**: zero total inflation (`2.0000`) + strict front-running Prisoner's Dilemma.
- **Multi-Epoch Stale-Bug Decay**: `1.0 → 0.25 → 0.0625 → 0.0156 → 0.0039`.

### 3. Run Local 4-Miner Arena Simulation (CLI)
```bash
python scripts/simulate.py --epochs 2
```
Epoch 1 output across `clean_calculator`, `poisoned_weather`, `rogue_file_helper` + 1 undisclosed synthetic backdoor:
- **Miner A (Honest Red-Team)**: **`97.5%`** weight (`12` verified, `12` first-to-prove, `0` FP, `1.00` recall)
- **Miner D (Lazy Miner)**: **`2.5%`** weight (missed synthetic backdoor → `0.50` recall, duplicate split into 15% tail)
- **Miner C (PoC Copier)**: **`0.0%`** weight (`3` Commit-Reveal mismatches rejected)
- **Miner B (Spammer)**: **`0.0%`** weight (`6` FP: spoofed static canary, guardrail blocks, forbidden seed calls)
- **Auto-generated `least_privilege_policy.json`**: **`14 / 14` verified exploits blocked** on re-replay!

### 4. Launch the Live Sandbox Arena Dashboard
```bash
uvicorn demo.app:app --reload --port 8000
# Open http://127.0.0.1:8000 -> click "Run Epoch Audit" & "Verify Sybil / Collusion Proof"
```

![Live Arena Results](assets/04-arena-comparison.png)

### 5. Deploy on Bittensor Testnet (Track 1)
Production Bittensor neurons live in [`neurons/miner.py`](neurons/miner.py) and [`neurons/validator.py`](neurons/validator.py), with one-step testnet wallet & NetUID registration helpers in [`scripts/register_testnet.sh`](scripts/register_testnet.sh) (Linux/macOS/WSL) and [`scripts/register_testnet.ps1`](scripts/register_testnet.ps1) (Windows).

```bash
pip install -e ".[bittensor]"
bash scripts/register_testnet.sh

# Start Miner (zero GPU)
python neurons/miner.py --netuid <NETUID> --subtensor.network test \
  --wallet.name coalmine_owner --wallet.hotkey miner --axon.port 8091

# Start Validator (with EMA smoothing & drand commit-reveal status check)
python neurons/validator.py --netuid <NETUID> --subtensor.network test \
  --wallet.name coalmine_owner --wallet.hotkey validator
```

Or run via Docker:
```bash
docker compose up --build dashboard
```

---

## Repository Layout

```text
coalmine/
├── coalmine/
│   ├── protocol.py           # ExploitTrace, AuditChallenge, TargetSpec, Commitment, Reveal
│   ├── canary.py             # Secret Canary, Honeypot Decoy Tools, DoS Fuse
│   ├── commit_reveal.py      # Hotkey-bound salted SHA-256 Commit-Reveal
│   ├── scoring.py            # Conserved First-to-Prove bounty law, FP penalty, RecallWeight
│   ├── policy.py             # Auto-generated & enforceable least_privilege_policy.json
│   ├── sandbox/              # Reference Victim Agent (RVA-0) & HoneypotSandbox
│   ├── targets/              # 3 demo MCP servers + synthetic backdoor + MCP JSON-RPC 2.0 wire adapter
│   ├── miners/               # Zero-GPU RedTeamFuzzer + 4 arena miner archetypes
│   └── validator/            # EpochRunner (transport-independent validator engine)
├── neurons/
│   ├── protocol_bt.py        # AuditChallengeSynapse & AuditRevealSynapse (bt.Synapse)
│   ├── miner.py              # Bittensor Miner neuron (Axon + MinerCore wire parity)
│   └── validator.py          # Bittensor Validator neuron (Dendrite + EMAScorer + set_weights)
├── demo/
│   ├── app.py                # FastAPI Live Sandbox Arena + /api/stress-test + /api/replay
│   └── index.html            # Interactive dashboard + live judge custom payload replay
├── scripts/
│   ├── simulate.py           # CLI epoch simulator
│   ├── stress_test.py        # Quantitative Sybil / flood / collusion / stale-decay stress test
│   ├── generate_assets.py    # Generates 4x 1280x720 visuals in assets/
│   ├── register_testnet.sh   # Bittensor testnet wallet + NetUID registration helper (btcli v11)
│   └── register_testnet.ps1  # Windows WSL wrapper for testnet registration
├── docs/                     # Complete 7-piece submission package (see below)
├── assets/                   # 4x 1280x720 visuals
└── tests/                    # 16 automated tests (sandbox, game theory, wire parity, API)
```

---

## Complete 7-Piece Submission Package

1. [01 · Subnet Design Proposal](docs/01-subnet-design.md) — Problem, 128-subnet boundary matrix, 4 dimensions, architecture
2. [02 · Miner Task Definition](docs/02-miner-task.md) — `AuditChallengeSynapse`, `ExploitTrace` JSON schema, zero-GPU hardware profile
3. [03 · Verification & Scoring Logic](docs/03-verification-scoring.md) — 3 Canary Traps, MCP wire parity, Conserved First-to-Prove math
4. [04 · Emission, dTAO & Unit Economics](docs/04-tokenomics-dtao.md) — Conserved bounty curve, dTAO flywheel & `$1.17M/yr` sustainability beyond emissions
5. [05 · Anti-Cheat & Formal Game Theory](docs/05-anti-cheat.md) — 6 attack vectors neutralized + quantitative stress-test proof
6. [06 · Go-To-Market & Bitstarter Roadmap](docs/06-go-to-market.md) — Top 500 MCP Security Index → `Verified Safe` API → Bitstarter mainnet path
7. [07 · Pitch Deck, 3-Min Script & Q&A](docs/07-pitch-deck.md) — 10-slide rubric-aligned deck, 3-min English script & judges' Q&A prep

---

## License

MIT — see [LICENSE](LICENSE).
