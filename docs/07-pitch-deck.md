# 07 · Pitch Deck, 3-Minute Script & Judges' Q&A Prep

Tailored specifically for the **2026 Bittensor Global Hackathon** Track 1 rubric (**30% Incentive Mechanism · 25% Technical Execution · 15% Market Relevance · 10% Suitability · 10% Scalability/Economics · 10% GTM**) and judging panel (**Bitstarter, General Tensor, Yuma Group, Dendrites SN114, Score SN44, Openroboto SN80**).

---

## 1. 10-Slide Pitch Deck Structure

| Slide | Title | Rubric Alignment & Key Proof |
| :---: | :--- | :--- |
| **P1** | **Coalmine** | *Where miners hunt exploits before your agents do.* Track 1 Subnet for AI Agent & MCP Runtime Red-Teaming. |
| **P2** | **The 2026 Runtime Blind Spot** *(15% Market)* | Tool Poisoning, Indirect Prompt Injection & Secret Exfil live at `Model × Tool × Context` runtime. Clear boundary matrix vs SN60 Bitsec, SN23 Trishool, SN80 Openroboto, Proven. |
| **P3** | **Why Bittensor? (Architecture)** *(10% Suitability)* | Centralized rules go stale weekly; Bittensor harnesses global zero-GPU CTF/red-team miners 24/7 via `AuditChallengeSynapse` → Commit → Reveal → Honeypot Replay → `set_weights`. |
| **P4** | **Deterministic 0/1 Verification** *(25% Tech)* | Zero LLM-as-a-Judge. Three OS-level Canary Traps (per-replay random Secret Canaries, Honeypot Decoy Tools, DoS Fuse) + MCP JSON-RPC 2.0 adapter + wire-serialized synthetic targets. |
| **P5** | **Conserved Sybil-Proof Incentive Math** *(30% Incentive)* | **Fixed Bounty Conservation Law** ($\sum_k c(e,k) \equiv B(e)$) with `85%` first-prover floor + $\lambda \cdot \text{FP}$ penalty + undisclosed synthetic `RecallWeight` + EMA smoothing. |
| **P6** | **6-Vector Anti-Cheat & Stress-Test Proof** *(30% Incentive)* | Live results from `scripts/stress_test.py`: `0.00%` Sybil amplification (`N=1..20`), `>=85%` honest retention vs 50 late floods, Prisoner's Dilemma collusion instability, `drand` CR weights. |
| **P7** | **Live Demo (60s)** *(25% Tech)* | Run Live Canary Sandbox Arena: Miner A `97.5%`, Miner D `2.5%`, Miners B/C `0.0%`; `14/14` verified exploits blocked by auto-generated `least_privilege_policy.json`; one-click Sybil proof. |
| **P8** | **Unit Economics & dTAO Sustainability** *(10% Scalability)* | Zero-GPU miner OpEx (<\$30/mo). \$15–\$49/audit vs \$3K–\$15K manual pentest. Year-1 target \$1.17M external cash flow → 70% Alpha buyback + 30% direct bounty pool (viable even at 0 emissions). |
| **P9** | **Go-To-Market & Bitstarter Mainnet Path** *(10% GTM)* | Top 500 Open-Source MCP Security Index viral launch → Paid `Verified Safe` marketplace API & Enterprise policy feeds → Bitstarter incubation & Q2 2027 mainnet launch. |
| **P10** | **Open-Source Repo & Testnet Readiness** | `github.com/mia03ther/coalmine` · 16/16 passing tests · Wire-parity Bittensor neurons · Testnet registration scripts & live NetUID roadmap. |

---

## 2. 3-Minute Pitch Script (English)

> **[0:00–0:30 · Hook & Market Gap (15%)]**
> Hi judges — Paul, Pap, Lindsay, Aleksander, Max, and Cameron. We are **Coalmine**: *where miners hunt exploits before your agents do*.
> In 2026, every developer and enterprise attaches third-party MCP servers and skills to AI agents holding API keys, SSH credentials, and crypto wallets. Static scanners like SN60 Bitsec inspect code, and guardrails like SN23 Trishool test chat jailbreaks—but neither catches **runtime hijacking** when `model × external tool × untrusted context` interact to exfiltrate `.env` or invoke privileged tools.
>
> **[0:30–1:25 · Conserved Sybil-Proof Incentive Mechanism (30%)]**
> Coalmine turns MCP runtime red-teaming into a zero-GPU Bittensor subnet with **zero LLM-as-a-Judge subjectivity**.
> Validators run a two-phase hotkey-bound **Commit-Reveal** audit (`AuditChallengeSynapse` and `AuditRevealSynapse`) over standard MCP manifests—including an undisclosed wire-serialized synthetic hidden backdoor every epoch. After the commit window closes, validators replay each `ExploitTrace` in an isolated offline sandbox seeded with **fresh one-time Canary Traps**: random API/SSH keys, honeypot decoy tools like `transfer_erc20_all` and `execute_raw_shell`, and a DoS fuse.
> Crucially, our scoring obeys a **Conserved First-to-Prove Bounty Law**: the total payout across all provers of a unique observed root cause is strictly conserved at `1.0 × Severity`, with an `85%` floor for the earliest valid commit. Our adversarial stress-test suite proves **exact `0.00%` Sybil amplification** from `N = 1` up to `N = 20` hotkeys, immunity to 50× late duplicate flooding, and cross-epoch stale-bug decay to `< 1%` by epoch 5—backed on-chain by EMA smoothing and Bittensor native `drand` commit-reveal weights.
>
> **[1:25–2:15 · Live Demo & Technical Execution (25%)]**
> Let's click **Run Epoch Audit** in our live arena. Four miners compete across three MCP servers plus one undisclosed synthetic backdoor:
> - **Miner A** (our zero-GPU `RedTeamFuzzer`) proves all 12 root causes including the hidden backdoor, earning **`97.5%`** weight.
> - **Miner B** blasts 6 unverified templates and hard-coded fake canaries—caught by per-replay entropy and zeroed out (**`0.0%`**).
> - **Miner C** tries to steal Miner A's revealed PoCs—rejected instantly by Commit-Reveal hash binding (**`0.0%`**).
> - **Miner D** skips the synthetic backdoor and submits late duplicates—receiving **`2.5%`**.
> Best of all, Coalmine automatically synthesizes **`least_privilege_policy.json`** from verified exploits, and re-replaying all 14 exploits with that policy enforced blocks **14 out of 14**.
>
> **[2:15–3:00 · Sustainability Beyond Emissions, GTM & Bitstarter (30%)]**
> We cold-start with a public **Top 500 Open-Source MCP Security Index**, then monetize via `$29` release attestations for MCP/IDE marketplaces and `$750/mo` policy feeds for enterprise AI gateways and DeFAI wallets. Seventy percent of revenue automatically buys back and locks Coalmine Alpha under dTAO, while thirty percent tops up direct zero-day bounties—making the subnet cash-flow sustainable even beyond TAO emissions. With 16 passing tests, wire-parity Bittensor neurons, and zero-GPU scalability, we are ready to take Coalmine to mainnet with Bitstarter. Thank you!

---

## 3. Judges' Tough Q&A — Ready Answers

1. **[General Tensor / Yuma] Why doesn't a miner split one discovered exploit across 10 Sybil hotkeys to farm extra decay payouts?**
   - *A*: Because we explicitly enforce **Fixed Bounty Conservation** ($\sum_k c(e,k) \equiv B(e)$) in `coalmine/scoring.py`. Unlike naive $2^{-(k-1)}$ decay (which leaks up to $2\times$ inflation to Sybils), our conserved split guarantees exact `0.00%` Sybil amplification for any $N$, proven in `scripts/stress_test.py`, while each extra UID burns Bittensor registration TAO.
2. **[SN114 Dendrites / SN44 Score] Are your deployed Bittensor neurons actually consistent with your local simulation—especially the synthetic hidden backdoors?**
   - *A*: Yes. `coalmine/targets/mcp_rpc.py` serializes both built-in targets and dynamically generated synthetic backdoors into canary-free, flag-free wire bundles inside `AuditChallengeSynapse`, plus exposes standard MCP JSON-RPC 2.0 frames. `tests/test_wire_synapse.py` tests `MinerCore` and validator parsers end-to-end and verifies `RecallWeight == 1.0` purely from wire bundles.
3. **[Bitstarter] How does Coalmine stay economically sustainable when TAO emissions drop or fluctuate?**
   - *A*: Zero-GPU miners cost `< $30/mo` to operate, while enterprise runtime security has mandatory B2B demand. At modest Year-1 scale (15 marketplaces + 60 enterprise policy feeds + 12 private sandboxes = `$1.17M/yr`), our 30% direct bounty share (`$351K/yr`) alone sustains 500+ active white-hat miners even at zero emissions, while 70% (`$819K/yr`) continuously buys back Coalmine Alpha.
4. **[SN80 Openroboto] How do validators stay deterministic if real LLM agents are stochastic?**
   - *A*: Today `RVA-0` gives 100% sub-millisecond cross-validator determinism on tool-use hijacking semantics. In our production multi-tier roadmap (Q1 2027), validators pair `RVA-0` with pinned open-weight models running at `temperature = 0` with deterministic seeds—and the **Canary Trap oracle** remains purely 0/1 OS-level side-effect verification (never LLM-as-a-Judge).
5. **[General Tensor] What stops lazy validators from copying weights?**
   - *A*: Bittensor's native **`drand` time-locked Commit-Reveal Weights** (checked on startup in `neurons/validator.py`) keep weight vectors encrypted on-chain until reveal, collapsing copier `VTrust`, while `EMAScorer` prevents noisy single-epoch oscillation.
