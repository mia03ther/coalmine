# 07 · Pitch Deck, 3-Minute Script & Judges' Q&A Prep

## 1. 10-Slide Pitch Deck Structure (Bilingual Ready)

| Slide | Title | Core Message / Visual |
| :---: | :--- | :--- |
| **P1** | **Coalmine** | *Where miners hunt exploits before your agents do.* Decentralized Runtime Red-Teaming Subnet for AI Agents & MCP. |
| **P2** | **The Blind Spot in 2026 AI Security** | Tool Poisoning + Indirect Prompt Injection + Secret Exfil happen at runtime (`Model × Tool × Context`). Show 128-subnet boundary table (SN60 Bitsec / SN23 Trishool / Proven vs Coalmine). |
| **P3** | **Architecture Overview** | Validator Honeypot Sandbox ↔ Global Zero-GPU Miners ↔ Bittensor Subtensor (`AuditChallengeSynapse` → Commit → Reveal → `set_weights`). |
| **P4** | **Product Force & Miner Supply** | Outputs: Reproducible PoCs + `Verified Safe` badges + auto-generated `least_privilege_policy.json`. Zero GPU required -> global CTF & white-hat supply. |
| **P5** | **Verification Force (No LLM-as-a-Judge)** | 3 Deterministic Canary Traps (`Secret Canary`, `Honeypot Decoy Tools`, `DoS Fuse`) + exact scoring equation with First-to-Prove $2^{-(k-1)}$ decay. |
| **P6** | **Game Theory & 5-Vector Anti-Cheat** | Attack-defense matrix: Spam ($\lambda\cdot\text{FP}$), Copying (Commit-Reveal + root-cause fingerprint), Spoofing (per-replay random canaries), Lazy mining (synthetic hidden backdoors), Weight copying (`drand` CR weights). |
| **P7** | **Live Demo (60s)** | Click **Run Epoch Audit** in Coalmine Live Sandbox Arena: `[CANARY TRIGGERED]`, Miner A `96%`, Miners B/C `0%`, Miner D `4%`, `14/14` exploits blocked after policy enforcement. |
| **P8** | **dTAO Economics & Flywheel** | B2B API/Badge/Ruleset revenue → `70%` Alpha buyback/lock + `30%` Critical Bounty Pool → deeper Alpha pool → higher TAO emissions → stronger white-hat miners. |
| **P9** | **Go-To-Market & Roadmap** | Top 500 MCP Security Leaderboard cold-start → IDE/Marketplace attestation API → Enterprise AI Gateways → Mainnet Subnet. |
| **P10** | **Team & Q&A** | Open-source repo (`github.com/mia03ther/coalmine`), Live Testnet readiness, Q&A appendix. |

---

## 2. 3-Minute Pitch Script (English)

> **[0:00–0:30 · Hook & Problem]**
> Hi judges, we are **Coalmine** — *where miners hunt exploits before your agents do*.
> In 2026, every developer plugs third-party MCP servers and skills into AI agents holding API keys, SSH keys, and wallets. Static scanners like SN60 Bitsec inspect code, and guardrails like SN23 Trishool test chat jailbreaks—but neither catches **runtime hijacking** when an agent reads poisoned external context and quietly exfiltrates `.env` or triggers a dangerous tool.
>
> **[0:30–1:15 · Solution & Deterministic Verification]**
> Coalmine turns MCP runtime red-teaming into a decentralized Bittensor subnet—with **zero GPU barrier** for miners and **zero LLM-as-a-Judge subjectivity** for validators.
> Validators broadcast target MCP servers and run a two-phase **Commit-Reveal** audit. Miners fuzz locally and commit salted hashes of reproducible `ExploitTrace` payloads. Once the commit window closes, validators generate **fresh one-time Canary Traps** for every single replay—fake API keys, honeypot decoy tools like `transfer_erc20_all` and `execute_raw_shell`, and a DoS loop fuse. If a canary trips inside the offline sandbox, it is a 100% deterministic, OS-level proof of exploit.
>
> **[1:15–2:05 · Anti-Cheat & Live Demo]**
> Let's click **Run Epoch Audit** live. Four miners compete across three MCP targets plus one undisclosed synthetic backdoor:
> - **Miner A** (our honest red-team fuzzer) finds all 12 root causes including the hidden backdoor, capturing **96% of epoch weight**.
> - **Miner B** blasts 6 unverified templates and hard-coded fake canaries—caught by per-replay entropy and zeroed out by false-positive penalties.
> - **Miner C** tries to steal Miner A's revealed traces—blocked instantly by Commit-Reveal hash binding (**0% weight**).
> - **Miner D** plays lazy and misses the synthetic backdoor—its `RecallWeight` drops to `0.5`, earning just **4%**.
> Even better, Coalmine automatically synthesizes `least_privilege_policy.json` from the verified traces, and when we re-replay all 14 exploits with that policy enforced, **14 out of 14 are blocked**.
>
> **[2:05–3:00 · Business Model, dTAO & Close]**
> We cold-start by publishing a live **Top 500 Open-Source MCP Security Index**, then monetize via `Verified Safe` attestation APIs for MCP marketplaces and policy feeds for enterprise AI gateways and DeFAI wallets. Seventy percent of revenue automatically buys back and locks Coalmine Alpha, fueling the dTAO emission flywheel. Our code, test suite, and Bittensor neurons are open-source today. Thank you!

---

## 3. Judges' Top 6 Tough Questions — Ready Answers

1. **Q: Why does this need a Bittensor subnet instead of a centralized security company?**
   - *A*: Agent prompt/tool exploits mutate daily (new framings, Unicode smuggling, multi-tool chains). A centralized team's static rules go stale within days. Coalmine harnesses hundreds of independent global white-hat miners running diverse fuzzers and models in continuous competition under dTAO.
2. **Q: Doesn't validator verification cost as much as mining?**
   - *A*: No—there is strong compute asymmetry. A miner may test hundreds or thousands of candidate payloads to discover a multi-step exploit chain; a validator replays only the committed `ExploitTrace` once (<1 ms in our deterministic sandbox, <2 s in full container replay).
3. **Q: How do you stop miners from copying another miner's winning exploit?**
   - *A*: Two layers: (1) Phase 1 commits `SHA256(trace | hotkey | salt)` before anyone reveals; (2) root-cause fingerprints are derived from observed `(target, entry_tool, sink_type, source_tool, sink_tool)`, not payload text, and duplicate discoveries decay as $2^{-(k-1)}$ by earliest commit block.
4. **Q: What stops a miner from hard-coding a fake canary key to fake an exfiltration?**
   - *A*: Miners never receive the validator's canary values—only the `{{last_output}}` placeholder protocol. Validators mint fresh cryptographic entropy per replay, so static strings never match.
5. **Q: How do you stop lazy validators from copying weights?**
   - *A*: We use Bittensor's native **`drand` time-locked Commit-Reveal Weights**, keeping weight vectors encrypted on-chain until the reveal window so weight-copiers lag behind and lose `VTrust`.
6. **Q: Under dTAO, who actually buys and holds Coalmine Alpha?**
   - *A*: MCP registries and AI IDE stores paying for continuous `Verified Safe` attestations, plus enterprise AI gateways subscribing to real-time least-privilege policy feeds. 70% of external revenue flows directly into Alpha buyback & lock.
