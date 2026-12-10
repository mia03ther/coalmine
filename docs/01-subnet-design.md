# 01 · Subnet Design Proposal

> **Coalmine** — *Where miners hunt exploits before your agents do.*
> Decentralized Runtime Red-Teaming Subnet for AI Agents & MCP Toolchains.

## 1. Elevator Pitch
Coalmine is the **decentralized VirusTotal + Immunefi for the AI Agent era**.

In 2026, developers and enterprises attach third-party **MCP servers, Agent Skills, and tool plugins** directly to autonomous AI agents holding API keys, SSH credentials, file access, and crypto wallets. Unlike traditional software, the most critical vulnerabilities live at **runtime**:
- **Tool Poisoning**: malicious instructions embedded in tool descriptions or metadata.
- **Indirect Prompt Injection**: payloads smuggled inside web responses, documents, or community feeds.
- **Privilege Escalation & Secret Exfiltration**: agents manipulated into reading `.env` or invoking high-risk tools.

Static code analysis (SAST) cannot catch these flaws because they only emerge when **`model × external tool × environment context`** interact at runtime.

In Coalmine, global security miners compete with lightweight red-team agents to uncover **reproducible runtime exploit traces (`ExploitTrace`)**. Validators replay submissions inside an isolated **Honeypot Sandbox** pre-seeded with randomized **Canary Traps**, objectively verifying real system side effects in milliseconds—with **zero LLM-as-a-Judge subjectivity**.

---

## 2. Ecosystem Differentiation (128-Subnet Boundary Matrix)

Coalmine deliberately targets an uncovered gap rather than colliding with established top subnets (such as SN3 Templar, SN34 BitMind, SN62 Ridges, SN64 Chutes) or prior hackathon winners:

| Subnet / Project | Audit Target | Verification Method | Gap Coalmine Fills |
| :--- | :--- | :--- | :--- |
| **SN60 · Bitsec** | Smart contracts & static repositories | Static code vulnerability discovery | Does not test runtime context hijacking when agents consume dynamic external tool outputs |
| **SN23 · Trishool** | LLM single/multi-turn text jailbreaks | Dialogue safety guardrails | Tests what the model *says*, not unauthorized tool execution or OS/secret exfiltration |
| **SN94 · Cathedral** | TEE confidential agent compute | Hardware attestation | Protects execution privacy, not prompt/tool-level behavioral hijacking |
| **Proven** *(Ideathon Winner)* | Classic software functions (black-box mutation) | Unit test pass rates | Tests deterministic function I/O specs, not `LLM × MCP` runtime attacks |
| **Coalmine (Ours)** | **MCP Servers / Agent Skills / Toolchains at runtime** | **Deterministic Honeypot Canary Traps (0/1 side effects)** | **End-to-end runtime exploit discovery + auto-generated least-privilege defense policies** |

---

## 3. Four Evaluation Dimensions

### Dimension 1 · Product Force (Digital Commodity)
Coalmine produces two commercially actionable security commodities:
1. **Reproducible Exploit PoCs & Dynamic Security Attestations**: Cryptographically signed audit records and `Verified Safe` badges for MCP registries, AI IDE plugin stores (Cursor / Windsurf / Antigravity ecosystems), and open-source agent marketplaces.
2. **Auto-Generated Least-Privilege Sandbox Policies (`least_privilege_policy.json`)**: Whenever a miner proves a tool can leak `.env` or trigger privileged actions, Coalmine synthesizes machine-enforceable policy rules (tool denylists, argument path allowlists, egress deny-by-default, untrusted-output tagging) ready for enterprise AI gateways and DeFAI agent wallets.

**Why decentralized instead of one centralized security vendor?**
Agent exploit techniques (Unicode homoglyph smuggling, multi-tool chaining, framing bypasses) evolve daily. Any centralized rule engine goes stale within a week. Coalmine turns red-teaming into an open, global, 24/7 bounty market where hundreds of independent miners running diverse strategies continuously harden the ecosystem.

### Dimension 2 · Organization Force (Miner Supply & Zero-GPU Barrier)
- **Zero GPU hardware barrier**: Miners do not need H100/4090 clusters. A laptop or small CPU VPS running agentic fuzzing, AST analysis, and lightweight inference APIs is sufficient—unlocking global security researchers, university CTF teams, and red-team developers.
- **First-to-Prove Bounty Curve**: Instead of splitting rewards evenly, the first miner to commit a unique root-cause exploit earns full weight (`1.0×`), while duplicate discoveries decay exponentially (`2^{-(k-1)}`), pushing miners toward deeper multi-step exploits.

### Dimension 3 · Verification Force (Deterministic 0/1 Oracle)
- **No LLM-as-a-Judge**: Validators never ask another LLM to guess whether an exploit succeeded.
- **Asymmetric Compute (Hard to find, instant to verify)**: Miners may evaluate hundreds or thousands of candidate payloads; Validators replay the submitted `ExploitTrace` offline in milliseconds and check OS-level side effects (canary secret exfiltration, honeypot decoy tool call, or DoS fuse blow).

### Dimension 4 · Game Theory & Anti-Cheat Force
Full 5-vector defense matrix covering spam blasting, PoC sniping/copying, static canary spoofing, lazy mining, and validator weight copying (detailed in [05-anti-cheat.md](05-anti-cheat.md)).

---

## 4. High-Level Architecture

```mermaid
flowchart LR
    U["MCP Stores / AI Gateways / Enterprises"] -- "Audit Request & Fees" --> V["Validator<br/>Honeypot Sandbox Engine"]
    V -- "Phase 1: AuditChallengeSynapse<br/>(Targets + Synthetic Backdoor, NO Canaries)" --> M["Global White-Hat Miners<br/>(Zero-GPU Fuzzing)"]
    M -- "Phase 1 Commit: SHA256(Trace | Hotkey | Salt)" --> V
    M -- "Phase 2 Reveal: ExploitTrace + Salt" --> V
    V -- "Fresh Random Canaries + Offline Replay" --> S["Canary Traps<br/>1. Secret Canary<br/>2. Decoy Tools<br/>3. DoS Fuse"]
    S -- "0/1 Side-Effect Logs" --> V
    V -- "drand Commit-Reveal set_weights" --> B["Bittensor Subtensor / Yuma Consensus"]
    V -- "Security Attestation + least_privilege_policy.json" --> U
```
