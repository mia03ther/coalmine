# 04 · Emission Model, dTAO Flywheel & Unit Economics Beyond Emissions

## 1. Conserved Winner-Take-Most Bounty Curve

Unlike uniform scoring curves that reward copycat scripts, Coalmine enforces **strictly conserved, winner-take-most bug-bounty economics** (`coalmine/scoring.py`):

- **Conservation Law**: Every unique root-cause vulnerability has a fixed bounty pool $B(e) = \text{Severity}(e)$. No amount of Sybil splitting or cartel collusion can inflate $\sum_k c(e, k) > B(e)$.
- **First-to-Prove Floor (`85%`)**: The earliest valid commit captures `100%` if sole discoverer, or a guaranteed `85%` floor if followed by duplicates.
- **Empirical Arena & Stress-Test Results** (`scripts/simulate.py`, `scripts/stress_test.py`):
  - **Epoch 1**: Honest Red-Team (Miner A) captures **`97.5%`**; Lazy Miner (Miner D) captures **`2.5%`**; Copier (Miner C) and Spammer (Miner B) receive **`0.0%`**.
  - **Epoch 2**: Miner A rises to **`98.3%`** as stale root causes decay by `0.25×` per epoch.
  - **Sybil Split ($N = 1, 2, 5, 10, 20$ hotkeys)**: Combined Sybil weight stays at exactly **`50.0000%`** (`0.00%` amplification) while burning $N\times$ registration cost.

---

## 2. dTAO (Dynamic TAO) Value Capture Flywheel

Under Bittensor's **dTAO**, emissions follow real market demand for the subnet's **Alpha** token. Coalmine converts B2B security budgets directly into sustained Alpha buy pressure and zero-day bounty liquidity:

```mermaid
flowchart LR
    C["B2B Buyers<br/>MCP Registries · AI IDEs · Enterprise AI Gateways"] -- "Audit API & Policy Feed Fees (USDC / TAO)" --> T["Coalmine Protocol Treasury"]
    T -- "70% Automated Alpha Buyback & Lock/Burn" --> A["Coalmine Subnet Alpha Pool"]
    T -- "30% Critical Zero-Day Bounty Top-Up" --> M["Top White-Hat Miners"]
    A -- "Higher Alpha Liquidity & Spot Price -> Higher dTAO Emission Share" --> E["Bittensor TAO Emissions"]
    E -- "Competitive Incentives" --> M
    M -- "Faster Zero-Day Coverage & Updated least_privilege_policy.json" --> C
```

---

## 3. Unit Economics & Economic Sustainability Beyond Emissions

A critical question from Bitstarter and Yuma judges is: ***Can this subnet remain economically viable even if TAO emission subsidies decline?***

### Cost Advantage vs Centralized Security Audits
| Audit Approach | Cost per MCP / Skill Version | Turnaround Time | Coverage of New Runtime Bypasses |
| :--- | :---: | :---: | :--- |
| Traditional manual pentest firm | \$3,000 – \$15,000 | 1 – 3 weeks | Static point-in-time PDF report |
| Centralized SaaS SAST / guardrail | \$500 – \$2,000 / mo | Minutes | Misses dynamic `LLM × MCP` tool-chaining exploits |
| **Coalmine Decentralized Subnet** | **\$15 – \$49 / audit** (or **\$499/mo** unlimited registry tier) | **Minutes (continuous)** | **24/7 global multi-strategy red-team + enforceable JSON policy** |

### Path to Self-Sustaining Non-Emission Cash Flow
Because Coalmine miners require **zero GPUs** (CPU VPS / laptop + lightweight fuzzing cost **< \$30/month per miner**), the network's operating floor is orders of magnitude lower than compute-heavy subnets:

| Commercial Tier | Target Buyer | Pricing | Monthly Revenue at Modest Scale | Annualized External Inflow |
| :--- | :--- | :---: | :---: | :---: |
| **Marketplace Attestation API** | MCP directories, AI IDE plugin stores | \$29 / release audit or \$1,500 / mo | 15 platforms × \$1,500 | **\$270,000 / yr** |
| **Enterprise Policy & Ruleset Feed** | Enterprise AI gateways, DeFAI wallets | \$750 / mo per org | 60 enterprises × \$750 | **\$540,000 / yr** |
| **Private Pre-Release Sandbox** | AI labs & SaaS shipping official MCPs | \$2,500 / mo (Alpha-staked tier) | 12 enterprises × \$2,500 | **\$360,000 / yr** |
| **Total (Year 1 Post-Mainnet Target)** | | | **\$97,500 / mo** | **\$1.17M / yr** |

- **70% Alpha Buyback (`~$819K / yr`)**: Sustains deep Alpha pool liquidity and continuous dTAO emission capture.
- **30% Direct Bounty Pool (`~$351K / yr`)**: Even at **0 TAO emissions**, \$351K/yr covers 500+ active zero-GPU white-hat miners (each costing <\$360/yr in infrastructure), proving genuine economic sustainability beyond token subsidies.
