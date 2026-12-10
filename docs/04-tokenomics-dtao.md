# 04 · Emission Distribution & dTAO Incentive Model

## 1. Winner-Take-Most First-to-Prove Bounty Curve

Uniform or average-based reward curves fail in security auditing because they reward copycats and lazy baseline scripts. Coalmine adopts bug-bounty economics (inspired by Immunefi and SN62 Ridges' steep reward gradient):

- **First prover (`k = 1`)** of a novel root cause earns `100%` of its severity credit.
- **Second prover (`k = 2`)** drops immediately to `50%`, **third (`k = 3`)** to `25%`, decaying exponentially as $2^{-(k-1)}$.
- **Cross-epoch decay**: Root-cause fingerprints persist across epochs in validator history. Re-submitting yesterday's bug earns exponentially vanishing credit, forcing continuous discovery of deeper multi-step exploits and new MCP releases.
- **Result in live arena (`scripts/simulate.py`)**:
  - **Miner A (Honest Red-Team)**: captures **95%+** of epoch weight (`RecallWeight = 1.0`, `FP = 0`).
  - **Miner D (Lazy Miner)**: captures **~5%** in Epoch 1 and shrinks to **~3%** in Epoch 2.
  - **Miner B (Spammer) & Miner C (Copier)**: **0.0%** weight.

---

## 2. dTAO (Dynamic TAO) Value Capture Flywheel

Under Bittensor's **dTAO** architecture, a subnet's share of network-wide TAO emissions depends on market demand and liquidity in its subnet **Alpha** pool—not root validator politics. Coalmine links real B2B security revenue directly to Alpha demand:

```mermaid
flowchart LR
    C["B2B Customers<br/>MCP Stores · AI IDEs · Enterprise Gateways"] -- "Audit API & Ruleset Subscriptions (USDC / TAO)" --> T["Coalmine Protocol Treasury"]
    T -- "70% Automated Buyback & Lock/Burn" --> A["Coalmine Subnet Alpha Pool"]
    T -- "30% Critical Zero-Day Bounty Pool" --> M["Top White-Hat Miners"]
    A -- "Higher Alpha Depth & Price -> Higher dTAO Emission Share" --> E["Bittensor TAO Emissions"]
    E -- "Stronger Rewards" --> M
    M -- "Faster Zero-Day Coverage & Better Policies" --> C
```

### Revenue Allocation Split
- **70% Alpha Buyback & Lock/Burn**: External API and enterprise subscription revenue (USDC/TAO) buys Coalmine Alpha on the open AMM pool, strengthening Alpha liquidity and organically growing the subnet's dTAO emission weight.
- **30% High-Severity Bounty Top-Up**: Funds bonus payouts for critical `secret_exfil` and `asset_transfer` exploits discovered in Tier-1 production MCP servers.

---

## 3. Why Alpha Holders Stake on Coalmine
1. **Non-speculative external cash flow**: Security attestation is a mandatory compliance cost for AI plugin marketplaces and enterprises deploying autonomous agents.
2. **Deflationary / sticky demand**: Marketplace operators stake Alpha for rate-limited continuous re-auditing whenever third-party MCP developers push a new commit.
3. **Low capital expenditure**: Zero-GPU miner participation means emissions are not immediately dump-pressured by massive H100 hosting bills.
