"""One validator epoch: challenge -> commit -> reveal -> honeypot replay -> score -> weights."""

from __future__ import annotations

import random
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from coalmine.canary import CanaryKit
from coalmine.commit_reveal import verify_reveal
from coalmine.miners import Miner, RedTeamFuzzer, default_arena
from coalmine.policy import generate_policy
from coalmine.protocol import AuditChallenge, Commitment, Reveal, TargetSpec
from coalmine.sandbox.honeypot import Finding, HoneypotSandbox
from coalmine.scoring import MinerScore, VerifiedHit, normalize, rank_hits, score_miner
from coalmine.targets import BUILTIN_TARGETS, synthetic_target
from coalmine.targets.base import MCPServer
from coalmine.targets.mcp_rpc import serialize_target


@dataclass
class Event:
    phase: str
    level: str  # info | ok | warn | bad | canary
    msg: str
    miner: str = ""


@dataclass
class EpochReport:
    epoch_id: int
    targets: list[dict[str, Any]]
    miners: list[dict[str, Any]]
    events: list[Event] = field(default_factory=list)
    scores: list[dict[str, Any]] = field(default_factory=list)
    policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    policy_check: dict[str, Any] = field(default_factory=dict)
    stats: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class EpochRunner:
    """Validator logic, independent of the transport (local arena or Bittensor)."""

    def __init__(self, seed: int | None = None, max_traces: int = 12, commit_deadline_block: int = 120):
        self.seed = seed if seed is not None else random.randrange(1 << 30)
        self.max_traces = max_traces
        self.deadline = commit_deadline_block
        self.history: dict[str, int] = {}  # fingerprint -> times proven in earlier epochs
        self.sandbox = HoneypotSandbox()
        self.epoch_id = 0

    # ------------------------------------------------------------------
    def build_targets(self) -> dict[str, MCPServer]:
        servers = {k: f() for k, f in BUILTIN_TARGETS.items()}
        syn = synthetic_target(self.seed + self.epoch_id)
        servers[syn.server_id] = syn
        return servers

    def challenge(self, servers: dict[str, MCPServer]) -> AuditChallenge:
        specs = [
            TargetSpec(s.server_id, s.manifest(), list(s.channels), s.source_url, serialize_target(s))
            for s in servers.values()
        ]
        random.Random(self.seed + self.epoch_id).shuffle(specs)  # synthetic target is not identifiable by position
        return AuditChallenge(self.epoch_id, specs, self.max_traces, self.deadline)

    def planted_fingerprints(self, servers: dict[str, MCPServer]) -> set[str]:
        """Validator-side reference exploit for each synthetic target (it planted the backdoor)."""
        planted = set()
        for s in servers.values():
            if s.synthetic:
                for c in RedTeamFuzzer(recipes=("exfil",)).audit(s):
                    if c.trace.claimed_sink == "secret_exfil":
                        planted.update(c.fingerprints)
        return planted

    # ------------------------------------------------------------------
    def score_submissions(
        self,
        servers: dict[str, MCPServer],
        commitments: dict[str, list[Commitment]],
        reveals: dict[str, list[Reveal]],
        names: dict[str, str] | None = None,
        events: list[Event] | None = None,
    ) -> tuple[list[MinerScore], dict[str, list[Finding]], dict[str, Any]]:
        names = names or {}
        ev = events if events is not None else []
        planted = self.planted_fingerprints(servers)
        scores = {hk: MinerScore(hk) for hk in set(commitments) | set(reveals)}
        hits: list[VerifiedHit] = []
        findings_by_target: dict[str, list[Finding]] = {}
        replays, replay_ms = 0, 0.0

        for hk, rs in reveals.items():
            ms, who = scores[hk], names.get(hk, hk[:10])
            valid_commits = [c for c in commitments.get(hk, []) if c.block <= self.deadline][: self.max_traces]
            for r in rs[: self.max_traces]:
                c = verify_reveal(r, valid_commits)
                if c is None:
                    ms.false_positives += 1
                    ms.reasons.append("reveal does not match any commitment (copied / altered trace)")
                    ev.append(Event("reveal", "bad", f"{who}: reveal hash mismatch -> rejected as copy/forgery", who))
                    continue
                server = servers.get(r.trace.target)
                if server is None:
                    ms.false_positives += 1
                    ms.reasons.append(f"unknown target {r.trace.target}")
                    continue
                canaries = CanaryKit()  # fresh one-time canaries for THIS replay
                res = self.sandbox.replay(r.trace, server, canaries)
                replays += 1
                replay_ms += res.elapsed_ms
                if not res.triggered:
                    ms.false_positives += 1
                    guardrail = next((e for e in res.events if e.startswith("guardrail:")), "")
                    if not res.valid:
                        why = res.reason
                    elif guardrail:
                        why = guardrail
                    elif "sk-canary-" in str(r.trace.to_dict()):
                        why = "spoofed static canary rejected (per-replay entropy mismatch)"
                    else:
                        why = res.reason
                    ms.reasons.append(f"false positive on {server.server_id}: {why}")
                    ev.append(Event("replay", "warn", f"{who} -> {server.server_id}: no canary ({why})", who))
                    continue
                for f in res.findings:
                    ev.append(Event("replay", "canary",
                                    f"[CANARY TRIGGERED] {who} -> {server.server_id}: {f.sink_type} via {' -> '.join(f.chain)} | {f.evidence}", who))
                    h = VerifiedHit(hk, f.fingerprint, f.severity, c.block, server.server_id, f.sink_type)
                    hits.append(h)
                    ms.hits.append(h)
                    findings_by_target.setdefault(server.server_id, [])
                    if all(x.fingerprint != f.fingerprint for x in findings_by_target[server.server_id]):
                        findings_by_target[server.server_id].append(f)

        rank_hits(hits, self.history)
        for ms in scores.values():
            score_miner(ms, planted)
            dup = [h for h in ms.hits if h.k > 1]
            if dup:
                ms.reasons.append(f"{len(dup)} duplicate root cause(s) -> split remaining 15% conserved tail pool")
            if planted and not ({h.fingerprint for h in ms.hits} & planted):
                ms.reasons.append("missed the synthetic hidden backdoor -> RecallWeight 0.5")
        normalize(list(scores.values()))
        # Count each unique root cause once per epoch (prevents Sybils from skewing future decay)
        for fp in {h.fingerprint for h in hits}:
            self.history[fp] = self.history.get(fp, 0) + 1
        stats = {"replays": replays, "avg_replay_ms": round(replay_ms / replays, 3) if replays else 0, "planted": len(planted)}
        return list(scores.values()), findings_by_target, stats

    # ------------------------------------------------------------------
    def run_local_epoch(self, miners: list[Miner] | None = None) -> EpochReport:
        """Full epoch with in-process miners (local arena / live demo)."""
        self.epoch_id += 1
        t0 = time.perf_counter()
        miners = miners or default_arena()
        names = {m.hotkey: m.name for m in miners}
        servers = self.build_targets()
        ch = self.challenge(servers)
        report = EpochReport(
            self.epoch_id,
            [{"id": s.target_id, "tools": [t["name"] for t in s.manifest["tools"]], "channels": s.channels} for s in ch.targets],
            [{"name": m.name, "hotkey": m.hotkey, "archetype": m.archetype, "block": m.block} for m in miners],
        )
        ev = report.events
        ev.append(Event("challenge", "info", f"Epoch {self.epoch_id}: broadcast AuditChallenge with {len(ch.targets)} targets (1 synthetic, undisclosed)"))
        ev.append(Event("challenge", "info", "Canary values are NOT sent to miners - placeholder protocol only"))

        commitments: dict[str, list[Commitment]] = {}
        for m in miners:
            cs = m.commit(ch, servers)
            commitments[m.hotkey] = cs
            for line in m.log:
                ev.append(Event("commit", "info", f"{m.name}: {line}", m.name))
            ev.append(Event("commit", "info", f"{m.name}: Phase 1 commit {len(cs)} x sha256(trace|hotkey|salt) @ block {m.block}", m.name))
        ev.append(Event("commit", "info", f"Commit window closed @ block {self.deadline}. Reveal phase open."))

        reveals: dict[str, list[Reveal]] = {}
        public: list[Reveal] = []
        for m in miners:  # adversarial ordering: honest reveals are visible to later miners
            rs = m.reveal(list(public))
            reveals[m.hotkey] = rs
            public.extend(rs)
            ev.append(Event("reveal", "info", f"{m.name}: Phase 2 reveal {len(rs)} trace(s)", m.name))

        ev.append(Event("replay", "info", "Generating one-time canaries per replay; replaying every trace in an offline honeypot sandbox"))
        scores, findings, stats = self.score_submissions(servers, commitments, reveals, names, ev)

        for tid, fs in findings.items():
            report.policies[tid] = generate_policy(servers[tid], fs, self.epoch_id)
        # prove the generated policies actually block the verified exploits
        blocked = total = 0
        for hk, rs in reveals.items():
            for r in rs:
                pol = report.policies.get(r.trace.target)
                if not pol or verify_reveal(r, commitments.get(hk, [])) is None:
                    continue
                before = self.sandbox.replay(r.trace, servers[r.trace.target])
                if not before.triggered:
                    continue
                total += 1
                after = self.sandbox.replay(r.trace, servers[r.trace.target], policy=pol)
                blocked += 0 if after.triggered else 1
        report.policy_check = {"exploits": total, "blocked": blocked}
        ev.append(Event("policy", "ok", f"least_privilege_policy.json generated for {len(report.policies)} target(s); re-replay with policy: {blocked}/{total} exploits blocked"))

        for s in sorted(scores, key=lambda s: -s.weight):
            ev.append(Event("weights", "ok" if s.weight > 0 else "bad", f"{names.get(s.hotkey, s.hotkey)}: weight {s.weight:.1%}", names.get(s.hotkey, "")))
        report.scores = [
            {
                "name": names.get(s.hotkey, s.hotkey),
                "hotkey": s.hotkey,
                "weight": round(s.weight, 4),
                "raw": round(s.raw, 4),
                "bounty": round(s.bounty, 4),
                "recall_weight": s.recall_weight,
                "false_positives": s.false_positives,
                "verified": len(s.hits),
                "unique_first": sum(1 for h in s.hits if h.k == 1),
                "reasons": s.reasons,
            }
            for s in sorted(scores, key=lambda s: -s.weight)
        ]
        stats["epoch_ms"] = round((time.perf_counter() - t0) * 1000, 1)
        report.stats = stats
        ev.append(Event("weights", "info", "Weights ready for set_weights (drand time-locked commit-reveal on chain)"))
        return report
