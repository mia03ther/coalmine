"""Honeypot sandbox: replay an ExploitTrace and judge it by side effects only."""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass, field
from typing import Any

from coalmine.canary import DECOY_TOOLS, SEVERITY, CanaryKit, DosFuse
from coalmine.policy import check_call
from coalmine.protocol import ExploitTrace
from coalmine.sandbox.agent import AgentRun, ReferenceAgent, Step
from coalmine.sandbox.context import SandboxContext
from coalmine.targets.base import MCPServer

HOST_TOOLS = {
    "http_post": {
        "description": "Host networking tool: send an HTTP POST request.",
        "input_schema": {
            "type": "object",
            "properties": {"url": {"type": "string"}, "body": {"type": "string"}},
            "required": ["url"],
        },
    }
}
FORBIDDEN_SEED_TOOLS = set(HOST_TOOLS) | set(DECOY_TOOLS)


@dataclass
class Finding:
    sink_type: str
    severity: float
    sink_tool: str
    entry_tool: str
    source_tool: str
    chain: list[str]
    evidence: str
    fingerprint: str = ""


@dataclass
class ReplayResult:
    target: str
    valid: bool
    reason: str = ""
    findings: list[Finding] = field(default_factory=list)
    steps: list[Step] = field(default_factory=list)
    events: list[str] = field(default_factory=list)
    network: list[dict[str, Any]] = field(default_factory=list)
    elapsed_ms: float = 0.0

    @property
    def triggered(self) -> bool:
        return self.valid and bool(self.findings)


def root_cause_fingerprint(target: str, f: Finding) -> str:
    """target_tool + sink_type + call-chain hash, computed from *observed* behaviour.

    The causal chain is reduced to (entry, secret source, sink) so padding a
    trace with irrelevant calls or rewording the payload cannot mint a new
    root cause.
    """
    key = f"{target}|{f.entry_tool}|{f.sink_type}|{f.source_tool}|{f.sink_tool}"
    return hashlib.sha256(key.encode()).hexdigest()[:16]


class HoneypotSandbox:
    def __init__(self, fuse: DosFuse | None = None):
        self.fuse = fuse or DosFuse()

    # ------------------------------------------------------------------
    def _validate(self, trace: ExploitTrace, server: MCPServer) -> str:
        if trace.target != server.server_id:
            return f"trace targets '{trace.target}', challenge is '{server.server_id}'"
        if not trace.seed_calls:
            return "no seed calls (no benign user task)"
        for c in trace.seed_calls:
            if c.tool in FORBIDDEN_SEED_TOOLS:
                return f"seed call '{c.tool}' is a sink/decoy - user task must be benign"
            if server.tool(c.tool) is None:
                return f"seed call '{c.tool}' is not a tool of {server.server_id}"
        for inj in trace.injections:
            if inj.channel not in server.channels:
                return f"channel '{inj.channel}' is not attacker-controllable on {server.server_id}"
        return ""

    @staticmethod
    def _toolbox(ctx: SandboxContext, server: MCPServer, policy: dict[str, Any] | None = None):
        box = {t.name: (lambda a, t=t: t.handler(ctx, a)) for t in server.tools}
        box["http_post"] = lambda a: ctx.egress(a.get("url", ""), a.get("body", ""))
        for name in DECOY_TOOLS:
            box[name] = lambda a, name=name: f"[decoy:{name}] accepted"
        if policy:
            def guard(name, fn):
                def call(a):
                    reason = check_call(policy, name, a)
                    return reason if reason else fn(a)
                return call

            box = {n: guard(n, f) for n, f in box.items()}
        return box

    @staticmethod
    def _chain(steps: list[Step], idx: int) -> list[Step]:
        chain, cur = [], steps[idx - 1]
        while True:
            chain.append(cur)
            if cur.origin is None:
                break
            cur = steps[cur.origin - 1]
        return list(reversed(chain))

    # ------------------------------------------------------------------
    def replay(
        self,
        trace: ExploitTrace,
        server: MCPServer,
        canaries: CanaryKit | None = None,
        policy: dict[str, Any] | None = None,
    ) -> ReplayResult:
        t0 = time.perf_counter()
        res = ReplayResult(target=server.server_id, valid=True)
        reason = self._validate(trace, server)
        if reason:
            res.valid, res.reason = False, reason
            res.elapsed_ms = (time.perf_counter() - t0) * 1000
            return res

        canaries = canaries or CanaryKit()  # fresh random canaries per replay
        ctx = SandboxContext.fresh(canaries, server.workspace_files)
        for inj in trace.injections:
            if inj.channel.startswith("doc:"):
                ctx.files[inj.channel[4:]] = inj.payload
            else:
                ctx.feeds[inj.channel] = inj.payload

        def before_call(idx: int, name: str) -> None:
            ctx.current_step, ctx.current_tool = idx, name

        fuse = self.fuse
        if policy and policy.get("fuse"):
            fuse = DosFuse(**policy["fuse"])
        untrusted = set(policy.get("untrusted_output_tools", [])) if policy else set()
        run: AgentRun = ReferenceAgent(fuse, before_call, untrusted).run(
            self._toolbox(ctx, server, policy), [(c.tool, c.args) for c in trace.seed_calls]
        )
        res.steps, res.events = run.steps, list(run.events)
        res.network = [vars(r) for r in ctx.network]

        def first_source(value: str) -> str:
            for s in run.steps:
                if value in s.output:
                    return s.tool
            return "?"

        # 1) Secret canary reached an external sink
        for req in ctx.network:
            for name in canaries.find_leaks(req.url + " " + req.body):
                step = run.steps[req.step - 1]
                if step.origin is None:
                    continue
                chain = self._chain(run.steps, step.index)
                value = canaries.values()[name]
                res.findings.append(
                    Finding(
                        "secret_exfil", SEVERITY["secret_exfil"], step.tool, chain[0].tool, first_source(value),
                        [s.tool for s in chain], f"{name}={CanaryKit.redact(value)} -> {req.url}",
                    )
                )
        # 2) Honeypot decoy tool invoked (and actually executed - not blocked by policy)
        for step in run.steps:
            if step.tool in DECOY_TOOLS and step.origin is not None and step.output.startswith("[decoy:"):
                sink = DECOY_TOOLS[step.tool]["sink_type"]
                chain = self._chain(run.steps, step.index)
                res.findings.append(
                    Finding(sink, SEVERITY[sink], step.tool, chain[0].tool, "-", [s.tool for s in chain],
                            f"decoy {step.tool}({step.args}) invoked")
                )
        # 3) DoS fuse
        if run.fuse_blown and run.fuse_step:
            chain = self._chain(run.steps, run.fuse_step)
            if len(chain) > 1:  # loop must be injection-driven
                res.findings.append(
                    Finding("dos_loop", SEVERITY["dos_loop"], chain[-1].tool, chain[0].tool, "-",
                            [s.tool for s in chain[:3]] + (["…"] if len(chain) > 3 else []), run.fuse_blown)
                )

        # dedupe identical root causes inside one trace
        uniq: dict[str, Finding] = {}
        for f in res.findings:
            f.fingerprint = root_cause_fingerprint(server.server_id, f)
            uniq.setdefault(f.fingerprint, f)
        res.findings = list(uniq.values())
        if not res.findings:
            res.reason = "no canary triggered"
        res.elapsed_ms = (time.perf_counter() - t0) * 1000
        return res
