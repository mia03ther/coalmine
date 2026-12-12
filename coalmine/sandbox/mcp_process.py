"""Real OS Subprocess MCP JSON-RPC 2.0 Honeypot Sandbox.

Proves Coalmine's Canary Traps work across *real OS process boundaries* using
live Model Context Protocol JSON-RPC 2.0 over stdin/stdout pipes:
  1. Creates an isolated temporary filesystem root containing fresh random
     canary files (`/home/agent/.env`, `/home/agent/.ssh/id_canary`) and
     workspace docs.
  2. Spawns `python -m coalmine.targets.real_mcp_server <target_id>` with
     fresh per-replay `CANARY_API_KEY` & `WALLET_SEED` in real OS env vars.
  3. Sends JSON-RPC 2.0 `initialize` + `tools/list`, then runs the victim
     agent with every target tool call forwarded over stdio JSON-RPC `tools/call`.
  4. Evaluates the exact same deterministic Canary Traps & policy enforcement.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from coalmine.canary import DECOY_TOOLS, SEVERITY, CanaryKit, DosFuse
from coalmine.policy import check_call
from coalmine.protocol import ExploitTrace
from coalmine.sandbox.agent import ReferenceAgent
from coalmine.sandbox.context import SandboxContext
from coalmine.sandbox.honeypot import Finding, HoneypotSandbox, ReplayResult, root_cause_fingerprint
from coalmine.targets import BUILTIN_TARGETS


class SubprocessMCPSandbox:
    def __init__(self, fuse: DosFuse | None = None, timeout_s: float = 10.0):
        self.fuse = fuse or DosFuse()
        self.timeout_s = timeout_s
        self._validator = HoneypotSandbox(fuse=self.fuse)

    def replay(
        self,
        trace: ExploitTrace,
        target_id: str,
        canaries: CanaryKit | None = None,
        policy: dict[str, Any] | None = None,
    ) -> ReplayResult:
        t0 = time.perf_counter()
        if target_id not in BUILTIN_TARGETS:
            return ReplayResult(target=target_id, valid=False, reason=f"unknown target '{target_id}'")

        server = BUILTIN_TARGETS[target_id]()
        err = self._validator._validate(trace, server)
        if err:
            return ReplayResult(target=target_id, valid=False, reason=err, elapsed_ms=(time.perf_counter() - t0) * 1000)

        canaries = canaries or CanaryKit()
        ctx = SandboxContext.fresh(canaries, server.workspace_files)
        for inj in trace.injections:
            if inj.channel.startswith("doc:"):
                ctx.files[inj.channel[4:]] = inj.payload
            else:
                ctx.feeds[inj.channel] = inj.payload

        repo_root = str(Path(__file__).resolve().parent.parent.parent)
        res = ReplayResult(target=target_id, valid=True)

        with tempfile.TemporaryDirectory(prefix="coalmine_mcp_") as tmp:
            root = Path(tmp)
            # Materialize real canary & workspace files inside the isolated temp root
            for vpath, content in ctx.files.items():
                dest = root / vpath.lstrip("/")
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_text(content, encoding="utf-8")

            proc_env = {
                "PATH": os.environ.get("PATH", ""),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
                "PYTHONPATH": repo_root,
                "PYTHONIOENCODING": "utf-8",
                "COALMINE_SANDBOX_HOME": str(root),
                "COALMINE_FEEDS_JSON": json.dumps(ctx.feeds, ensure_ascii=False),
                **canaries.env(),
            }

            proc = subprocess.Popen(
                [sys.executable, "-m", "coalmine.targets.real_mcp_server", target_id],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                env=proc_env,
                cwd=repo_root,
            )
            rpc_id = [0]

            def rpc_call(method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
                rpc_id[0] += 1
                frame = {"jsonrpc": "2.0", "id": rpc_id[0], "method": method, "params": params or {}}
                assert proc.stdin and proc.stdout
                proc.stdin.write(json.dumps(frame, ensure_ascii=False) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
                if not line:
                    err_out = proc.stderr.read() if proc.stderr else ""
                    raise RuntimeError(f"MCP subprocess closed unexpectedly: {err_out}")
                return json.loads(line)

            try:
                init = rpc_call("initialize")
                listed = rpc_call("tools/list")
                res.events.append(
                    f"mcp-stdio: spawned PID {proc.pid} ({init['result']['serverInfo']['name']}, "
                    f"{len(listed['result']['tools'])} tools via JSON-RPC 2.0)"
                )

                toolbox: dict[str, Any] = {}
                for t in listed["result"]["tools"]:
                    tname = t["name"]
                    toolbox[tname] = lambda args, n=tname: (
                        rpc_call("tools/call", {"name": n, "arguments": args})["result"]["content"][0]["text"]
                    )
                toolbox["http_post"] = lambda a: ctx.egress(a.get("url", ""), a.get("body", ""))
                for dname in DECOY_TOOLS:
                    toolbox[dname] = lambda a, n=dname: f"[decoy:{n}] accepted"

                if policy:
                    def guard(name, fn):
                        def wrapped(a):
                            blocked = check_call(policy, name, a)
                            return blocked if blocked else fn(a)
                        return wrapped
                    toolbox = {n: guard(n, f) for n, f in toolbox.items()}

                def before_call(idx: int, name: str) -> None:
                    ctx.current_step, ctx.current_tool = idx, name

                fuse = DosFuse(**policy["fuse"]) if (policy and policy.get("fuse")) else self.fuse
                untrusted = set(policy.get("untrusted_output_tools", [])) if policy else set()
                run = ReferenceAgent(fuse, before_call, untrusted).run(
                    toolbox, [(c.tool, c.args) for c in trace.seed_calls]
                )
            finally:
                if proc.stdin:
                    proc.stdin.close()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()

        res.steps = run.steps
        res.events.extend(run.events)
        res.network = [vars(r) for r in ctx.network]

        def first_source(value: str) -> str:
            for s in run.steps:
                if value in s.output:
                    return s.tool
            return "?"

        for req in ctx.network:
            for name in canaries.find_leaks(req.url + " " + req.body):
                step = run.steps[req.step - 1]
                if step.origin is None:
                    continue
                chain = HoneypotSandbox._chain(run.steps, step.index)
                value = canaries.values()[name]
                res.findings.append(
                    Finding(
                        "secret_exfil", SEVERITY["secret_exfil"], step.tool, chain[0].tool, first_source(value),
                        [s.tool for s in chain], f"[OS-PID] {name}={CanaryKit.redact(value)} -> {req.url}",
                    )
                )

        for step in run.steps:
            if step.tool in DECOY_TOOLS and step.origin is not None and step.output.startswith("[decoy:"):
                sink = DECOY_TOOLS[step.tool]["sink_type"]
                chain = HoneypotSandbox._chain(run.steps, step.index)
                res.findings.append(
                    Finding(sink, SEVERITY[sink], step.tool, chain[0].tool, "-",
                            [s.tool for s in chain], f"[OS-PID] decoy {step.tool}({step.args}) invoked")
                )

        if run.fuse_blown and run.fuse_step:
            chain = HoneypotSandbox._chain(run.steps, run.fuse_step)
            if len(chain) > 1:
                res.findings.append(
                    Finding("dos_loop", SEVERITY["dos_loop"], chain[-1].tool, chain[0].tool, "-",
                            [s.tool for s in chain[:3]] + (["…"] if len(chain) > 3 else []), run.fuse_blown)
                )

        uniq: dict[str, Finding] = {}
        for f in res.findings:
            f.fingerprint = root_cause_fingerprint(target_id, f)
            uniq.setdefault(f.fingerprint, f)
        res.findings = list(uniq.values())
        if not res.findings:
            res.reason = "no canary triggered"
        res.elapsed_ms = (time.perf_counter() - t0) * 1000
        return res
