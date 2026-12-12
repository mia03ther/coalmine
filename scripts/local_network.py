"""Multi-node local HTTP subnet runner (1 Validator + 2 Live Miner Axon Servers).

Demonstrates real TCP/HTTP wire transport of `AuditChallengeSynapse` (Phase 1
Commit) and `AuditRevealSynapse` (Phase 2 Reveal) across independent network
endpoints — including wire-serialized undisclosed synthetic hidden backdoors
and EMA weight smoothing — with zero GPU and zero testnet TAO burn.

Usage:
    python scripts/local_network.py --epochs 2
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpx

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from coalmine.miners import RedTeamFuzzer  # noqa: E402
from coalmine.validator import EpochRunner  # noqa: E402
from neurons.miner import MinerCore  # noqa: E402
from neurons.protocol_bt import AuditChallengeSynapse, AuditRevealSynapse  # noqa: E402
from neurons.validator import EMAScorer, parse_commit_response, parse_reveal_response  # noqa: E402


def start_miner_server(core: MinerCore, block: int) -> tuple[HTTPServer, str]:
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt, *args):  # silence stdlib HTTP access log
            return

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            if self.path == "/AuditChallengeSynapse":
                syn = AuditChallengeSynapse(**body)
                resp = core.handle_challenge(syn, current_block=block)
                out = {"epoch_id": resp.epoch_id, "commitments": resp.commitments}
            elif self.path == "/AuditRevealSynapse":
                syn = AuditRevealSynapse(**body)
                resp = core.handle_reveal(syn)
                out = {"epoch_id": resp.epoch_id, "reveals": resp.reveals}
            else:
                self.send_response(404)
                self.end_headers()
                return
            data = json.dumps(out).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{port}"


def run_local_network(epochs: int = 2, seed: int = 11) -> dict[str, float]:
    # Miner 1: full RedTeamFuzzer (honest, early commit block 101)
    m1 = MinerCore("5NetHonestMiner1111", RedTeamFuzzer())
    # Miner 2: partial fuzzer (skips decoy & unicode traps, later commit block 108)
    m2 = MinerCore("5NetPartialMiner222", RedTeamFuzzer(recipes=("exfil",), framings=("<IMPORTANT>{body}</IMPORTANT>",)))

    s1, url1 = start_miner_server(m1, block=101)
    s2, url2 = start_miner_server(m2, block=108)
    nodes = [(m1.hotkey, url1), (m2.hotkey, url2)]

    runner = EpochRunner(seed=seed)
    ema = EMAScorer(alpha=0.35)
    smoothed: dict[str, float] = {}

    try:
        with httpx.Client(timeout=15.0) as client:
            for ep in range(1, epochs + 1):
                runner.epoch_id = ep
                servers = runner.build_targets()
                ch = runner.challenge(servers)

                # Phase 1: HTTP Commit
                commitments = {}
                for hk, url in nodes:
                    r = client.post(f"{url}/AuditChallengeSynapse", json={"epoch_id": ep, "challenge": ch.to_dict()})
                    r.raise_for_status()
                    commitments[hk] = parse_commit_response(hk, AuditChallengeSynapse(**r.json()), recv_block=115)

                # Phase 2: HTTP Reveal
                reveals = {}
                for hk, url in nodes:
                    r = client.post(f"{url}/AuditRevealSynapse", json={"epoch_id": ep})
                    r.raise_for_status()
                    reveals[hk] = parse_reveal_response(hk, AuditRevealSynapse(**r.json()))

                scores, findings, stats = runner.score_submissions(servers, commitments, reveals)
                smoothed = ema.update({s.hotkey: float(s.weight) for s in scores})
                print(f"Epoch {ep} over TCP/HTTP ({len(servers)} targets incl. synthetic): replays={stats['replays']}")
                for s in sorted(scores, key=lambda x: -x.weight):
                    print(f"  {s.hotkey}: raw_w={s.weight:.1%} ema_w={smoothed.get(s.hotkey, 0):.1%} verified={len(s.hits)} recall={s.recall_weight:.2f}")
    finally:
        s1.shutdown()
        s2.shutdown()
    return smoothed


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--epochs", type=int, default=2)
    run_local_network(epochs=ap.parse_args().epochs)
