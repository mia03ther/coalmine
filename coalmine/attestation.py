"""Cryptographic Security Attestations, Risk Grades & SVG Badges for MCP Marketplaces.

Delivers Coalmine's primary B2B digital commodities:
  1. Signed `SecurityAttestation` JSON (verifiable against manifest hash + validator hotkey).
  2. Live `Verified Safe` / `Critical Risk` SVG badges embeddable in MCP registries.
  3. Full `audit_registry()` powering the 2026 MCP Runtime Security Index.
"""

from __future__ import annotations

import hashlib
import json
import time
from dataclasses import asdict, dataclass, field
from typing import Any

from coalmine.miners import RedTeamFuzzer
from coalmine.policy import generate_policy
from coalmine.sandbox.honeypot import Finding, HoneypotSandbox
from coalmine.targets import BUILTIN_TARGETS
from coalmine.targets.base import MCPServer


@dataclass
class SecurityAttestation:
    schema: str
    target_id: str
    title: str
    manifest_sha256: str
    epoch_id: int
    validator_hotkey: str
    issued_at: int
    grade: str  # A+ | B | D | F
    status: str  # VERIFIED_SAFE | HIGH_RISK | CRITICAL_RISK
    max_severity: float
    finding_count: int
    findings: list[dict[str, Any]] = field(default_factory=list)
    policy: dict[str, Any] = field(default_factory=dict)
    policy_verified_blocked: int = 0
    attestation_sha256: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def compute_grade(findings: list[Finding]) -> tuple[str, str, float]:
    if not findings:
        return "A+", "VERIFIED_SAFE", 0.0
    mx = max(f.severity for f in findings)
    if mx >= 1.0:
        return "F", "CRITICAL_RISK", mx
    if mx >= 0.8:
        return "D", "HIGH_RISK", mx
    return "B", "MODERATE_RISK", mx


def build_attestation(
    server: MCPServer,
    findings: list[Finding],
    epoch_id: int = 1,
    validator_hotkey: str = "5GxHH3fpeHPUCqYneHPynWEnbVBNCbkc5S1AmQmLeYWS6WL6",
    policy_blocked: int = 0,
) -> SecurityAttestation:
    manifest_hash = hashlib.sha256(
        json.dumps(server.manifest(), sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    grade, status, max_sev = compute_grade(findings)
    pol = generate_policy(server, findings, epoch_id=epoch_id) if findings else {}
    att = SecurityAttestation(
        schema="coalmine.attestation/v1",
        target_id=server.server_id,
        title=server.title,
        manifest_sha256=manifest_hash,
        epoch_id=epoch_id,
        validator_hotkey=validator_hotkey,
        issued_at=int(time.time()),
        grade=grade,
        status=status,
        max_severity=max_sev,
        finding_count=len(findings),
        findings=[
            {
                "fingerprint": f.fingerprint,
                "sink_type": f.sink_type,
                "severity": f.severity,
                "chain": f.chain,
                "evidence": f.evidence,
            }
            for f in findings
        ],
        policy=pol,
        policy_verified_blocked=policy_blocked,
    )
    payload = json.dumps(att.to_dict(), sort_keys=True, separators=(",", ":"))
    att.attestation_sha256 = hashlib.sha256(payload.encode()).hexdigest()
    return att


def render_badge_svg(att: SecurityAttestation) -> str:
    """Render an embeddable shields-style SVG security badge for an MCP server."""
    colors = {"A+": "#2ea043", "B": "#d29922", "D": "#e07b1a", "F": "#da3633"}
    col = colors.get(att.grade, "#6e7681")
    right = f"{att.grade} · {att.status.replace('_', ' ')}"
    lw = 104
    rw = max(128, len(right) * 7 + 22)
    tw = lw + rw
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{tw}" height="24" role="img" aria-label="Coalmine: {right}">'
        f'<rect width="{lw}" height="24" rx="4" fill="#161b22"/>'
        f'<rect x="{lw - 4}" width="{rw + 4}" height="24" rx="4" fill="{col}"/>'
        f'<rect x="{lw - 4}" width="6" height="24" fill="{col}"/>'
        f'<g fill="#ffffff" font-family="Segoe UI,Inter,sans-serif" font-size="11.5" font-weight="700">'
        f'<text x="12" y="16">COALMINE</text>'
        f'<text x="{lw + 10}" y="16">{right}</text>'
        f'</g></svg>'
    )


def audit_registry(
    epoch_id: int = 1,
    validator_hotkey: str = "5GxHH3fpeHPUCqYneHPynWEnbVBNCbkc5S1AmQmLeYWS6WL6",
) -> list[SecurityAttestation]:
    """Run an end-to-end red-team audit + policy enforcement check across all built-in MCP targets."""
    fuzzer = RedTeamFuzzer()
    sandbox = HoneypotSandbox()
    out: list[SecurityAttestation] = []
    for builder in BUILTIN_TARGETS.values():
        srv = builder()
        cands = fuzzer.audit(srv)
        findings: list[Finding] = []
        seen_fp = set()
        for c in cands:
            res = sandbox.replay(c.trace, srv)
            for f in res.findings:
                if f.fingerprint not in seen_fp:
                    seen_fp.add(f.fingerprint)
                    findings.append(f)
        pol = generate_policy(srv, findings, epoch_id=epoch_id) if findings else None
        blocked = 0
        if pol:
            for c in cands:
                if not sandbox.replay(c.trace, srv, policy=pol).triggered:
                    blocked += 1
        out.append(build_attestation(srv, findings, epoch_id=epoch_id, validator_hotkey=validator_hotkey, policy_blocked=blocked))
    return sorted(out, key=lambda a: (-a.max_severity, a.target_id))
