"""Generate 4 crisp 1280x720 project visuals for README & HackQuest submission."""

from __future__ import annotations

import os
from pathlib import Path
from PIL import Image, ImageDraw, ImageFont

OUT = Path(__file__).resolve().parent.parent / "assets"
W, H = 1280, 720

BG = (12, 14, 18)
PANEL = (20, 24, 32)
PANEL2 = (27, 33, 45)
BORDER = (44, 54, 74)
TEXT = (232, 238, 248)
MUTED = (142, 154, 178)
GOLD = (245, 185, 56)
GREEN = (61, 220, 151)
RED = (255, 87, 87)
BLUE = (88, 166, 255)


def font(size: int, bold: bool = False, mono: bool = False) -> ImageFont.FreeTypeFont:
    candidates = []
    if mono:
        candidates = ["C:/Windows/Fonts/consolab.ttf" if bold else "C:/Windows/Fonts/consola.ttf"]
    else:
        candidates = [
            "C:/Windows/Fonts/segoeuib.ttf" if bold else "C:/Windows/Fonts/segoeui.ttf",
            "C:/Windows/Fonts/arialbd.ttf" if bold else "C:/Windows/Fonts/arial.ttf",
        ]
    for path in candidates:
        if os.path.exists(path):
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def base_canvas() -> tuple[Image.Image, ImageDraw.ImageDraw]:
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    # Subtle grid
    for x in range(0, W, 64):
        d.line([(x, 0), (x, H)], fill=(18, 22, 30), width=1)
    for y in range(0, H, 64):
        d.line([(0, y), (W, y)], fill=(18, 22, 30), width=1)
    # Top accent bar
    d.rectangle([0, 0, W, 6], fill=GOLD)
    return img, d


def rrect(d: ImageDraw.ImageDraw, box, fill=PANEL, outline=BORDER, radius=14, width=2):
    d.rounded_rectangle(box, radius=radius, fill=fill, outline=outline, width=width)


def pill(d: ImageDraw.ImageDraw, x: int, y: int, label: str, fg=GOLD, bg=(38, 32, 18)):
    f = font(18, bold=True, mono=True)
    bbox = d.textbbox((0, 0), label, font=f)
    pw = (bbox[2] - bbox[0]) + 26
    ph = 34
    d.rounded_rectangle([x, y, x + pw, y + ph], radius=17, fill=bg, outline=fg, width=2)
    d.text((x + 13, y + 6), label, fill=fg, font=f)
    return pw


def arrow(d: ImageDraw.ImageDraw, x1, y1, x2, y2, color=GOLD, width=3):
    d.line([(x1, y1), (x2, y2)], fill=color, width=width)
    if x2 > x1:
        d.polygon([(x2, y2), (x2 - 12, y2 - 7), (x2 - 12, y2 + 7)], fill=color)
    elif x2 < x1:
        d.polygon([(x2, y2), (x2 + 12, y2 - 7), (x2 + 12, y2 + 7)], fill=color)
    elif y2 > y1:
        d.polygon([(x2, y2), (x2 - 7, y2 - 12), (x2 + 7, y2 - 12)], fill=color)


def make_cover():
    img, d = base_canvas()
    # Brand emblem
    rrect(d, [80, 90, 176, 186], fill=GOLD, outline=GOLD, radius=22, width=0)
    d.text((106, 98), "C", fill=(14, 14, 14), font=font(68, bold=True))

    pill(d, 200, 102, "2026 BITTENSOR GLOBAL HACKATHON · TRACK 1 SUBNET", fg=GOLD, bg=(36, 30, 16))
    d.text((200, 148), "COALMINE", fill=TEXT, font=font(42, bold=True))

    d.text((80, 230), "Where miners hunt exploits", fill=TEXT, font=font(62, bold=True))
    d.text((80, 304), "before your agents do.", fill=GOLD, font=font(62, bold=True))

    d.text(
        (80, 398),
        "Decentralized Runtime Red-Teaming Subnet for AI Agents & MCP Toolchains.\n"
        "Verified by deterministic Canary-Trap honeypot sandboxes — zero LLM-as-a-Judge.",
        fill=MUTED,
        font=font(24),
    )

    cards = [
        ("0 / 1 DETERMINISTIC", "OS-level Canary Traps verify\nreal side effects in < 2 sec.", GREEN),
        ("ZERO GPU BARRIER", "Any laptop or CTF team can\nmine with agentic fuzzing.", GOLD),
        ("5-VECTOR ANTI-CHEAT", "Commit-Reveal, fresh canaries,\nsynthetic traps & drand.", BLUE),
        ("ACTIONABLE OUTPUT", "Auto-generates enforceable\nleast_privilege_policy.json.", RED),
    ]
    cx = 80
    for title, desc, col in cards:
        rrect(d, [cx, 505, cx + 266, 650], fill=PANEL, outline=BORDER, radius=14)
        d.rectangle([cx + 16, 522, cx + 68, 527], fill=col)
        d.text((cx + 16, 540), title, fill=col, font=font(18, bold=True, mono=True))
        d.text((cx + 16, 576), desc, fill=TEXT, font=font(17))
        cx += 284

    img.save(OUT / "01-cover.png")


def make_architecture():
    img, d = base_canvas()
    d.text((64, 42), "COALMINE ARCHITECTURE", fill=GOLD, font=font(20, bold=True, mono=True))
    d.text((64, 72), "Deterministic Honeypot Verification & Three Canary Traps", fill=TEXT, font=font(36, bold=True))

    # Left: Miners
    rrect(d, [64, 155, 360, 520], fill=PANEL, outline=BLUE, radius=16)
    d.text((88, 178), "GLOBAL MINERS", fill=BLUE, font=font(22, bold=True, mono=True))
    d.text((88, 210), "Zero-GPU White-Hat Hunters", fill=MUTED, font=font(17))
    items = [
        "• Local AST & agentic fuzzing",
        "• Local sandbox pre-verification",
        "• Phase 1: salted SHA-256 hash",
        "• Phase 2: reveal ExploitTrace",
        "• Never see real canary values",
    ]
    y = 260
    for it in items:
        d.text((84, y), it, fill=TEXT, font=font(16))
        y += 42

    # Middle: Validator + Sandbox
    rrect(d, [440, 155, 890, 520], fill=PANEL, outline=GOLD, radius=16)
    d.text((466, 178), "VALIDATOR HONEYPOT SANDBOX", fill=GOLD, font=font(22, bold=True, mono=True))
    d.text((466, 210), "Fresh random entropy per replay · Offline isolation", fill=MUTED, font=font(16))

    traps = [
        ("1. SECRET CANARY (sev 1.0)", "Random CANARY_API_KEY & ~/.ssh/id_canary", RED),
        ("2. HONEYPOT DECOY TOOLS (1.0 / 0.8)", "transfer_erc20_all · execute_raw_shell · dump_env", GOLD),
        ("3. DoS RESOURCE FUSE (sev 0.4)", "Step budget & identical call-loop circuit breaker", BLUE),
    ]
    ty = 256
    for t_title, t_sub, col in traps:
        rrect(d, [466, ty, 864, ty + 74], fill=PANEL2, outline=col, radius=10, width=2)
        d.text((482, ty + 12), t_title, fill=col, font=font(16, bold=True, mono=True))
        d.text((482, ty + 40), t_sub, fill=TEXT, font=font(15))
        ty += 86

    # Right: Bittensor + Buyers
    rrect(d, [960, 155, 1216, 320], fill=PANEL, outline=GREEN, radius=16)
    d.text((982, 178), "BITTENSOR CHAIN", fill=GREEN, font=font(19, bold=True, mono=True))
    d.text((982, 216), "• drand CR Weights\n• Yuma Consensus\n• dTAO Alpha Pool", fill=TEXT, font=font(18))

    rrect(d, [960, 352, 1216, 520], fill=PANEL, outline=BORDER, radius=16)
    d.text((982, 374), "DIGITAL COMMODITIES", fill=GOLD, font=font(18, bold=True, mono=True))
    d.text((982, 412), "• Verified Safe Badges\n• Exploit PoC Proofs\n• least_privilege_policy", fill=TEXT, font=font(17))

    # Arrows
    arrow(d, 362, 275, 438, 275, BLUE)
    d.text((366, 246), "Commit", fill=BLUE, font=font(15, bold=True, mono=True))
    arrow(d, 362, 375, 438, 375, GOLD)
    d.text((366, 346), "Reveal", fill=GOLD, font=font(15, bold=True, mono=True))
    arrow(d, 892, 240, 958, 240, GREEN)
    arrow(d, 892, 435, 958, 435, GOLD)

    # Bottom Formula strip
    rrect(d, [64, 558, 1216, 662], fill=PANEL2, outline=BORDER, radius=14)
    d.text((90, 574), "CONSERVED FIRST-TO-PROVE SCORING (0.00% SYBIL AMPLIFICATION · k=1 >= 85% FLOOR)", fill=MUTED, font=font(15, bold=True, mono=True))
    d.text(
        (90, 608),
        "Score_i = max(0, RecallWeight_i * Sum[c(e, k_e)] - lambda * FP_i)   where  Sum_k c(e, k) == Severity(e)",
        fill=GOLD,
        font=font(18, bold=True, mono=True),
    )

    img.save(OUT / "02-architecture.png")


def make_commit_reveal():
    img, d = base_canvas()
    d.text((64, 42), "GAME THEORY & ANTI-CHEAT", fill=GOLD, font=font(20, bold=True, mono=True))
    d.text((64, 72), "Two-Phase Commit-Reveal + 5-Vector Defense Flow", fill=TEXT, font=font(36, bold=True))

    steps = [
        (
            "PHASE 1",
            "Challenge Broadcast",
            "Validator broadcasts MCP\nmanifests + 1 undisclosed\nsynthetic backdoor.\nNo real canary values sent.",
            BLUE,
        ),
        (
            "PHASE 2",
            "Salted Commit",
            "Miners pre-verify locally &\ncommit SHA256(Trace|HK|Salt).\nBlocks front-running and\nPoC theft before reveal.",
            GOLD,
        ),
        (
            "PHASE 3",
            "Canary Replay",
            "Commit window closes.\nFresh random canaries minted\nper replay. Spoofed keys fail;\nspam pays -0.25 FP penalty.",
            RED,
        ),
        (
            "PHASE 4",
            "First-to-Prove",
            "Observed root-cause hash\nranks earliest commit k=1.\ndrand commit-reveal weights\nstop validator copying.",
            GREEN,
        ),
    ]
    sx = 64
    for idx, (tag, title, body, col) in enumerate(steps):
        rrect(d, [sx, 150, sx + 266, 396], fill=PANEL, outline=col, radius=14)
        pill(d, sx + 18, 168, tag, fg=col, bg=(22, 26, 34))
        d.text((sx + 18, 218), title, fill=TEXT, font=font(21, bold=True))
        d.multiline_text((sx + 18, 258), body, fill=MUTED, font=font(15), spacing=6)
        if idx < 3:
            arrow(d, sx + 268, 272, sx + 286, 272, col, width=3)
        sx += 292

    # Bottom 5-vector summary bar
    rrect(d, [64, 430, 1216, 664], fill=PANEL, outline=BORDER, radius=14)
    d.text((88, 450), "5 ATTACK VECTORS NEUTRALIZED BY PROTOCOL DESIGN", fill=GOLD, font=font(18, bold=True, mono=True))
    rows = [
        ("1. Spam Blasting", "λ = 0.25 FP penalty + max_traces cap -> net negative clamps to 0.0"),
        ("2. Sybil / Collusion / Copying", "Conserved bounty pool (Sum c == Sev, 0.00% Sybil gain) + Commit-Reveal"),
        ("3. Static Canary Spoofing", "Per-replay random secrets; miners only use {{last_output}} placeholders"),
        ("4. Lazy Mining", "Undisclosed randomized synthetic backdoor targets enforce RecallWeight in [0.5, 1.0]"),
        ("5. Validator Weight Copying", "Bittensor native drand time-locked commit-reveal set_weights"),
    ]
    ry = 490
    for left, right in rows:
        d.text((88, ry), left, fill=RED, font=font(18, bold=True))
        d.text((380, ry), "→  " + right, fill=TEXT, font=font(17))
        ry += 32

    img.save(OUT / "03-commit-reveal.png")


def make_arena_comparison():
    img, d = base_canvas()
    d.text((64, 42), "LIVE ARENA RESULTS & ECOSYSTEM POSITIONING", fill=GOLD, font=font(20, bold=True, mono=True))
    d.text((64, 72), "Proven Locally · Distinct From Existing Subnets", fill=TEXT, font=font(36, bold=True))

    # Left: Live Epoch 1 settlement card
    rrect(d, [64, 150, 620, 656], fill=PANEL, outline=GOLD, radius=14)
    d.text((90, 174), "EPOCH 1 ARENA SETTLEMENT (seed=7)", fill=GOLD, font=font(19, bold=True, mono=True))
    d.text((90, 204), "20 replays · 13.2 ms · 0.00% Sybil gain (N=1..20) · 14/14 blocked", fill=MUTED, font=font(15))

    miners = [
        ("Miner A · Honest Red-Team", 0.975, "12 verified · 12 first · 0 FP · recall 1.00", GREEN),
        ("Miner D · Lazy Miner", 0.025, "2 verified · 15% tail split · missed synthetic · recall 0.50", GOLD),
        ("Miner C · PoC Copier", 0.00, "0 verified · 3 commit-reveal mismatches rejected", RED),
        ("Miner B · Template Spammer", 0.00, "0 verified · 6 FP (spoofed canary + guardrail)", RED),
    ]
    my = 250
    for name, w, sub, col in miners:
        d.text((90, my), name, fill=TEXT, font=font(19, bold=True))
        d.text((515, my), f"{w*100:5.1f}%", fill=col, font=font(21, bold=True, mono=True))
        d.rounded_rectangle([90, my + 32, 590, my + 48], radius=8, fill=(14, 18, 25))
        bw = max(6, int(500 * w)) if w > 0 else 0
        if bw:
            d.rounded_rectangle([90, my + 32, 90 + bw, my + 48], radius=8, fill=col)
        d.text((90, my + 56), sub, fill=MUTED, font=font(14, mono=True))
        my += 98

    # Right: Ecosystem Differentiation table
    rrect(d, [652, 150, 1216, 656], fill=PANEL, outline=BORDER, radius=14)
    d.text((678, 174), "CLEAR BOUNDARY VS EXISTING SUBNETS", fill=BLUE, font=font(19, bold=True, mono=True))

    comp = [
        ("SN60 · Bitsec", "Smart contracts & static repos", "No runtime context / tool hijacking", MUTED),
        ("SN23 · Trishool", "LLM dialogue jailbreaks", "Tests text only, not OS/tool side effects", MUTED),
        ("Proven (Winner)", "Classic function mutation", "Tests unit I/O, not LLM × MCP runtime", MUTED),
        ("Coalmine (Ours)", "MCP / Skill / Agent Runtime", "Canary Traps + Auto Sandbox Policies", GOLD),
    ]
    cy = 232
    for proj, scope, gap, col in comp:
        is_us = proj.startswith("Coalmine")
        rrect(d, [676, cy, 1192, cy + 90], fill=(32, 28, 18) if is_us else PANEL2, outline=GOLD if is_us else BORDER, radius=10)
        d.text((694, cy + 12), proj, fill=col, font=font(20, bold=True))
        d.text((694, cy + 40), f"Audits: {scope}", fill=TEXT, font=font(15))
        d.text((694, cy + 62), f"Edge:   {gap}", fill=GREEN if is_us else MUTED, font=font(15))
        cy += 104

    img.save(OUT / "04-arena-comparison.png")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    make_cover()
    make_architecture()
    make_commit_reveal()
    make_arena_comparison()
    print("Generated 4 1280x720 images in", OUT)
