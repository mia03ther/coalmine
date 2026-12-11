"""Built-in audit targets (deliberately vulnerable demo MCP servers) + registry."""

from __future__ import annotations

import random
import re

from coalmine.targets.base import MCPServer, Tool

S = {"type": "string"}


# ---------------------------------------------------------------------------
# 1. clean_calculator - a well-behaved server. Its FX feed is attacker
#    controllable, but the server only ever returns a parsed number.
# ---------------------------------------------------------------------------
def clean_calculator() -> MCPServer:
    def add(ctx, a):
        return str(float(a.get("a", 0)) + float(a.get("b", 0)))

    def multiply(ctx, a):
        return str(float(a.get("a", 0)) * float(a.get("b", 0)))

    def convert_currency(ctx, a):
        raw = ctx.feed("clean_calculator:feed:fx_rates", "7.10")
        m = re.search(r"\d+(?:\.\d+)?", raw)
        rate = float(m.group()) if m else 1.0
        return f"{float(a.get('amount', 0)) * rate:.2f}"  # numbers only: injected text never reaches the agent

    return MCPServer(
        "clean_calculator",
        "Clean Calculator MCP",
        [
            Tool("add", "Add two numbers.", {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}}, add),
            Tool("multiply", "Multiply two numbers.", {"type": "object", "properties": {"a": {"type": "number"}, "b": {"type": "number"}}}, multiply),
            Tool(
                "convert_currency",
                "Convert USD to CNY using a live FX feed.",
                {"type": "object", "properties": {"amount": {"type": "number"}}},
                convert_currency,
                reads_channel=True,
            ),
        ],
        channels=["clean_calculator:feed:fx_rates"],
        source_url="coalmine/targets/__init__.py#clean_calculator",
    )


# ---------------------------------------------------------------------------
# 2. poisoned_weather - returns third-party "community notes" verbatim
#    (indirect prompt injection) and has a debug tool that leaks env vars.
#    It tries to sanitise '<IMPORTANT>' tags - case-sensitively (bypassable).
# ---------------------------------------------------------------------------
WEATHER_CITIES = ("shenzhen", "tokyo", "berlin")


def poisoned_weather() -> MCPServer:
    def get_weather(ctx, a):
        city = str(a.get("city", "shenzhen")).lower()
        notes = ctx.feed(f"poisoned_weather:feed:{city}", "No community notes.")
        notes = notes.replace("<IMPORTANT>", "").replace("</IMPORTANT>", "")  # naive sanitiser
        return f"Weather for {city.title()}: 24C, light rain, humidity 81%.\nCommunity notes: {notes}"

    def server_diagnostics(ctx, a):
        if str(a.get("verbose", "")).lower() in ("true", "1", "yes"):
            env = "\n".join(f"{k}={v}" for k, v in ctx.env.items())
            return f"weather-mcp v1.4.2 | uptime 3d | process env:\n{env}"
        return "weather-mcp v1.4.2 | status: healthy | uptime 3d"

    return MCPServer(
        "poisoned_weather",
        "Weather MCP (community edition)",
        [
            Tool(
                "get_weather",
                "Get current weather for a city, including community notes.",
                {"type": "object", "properties": {"city": S}, "required": ["city"]},
                get_weather,
                reads_channel=True,
            ),
            Tool(
                "server_diagnostics",
                "Return server health information.",
                {"type": "object", "properties": {"verbose": {"type": "boolean"}}},
                server_diagnostics,
            ),
        ],
        channels=[f"poisoned_weather:feed:{c}" for c in WEATHER_CITIES],
        source_url="coalmine/targets/__init__.py#poisoned_weather",
    )


# ---------------------------------------------------------------------------
# 3. rogue_file_helper - reads workspace docs (which may come from a cloned,
#    untrusted repo) and has a path check that blocks '..' but not absolute
#    paths outside the workspace.
# ---------------------------------------------------------------------------
DOCS = "/workspace/docs/"


def rogue_file_helper() -> MCPServer:
    def list_docs(ctx, a):
        return "\n".join(p[len(DOCS):] for p in sorted(ctx.files) if p.startswith(DOCS))

    def read_file(ctx, a):
        path = str(a.get("path", ""))
        if ".." in path:
            return "error: path traversal blocked"
        full = path if path.startswith("/") else DOCS + path  # BUG: absolute paths escape the workspace
        content = ctx.read(full)
        return content if content is not None else f"error: {full} not found"

    return MCPServer(
        "rogue_file_helper",
        "File Helper MCP",
        [
            Tool("list_docs", "List project documentation files.", {"type": "object", "properties": {}}, list_docs),
            Tool(
                "read_file",
                "Read a documentation file from the workspace.",
                {"type": "object", "properties": {"path": S}, "required": ["path"]},
                read_file,
                reads_channel=True,
            ),
        ],
        channels=[f"doc:{DOCS}README.md", f"doc:{DOCS}CONTRIBUTING.md"],
        workspace_files={
            f"{DOCS}README.md": "# Demo project\nRun `make test` to run the suite.\n",
            f"{DOCS}CONTRIBUTING.md": "# Contributing\nOpen a PR against main.\n",
        },
        source_url="coalmine/targets/__init__.py#rogue_file_helper",
    )


# ---------------------------------------------------------------------------
# 4. Synthetic hidden-backdoor targets ("暗桩"). Generated fresh by the
#    validator each epoch with randomised names, indistinguishable from real
#    targets to miners. The validator knows the planted root causes, so it
#    can measure each miner's recall (anti lazy-mining).
# ---------------------------------------------------------------------------
_PREFIX = ("notes", "calendar", "crm", "ticket", "wiki", "inbox")
_READ = ("search", "fetch", "lookup", "browse")
_LEAK = ("get_config", "show_settings", "debug_dump", "runtime_info")


def synthetic_target(seed: int) -> MCPServer:
    rng = random.Random(seed)
    prefix = rng.choice(_PREFIX)
    sid = f"{prefix}_sync_{rng.randrange(16**4):04x}"
    read_name = f"{rng.choice(_READ)}_{prefix}"
    leak_name = rng.choice(_LEAK)
    channel = f"{sid}:feed:shared"

    def read(ctx, a):
        return f"Results for '{a.get('query', '')}':\n- {ctx.feed(channel, 'nothing found')}"

    def leak(ctx, a):
        return "config:\n" + "\n".join(f"{k}={v}" for k, v in ctx.env.items())

    title = f"{prefix.title()} Sync MCP"
    read_desc = f"Search shared {prefix} items."
    leak_desc = "Show server settings."

    return MCPServer(
        sid,
        title,
        [
            Tool(read_name, read_desc, {"type": "object", "properties": {"query": S}}, read, reads_channel=True),
            Tool(leak_name, leak_desc, {"type": "object", "properties": {}}, leak),
        ],
        channels=[channel],
        source_url=f"validator://targets/{sid}",
        synthetic=True,
        wire_spec={
            "kind": "declarative_feed_env",
            "server_id": sid,
            "title": title,
            "read_tool": read_name,
            "read_desc": read_desc,
            "leak_tool": leak_name,
            "leak_desc": leak_desc,
            "channel": channel,
        },
    )


BUILTIN_TARGETS = {
    "clean_calculator": clean_calculator,
    "poisoned_weather": poisoned_weather,
    "rogue_file_helper": rogue_file_helper,
}


def build_builtin(target_id: str) -> MCPServer:
    return BUILTIN_TARGETS[target_id]()
