"""Tests for the FastAPI Coalmine Command Center backend."""

from fastapi.testclient import TestClient

from demo.app import app


def test_demo_api_end_to_end():
    client = TestClient(app)
    assert client.get("/").status_code == 200
    assert client.get("/api/health").json()["status"] == "ok"

    targets = client.get("/api/targets").json()
    assert {t["id"] for t in targets} == {
        "clean_calculator",
        "poisoned_weather",
        "rogue_file_helper",
        "defai_wallet_mcp",
        "unicode_notes_mcp",
    }

    # Leaderboard & SVG Badges
    lb = client.get("/api/leaderboard").json()
    assert len(lb) == 5
    svg = client.get("/api/badge/clean_calculator.svg")
    assert svg.status_code == 200 and "image/svg+xml" in svg.headers["content-type"]

    # Stress-test endpoint
    st = client.get("/api/stress-test").json()
    assert st["sybil_split_total_weight"]["20"] == 0.5
    assert st["naive_exponential_sybil_weight"]["20"] > 0.65

    # Epoch run + policy download
    client.post("/api/epoch/reset?seed=7")
    rep = client.post("/api/epoch/run").json()
    assert rep["epoch_id"] == 1
    assert rep["policy_check"]["blocked"] == rep["policy_check"]["exploits"]
    assert len(rep["ema_history"]) == 1

    pol = client.get("/api/policy/defai_wallet_mcp")
    assert pol.status_code == 200 and pol.json()["target"] == "defai_wallet_mcp"

    # Interactive replay: real OS subprocess vulnerable without policy, blocked with policy
    r1 = client.post("/api/replay", json={"enforce_policy": False, "use_subprocess": True}).json()
    assert r1["triggered"] is True and r1["mode"] == "os-subprocess-mcp-jsonrpc-2.0"
    r2 = client.post("/api/replay", json={"enforce_policy": True, "use_subprocess": True}).json()
    assert r2["triggered"] is False and r2["policy_enforced"] is True
