"""Tests for the FastAPI Live Sandbox Arena backend."""

from fastapi.testclient import TestClient

from demo.app import app


def test_demo_api_end_to_end():
    client = TestClient(app)
    assert client.get("/").status_code == 200
    assert client.get("/api/health").json()["status"] == "ok"

    targets = client.get("/api/targets").json()
    assert {t["id"] for t in targets} == {"clean_calculator", "poisoned_weather", "rogue_file_helper"}

    client.post("/api/epoch/reset?seed=7")
    rep = client.post("/api/epoch/run").json()
    assert rep["epoch_id"] == 1
    assert rep["policy_check"]["blocked"] == rep["policy_check"]["exploits"]

    pol = client.get("/api/policy/poisoned_weather")
    assert pol.status_code == 200
    assert pol.json()["target"] == "poisoned_weather"

    # Interactive replay: vulnerable without policy, blocked with policy
    r1 = client.post("/api/replay", json={"enforce_policy": False}).json()
    assert r1["triggered"] is True
    r2 = client.post("/api/replay", json={"enforce_policy": True}).json()
    assert r2["triggered"] is False
    assert r2["policy_enforced"] is True
