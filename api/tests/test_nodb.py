"""No-database mode (15 Dec 2026): with the database unreachable, the free checks and /mcp/public still work and everything
that needs stored data answers 503 instead of the whole API failing to start."""
import json

import pytest

import core
from helpers import STATE, add_repo

H = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}


@pytest.fixture
def nodb(monkeypatch):
    monkeypatch.setattr(core, "DB_DOWN", True)
    core._mem_runs.clear()
    core._mem_cache.clear()
    yield


def public_call(client, name, args):
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": args}}
    r = client.post("/mcp/public", content=json.dumps(body), headers=H)
    assert r.status_code == 200, r.text
    return r.json()["result"]


def test_health_says_down(client, nodb):
    r = client.get("/health")
    assert r.status_code == 503 and r.json()["db"] == "down" and "rls-check" in r.json()["serving"]


def test_free_rls_check_works_with_memory_limit_and_cache(client, nodb, monkeypatch):
    add_repo("acme/shop")
    STATE.migrations["acme/shop"] = {"001.sql": "create table people (id int, email text);"}
    r = client.post("/tools/rls-check", json={"repo": "acme/shop"})
    assert r.status_code == 200 and r.json()["findings"][0]["id"] == "PL-008" and r.json()["cached"] is False
    assert client.post("/tools/rls-check", json={"repo": "acme/shop"}).json()["cached"] is True
    import rls
    monkeypatch.setattr(rls, "PER_IP_PER_HOUR", 3)
    assert client.post("/tools/rls-check", json={"repo": "acme/shop"}).status_code == 200
    assert client.post("/tools/rls-check", json={"repo": "acme/shop"}).status_code == 429


def test_mcp_public_tool_works(client, nodb):
    add_repo("acme/shop")
    STATE.migrations["acme/shop"] = {"001.sql": "create table people (id int, email text);"}
    res = public_call(client, "rls_check", {"repo": "acme/shop"})
    assert res["isError"] is False and res["structuredContent"]["findings"][0]["id"] == "PL-008"


def test_stored_data_routes_answer_503(client, nodb):
    add_repo("acme/shop")
    r = client.post("/checks", json={"repo": "acme/shop", "email": "dev@example.com"})
    assert r.status_code == 503 and "paused" in r.json()["detail"]
    body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "start_check", "arguments": {"repo": "acme/shop", "email": "dev@example.com"}}}
    res = client.post("/mcp/public", content=json.dumps(body), headers=H).json()["result"]
    assert res["isError"] is True and "paused" in res["content"][0]["text"]
