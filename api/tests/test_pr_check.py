"""A free check can be a pull request: the fix in it is tested, not the whole app."""
import pytest
from helpers import W, add_repo, claim, outbox, sql, STATE
import core


@pytest.mark.parametrize("text,want", [
    ("https://github.com/acme/old/pull/12", ("https://github.com/acme/old", 12)),
    ("github.com/acme/old/pull/12/files", ("github.com/acme/old", 12)),
    ("https://github.com/acme/old/pull/12/files#diff-1", ("https://github.com/acme/old", 12)),
    ("https://github.com/acme/old/pull/12?w=1", ("https://github.com/acme/old", 12)),
    ("acme/old", ("acme/old", None)),
    ("https://github.com/acme/old/pulls", ("https://github.com/acme/old/pulls", None)),
    ("https://evil.test/acme/old/pull/12", ("https://evil.test/acme/old/pull/12", None)),
])
def test_split_pr(text, want):
    assert core.split_pr(text) == want


def start(client, monkeypatch, repo="https://github.com/acme/old/pull/12"):
    add_repo("acme/old")
    monkeypatch.setattr(core, "pr_exists", lambda *a: None)
    return client.post("/checks", json={"email": "a@example.com", "repo": repo})


def queue(cid):
    sql("UPDATE checks SET status = 'queued', verified_at = now() WHERE id = %s", (cid,))


def test_pull_request_goes_to_the_worker_and_is_not_watched(client, monkeypatch):
    r = start(client, monkeypatch)
    assert r.status_code == 201 and r.json()["repo"] == "acme/old"
    cid = r.json()["id"]
    assert client.get(f"/checks/{cid}").json()["pr"] == 12
    assert sql("SELECT watch FROM checks WHERE id = %s", (cid,))[0]["watch"] is False
    queue(cid)
    assert claim(client) == {"id": cid, "repo": "acme/old", "pr": 12}
    r = client.post(f"/worker/checks/{cid}/result", headers=W, json={"status": "done", "report_md": "# Fix check", "cost_usd": 0,
                    "summary": {"fix_check": {"verdict": "leaves_leaks"}, "run_dir": "/Users/x/run"}})
    assert r.status_code == 200, r.text
    m = outbox("a@example.com")[-1]
    assert m["subject"] == "Your fix check for acme/old is ready" and "some data is still open" in m["text"]
    out = client.get(f"/checks/{cid}").json()
    assert out["summary"]["fix_check"]["verdict"] == "leaves_leaks" and "run_dir" not in out["summary"]
    assert sql("SELECT count(*) AS n FROM apps")[0]["n"] == 0  # no weekly re-check of a pull request


def test_a_plain_repo_is_unchanged(client, monkeypatch):
    r = start(client, monkeypatch, "acme/old")
    assert "pr" not in client.get(f"/checks/{r.json()['id']}").json()
    queue(r.json()["id"])
    assert claim(client) == {"id": r.json()["id"], "repo": "acme/old"}
