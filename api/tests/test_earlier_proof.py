"""Adding an app whose repo the same person already proved with a one-off check."""
import pytest

from helpers import STATE, add_repo, claim, create_app, sign_in, sql, verify

REPO = "acme/shop"


def one_off(client, email="owner@example.com", repo=REPO, prove=True):
    """A one-off check from the home page; with prove, its code is committed and verified."""
    add_repo(repo)
    cid = client.post("/checks", json={"repo": repo, "email": email}).json()["id"]
    code = client.get(f"/checks/{cid}").json()["verify"]["code"]
    if prove:
        STATE.files[repo.lower()] = code + "\n"
        assert client.post(f"/checks/{cid}/verify").status_code == 200
    return cid, code


def test_app_is_verified_when_added(client):
    one_off(client, email="Owner@Example.com")  # addresses match without regard to case
    u = sign_in(client, "owner@example.com")
    a = create_app(client, u, schedule="monthly")
    assert a["verified"] is True and a["open_check_id"] and "verify" not in a and a["next_check_at"]
    k = sql("SELECT status, trigger, app_id FROM checks WHERE id = %s", (a["open_check_id"],))[0]
    assert k["status"] == "queued" and k["trigger"] == "verify" and str(k["app_id"]) == a["id"]
    assert client.post(f"/apps/{a['id']}/verify", headers=u.h).json() == {"verified": True, "check_id": None}


def test_someone_elses_check_does_not_vouch(client):
    """The file is public: a stranger can read the code, but it was issued to another address."""
    one_off(client)
    s = sign_in(client, "stranger@example.com")
    a = create_app(client, s)
    assert a["verified"] is False and a["verify"]["code"]
    assert client.post(f"/apps/{a['id']}/verify", headers=s.h).status_code == 409
    # not even after asking for a check of the same repo under their own address
    one_off(client, email="stranger@example.com", prove=False)
    assert client.post(f"/apps/{a['id']}/verify", headers=s.h).status_code == 409


@pytest.mark.parametrize("change", ["deleted", "other code", "two codes"])
def test_the_file_must_still_hold_the_code(client, change):
    _, code = one_off(client)
    if change == "deleted":
        del STATE.files[REPO]
    else:
        STATE.files[REPO] = "patchlabs-0000000000000000" if change == "other code" else f"{code}\npatchlabs-0000000000000000"
    assert create_app(client, sign_in(client, "owner@example.com"))["verified"] is False


def test_unverified_and_old_checks_do_not_count(client):
    cid, code = one_off(client, prove=False)
    STATE.files[REPO] = code  # committed, but never checked by us
    u = sign_in(client, "owner@example.com")
    a = create_app(client, u)
    assert a["verified"] is False
    sql("UPDATE checks SET verified_at = now() - interval '91 days', status = 'done' WHERE id = %s", (cid,))
    assert client.post(f"/apps/{a['id']}/verify", headers=u.h).status_code == 409
    sql("UPDATE checks SET verified_at = now() - interval '89 days' WHERE id = %s", (cid,))
    assert client.post(f"/apps/{a['id']}/verify", headers=u.h).json()["verified"] is True


def test_a_check_of_another_repo_does_not_vouch(client):
    _, code = one_off(client, repo="acme/other")
    STATE.files[REPO] = code
    assert create_app(client, sign_in(client, "owner@example.com"))["verified"] is False


def test_a_check_run_from_a_workspace_does_not_vouch(client):
    """A member's run carries the workspace's code, which is in the repo: it must not let them claim the app elsewhere."""
    owner = sign_in(client, "owner@example.com")
    a = create_app(client, owner)
    cid = verify(client, owner, a)["check_id"]
    sql("UPDATE checks SET email = 'member@example.com' WHERE id = %s", (cid,))
    m = sign_in(client, "member@example.com")
    b = create_app(client, m)
    assert b["verified"] is False
    assert client.post(f"/apps/{b['id']}/verify", headers=m.h).status_code == 409


def test_second_workspace_after_the_free_check_joined_weekly_watch(client):
    from test_watch import free_check
    cid = free_check(client, email="owner@example.com")
    assert sql("SELECT app_id FROM checks WHERE id = %s", (cid,))[0]["app_id"]  # enrolled in the first workspace
    u = sign_in(client, "owner@example.com")
    w2 = sql("INSERT INTO workspaces (id, name) VALUES (gen_random_uuid(), 'Agency') RETURNING id")[0]["id"]
    sql("INSERT INTO workspace_members (workspace_id, user_id, role) SELECT %s, id, 'owner' FROM users WHERE email = %s", (w2, u.email))
    a = create_app(client, u, wid=w2)
    assert a["verified"] is True and a["workspace_id"] == str(w2)


def test_github_down_still_adds_the_app(client, monkeypatch):
    import monitor
    from fastapi import HTTPException
    one_off(client)
    u = sign_in(client, "owner@example.com")

    def down(*a):
        raise HTTPException(503, "down")
    monkeypatch.setattr(monitor, "repo_has_code", down)
    a = create_app(client, u)
    assert a["verified"] is False
    monkeypatch.undo()
    assert verify(client, u, a)["check_id"]  # the app's own code still works


def test_no_github_request_without_an_earlier_check(client):
    u = sign_in(client, "owner@example.com")
    STATE.calls.clear()
    create_app(client, u)
    assert not [p for p in STATE.calls if "patchlabs-verify" in p]


def test_adding_again_respects_the_monthly_limit(client):
    one_off(client)
    u = sign_in(client, "owner@example.com")
    first = create_app(client, u)
    assert client.delete(f"/apps/{first['id']}", headers=u.h).status_code in (200, 204)
    import monitor
    wid = first["workspace_id"]
    with __import__("core").pool.connection() as c:
        w = c.execute("SELECT * FROM workspaces WHERE id = %s", (wid,)).fetchone()
        for _ in range(monitor.limits(w)["runs_per_month"]):
            monitor.record(c, "run", w["id"])
    a = create_app(client, u)
    assert a["verified"] is True and a["open_check_id"] is None and "used up" in a["detail"]
