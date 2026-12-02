"""Freshness. Owner side: stale after 2x the schedule interval (45 days without a schedule). Public side (badge and proof page):
a pass shows for 14 days, then reads "re-checking" until a newer check finishes; a stale result never claims a pass."""
from datetime import datetime, timedelta, timezone

import pytest

import monitor
from helpers import A, claim, finish, sign_in, sql, verified_app


def age(cid, days):
    sql("UPDATE checks SET finished_at = %s WHERE id = %s", (datetime.now(timezone.utc) - timedelta(days=days, minutes=1), cid))


def badge(client, aid):
    return client.get(f"/badge/{aid}.svg").text


@pytest.mark.parametrize("schedule,limit", [("weekly", 14), ("monthly", 60), ("off", 45)])
def test_stale_thresholds(client, schedule, limit):
    u = sign_in(client, "owner@example.com")
    client.patch(f"/admin/workspaces/{u.wid}", json={"plan": "maker"}, headers=A)
    a, cid = verified_app(client, u, schedule=schedule)
    client.patch(f"/apps/{a['id']}", json={"badge_public": True}, headers=u.h)
    claim(client)
    finish(client, cid, "no_leaks")
    assert "0 rows readable" in badge(client, a["id"])
    age(cid, limit - 1)
    assert client.get(f"/apps/{a['id']}", headers=u.h).json()["freshness"]["stale"] is False
    age(cid, limit)
    svg = badge(client, a["id"])
    assert "Stranger-tested: re-checking" in svg and "#dfb317" in svg and "0 rows readable" not in svg and "#2ea44f" not in svg
    p = client.get(f"/public/apps/{a['id']}").json()
    assert p == {"repo": "acme/shop", "status": "re_checking", "last_checked": None, "stale": False, "days_since_check": None,
                 "stale_after_days": 14, "live": None}
    f = client.get(f"/apps/{a['id']}", headers=u.h).json()["freshness"]
    assert f == {"stale": True, "days_since_check": limit, "stale_after_days": limit}


@pytest.mark.parametrize("schedule", ["weekly", "monthly", "off"])
def test_public_pass_lasts_14_days(client, schedule):
    u = sign_in(client, "owner@example.com")
    client.patch(f"/admin/workspaces/{u.wid}", json={"plan": "maker"}, headers=A)
    a, cid = verified_app(client, u, schedule=schedule)
    client.patch(f"/apps/{a['id']}", json={"badge_public": True}, headers=u.h)
    claim(client)
    finish(client, cid, "no_leaks")
    age(cid, 13)
    assert "0 rows readable" in badge(client, a["id"])
    p = client.get(f"/public/apps/{a['id']}").json()
    assert p["status"] == "no_known_leaks" and p["last_checked"] and p["days_since_check"] == 13 and p["stale"] is False
    age(cid, 14)
    svg = badge(client, a["id"])
    assert "re-checking" in svg and "0 rows readable" not in svg
    assert client.get(f"/public/apps/{a['id']}").json()["status"] == "re_checking"


def test_stale_leak_and_recovery(client):
    u = sign_in(client, "owner@example.com")
    a, cid = verified_app(client, u)
    client.patch(f"/apps/{a['id']}", json={"badge_public": True}, headers=u.h)
    claim(client)
    finish(client, cid, "done", ["profiles"])
    age(cid, 90)
    assert "re-checking" in badge(client, a["id"])
    # a failed re-check doesn't refresh it
    r = client.post(f"/apps/{a['id']}/checks", headers=u.h)
    claim(client)
    finish(client, r.json()["check_id"], "failed")
    assert client.get(f"/public/apps/{a['id']}").json()["status"] == "re_checking"
    # a finished clean one does
    r = client.post(f"/apps/{a['id']}/checks", headers=u.h)
    claim(client)
    finish(client, r.json()["check_id"], "no_leaks")
    assert "0 rows readable" in badge(client, a["id"])
    assert client.get(f"/apps/{a['id']}", headers=u.h).json()["freshness"]["stale"] is False


def test_unit_public_state():
    now = datetime(2026, 12, 2, tzinfo=timezone.utc)

    class C:
        def __init__(self, row): self.row = row
        def execute(self, *a): return self
        def fetchone(self): return self.row

    app = {"id": "x"}
    assert monitor.public_state(C(None), app, now) == ("not_checked_yet", None)
    t = now - timedelta(days=14)
    assert monitor.public_state(C({"status": "no_leaks", "finished_at": t}), app, now) == ("no_known_leaks", t)
    assert monitor.public_state(C({"status": "no_leaks", "finished_at": t - timedelta(seconds=1)}), app, now) == ("re_checking", None)
    assert monitor.public_state(C({"status": "done", "finished_at": now}), app, now) == ("re_checking", None)
    assert monitor.public_state(C({"status": "needs_review", "finished_at": now}), app, now) == ("re_checking", None)


def test_unit_freshness():
    now = datetime(2026, 11, 10, tzinfo=timezone.utc)
    assert monitor.freshness("weekly", now - timedelta(days=14), now)["stale"] is False
    assert monitor.freshness("weekly", now - timedelta(days=14, seconds=1), now)["stale"] is True
    assert monitor.freshness("off", None, now) == {"stale": False, "days_since_check": None, "stale_after_days": 45}
