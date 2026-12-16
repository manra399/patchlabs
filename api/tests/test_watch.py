"""Free checks join weekly Watch when they finish (watch.py, 16 Dec 2026)."""
import re

from helpers import STATE, W, add_repo, claim, outbox, sql


def free_check(client, watch=None, email="founder@example.com", repo="acme/shop"):
    add_repo(repo)
    body = {"email": email, "repo": f"https://github.com/{repo}"}
    if watch is not None:
        body["watch"] = watch
    d = client.post("/checks", json=body).json()
    code = client.get(f"/checks/{d['id']}").json()["verify"]["code"]
    STATE.files[repo] = code
    assert client.post(f"/checks/{d['id']}/verify").json() == {"status": "queued"}
    claim(client)
    r = client.post(f"/worker/checks/{d['id']}/result", headers=W,
                    json={"status": "no_leaks", "summary": {"tables_leaking": []}, "report_md": "# ok"})
    assert r.status_code == 200
    return d["id"]


def test_finished_free_check_goes_on_weekly_watch_with_a_stop_link(client):
    cid = free_check(client)
    apps = sql("SELECT a.id, a.repo, a.schedule, a.verified_at, a.next_check_at > now() + interval '6 days' AS next_week "
               "FROM apps a JOIN workspaces w ON w.id = a.workspace_id")
    assert len(apps) == 1 and apps[0]["schedule"] == "weekly" and apps[0]["verified_at"] and apps[0]["next_week"]
    assert sql("SELECT app_id FROM checks WHERE id = %s", (cid,))[0]["app_id"] == apps[0]["id"]
    assert sql("SELECT count(*) AS n FROM users WHERE email = 'founder@example.com'")[0]["n"] == 1
    mail = [m for m in outbox("founder@example.com") if "is ready" in m["subject"]][-1]["text"]
    assert "Weekly watch is on for acme/shop" in mail
    link = re.search(r"https://api\.patchlabs\.dev/watch/stop\?app=(\S+)&t=(\S+)", mail)
    assert link

    bad = client.get(f"/watch/stop?app={link.group(1)}&t=nope")
    assert bad.status_code == 400
    ok = client.get(f"/watch/stop?app={link.group(1)}&t={link.group(2)}")
    assert ok.status_code == 200 and "Weekly checks stopped" in ok.text
    assert sql("SELECT schedule FROM apps")[0]["schedule"] == "off"


def test_unticked_box_means_no_watch(client):
    free_check(client, watch=False)
    assert sql("SELECT count(*) AS n FROM apps")[0]["n"] == 0
    mail = [m for m in outbox("founder@example.com") if "is ready" in m["subject"]][-1]["text"]
    assert "Weekly watch" not in mail


def test_second_check_of_same_repo_reuses_the_app_and_weekly_email_has_stop_link(client):
    free_check(client)
    aid = sql("SELECT id FROM apps")[0]["id"]
    sql("UPDATE apps SET next_check_at = now() - interval '1 minute'")
    import core, monitor
    with core.pool.connection() as c:
        assert monitor.schedule_due(c) == 1
    job = claim(client)
    client.post(f"/worker/checks/{job['id']}/result", headers=W, json={"status": "no_leaks", "summary": {"tables_leaking": []}, "report_md": "# ok"})
    mails = [m for m in outbox("founder@example.com") if "check finished" in m["subject"]]
    assert mails and "Stop the weekly checks for this app: https://api.patchlabs.dev/watch/stop?app=" in mails[-1]["text"]
    assert sql("SELECT count(*) AS n FROM apps")[0]["n"] == 1 and sql("SELECT id FROM apps")[0]["id"] == aid
