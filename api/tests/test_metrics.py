from helpers import A, sign_in


def test_page_view_counter_is_cookieless_and_cleaned(client):
    r = client.post("/t", json={"p": "/Pricing?utm=x#plans", "r": "www.google.com"})
    assert r.status_code == 204 and "set-cookie" not in r.headers
    client.post("/t", json={"p": "/pricing.html", "r": "google.com"})
    client.post("/t", json={"p": "/<script>", "r": "evil host!"})
    client.post("/t", content='{"p": "/", "r": "patchlabs.dev"}', headers={"content-type": "text/plain"})  # what sendBeacon sends
    assert client.post("/t", content="not json").status_code == 204
    m = client.get("/admin/metrics", headers=A).json()
    pages = {x["path"]: x["n"] for x in m["top_pages"]}
    refs = {x["ref"]: x["n"] for x in m["top_referrers"]}
    assert pages["/pricing"] == 2 and pages["/(other)"] == 1 and pages["/"] == 1
    assert refs["google.com"] == 2 and refs["(other)"] == 1 and refs["(direct or internal)"] == 1
    assert m["totals"]["page_views"] == 4


def test_admin_metrics_counts_signups_and_needs_the_admin_token(client):
    assert client.get("/admin/metrics").status_code == 401
    sign_in(client, "owner@example.com")
    m = client.get("/admin/metrics?days=7", headers=A).json()
    assert m["totals"]["users"] == 1 and m["totals"]["workspaces"] == 1
    assert sum(x["n"] for x in m["signups"]) == 1
