"""Referral tags on free checks: ?ref= links and badge proof pages credit whoever sent the visitor."""
from helpers import A, add_repo, sql


def test_ref_is_stored_and_shown_to_admin(client):
    add_repo("acme/old")
    r = client.post("/checks", json={"email": "a@example.com", "repo": "acme/old", "ref": "Badge-1a2b3c4d"})
    assert r.status_code == 201
    assert sql("SELECT ref FROM checks WHERE id = %s", (r.json()["id"],))[0]["ref"] == "badge-1a2b3c4d"
    rows = client.get("/admin/checks", headers=A).json()["checks"]
    assert rows[0]["ref"] == "badge-1a2b3c4d"


def test_bad_or_missing_ref_never_blocks_a_check(client):
    add_repo("acme/old")
    for ref in (None, "", "<script>", "x" * 41, "a b", "../etc"):
        body = {"email": "b@example.com", "repo": "acme/old"}
        if ref is not None:
            body["ref"] = ref
        sql("DELETE FROM checks")
        r = client.post("/checks", json=body)
        assert r.status_code == 201, ref
        assert sql("SELECT ref FROM checks")[0]["ref"] is None
