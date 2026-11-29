from datetime import datetime, timezone

from src.main import failed, final_status, summarize


def test_summary_clean_and_partial():
    assert summarize("A", 0, 3, 0) == "Grade A: no leaked secret keys found in the page and 3 same-site scripts."
    s = summarize("B", 0, 2, 1)
    assert "partial" in s and "1 script could not be read" in s
    assert summarize("F", 1, 1, 0).startswith("Grade F: 1 leaked secret key found")


def test_failed_item_says_not_checked():
    it = failed("x", None, "no such host", datetime.now(timezone.utc))
    assert it["ok"] is False and it["summary"] == "Not checked: no such host" and "url" not in it and it["checked_at"]


def test_final_status_counts_only_loaded_sites():
    ok = {"ok": True, "keys_scan_complete": True}
    part = {"ok": True, "keys_scan_complete": False}
    bad = {"ok": False, "error": "refused"}
    msg, all_failed = final_status([ok, part, bad])
    assert not all_failed and msg.startswith("Done: 2 of 3 sites checked; 1 could not be checked") and "1 with a partial key scan" in msg
    msg, all_failed = final_status([bad, bad])
    assert all_failed and "No site could be checked (2 failed)" in msg and "refused" in msg
