"""Free AI-view check (aiview.py): what each AI crawler may read and actually gets. The network is faked by replacing
posture.fetch; responses can depend on the user agent."""
import pytest

import aiview
import posture

GOOD = "<html><head><title>Rota: shift planner for cafes</title><meta name='description' content='Plan staff shifts in two minutes.'>" \
       "<script type='application/ld+json'>{}</script></head><body><main>" + ("Rota plans shifts for small cafes. " * 40) + "</main></body></html>"
SHELL = "<html><head><title>Rota</title><script type='module' src='/assets/index-abc.js'></script></head><body><div id=\"root\"></div></body></html>"
BUNDLE = 'const s=createClient("https://abcdefghijklmnopqrst.supabase.co","eyJhbGciOi...")'


def resp(status=200, body="", ctype="text/html"):
    return {"status": status, "headers": {"content-type": ctype}, "cookies": [], "body": body, "tls": None}


@pytest.fixture
def net(monkeypatch):
    """pages[url] is a response, an exception, or a function of the user agent."""
    pages, calls = {}, []

    def fake(url, verify=True, ua=None):
        calls.append((url, ua))
        r = pages.get(url)
        if callable(r):
            r = r(ua or "")
        if isinstance(r, Exception):
            raise r
        if r is None:
            return resp(404, "<html>not found</html>")
        return r
    monkeypatch.setattr(posture, "fetch", fake)
    pages["_calls"] = calls
    return pages


H = "https://rota.example.com"


def test_readable_site_gets_an_a_and_the_excerpt(net):
    net[H + "/"] = resp(body=GOOD)
    net[H + "/llms.txt"] = resp(body="# Rota\n\nShift planner.", ctype="text/plain")
    r = aiview.inspect(H)
    assert r["grade"] == "A" and r["issues"] == []
    assert all(b["status"] == "reads" for b in r["bots"])
    assert r["seen"]["by"] == "OAI-SearchBot" and r["seen"]["title"].startswith("Rota") and "small cafes" in r["seen"]["excerpt"]
    assert r["supabase"] is None


def test_js_shell_is_flagged_and_supabase_project_found_in_own_script(net):
    net[H + "/"] = resp(body=SHELL)
    net[H + "/assets/index-abc.js"] = resp(body=BUNDLE, ctype="text/javascript")
    r = aiview.inspect(H)
    ids = [i["id"] for i in r["issues"]]
    assert "js-only" in ids and "llms" in ids and "description" in ids
    assert all(b["status"] == "empty" for b in r["bots"])
    assert r["supabase"]["project"] == "abcd…st"   # masked, never the full ref
    assert r["grade"] in ("D", "F")


def test_robots_disallow_and_edge_refusal(net):
    net[H + "/"] = lambda ua: resp(403, "Forbidden") if "PerplexityBot" in ua else resp(body=GOOD)
    net[H + "/robots.txt"] = resp(body="User-agent: GPTBot\nDisallow: /\n\nUser-agent: OAI-SearchBot\nDisallow: /\n", ctype="text/plain")
    r = aiview.inspect(H)
    by = {b["token"]: b for b in r["bots"]}
    assert by["GPTBot"]["status"] == "disallowed" and by["OAI-SearchBot"]["status"] == "disallowed"
    assert by["PerplexityBot"]["status"] == "refused" and "browser got the page" in by["PerplexityBot"]["detail"]
    assert by["Claude-SearchBot"]["status"] == "reads"
    blocked = next(i for i in r["issues"] if i["id"] == "blocked")
    assert "ChatGPT" in blocked["title"] and "Perplexity" in blocked["title"]
    assert r["seen"]["by"] != "OAI-SearchBot"


def test_training_bots_alone_blocked_is_not_an_issue(net):
    net[H + "/"] = resp(body=GOOD)
    net[H + "/llms.txt"] = resp(body="# Rota", ctype="text/plain")
    net[H + "/robots.txt"] = resp(body="User-agent: GPTBot\nDisallow: /\nUser-agent: ClaudeBot\nDisallow: /\n", ctype="text/plain")
    r = aiview.inspect(H)
    assert r["grade"] == "A"


def test_cloudflare_challenge_counts_as_refused(net):
    net[H + "/"] = lambda ua: resp(200, "<title>Just a moment...</title><script src='/cdn-cgi/challenge-platform/x'></script>") \
        if "compatible;" in ua else resp(body=GOOD)
    r = aiview.inspect(H)
    assert all(b["status"] == "refused" for b in r["bots"])


def test_html_404_pages_are_not_robots_or_llms(net):
    net[H + "/"] = resp(body=GOOD)
    net[H + "/robots.txt"] = resp(body="<html>Disallow: /</html>")      # SPA fallback serves index.html
    net[H + "/llms.txt"] = resp(body="<!doctype html><html></html>")
    r = aiview.inspect(H)
    assert r["robots_txt"] == "none" and r["llms_txt"] is False
    assert all(b["robots_allowed"] for b in r["bots"])


def test_unreachable_site_raises(net):
    net[H + "/"] = posture.Unreachable("We couldn't connect to rota.example.com.")
    with pytest.raises(posture.Unreachable):
        aiview.inspect(H)


def test_endpoint_rate_limit_and_bad_url(client, net):
    net["https://patchlabs.dev/"] = resp(body=GOOD)
    assert client.post("/tools/ai-view", json={"url": "localhost"}).status_code == 422
    for _ in range(aiview.PER_IP_PER_HOUR):
        assert client.post("/tools/ai-view", json={"url": "patchlabs.dev"}).status_code == 200
    assert client.post("/tools/ai-view", json={"url": "patchlabs.dev"}).status_code == 429


def test_visible_text_skips_scripts_and_keeps_noscript():
    t = aiview.visible_text("<head><title>x</title></head><body><script>var a='hidden'</script><noscript>Rota plans shifts</noscript><p>Hi &amp; bye</p></body>")
    assert "hidden" not in t and "Rota plans shifts" in t and "Hi & bye" in t


def test_site_that_refuses_our_browser_request_is_inconclusive_not_an_f(net):
    net[H + "/"] = resp(403, "<title>Just a moment...</title>")
    with pytest.raises(posture.Unreachable, match="can't tell what AI crawlers get"):
        aiview.inspect(H)
