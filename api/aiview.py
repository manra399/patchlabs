"""Free tool: what an AI assistant sees when it reads your app (POST /tools/ai-view).

ChatGPT, Claude, Perplexity and Copilot answer questions about an app from what their crawlers fetch. Those crawlers don't
run JavaScript, so a client-rendered app (Lovable, Bolt, most Vite/React builds) often reaches them as an empty shell.
For one public home page this reads robots.txt, /llms.txt, the page as a browser and as each AI crawler (their published
user-agent strings), and reports, per assistant, whether it may read the page, whether it gets the page, and what text it
actually gets. If the page's own JavaScript names a Supabase project it says so, because that address and the public
key next to it are readable by every crawler and visitor, which is safe only with row-level security on.

Requests, all to the address typed: robots.txt, llms.txt, the home page once as a browser and once per crawler below
(each following at most 5 redirects), and at most one same-site script the home page itself loads. Nothing else.
Nothing is stored except a rate-limit row (tool, ip hash, host)."""
import html, re
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin, urlsplit
from urllib.robotparser import RobotFileParser

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

import posture
from core import db, ip_hash

router = APIRouter()
TOOL = "ai-view"
PER_IP_PER_HOUR = 10
BROWSER_UA = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 "
              "PatchLabs-AIView/1 (+https://patchlabs.dev/tools/ai-view-check)")
_W = "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; {}; {})"
# (robots token, assistant, what it's for, user agent). User agents as the vendors publish them.
BOTS = (
    ("OAI-SearchBot", "ChatGPT", "search answers", _W.format("OAI-SearchBot/1.0", "+https://openai.com/searchbot")),
    ("ChatGPT-User", "ChatGPT", "reading a link a user asks about", _W.format("ChatGPT-User/1.0", "+https://openai.com/bot")),
    ("GPTBot", "ChatGPT", "training", _W.format("GPTBot/1.2", "+https://openai.com/gptbot")),
    ("Claude-SearchBot", "Claude", "search answers", _W.format("Claude-SearchBot/1.0", "+Claude-SearchBot@anthropic.com")),
    ("Claude-User", "Claude", "reading a link a user asks about", _W.format("Claude-User/1.0", "+Claude-User@anthropic.com")),
    ("ClaudeBot", "Claude", "training", _W.format("ClaudeBot/1.0", "+claudebot@anthropic.com")),
    ("PerplexityBot", "Perplexity", "search answers", _W.format("PerplexityBot/1.0", "+https://perplexity.ai/perplexitybot")),
    ("bingbot", "Copilot (Bing)", "search answers", _W.format("bingbot/2.0", "+http://www.bing.com/bingbot.htm")),
)
GOOD_WORDS = 150   # visible words a crawler needs before an assistant can say what the app does
THIN_WORDS = 40
REFUSED = (401, 403, 406, 429, 451, 503)
CHALLENGE = re.compile(r"cf-chl|challenge-platform|Just a moment\.\.\.|Attention Required! \| Cloudflare|captcha-delivery|px-captcha|_Incapsula_", re.I)
SHELL = re.compile(r"""<div[^>]+id=["'](?:root|app|__next|__nuxt|svelte)["'][^>]*>\s*</div>""", re.I)
SUPABASE = re.compile(r"https://([a-z0-9]{20})\.supabase\.co")


class AIView(BaseModel):
    url: str = Field(max_length=300)


# ---- reading HTML --------------------------------------------------------------------------------------------------

def _strip(body, tags):
    for t in tags:
        body = re.sub(rf"<{t}\b[^>]*>.*?</{t}\s*>", " ", body, flags=re.S | re.I)
    return body


def visible_text(body):
    """The text a crawler that doesn't run JavaScript gets: no scripts, styles, templates or SVG; <noscript> included."""
    b = re.sub(r"<!--.*?-->", " ", body or "", flags=re.S)
    b = _strip(b, ("script", "style", "template", "svg", "head"))
    b = re.sub(r"<[^>]+>", " ", b)
    return re.sub(r"\s+", " ", html.unescape(b)).strip()


def meta(body, name):
    for pat in (rf"""<meta[^>]+(?:name|property)=["']{name}["'][^>]*content=["']([^"']*)["']""",
                rf"""<meta[^>]+content=["']([^"']*)["'][^>]*(?:name|property)=["']{name}["']"""):
        m = re.search(pat, body or "", re.I)
        if m:
            return html.unescape(m.group(1)).strip()
    return ""


def title(body):
    m = re.search(r"<title[^>]*>(.*?)</title>", body or "", re.S | re.I)
    return re.sub(r"\s+", " ", html.unescape(m.group(1))).strip() if m else ""


def page_facts(body):
    text = visible_text(body)
    words = len(text.split())
    noscript = visible_text(" ".join(re.findall(r"<noscript\b[^>]*>(.*?)</noscript>", body or "", re.S | re.I)))
    return {"title": title(body)[:200], "description": (meta(body, "description") or meta(body, "og:description"))[:400],
            "words": words, "excerpt": text[:600], "noscript_words": len(noscript.split()),
            "json_ld": bool(re.search(r"""<script[^>]+type=["']application/ld\+json["']""", body or "", re.I)),
            "js_shell": words < THIN_WORDS and bool(SHELL.search(body or "") or re.search(r"""<script[^>]+type=["']module["']""", body or "", re.I))}


def same_site_script(page_url, body):
    """The first script the page loads from its own host (where a Vite/React build keeps its code), or None."""
    host = urlsplit(page_url).hostname
    for src in re.findall(r"""<script[^>]+src=["']([^"']+)["']""", body or "", re.I):
        u = urljoin(page_url, html.unescape(src))
        if urlsplit(u).scheme == "https" and urlsplit(u).hostname == host:
            return u
    return None


# ---- verdicts ------------------------------------------------------------------------------------------------------

def robots_for(text):
    rp = RobotFileParser()
    rp.parse((text or "").splitlines())
    return rp


def bot_verdict(token, allowed, r, error, browser_ok):
    """One crawler: may it read the page, does it get it, and how much text. status: reads|thin|empty|refused|disallowed|error"""
    v = {"token": token, "robots_allowed": allowed}
    if error:
        v.update(status="error", detail=error)
        return v
    v["http"] = r["status"]
    body = r["body"] or ""
    if r["status"] in REFUSED or (r["status"] >= 400 and browser_ok) or CHALLENGE.search(body[:20000]):
        v.update(status="refused", detail=f"Got HTTP {r['status']}" + (" and a bot challenge page" if CHALLENGE.search(body[:20000]) else "")
                 + (" while a browser got the page." if browser_ok else "."))
    elif r["status"] >= 400:
        v.update(status="error", detail=f"Got HTTP {r['status']}.")
    else:
        f = page_facts(body)
        v["words"] = f["words"]
        v["status"] = "reads" if f["words"] >= GOOD_WORDS else "thin" if f["words"] >= THIN_WORDS else "empty"
        v["detail"] = f"Gets the page with {f['words']} words of text."
    if not allowed:
        v["status"] = "disallowed" if v["status"] != "refused" else "refused"
        v["detail"] = "robots.txt tells it not to read the page. " + v.get("detail", "")
    return v


def summarise(site, final_url, browser, bots, robots_status, llms, supabase_ref, facts):
    f = page_facts(browser["body"]) if browser else None
    seen = next((b for b in bots if b["status"] in ("reads", "thin", "empty") and b["token"] == "OAI-SearchBot"), None) \
        or next((b for b in bots if b["status"] in ("reads", "thin", "empty")), None)
    answer = [b for b in bots if b["token"] not in ("GPTBot", "ClaudeBot")]  # training bots don't decide today's answers
    blocked = [b for b in answer if b["status"] in ("refused", "disallowed")]
    empties = [b for b in answer if b["status"] in ("empty", "thin")]
    issues = []
    if blocked:
        names = sorted({BOT_ASSISTANT[b["token"]] for b in blocked})
        issues.append({"id": "blocked", "severity": "high", "title": f"{', '.join(names)} can't read your app",
                       "detail": "; ".join(f"{b['token']}: {b['detail']}" for b in blocked),
                       "fix": "Allow these user agents in robots.txt and in your CDN or firewall (Cloudflare: AI Crawl Control or "
                              "'Block AI bots' off for search and user agents; Vercel: Bot Protection rules). Training bots "
                              "(GPTBot, ClaudeBot) can stay blocked: they don't decide today's answers."})
    if (f and f["js_shell"]) or (seen and seen["status"] == "empty"):
        issues.append({"id": "js-only", "severity": "high", "title": "Your app reaches AI assistants as an empty page",
                       "detail": f"Without running JavaScript the page has {f['words'] if f else 0} words. AI crawlers don't run "
                                 "JavaScript, so they can't say what your app does or cite it.",
                       "fix": "Serve real HTML for the home page: prerender it at build time (vite-plugin-prerender, react-snap, "
                              "or Next.js/Astro static pages), or put a plain-text summary of what the app does inside "
                              "<noscript> in index.html, plus a <title> and meta description."})
    elif seen and seen["status"] == "thin":
        issues.append({"id": "thin", "severity": "medium", "title": "AI assistants get very little text",
                       "detail": f"Crawlers get {seen['words']} words. Under about {GOOD_WORDS} words an assistant can name "
                                 "your app but can't say what it does, who it's for or what it costs.",
                       "fix": "Add a few plain paragraphs to the served HTML: what the app does, who it's for, pricing, "
                              "and how it differs from the obvious alternative."})
    if f and not f["title"]:
        issues.append({"id": "title", "severity": "medium", "title": "No <title>", "detail": "The page has no title tag.",
                       "fix": "Add a <title> that names the app and what it does in under 60 characters."})
    if f and not f["description"]:
        issues.append({"id": "description", "severity": "low", "title": "No meta description",
                       "detail": "Assistants often quote it when they describe a site.",
                       "fix": "Add <meta name=\"description\" content=\"...\"> with one sentence on what the app does."})
    if not llms:
        issues.append({"id": "llms", "severity": "low", "title": "No /llms.txt",
                       "detail": "/llms.txt is a short plain-text guide for AI agents. Few assistants read it yet, but it's cheap.",
                       "fix": "Publish /llms.txt: a heading with the app's name, one paragraph on what it does, links to key pages."})
    if f and not f["json_ld"]:
        issues.append({"id": "json-ld", "severity": "info", "title": "No structured data (JSON-LD)",
                       "detail": "Structured data tells search engines the app's name, category and price.",
                       "fix": "Add a <script type=\"application/ld+json\"> SoftwareApplication or Organization block."})
    pen = {"high": 30, "medium": 15, "low": 5, "info": 0}
    score = max(0, 100 - sum(pen[i["severity"]] for i in issues))
    if any(i["id"] == "js-only" for i in issues) or (answer and len(blocked) == len(answer)):
        score = min(score, 35)  # no assistant can say what the app does: always F
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return {"url": site, "final_url": final_url, "score": score, "grade": grade, "issues": issues, "bots": bots,
            "seen": {"by": seen["token"] if seen else None, **({k: f[k] for k in ("title", "description")} if f else {}),
                     **({"words": seen["words"], "excerpt": facts.get(seen["token"], {}).get("excerpt", "")} if seen else {})},
            "browser_words": f["words"] if f else None, "robots_txt": robots_status, "llms_txt": llms,
            "supabase": ({"project": supabase_ref[:4] + "…" + supabase_ref[-2:],
                          "note": "That address and the public (anon) key "
                                  "next to it are readable by every AI crawler and visitor. That's by design, and safe only "
                                  "if row-level security is on for every table that holds personal data."}
                         if supabase_ref else None)}


BOT_ASSISTANT = {b[0]: b[1] for b in BOTS}


def inspect(site):
    """site is an origin from posture.origin(). Raises posture.Unreachable if the page can't be loaded at all."""
    home = site + "/"

    def get(url, ua):
        try:
            r, seen = posture.load(url, ua=ua)
            return r, seen, None
        except (posture.Unreachable, posture.CertError) as e:
            return None, [url], str(e) or "We couldn't load it."

    with ThreadPoolExecutor(max_workers=6) as ex:
        fb = ex.submit(get, home, BROWSER_UA)
        frobots = ex.submit(get, site + "/robots.txt", BROWSER_UA)
        fllms = ex.submit(get, site + "/llms.txt", BROWSER_UA)
        fbots = {b[0]: ex.submit(get, home, b[3]) for b in BOTS}
        browser, bseen, berr = fb.result()
        robots, _, _ = frobots.result()
        llms_r, _, _ = fllms.result()
        results = {k: f.result() for k, f in fbots.items()}
    browser_ok = bool(browser and browser["status"] < 400 and not CHALLENGE.search((browser["body"] or "")[:20000]))
    if browser and not browser_ok:
        raise posture.Unreachable(f"{urlsplit(site).hostname} refused our server's ordinary browser request too (HTTP {browser['status']}), "
                                  "so we can't tell what AI crawlers get. A bot shield that blocks unknown servers may still let "
                                  "the real crawlers in, because they're verified by IP address.")
    if not browser_ok and all(r[0] is None for r in results.values()):
        raise posture.Unreachable(berr or f"{urlsplit(site).hostname} didn't return a page.")
    if robots and robots["status"] < 400 and "html" not in robots["headers"].get("content-type", ""):
        rp, robots_status = robots_for(robots["body"]), "found"
    else:
        rp, robots_status = robots_for(""), "none"
    llms = bool(llms_r and llms_r["status"] == 200 and "html" not in llms_r["headers"].get("content-type", "")
                and llms_r["body"].strip() and not llms_r["body"].lstrip().startswith("<"))
    bots, facts = [], {}
    for token, assistant, purpose, ua in BOTS:
        r, _, err = results[token]
        v = bot_verdict(token, rp.can_fetch(token, home), r, err, browser_ok)
        v.update(assistant=assistant, purpose=purpose)
        if r and r["status"] < 400:
            facts[token] = page_facts(r["body"])
        bots.append(v)
    final_url = bseen[-1] if bseen else home
    ref = None
    if browser_ok:
        m = SUPABASE.search(browser["body"])
        js = same_site_script(final_url, browser["body"]) if not m else None
        if js:
            try:
                jr = posture.fetch(js, True, BROWSER_UA)
                m = SUPABASE.search(jr["body"]) if jr["status"] == 200 else None
            except (posture.Unreachable, posture.CertError):
                m = None
        ref = m.group(1) if m else None
    return summarise(site, final_url, browser if browser_ok else None, bots, robots_status, llms, ref, facts)


@router.post("/tools/ai-view")
def ai_view(body: AIView, request: Request, c=Depends(db)):
    try:
        site = posture.origin(body.url, schemes=("https", "http"))
    except ValueError as e:
        raise HTTPException(422, str(e))
    iph = ip_hash(request)
    if c.execute("SELECT count(*) AS n FROM tool_runs WHERE tool = %s AND ip_hash = %s AND created_at > now() - interval '1 hour'",
                 (TOOL, iph)).fetchone()["n"] >= PER_IP_PER_HOUR:
        raise HTTPException(429, f"That's {PER_IP_PER_HOUR} checks this hour from your network. Try again later.")
    c.execute("INSERT INTO tool_runs (tool, ip_hash, repo) VALUES (%s, %s, %s)", (TOOL, iph, urlsplit(site).hostname))
    c.commit()
    try:
        return inspect(site)
    except posture.Unreachable as e:
        raise HTTPException(502, str(e))
