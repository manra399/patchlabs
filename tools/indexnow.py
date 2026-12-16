"""Tell Bing (and the other IndexNow engines: Yandex, Seznam, Naver) which pages changed.

  python3 tools/indexnow.py            # after a deploy is live: only sitemap URLs whose <lastmod> moved since last sent
  python3 tools/indexnow.py --all      # every URL in the sitemap (first run on a new machine, or after a site-wide change)
  python3 tools/indexnow.py /docs/mcp /compare/x   # only these pages (paths or full URLs)
  python3 tools/indexnow.py --dry-run  # show what would be sent

IndexNow needs no account: the key file at https://patchlabs.dev/<key>.txt proves we own the site.
Bing asks for changed URLs only. Re-sending all 195 on every deploy (several a day until 16 Dec 2026) looks like noise,
so the last <lastmod> sent per URL is kept in ~/.cache/patchlabs-indexnow.json (shared by every session on this Mac).
"""
import json, os, re, sys, urllib.request

KEY = "0cee70e020aa4529875b4ee20a92d20c"
HOST = "patchlabs.dev"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = os.path.expanduser("~/.cache/patchlabs-indexnow.json")

args = [a for a in sys.argv[1:] if not a.startswith("--")]
dry, every = "--dry-run" in sys.argv, "--all" in sys.argv
sitemap = dict(re.findall(r"<loc>([^<]+)</loc><lastmod>([^<]+)</lastmod>", open(os.path.join(ROOT, "docs/sitemap.xml")).read()))
try:
    sent = json.load(open(STATE))
except Exception:
    sent = {}

if args:
    urls = [a if a.startswith("http") else f"https://{HOST}/{a.lstrip('/')}" for a in args]
elif every:
    urls = sorted(sitemap)
else:
    urls = sorted(u for u, m in sitemap.items() if sent.get(u) != m)

if not urls:
    print("IndexNow: nothing changed since the last send")
    sys.exit(0)
if dry:
    print(f"IndexNow (dry run): {len(urls)} URLs"); print("\n".join(urls)); sys.exit(0)

body = json.dumps({"host": HOST, "key": KEY, "keyLocation": f"https://{HOST}/{KEY}.txt", "urlList": urls}).encode()
req = urllib.request.Request("https://api.indexnow.org/indexnow", data=body, headers={"Content-Type": "application/json; charset=utf-8"})
with urllib.request.urlopen(req, timeout=30) as r:
    print(f"IndexNow: {len(urls)} URLs, HTTP {r.status}")
    if r.status in (200, 202):
        for u in urls:
            if u in sitemap:
                sent[u] = sitemap[u]
        os.makedirs(os.path.dirname(STATE), exist_ok=True)
        json.dump(sent, open(STATE, "w"), indent=0, sort_keys=True)
