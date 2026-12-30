#!/usr/bin/env python3
"""Builds the static site: site/pages/**.html (+ partials) → docs/, which GitHub Pages serves at patchlabs.dev.

Each page starts with a front-matter comment, then its body:

    <!--
    title: Pricing | PatchLabs
    description: One sentence for search results.
    layout: marketing            # marketing (default) | app | bare
    nav: pricing                 # which header link is marked current
    sitemap: yes                 # yes (default for marketing) | no
    head: <script src="/assets/x.js" defer></script>   # optional, one line, added inside <head>
    -->
    <main>…</main>

The layout wraps the body with site/partials/head.html, then header.html + footer.html (marketing) or app-header.html
(app) or nothing (bare). Partials use {{title}}, {{description}}, {{canonical}}, {{head}}, {{nav_<name>}} (expands to
' aria-current="page"' on the current link) and {{year}}. site/static/** is copied to docs/ as is.

    python3 tools/build.py          # build once
    python3 tools/build.py --check  # build, then fail if any internal link points at a missing page, file or #anchor
"""
import datetime, os, re, shutil, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SITE, OUT = os.path.join(ROOT, "site"), os.path.join(ROOT, "docs")
BASE = "https://patchlabs.dev"
# One entity everywhere: every JSON-LD Organization named PatchLabs gets the same @id, alternate name and profiles, so
# search engines and AI assistants join them into one PatchLabs (and keep it apart from patchlabs.tech and others).
ORG = {"@id": BASE + "/#organization", "alternateName": ["patchlabs.dev", "PatchLabs.dev"], "sameAs": [
    "https://www.linkedin.com/company/patchlabsdev",
    "https://github.com/manra399/patchlabs",
    "https://github.com/manra399/patchlabs-cli",
    "https://github.com/manra399/supabase-rls-labs",
    "https://registry.modelcontextprotocol.io/v0/servers?search=dev.patchlabs",
    "https://glama.ai/mcp/connectors/dev.patchlabs/patchlabs"]}


def partial(name):
    return open(os.path.join(SITE, "partials", name)).read()


def front_matter(text):
    m = re.match(r"\s*<!--(.*?)-->\s*", text, re.S)
    meta = {}
    if m:
        for line in m.group(1).strip().splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = re.sub(r"\s+#.*$", "", v.strip()) if k.strip() != "head" else v.strip()
        text = text[m.end():]
    return meta, text


def url_for(rel):
    rel = rel.replace(os.sep, "/")
    if rel == "index.html":
        return "/"
    if rel.endswith("/index.html"):
        return "/" + rel[: -len("index.html")]
    return "/" + rel[: -len(".html")]


def render(rel, text):
    meta, body = front_matter(text)
    layout = meta.get("layout", "marketing")
    parts = [partial("head.html")]
    if layout == "marketing":
        parts += [partial("header.html"), body, partial("footer.html")]
    elif layout == "app":
        parts += [partial("app-header.html"), body]
    else:
        parts += [body]
    parts.append("</body>\n</html>\n")
    html = "\n".join(parts)
    values = {"title": meta.get("title", "PatchLabs"), "description": meta.get("description", ""),
              "canonical": BASE + url_for(rel), "head": meta.get("head", ""), "year": str(datetime.date.today().year)}
    # {{svg:name}} inlines site/illustrations/name.svg, so illustrations follow the page theme (light, dark, toggle)
    html = re.sub(r"\{\{svg:([\w-]+)\}\}", lambda m: open(os.path.join(SITE, "illustrations", m.group(1) + ".svg")).read().strip(), html)
    html = re.sub(r"\{\{nav_(\w+)\}\}", lambda m: ' aria-current="page"' if m.group(1) == meta.get("nav") else "", html)
    html = re.sub(r"\{\{(\w+)\}\}", lambda m: values.get(m.group(1), m.group(0)), html)
    in_sitemap = meta.get("sitemap", "yes" if layout == "marketing" else "no") == "yes"
    return html, in_sitemap


def hub_dirs():
    """URL paths of folders that have an index page (/learn, /findings, ...). GitHub Pages answers /learn with a 301 to
    /learn/, so links are rewritten to the slash form: crawlers then reach the hubs, and every page they list, directly."""
    pages, hubs = os.path.join(SITE, "pages"), set()
    for d, _, files in os.walk(pages):
        if "index.html" in files and d != pages:
            hubs.add("/" + os.path.relpath(d, pages).replace(os.sep, "/"))
    return hubs


def entity(html):
    """Merge ORG into every PatchLabs Organization node in the page's JSON-LD."""
    import json

    def fix(n):
        if isinstance(n, dict):
            if n.get("@type") == "Organization" and n.get("name") == "PatchLabs":
                n.update({k: v for k, v in ORG.items() if k != "sameAs"})
                n["sameAs"] = ORG["sameAs"] + [u for u in n.get("sameAs", []) if u not in ORG["sameAs"]]
            for v in n.values():
                fix(v)
        elif isinstance(n, list):
            for v in n:
                fix(v)
        return n

    def rep(m):
        try:
            data = fix(json.loads(m.group(2)))
        except ValueError:
            return m.group(0)
        return m.group(1) + json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/") + m.group(3)

    return re.sub(r'(<script type="application/ld\+json">)(.*?)(</script>)', rep, html, flags=re.S)


def canonical_links(html, hubs):
    pat = r'(href="(?:https://patchlabs\.dev)?)(' + "|".join(re.escape(h) for h in sorted(hubs, key=len, reverse=True)) + r')(["#?])'
    return re.sub(pat, lambda m: m.group(1) + m.group(2) + "/" + m.group(3), html) if hubs else html


def lastmods():
    """Last commit date of each page source, so sitemap <lastmod> changes only when that page changes. A lastmod that
    moves on every deploy for every URL teaches Bing and Google to ignore it. Uncommitted or new pages get today."""
    dates, today = {}, datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()
    try:
        import subprocess
        out = subprocess.run(["git", "log", "--format=@%cI", "--name-only", "--", "site/pages"], cwd=ROOT,
                             capture_output=True, text=True, timeout=60).stdout
        cur = None
        for line in out.splitlines():
            if line.startswith("@"):
                cur = line[1:]
            elif line.strip() and line not in dates:
                dates[line] = cur
        dirty = subprocess.run(["git", "status", "--porcelain", "--", "site/pages"], cwd=ROOT,
                               capture_output=True, text=True, timeout=60).stdout
        for line in dirty.splitlines():
            dates[line[3:].strip().strip('"')] = today
    except Exception:
        pass
    return dates, today


def build():
    keep = {"CNAME", ".nojekyll"}
    for name in os.listdir(OUT) if os.path.isdir(OUT) else []:
        if name in keep:
            continue
        p = os.path.join(OUT, name)
        shutil.rmtree(p) if os.path.isdir(p) else os.remove(p)
    os.makedirs(OUT, exist_ok=True)
    static = os.path.join(SITE, "static")
    if os.path.isdir(static):
        shutil.copytree(static, OUT, dirs_exist_ok=True)
    pages, sitemap = os.path.join(SITE, "pages"), []
    hubs, (dates, today) = hub_dirs(), lastmods()
    for d, _, files in os.walk(pages):
        for f in sorted(files):
            if not f.endswith(".html"):
                continue
            rel = os.path.relpath(os.path.join(d, f), pages)
            html, in_sitemap = render(rel, open(os.path.join(d, f)).read())
            html = entity(canonical_links(html, hubs))
            dest = os.path.join(OUT, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            open(dest, "w").write(html)
            if in_sitemap:
                src = "site/pages/" + rel.replace(os.sep, "/")
                sitemap.append((BASE + url_for(rel), dates.get(src, today)))
    open(os.path.join(OUT, "sitemap.xml"), "w").write(
        '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        + "".join(f"  <url><loc>{u}</loc><lastmod>{m}</lastmod></url>\n" for u, m in sorted(sitemap)) + "</urlset>\n")
    open(os.path.join(OUT, ".nojekyll"), "w").close()
    return len(sitemap)


def check_links():
    """Every internal link must reach a page or file, and every #anchor must exist on the page it names."""
    def target(path):
        p = os.path.join(OUT, path.lstrip("/"))
        return next((c for c in (p, p + ".html", os.path.join(p, "index.html")) if os.path.isfile(c)), None)

    bad, ids = [], {}
    made_by_js = {"/demo/app#live"}  # app-pages.js draws this section
    for d, _, files in os.walk(OUT):
        for f in files:
            if not f.endswith((".html", ".xml")):
                continue
            src = os.path.join(d, f)
            text = re.sub(r"<script\b.*?</script>", "", open(src).read(), flags=re.S)  # links built in JavaScript
            for path, frag in re.findall(r'(?:href|src)="(?:https://patchlabs\.dev)?(/[^"#?]*|(?=#))(?:\?[^"#]*)?(?:#([^"]*))?"', text):
                if path.startswith("//"):
                    continue
                t = target(path) if path else src
                if not t:
                    bad.append(f"{os.path.relpath(src, OUT)} → {path}")
                elif frag and t.endswith(".html") and f"{path}#{frag}" not in made_by_js:
                    if t not in ids:
                        ids[t] = set(re.findall(r'\bid="([^"]+)"', open(t).read()))
                    if frag not in ids[t]:
                        bad.append(f"{os.path.relpath(src, OUT)} → {path}#{frag} (no such anchor)")
    return sorted(set(bad))


if __name__ == "__main__":
    n = build()
    print(f"built docs/ ({n} pages in the sitemap)")
    if "--check" in sys.argv:
        bad = check_links()
        for b in bad:
            print("broken link:", b)
        sys.exit(1 if bad else 0)
