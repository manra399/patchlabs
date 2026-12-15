"""Free Vite dev server check (PL-048, CVE-2026-140097), the server-side twin of https://patchlabs.dev/tools/vite-check.

Reads a public repo's root package.json, vite.config.* and lockfile from GitHub and answers two questions:
- open: does vite.config set server.host to a non-loopback value, or does a script run vite with --host?
- affected: is the Vite version (from the lockfile, else the lowest the package.json range allows) in the advisory's ranges?
Both must hold for PL-048. Static: never connects to the app or a dev server. Same rules as patchlabs-cli's
codescan/vite_dev.py (advisory GHSA-p4f5-76q4-ffq7, read 14 Dec 2026)."""
import json, re
from concurrent.futures import ThreadPoolExecutor

import httpx
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

import core
from core import db, ip_hash, parse_repo
from rls import resolve

router = APIRouter()
PER_IP_PER_HOUR = 20
ADVISORY = "https://github.com/advisories/GHSA-p4f5-76q4-ffq7"
TOOL_URL = "https://patchlabs.dev/tools/vite-check"
LIMITS = "static read of the root package.json, vite.config and lockfile; monorepo sub-folders need patchlabs-cli"
CONFIG_NAMES = ("vite.config.ts", "vite.config.js", "vite.config.mjs", "vite.config.mts", "vite.config.cjs", "vite.config.cts")
LOCKS = ("package-lock.json", "bun.lock", "pnpm-lock.yaml", "yarn.lock")
LOOPBACK = re.compile(r"^(localhost|127\.0\.0\.1|::1|false)$")
HOST_IN_CONFIG = re.compile(r"""\bhost\s*:\s*(?:(["'`])([^"'`]*)\1|(true|false)\b)""")
HOST_FLAG = re.compile(r"--host(?:(?:=|\s+)(?!-)(\S+))?")
VERSION = re.compile(r"(\d{1,4})\.(\d{1,4})\.(\d{1,4})")
FIXED = {6: (6, 4, 6), 7: (7, 3, 8), (8, 0): (8, 1, 7), (8, 1): (8, 1, 7), (8, 2): (8, 2, 5), (8, 3): (8, 3, 7)}
BUN = re.compile(r'"vite"\s*:\s*\[\s*"vite@(\d+\.\d+\.\d+)')
PNPM = re.compile(r"(?m)^\s+/?vite@(\d+\.\d+\.\d+)(?:[(:]|$)")
YARN = re.compile(r'(?m)^"?vite@[^\n]*:\s*\n(?:\s+[^\n]*\n)*?\s+version:?\s+"?(\d+\.\d+\.\d+)')


def affected(version):
    m = VERSION.search(version or "")
    if not m:
        return None
    v = tuple(int(x) for x in m.groups())
    if v[0] < 4:
        return False
    if v[0] in (4, 5):
        return True
    if v[0] in (6, 7):
        return v < FIXED[v[0]]
    if v[0] == 8:
        fixed = FIXED.get((8, v[1]))
        return v < fixed if fixed else False
    return False


def fixed_in(version):
    m = VERSION.search(version or "")
    major, minor = (int(m.group(1)), int(m.group(2))) if m else (5, 0)
    if major <= 5:
        return "6.4.6"
    fixed = FIXED.get(major) or FIXED.get((major, minor))
    return ".".join(map(str, fixed)) if fixed else "the latest"


def lock_version(name, text):
    """Vite's version from one lockfile's text, else None."""
    if name == "package-lock.json":
        try:
            d = json.loads(text)
        except ValueError:
            return None
        v = ((d.get("packages") or {}).get("node_modules/vite") or {}).get("version") or \
            ((d.get("dependencies") or {}).get("vite") or {}).get("version")
        return v if isinstance(v, str) else None
    m = {"bun.lock": BUN, "pnpm-lock.yaml": PNPM, "yarn.lock": YARN}[name].search(text)
    return m.group(1) if m else None


def line_of(text, pos):
    return text.count("\n", 0, pos) + 1


def analyze(files):
    """files: {path: text} of the repo root. Returns (facts, findings)."""
    facts = {"package_json": "package.json" in files, "vite_range": None, "vite_version": None, "version_source": None,
             "open": False, "open_where": None, "config": None}
    try:
        pj = json.loads(files.get("package.json") or "")
    except ValueError:
        pj = None
    if not isinstance(pj, dict):
        return facts, []
    deps = {}
    for k in ("dependencies", "devDependencies"):
        if isinstance(pj.get(k), dict):
            deps.update(pj[k])
    if "vite" not in deps:
        return facts, []
    facts["vite_range"] = str(deps["vite"])
    where = None
    for name in CONFIG_NAMES:
        text = files.get(name)
        if text is None:
            continue
        facts["config"] = name
        for m in HOST_IN_CONFIG.finditer(text):
            value = m.group(2) if m.group(1) else m.group(3)
            if value is not None and not LOOPBACK.match(value.strip()):
                where = (name, line_of(text, m.start()), f'host: "{value}" in {name}')
                break
        break
    scripts = pj.get("scripts") if isinstance(pj.get("scripts"), dict) else {}
    if not where:
        for key, cmd in scripts.items():
            if isinstance(cmd, str) and "vite" in cmd:
                for m in HOST_FLAG.finditer(cmd):
                    value = (m.group(1) or "").strip("'\"")
                    if not value or not LOOPBACK.match(value):
                        line = next((n for n, l in enumerate(files["package.json"].splitlines(), 1) if f'"{key}"' in l), 1)
                        where = ("package.json", line, f"the script `{cmd}`")
                        break
            if where:
                break
    for name in LOCKS:
        if files.get(name):
            v = lock_version(name, files[name])
            if v:
                facts["vite_version"], facts["version_source"] = v, name
                break
    if not facts["vite_version"]:
        m = VERSION.search(facts["vite_range"])
        if m:
            facts["vite_version"], facts["version_source"] = m.group(0), "package.json range (no lockfile version found)"
    facts["open"], facts["open_where"] = bool(where), where[2] if where else None
    is_affected = affected(facts["vite_version"])
    facts["affected"] = is_affected
    if not where or not is_affected:
        return facts, []
    v = VERSION.search(facts["vite_version"]).group(0)
    target = fixed_in(v)
    upgrade = ("npm install -D vite@^6.4.6 (Vite 4 and 5 get no fix; with @vitejs/plugin-react-swc use ^3.11.0, "
               "with @vitejs/plugin-react use ^4.3.4)") if target == "6.4.6" else f"npm install -D vite@^{target}"
    return facts, [{
        "id": "PL-048", "severity": "high", "title": f"Vite dev server open to the network on Vite {v} (CVE-2026-140097)",
        "file": where[0], "line": where[1], "evidence": f"{where[2]}; vite {v} from {facts['version_source']}",
        "why": "Anyone who can reach the dev server can read any file on the machine (.env, service-role key, SSH keys, AI tool "
               "logins) and run code. Your published site is not affected; the machine running npm run dev is.",
        "fix": f"Today: npm run dev -- --host 127.0.0.1 (or drop the host setting). This week: {upgrade}, then npm run build.",
        "fixed_in": target, "advisory": ADVISORY, "docs": "https://patchlabs.dev/findings/pl-048"}]


def vite_check(c, repo_text, iph):
    repo = parse_repo(repo_text)
    if c.execute("SELECT count(*) AS n FROM tool_runs WHERE tool = 'vite-check' AND ip_hash = %s AND created_at > now() - interval '1 hour'",
                 (iph,)).fetchone()["n"] >= PER_IP_PER_HOUR:
        raise HTTPException(429, f"That's {PER_IP_PER_HOUR} checks this hour from your network. Try again later.")
    c.execute("INSERT INTO tool_runs (tool, ip_hash, repo) VALUES ('vite-check', %s, %s)", (iph, repo))
    c.commit()
    try:
        with httpx.Client(timeout=10) as cl:
            repo, branch, sha = resolve(cl, repo)

            def get(path):
                g = cl.get(f"{core.RAW_GITHUB}/{repo}/{sha}/{path}", follow_redirects=True)
                return path, g.text if g.status_code == 200 and len(g.content) <= 5_000_000 else None

            with ThreadPoolExecutor(8) as ex:
                files = {p: t for p, t in ex.map(get, ("package.json",) + CONFIG_NAMES + LOCKS) if t is not None}
    except httpx.HTTPError:
        raise HTTPException(503, "We couldn't reach GitHub. Try again in a minute.")
    facts, findings = analyze(files)
    result = {"repo": repo, "branch": branch, "commit": sha, "facts": facts, "findings": findings, "limits": LIMITS,
              "advisory": ADVISORY, "tool": TOOL_URL}
    if not facts["package_json"]:
        result["note"] = "No package.json at the repo root, so there was nothing to check. For a monorepo, run patchlabs-cli in the folder."
    elif not facts["vite_range"]:
        result["note"] = "package.json does not depend on vite, so CVE-2026-140097 does not apply here."
    elif not findings:
        result["note"] = ("Not exposed: " + ("the Vite version is not in the advisory's ranges." if facts["open"] else
                                              "the dev server does not listen on the network (no host setting, no --host).")
                          + (" Still upgrade: Vite " + facts["vite_version"] + " is affected." if facts["open"] is False and facts.get("affected") else ""))
    return result


class ViteCheck(BaseModel):
    repo: str = Field(max_length=200)


@router.post("/tools/vite-check")
def vite_check_endpoint(body: ViteCheck, request: Request, c=Depends(db)):
    return vite_check(c, body.repo, ip_hash(request))
