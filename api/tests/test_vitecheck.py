"""Free Vite dev server check (PL-048, CVE-2026-140097): rules and the REST/MCP endpoint."""
import json

import vitecheck
from helpers import STATE, add_repo

LOVABLE_PKG = json.dumps({"name": "vite_react_shadcn_ts", "scripts": {"dev": "vite", "build": "vite build"},
                          "devDependencies": {"vite": "^5.4.1", "@vitejs/plugin-react-swc": "^3.5.0"}}, indent=2)
LOVABLE_CFG = 'export default defineConfig(({ mode }) => ({\n  server: {\n    host: "::",\n    port: 8080,\n  },\n}));\n'
LOCK = json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/vite": {"version": "5.4.10"}}})


def test_rules():
    facts, f = vitecheck.analyze({"package.json": LOVABLE_PKG, "vite.config.ts": LOVABLE_CFG, "package-lock.json": LOCK})
    assert [x["id"] for x in f] == ["PL-048"] and f[0]["file"] == "vite.config.ts" and f[0]["line"] == 3
    assert facts["vite_version"] == "5.4.10" and facts["version_source"] == "package-lock.json" and f[0]["fixed_in"] == "6.4.6"
    # fixed Vite, loopback host, no vite: quiet
    assert vitecheck.analyze({"package.json": LOVABLE_PKG, "vite.config.ts": LOVABLE_CFG,
                              "bun.lock": '{ "packages": { "vite": ["vite@6.4.6", "", {}] } }'})[1] == []
    assert vitecheck.analyze({"package.json": LOVABLE_PKG, "vite.config.ts": 'server: { host: "127.0.0.1" }'})[1] == []
    assert vitecheck.analyze({"package.json": json.dumps({"dependencies": {"react": "18"}})})[1] == []
    # --host in a script, version from the range when there is no lockfile; pnpm and yarn lockfiles
    pkg = json.dumps({"scripts": {"dev": "vite --host"}, "devDependencies": {"vite": "~7.1.0"}})
    facts, f = vitecheck.analyze({"package.json": pkg})
    assert f and f[0]["file"] == "package.json" and facts["vite_version"] == "7.1.0" and f[0]["fixed_in"] == "7.3.8"
    assert vitecheck.lock_version("pnpm-lock.yaml", "packages:\n\n  vite@5.4.19(@types/node@22.0.0):\n    resolution: {}\n") == "5.4.19"
    assert vitecheck.lock_version("yarn.lock", 'vite@^5.4.1:\n  version "5.4.14"\n  resolved "x"\n') == "5.4.14"
    assert vitecheck.affected("8.4.0") is False and vitecheck.affected("8.2.4") is True and vitecheck.affected("3.2.0") is False


def test_endpoint(client):
    add_repo("acme/lovable")
    STATE.trees["acme/lovable"] = {"package.json": LOVABLE_PKG, "vite.config.ts": LOVABLE_CFG, "package-lock.json": LOCK}
    r = client.post("/tools/vite-check", json={"repo": "https://github.com/acme/lovable"})
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["repo"] == "acme/lovable" and [x["id"] for x in d["findings"]] == ["PL-048"] and d["facts"]["open"] is True
    add_repo("acme/empty")
    d = client.post("/tools/vite-check", json={"repo": "acme/empty"}).json()
    assert d["findings"] == [] and "No package.json" in d["note"]
    assert client.post("/tools/vite-check", json={"repo": "acme/missing"}).status_code == 422
