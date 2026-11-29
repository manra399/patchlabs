"""Apify Actor: PatchLabs site security check.

For each start URL: one plain-http request (does it redirect to https?), one https load of the home page, and the
same-site scripts that page loads. Reports a grade for HTTPS, certificate, security headers and cookies, plus any
secret keys shipped to every visitor (masked). Nothing else is requested: no forms, no logins, no other paths.
"""
import asyncio
from datetime import datetime, timezone
from urllib.parse import urljoin, urlsplit

from apify import Actor

from . import keys
from . import posture

MAX_SITES = 500
EVENT = "site-checked"  # pay-per-event pricing: one charge per site that loaded


def inspect(site):
    """posture.inspect, but also returns the page body so the key scan doesn't load the page twice."""
    host = urlsplit(site).hostname
    try:
        hr = posture.fetch(f"http://{host}/")
        loc = hr["headers"].get("location") or ""
        redirects = hr["status"] in (301, 302, 303, 307, 308) and urljoin(f"http://{host}/", loc).startswith("https://")
    except posture.Unreachable:
        redirects = None
    except posture.CertError:
        redirects = True
    cert_problem = None
    try:
        r, seen = posture.load(site + "/")
    except posture.CertError as e:
        cert_problem = str(e)
        r, seen = posture.load(site + "/", verify=False)
    r["url"] = seen[-1]
    return posture.analyze(site, r, {"redirects": redirects, "seen": seen}, cert_problem), r["body"]


def check_site(raw):
    """Runs both checks for one address. Returns one dataset item (never raises)."""
    started = datetime.now(timezone.utc)
    try:
        site = posture.origin(raw, schemes=("https", "http"))
    except ValueError as e:
        return failed(raw, None, str(e), started)
    try:
        out, page = inspect(site)
    except posture.Unreachable as e:
        return failed(raw, site, str(e), started)
    k = keys.scan(out["final_url"], page)
    secrets = k["findings"]
    grade = "F" if any(f["severity"] == "critical" for f in secrets) else out["grade"]
    complete = not k["scripts_failed"]
    return {
        "input": raw, "url": site, "ok": True, "final_url": out["final_url"],
        "summary": summarize(grade, len(secrets), len(k["scripts_read"]), len(k["scripts_failed"])),
        "keys_scan_complete": complete,
        "grade": grade, "headers_grade": out["grade"], "headers_score": out["score"],
        "secrets_found": len(secrets), "secrets": secrets,
        "findings": out["findings"], "passed": out["passed"], "counts": out["counts"],
        "supabase": k["supabase"], "scripts_read": len(k["scripts_read"]), "scripts_failed": len(k["scripts_failed"]),
        "facts": out["facts"],
        "report": "https://patchlabs.dev/tools/headers-check",
        "checked_at": started.isoformat(),
    }


def failed(raw, site, error, started):
    """Dataset item for a site that could not be checked. ok=False and a summary that says so in words,
    so an agent reading the dataset can't mistake it for a clean result."""
    item = {"input": raw, "ok": False, "error": error, "summary": f"Not checked: {error}",
            "checked_at": started.isoformat()}
    if site:
        item["url"] = site
    return item


def summarize(grade, secrets, scripts_read, scripts_failed):
    """One sentence an agent can quote as-is. Says when the leaked-key result is partial."""
    keys_part = (f"{secrets} leaked secret key{'s' if secrets != 1 else ''} found" if secrets
                 else "no leaked secret keys found")
    where = f"in the page and {scripts_read} same-site script{'s' if scripts_read != 1 else ''}"
    s = f"Grade {grade}: {keys_part} {where}."
    if scripts_failed:
        s += (f" {scripts_failed} script{'s' if scripts_failed != 1 else ''} could not be read, "
              "so the leaked-key result is partial, not a clean bill.")
    return s


def final_status(items):
    """(message, all_failed) for the end of a batch run. Counts only sites that really loaded as checked."""
    ok = [i for i in items if i.get("ok")]
    bad = [i for i in items if not i.get("ok")]
    if not ok:
        first = bad[0].get("error", "unknown error") if bad else "no sites"
        return (f"No site could be checked ({len(bad)} failed). First error: {first}", True)
    msg = f"Done: {len(ok)} of {len(items)} sites checked"
    if bad:
        msg += f"; {len(bad)} could not be checked (ok=false, see the error column)"
    partial = sum(1 for i in ok if not i.get("keys_scan_complete", True))
    if partial:
        msg += f"; {partial} with a partial key scan"
    return (msg + ". Fix guides: https://patchlabs.dev/learn", False)


def started_by_server(env=None):
    """True when the platform started this run through the server interface (Server Actor / Standby)."""
    import os
    env = os.environ if env is None else env
    return env.get("APIFY_META_ORIGIN") == "STANDBY" or env.get("ACTOR_META_ORIGIN") == "STANDBY"


async def main():
    async with Actor:
        if started_by_server():
            from .server import serve
            await asyncio.to_thread(serve)
            return
        inp = await Actor.get_input() or {}
        raw = inp.get("startUrls") or inp.get("urls") or inp.get("url") or []
        if isinstance(raw, (str, dict)):  # agents often send one address instead of a list
            raw = [raw]
        urls = [u.get("url") if isinstance(u, dict) else u for u in raw]
        urls = [u.strip() for u in urls if isinstance(u, str) and u.strip()]
        if not urls:
            await Actor.fail(status_message="Add at least one site address under 'Sites to check'.")
            return
        if len(urls) > MAX_SITES:
            Actor.log.warning(f"Checking the first {MAX_SITES} of {len(urls)} sites.")
            urls = urls[:MAX_SITES]
        sem = asyncio.Semaphore(max(1, min(int(inp.get("maxConcurrency") or 5), 20)))
        done = 0
        items = []

        async def one(u):
            nonlocal done
            async with sem:
                item = await asyncio.to_thread(check_site, u)
            items.append(item)
            await Actor.push_data(item)
            if item.get("ok"):
                try:
                    await Actor.charge(event_name=EVENT)
                except Exception as e:  # not on pay-per-event pricing, or an older SDK
                    Actor.log.debug(f"charge skipped: {e}")
            done += 1
            await Actor.set_status_message(f"Checked {done} of {len(urls)} sites")
            Actor.log.info(f"{u}: " + (f"grade {item['grade']}, {item['secrets_found']} secret(s)" if item.get("ok") else item["error"]))

        await asyncio.gather(*(one(u) for u in urls))
        msg, all_failed = final_status(items)
        if all_failed:  # a run where nothing loaded must not read as SUCCEEDED to an agent
            await Actor.fail(status_message=msg)
            return
        await Actor.set_status_message(msg)
