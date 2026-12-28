#!/usr/bin/env python3
"""PatchLabs worker: takes verified checks from the API, runs the leak-check pipeline on each, and posts
the report back. It runs on the machine that has the lab (Docker) and the fix agent (Claude Code).

    python3 worker.py            # loop forever (launchd keeps it alive)
    python3 worker.py --once     # handle at most one check, then exit

Config comes from ~/.patchlabs/worker.env (KEY=value lines): API_URL, WORKER_TOKEN, PIPELINE (path to run.py).
Only one check runs at a time. The pipeline is always run in dry-run mode: nothing is pushed to anyone's repo.
Retention: the cloned customer code (runs/<YYYYMMDD-HHMMSS>/repo) is deleted as soon as its check ends, pass or fail.
Cloned code left by runs the worker didn't start (batch or manual run.py runs) is deleted within an hour of turning
REPO_GRACE_HOURS old.
The rest of each run folder (report, findings, fix) is deleted after 30 days, at start and then once a day, together with
any Claude Code session folder an older fix-agent run left in ~/.claude/projects.
"""
import datetime, json, os, re, shutil, subprocess, sys, time, urllib.request

ENV_FILE = os.environ.get("PATCHLABS_ENV", os.path.expanduser("~/.patchlabs/worker.env"))
POLL_SECONDS = 30
RETENTION_DAYS = 30
CLEANUP_EVERY = 24 * 3600
REPO_GRACE_HOURS = 6   # any run's cloned code older than this goes, even runs the worker didn't start (pipeline timeout is 3 h)
SWEEP_EVERY = 3600
RUN_NAME = re.compile(r"^\d{8}-\d{6}$")  # run.py names each run folder datetime.now().strftime("%Y%m%d-%H%M%S")


def load_env():
    env = {}
    for line in open(ENV_FILE):
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


CFG = load_env()
API, TOKEN, PIPELINE = CFG["API_URL"].rstrip("/"), CFG["WORKER_TOKEN"], CFG["PIPELINE"]


def log(msg):
    print(f"[{time.strftime('%Y-%m-%d %H:%M:%S')}] {msg}", flush=True)


def call(path, body=None):
    req = urllib.request.Request(API + path, method="POST", data=json.dumps(body or {}).encode(),
                                 headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.loads(r.read())


def read(path):
    return open(path).read() if os.path.exists(path) else None


def run_fix_check(check):
    """A pull request: test the fix someone else wrote (fix_pr.py beside run.py). No model, so no cost."""
    url = f"https://github.com/{check['repo']}/pull/{int(check['pr'])}"
    log(f"checking the fix in {url} ({check['id']})")
    p = subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(PIPELINE)), "fix_pr.py"), url],
                       capture_output=True, text=True, timeout=3600)
    m = re.search(r"done: (\S+)/report\.md", p.stdout)
    if not m:
        return {"status": "failed", "error": (p.stderr or p.stdout)[-2000:]}
    res = json.load(open(os.path.join(m.group(1), "fix_check.json")))
    keep = ("verdict", "applies", "error", "failed_file", "new_files", "edited_old_files", "still_open", "opened", "closed", "read_still", "read_new",
            "calls_tried", "head", "base")
    if res["verdict"] == "not_checked":
        return {"status": "failed", "error": res["why"]}
    # "done" means the test ran; the verdict says how the fix did
    return {"status": "no_leaks" if res["verdict"] in ("passed", "no_leak_seen") else "done", "report_md": read(os.path.join(m.group(1), "report.md")),
            "summary": {"fix_check": {k: res[k] for k in keep if k in res}, "run_dir": m.group(1)}, "cost_usd": 0}


def run_check(check):
    if check.get("pr"):
        return run_fix_check(check)
    repo = check["repo"]
    log(f"checking {repo} ({check['id']})")
    p = subprocess.run([sys.executable, PIPELINE, f"https://github.com/{repo}"], capture_output=True, text=True, timeout=3 * 3600)
    m = re.search(r"done: (\S+)/report\.md", p.stdout)
    if not m:
        return {"status": "failed", "error": (p.stderr or p.stdout)[-2000:]}
    out = m.group(1)
    findings = json.load(open(os.path.join(out, "findings.json")))
    lab = findings["lab"]
    leaking = [t["table"] for t in lab["anyone"] + lab["any_signed_in"]]
    # Firebase lab (9 Dec 2026): collections the Firestore emulator let a visitor or stranger read or change
    fb_open = [f"firestore:{l['collection']}" for l in (lab.get("firebase") or {}).get("leaks", [])
               if (l.get("personal_hint") and (l.get("read") or l.get("write"))) or l.get("write") == "anyone"]
    leaking += fb_open
    result = json.load(open(os.path.join(out, "result.json"))) if os.path.exists(os.path.join(out, "result.json")) else {}
    proof, agent, decision = result.get("proof", {}), result.get("agent", {}), result.get("decision", {})
    checks = [{k: v for k, v in c.items() if k not in ("run_dir", "cost", "cost_usd")} for c in findings.get("checks", [])][:200]
    counts = {s: sum(1 for c in checks if c.get("severity") == s) for s in ("critical", "high", "medium", "low", "info")}
    unconfirmed = [t["table"] for t in lab.get("unconfirmed", [])]  # rules look open, lab couldn't read seeded rows
    if not leaking and unconfirmed:
        status = "needs_review"  # never "no leaks" and never "leak": a person looks before the owner is told either way
    elif not leaking:
        status = "no_leaks"  # about data leaks only; code and key findings travel in summary.findings for the report
    elif proof.get("passed"):
        status = "done"
    else:
        status = "needs_review"  # the fix didn't pass the lab proof on any model: a person looks before the owner does
    summary = {"tables_leaking": leaking, "firestore_open": fb_open, "readable_by_anyone": [t["table"] for t in lab["anyone"]],
               "readable_by_signed_in": [t["table"] for t in lab["any_signed_in"]], "unconfirmed": unconfirmed, "lab_proof_passed": bool(proof.get("passed")),
               "models": agent.get("attempts"), "break_risk": decision.get("break_risk"),
               "questions_for_owner": decision.get("questions_for_owner") or [], "run_dir": out,
               "findings": checks, "counts": counts}
    return {"status": status, "summary": summary, "report_md": read(os.path.join(out, "report.md")),
            "fix_sql": read(os.path.join(out, "fix.sql")) if leaking else None,
            "cost_usd": agent.get("total_cost_usd")}


def runs_dir(pipeline):
    """The pipeline keeps its run folders in runs/ beside run.py."""
    return os.path.join(os.path.dirname(os.path.abspath(pipeline)), "runs")


def expired_runs(runs, now=None, days=RETENTION_DAYS):
    """Run folders directly inside `runs` whose name is a run timestamp older than `days`. Nothing else is ever chosen:
    no files, no symlinks, no other names, nothing nested."""
    now, out = now or time.time(), []
    try:
        names = sorted(os.listdir(runs))
    except OSError:
        return out
    root = os.path.realpath(runs)
    for name in names:
        path = os.path.join(runs, name)
        if not RUN_NAME.match(name) or os.path.islink(path) or not os.path.isdir(path):
            continue
        if os.path.dirname(os.path.realpath(path)) != root:
            continue
        try:
            started = datetime.datetime.strptime(name, "%Y%m%d-%H%M%S").timestamp()
        except ValueError:
            continue
        if now - started > days * 86400:
            out.append(path)
    return out


def expired_agent_logs(runs, now=None, days=RETENTION_DAYS, projects=None):
    """Claude Code session folders (~/.claude/projects/<encoded run path>) left by fix-agent runs older than `days`.
    run.py now passes --no-session-persistence, but runs before 15 Nov 2026 kept transcripts there, outside runs/.
    Only folders named exactly <encoded runs path>-<run timestamp> are chosen."""
    now, out = now or time.time(), []
    projects = projects or os.path.expanduser("~/.claude/projects")
    prefix = re.sub(r"[^A-Za-z0-9]", "-", os.path.realpath(runs)) + "-"
    try:
        names = sorted(os.listdir(projects))
    except OSError:
        return out
    for name in names:
        path = os.path.join(projects, name)
        stamp = name[len(prefix):] if name.startswith(prefix) else ""
        if stamp.endswith("-repo"):  # the agent's working folder was <run>/repo, so Claude Code named it <run>-repo
            stamp = stamp[:-len("-repo")]
        if not RUN_NAME.match(stamp) or os.path.islink(path) or not os.path.isdir(path):
            continue
        try:
            started = datetime.datetime.strptime(stamp, "%Y%m%d-%H%M%S").timestamp()
        except ValueError:
            continue
        if now - started > days * 86400:
            out.append(path)
    return out


def stale_run_folders(runs, now=None, hours=REPO_GRACE_HOURS):
    """Timestamp-named run folders started more than `hours` ago (whose cloned code should already be gone)."""
    now, out = now or time.time(), set()
    for name in run_folders(runs):
        try:
            started = datetime.datetime.strptime(name, "%Y%m%d-%H%M%S").timestamp()
        except ValueError:
            continue
        if now - started > hours * 3600:
            out.add(name)
    return out


def sweep_repo_copies(now=None):
    """Deletes cloned code that outlived its run, whoever started the run. Reports and findings stay."""
    runs = runs_dir(PIPELINE)
    gone = delete_repo_copies(runs, stale_run_folders(runs, now=now))
    if gone:
        log(f"retention: deleted {len(gone)} leftover code cop{'y' if len(gone) == 1 else 'ies'} from runs over {REPO_GRACE_HOURS} hours old")
    return gone


def cleanup_runs():
    runs, removed = runs_dir(PIPELINE), 0
    sweep_repo_copies()
    for path in expired_runs(runs) + expired_agent_logs(runs):
        try:
            shutil.rmtree(path)
            removed += 1
        except OSError as e:
            log(f"retention: couldn't delete {path}: {e!r}")
    log(f"retention: removed {removed} run folder{'' if removed == 1 else 's'} older than {RETENTION_DAYS} days from {runs}")
    return removed


def run_folders(runs):
    """Names of the run folders directly inside `runs` (timestamp names only)."""
    try:
        return {n for n in os.listdir(runs) if RUN_NAME.match(n)}
    except OSError:
        return set()


def delete_repo_copies(runs, names):
    """Deletes the cloned customer code (<run>/repo) of the given run folders as soon as a check ends, pass or fail.
    The report, findings and fix (<run>/out) stay for RETENTION_DAYS so a person can review them. Only a real directory
    named exactly 'repo' directly inside a timestamp-named run folder directly inside `runs` is ever removed."""
    root, removed = os.path.realpath(runs), []
    for name in sorted(names):
        if not RUN_NAME.match(name):
            continue
        run = os.path.join(runs, name)
        repo = os.path.join(run, "repo")
        if os.path.islink(run) or os.path.islink(repo) or not os.path.isdir(repo):
            continue
        if os.path.dirname(os.path.realpath(run)) != root or os.path.dirname(os.path.realpath(repo)) != os.path.realpath(run):
            continue
        try:
            shutil.rmtree(repo)
            removed.append(repo)
        except OSError as e:
            log(f"couldn't delete customer code {repo}: {e!r}")
    return removed


def once():
    check = call("/worker/claim")["check"]
    if not check:
        return False
    runs = runs_dir(PIPELINE)
    before = run_folders(runs)
    try:
        res = run_check(check)
    except Exception as e:  # report the failure instead of leaving the check stuck in 'running'
        res = {"status": "failed", "error": repr(e)[:2000]}
    finally:
        gone = delete_repo_copies(runs, run_folders(runs) - before)  # customer code never outlives its check
    call(f"/worker/checks/{check['id']}/result", res)
    log(f"{check['repo']}: {res['status']} cost={res.get('cost_usd')} code deleted={len(gone)}")
    return True


def main():
    cleanup_runs()
    if "--once" in sys.argv:
        once()
        return
    log(f"worker started, polling {API}")
    last_cleanup = last_sweep = time.time()
    while True:
        if time.time() - last_sweep >= SWEEP_EVERY:
            last_sweep = time.time()
            try:
                sweep_repo_copies()
            except Exception as e:  # retention must never stop the worker
                log(f"retention error: {e!r}")
        if time.time() - last_cleanup >= CLEANUP_EVERY:
            last_cleanup = time.time()
            try:
                cleanup_runs()
            except Exception as e:  # retention must never stop the worker
                log(f"retention error: {e!r}")
        try:
            if not once():
                time.sleep(POLL_SECONDS)
        except Exception as e:
            log(f"error: {e!r}")
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
