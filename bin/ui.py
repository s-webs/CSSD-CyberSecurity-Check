#!/usr/bin/env python3
"""seccheck ui — local web UI: pick project folders, run checks one after another (queue),
see progress and download the PDF reports.

Standard library only. Listens on 127.0.0.1 only. Started by `seccheck ui`.
State: ~/.local/share/seccheck/ui/{queue.json,logs/<id>.log}
"""
import json, os, re, signal, subprocess, sys, threading, time, uuid
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

HERE = Path(__file__).resolve().parent
SECCHECK = HERE / "seccheck"
DATA = Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local/share")) / "seccheck"
REPORTS = DATA / "reports"
UI_DIR = DATA / "ui"
LOGS = UI_DIR / "logs"
QUEUE_FILE = UI_DIR / "queue.json"
ROOT = Path(os.environ.get("SECCHECK_UI_ROOT", Path.home())).resolve()   # folders outside are not offered
UI_NAME = os.environ.get("SECCHECK_UI_NAME") or "seccheck.local"
LOCAL_NAMES = ("127.0.0.1", "localhost", "::1", UI_NAME)   # names the UI answers to
PORT = int(os.environ.get("SECCHECK_UI_PORT", "8765"))

STEPS = {1: "stack", 2: "av", 3: "semgrep", 4: "sonar", 5: "trivy", 6: "images", 7: "dojo"}
LABELS = {"stack": "Technology stack", "av": "ClamAV", "semgrep": "Semgrep", "sonar": "SonarQube",
          "trivy": "Trivy", "images": "Docker images", "dojo": "DefectDojo upload", "report": "PDF report"}
ALL_STEPS = ["stack", "av", "semgrep", "sonar", "trivy", "images"]
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
STEP_RE = re.compile(r"^>> \[(\d)/7\]")

DD_URL = os.environ.get("SECCHECK_DD_URL", "http://127.0.0.1:8081")
DD_PUBLIC_URL = os.environ.get("SECCHECK_DD_PUBLIC_URL", DD_URL)   # address of DefectDojo for the browser
DD_TOKEN = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "seccheck" / "defectdojo.token"
SEVS = ("Critical", "High", "Medium", "Low", "Info")
_sev_cache = {"t": 0, "data": None, "busy": False}
building: set = set()   # projects whose PDF is being made right now
failed: set = set()

pick_lock = threading.Lock()
lock = threading.RLock()
jobs: list[dict] = []
procs: dict[str, subprocess.Popen] = {}
wake = threading.Event()


# ---------- state ----------
def save():
    UI_DIR.mkdir(parents=True, exist_ok=True)
    tmp = QUEUE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(jobs, ensure_ascii=False, indent=1))
    tmp.replace(QUEUE_FILE)


def load():
    if QUEUE_FILE.exists():
        try:
            jobs.extend(json.loads(QUEUE_FILE.read_text()))
        except (OSError, ValueError):
            pass
    for j in jobs:   # the UI was stopped while a job ran
        if j["status"] in ("running", "report"):
            j["status"] = "error"; j["note"] = "interrupted: the UI was restarted"; j["finished"] = time.time()
    save()


def active_steps(j):
    return [s for s in ALL_STEPS if s in j["only"]] + ["dojo", "report"]


def progress(j):
    if j["status"] == "done":
        return 100
    steps = active_steps(j)
    cur = j.get("step")
    if cur not in steps:
        return 0 if j["status"] == "queued" else 2
    return round(100 * steps.index(cur) / len(steps))


# ---------- worker ----------
def run_job(j):
    LOGS.mkdir(parents=True, exist_ok=True)
    logf = LOGS / (j["id"] + ".log")
    only = ",".join(s for s in ALL_STEPS if s in j["only"])
    cmd = [str(SECCHECK), "--only", only] + (["--quick"] if j["quick"] else []) + [j["path"]]
    env = dict(os.environ, TERM="dumb", NO_COLOR="1", SECCHECK_UI_JOB=j["id"])
    j["rc"] = None
    out_dir = None
    with open(logf, "w", errors="replace") as log:
        def run(args, penv=env):
            p = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                 text=True, errors="replace", env=penv, start_new_session=True)
            with lock:
                procs[j["id"]] = p
            for raw in p.stdout:
                line = ANSI.sub("", raw.rstrip("\r\n"))
                log.write(line + "\n"); log.flush()
                yield line
            p.wait()
            with lock:
                procs.pop(j["id"], None)
            j["_rc"] = p.returncode

        log.write("$ " + " ".join(cmd) + "\n")
        for line in run(cmd):
            m = STEP_RE.match(line)
            with lock:
                if m:
                    j["step"] = STEPS.get(int(m.group(1)))
                    save()
                elif line.startswith("reports: "):
                    out_dir = line[9:].strip(); j["out"] = out_dir
        rc = j.pop("_rc", 2)
        with lock:
            cancelled = j["status"] == "cancelling"
        if cancelled:
            return finish(j, "cancelled", rc)
        if rc not in (0, 1):
            return finish(j, "error", rc, "scan failed, see the log")
        # PDF report (needs DefectDojo with the uploaded results)
        if "dojo" in active_steps(j):
            with lock:
                j["status"] = "report"; j["step"] = "report"; save()
            log.write("\n$ seccheck report\n")
            for line in run([str(SECCHECK), "report", j["path"]], dict(env, SECCHECK_UI_JOB="")):
                s = line.strip()
                if s.startswith("report:") or s.endswith(".pdf"):
                    p = s.split("report:")[-1].strip()
                    with lock:
                        if p.endswith(".pdf"):
                            j["pdf"] = p
                        elif p.endswith(".html"):
                            j["html"] = p
            with lock:
                if j["status"] == "cancelling":
                    return finish(j, "cancelled", rc)
            if j.pop("_rc", 2) != 0 or not j.get("pdf"):
                j["note"] = "scan finished, but the PDF report was not created (see the log)"
        finish(j, "done", rc)


def finish(j, status, rc, note=None):
    _sev_cache["t"] = 0
    with lock:
        j["status"] = status; j["rc"] = rc; j["finished"] = time.time(); j["step"] = None if status != "done" else "done"
        if note:
            j["note"] = note
        if j.get("out"):
            try:
                j["summary"] = (Path(j["out"]) / "summary.txt").read_text(errors="replace")
            except OSError:
                pass
        save()


def worker():
    while True:
        wake.wait(2); wake.clear()
        while True:
            with lock:
                j = next((x for x in jobs if x["status"] == "queued"), None)
                if not j:
                    break
                j["status"] = "running"; j["started"] = time.time(); j["step"] = None; save()
            try:
                run_job(j)
            except Exception as e:   # never let the worker die
                finish(j, "error", 2, f"internal error: {e}")


# ---------- helpers ----------
def inside(p: Path, base: Path) -> bool:
    try:
        p.resolve().relative_to(base.resolve()); return True
    except (ValueError, OSError):
        return False


def project_name(p: Path) -> str:
    n = p.name
    return p.parent.name if n in ("source_code", "source", "src", "code", "app", "www", "httpdocs",
                                  "public_html", "project", "repo") else n


def public(j):
    d = {k: v for k, v in j.items() if not k.startswith("_")}
    d["progress"] = progress(j)
    d["steps"] = [{"id": s, "label": LABELS[s]} for s in active_steps(j)]
    d["label"] = LABELS.get(j.get("step"), "")
    return d


def read_status(f):
    d = {}
    try:
        for line in f.read_text(errors="replace").splitlines():
            k, _, v = line.partition("="); d[k] = v
    except OSError:
        pass
    return d


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return b"seccheck" in Path(f"/proc/{pid}/cmdline").read_bytes()
    except (OSError, ValueError):
        return False


def external_files():
    """(id, status file) of every check that was not started from this UI (a terminal `seccheck`), kept for 24 h."""
    for f in REPORTS.glob("*/*/.status"):
        st = read_status(f)
        if st.get("ui") or "pid" not in st:
            continue
        running = st.get("state") == "running"
        if not running and time.time() - f.stat().st_mtime > 86400:
            continue
        yield "ext-%s-%s" % (f.parts[-3], f.parts[-2]), f, st, running


def external_runs():
    res = []
    for jid, f, st, running in external_files():
        alive = running and pid_alive(int(st["pid"]))
        only = [x for x in (st.get("only") or "").split(",") if x in ALL_STEPS]
        steps = only + (["dojo"] if st.get("dojo") == "1" else [])
        step = STEPS.get(int(st["step"])) if (st.get("step") or "").isdigit() else None
        note = None
        if running and alive:
            status = "running"
        elif running:
            status, note = "error", "прервано: процесс seccheck завершился"
        else:
            status = "done" if (st.get("rc") or "2") in ("0", "1") else "error"
        pct = 100 if status == "done" else (2 if step not in steps else round(100 * steps.index(step) / len(steps)))
        started = float(st.get("started") or 0)
        summary = None
        if status != "running":
            try:
                summary = (f.parent / "summary.txt").read_text(errors="replace")
            except OSError:
                pass
        res.append({"id": jid, "external": True, "path": st.get("target"), "name": project_name(Path(st.get("target", "?"))),
                    "quick": False, "only": only, "status": status, "step": step, "added": started, "started": started,
                    "finished": None if status == "running" else f.stat().st_mtime, "rc": int(st["rc"]) if (st.get("rc") or "").isdigit() else None,
                    "note": note, "summary": summary, "progress": pct, "label": LABELS.get(step, ""),
                    "steps": [{"id": x, "label": LABELS[x]} for x in steps], "out": str(f.parent)})
    return res


def tail(job_id, n=200):
    try:
        return "\n".join((LOGS / (job_id + ".log")).read_text(errors="replace").splitlines()[-n:])
    except OSError:
        return ""


def dd_get(path):
    req = urllib.request.Request(DD_URL + "/api/v2/" + path, headers={"Authorization": "Token " + DD_TOKEN.read_text().strip()})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)


def _dd_project(p):
    pid = p["id"]
    sev = {sv: dd_get(f"findings/?limit=1&active=true&duplicate=false&false_p=false&out_of_scope=false"
                      f"&severity={sv}&test__engagement__product={pid}")["count"] for sv in SEVS}
    stamps = [datetime.fromisoformat(t["updated"]).timestamp()   # tests have no product filter: go via engagements
              for e in dd_get(f"engagements/?limit=100&product={pid}")["results"]
              for t in dd_get(f"tests/?limit=100&engagement={e['id']}")["results"]]
    return {"name": p["name"], "id": pid, "sev": sev, "last": max(stamps) if stamps else None}


def _dd_refresh():
    try:
        with ThreadPoolExecutor(8) as ex:   # about 7 requests per project: in parallel
            data = list(ex.map(_dd_project, dd_get("products/?limit=1000")["results"]))
    except (OSError, ValueError, KeyError):
        data = None
    with lock:
        _sev_cache.update(t=time.time(), data=data, busy=False)


def dd_projects():
    """Projects (products) of DefectDojo: name, id, active findings per severity, date of the last scan.
    Same numbers as in the DefectDojo report. None if DefectDojo is not reachable.
    Never makes the page wait for DefectDojo after the first load: old data is returned while a refresh runs."""
    with lock:
        first = _sev_cache["data"] is None and _sev_cache["t"] == 0
        stale = time.time() - _sev_cache["t"] >= 20
        start = stale and not _sev_cache["busy"]
        if start:
            _sev_cache["busy"] = True
    if start and first:
        _dd_refresh()           # nothing to show yet: wait once
    elif start:
        threading.Thread(target=_dd_refresh, daemon=True).start()
    return _sev_cache["data"]


def report_key(name):   # report folder name: same as in seccheck
    return re.sub(r"[^A-Za-z0-9._-]", "_", name)


def latest_pdf(key):
    pdir = REPORTS / key
    if pdir.is_dir():
        for run in sorted((r for r in pdir.iterdir() if r.is_dir()), key=lambda r: r.name, reverse=True):
            pdf = next(iter(sorted(run.glob("*security-report*.pdf"))), None)
            if pdf:
                return pdf
    return None


def project_path(key):
    """Folder of the project, taken from the newest check of it (first line of its summary.txt)."""
    pdir = REPORTS / key
    if pdir.is_dir():
        for run in sorted((r for r in pdir.iterdir() if r.is_dir()), key=lambda r: r.name, reverse=True):
            try:
                first = (run / "summary.txt").read_text(errors="replace").splitlines()[0]
            except (OSError, IndexError):
                continue
            if first.startswith("seccheck: ") and Path(first[10:]).is_dir():
                return first[10:].strip()
    return None


def projects():
    """Scanned projects from DefectDojo, newest scan first: findings by severity, last scan, PDF, folder, running job."""
    dd = dd_projects()
    if dd is None:
        if _sev_cache["t"] == 0:   # the first load from DefectDojo is still running
            return {"loading": True, "items": []}
        return {"error": "DefectDojo is not reachable (seccheck up)", "items": []}
    res = []
    with lock:
        act = [dict(public(j)) for j in jobs if j["status"] in ("queued", "running", "report", "cancelling")]
    act += [e for e in external_runs() if e["status"] == "running"]
    active = {j["path"]: j for j in act}
    for p in dd:
        if not p["last"]:
            continue   # a product without any scan yet
        key = report_key(p["name"])
        pdf = latest_pdf(key); path = project_path(key)
        mt = pdf.stat().st_mtime if pdf else None
        j = active.get(path) if path else None
        res.append({"project": p["name"], "id": p["id"], "sev": p["sev"], "last": p["last"], "path": path,
                    "pdf": str(pdf) if pdf else None, "stale": bool(pdf and mt < p["last"]),
                    "building": p["name"] in building, "failed": p["name"] in failed,
                    "job": {"status": j["status"], "progress": j["progress"], "label": j.get("label", ""),
                            "external": bool(j.get("external"))} if j else None})
    known = {r["path"] for r in res if r["path"]} | {r["project"] for r in res}
    for j in act:   # a project that is being checked for the first time is not in DefectDojo yet
        if j["path"] not in known and j["name"] not in known:
            known.add(j["path"])
            res.append({"project": j["name"], "id": None, "sev": None, "last": None, "path": j["path"], "pdf": None, "stale": False,
                        "building": False, "failed": False, "job": {"status": j["status"], "progress": j["progress"],
                        "label": j.get("label", ""), "external": bool(j.get("external"))}})
    return {"items": sorted(res, key=lambda r: (r["job"] is None, -(r["last"] or 0))), "dd": DD_PUBLIC_URL}


def rescan(name):
    """Queue the project again, with the options of its last check from the UI (all steps by default)."""
    p = next((x for x in projects()["items"] if x["project"] == name), None)
    if not p or not p["path"]:
        return {"error": "folder of the project is unknown (it was not checked from this machine)"}
    with lock:
        last = next((j for j in reversed(jobs) if j["path"] == p["path"]), None)
    added, skipped = enqueue([p["path"]], last["quick"] if last else False, last["only"] if last else None)
    return {"added": added, "skipped": skipped}


_logo = {}


def dd_logo():
    if "svg" not in _logo:
        try:
            with urllib.request.urlopen(DD_URL + "/static/dojo/img/symbol.svg", timeout=3) as r:
                _logo["svg"] = r.read()
        except OSError:
            return None
    return _logo["svg"]


def build_report(name):
    """seccheck report <project> in the background (the PDF is laid out from DefectDojo's data)."""
    with lock:
        if name in building or name not in [p["name"] for p in (dd_projects() or [])]:
            return False
        building.add(name); failed.discard(name)

    def run():
        try:
            r = subprocess.run([str(SECCHECK), "report", name], capture_output=True, text=True, timeout=1800,
                               stdin=subprocess.DEVNULL, env=dict(os.environ, TERM="dumb", NO_COLOR="1"))
            ok = r.returncode == 0 and latest_pdf(report_key(name)) is not None
        except subprocess.TimeoutExpired:
            ok = False
        with lock:
            building.discard(name)
            if not ok:
                failed.add(name)
    threading.Thread(target=run, daemon=True).start()
    return True


def pick(start):
    """Open the desktop's own folder dialog (bin/pickdir.py) and return the chosen folders inside ROOT."""
    if not pick_lock.acquire(blocking=False):
        return {"error": "the dialog is already open"}
    try:
        start = start if start and inside(Path(start), ROOT) else str(ROOT)
        r = subprocess.run([sys.executable, "-I", str(HERE / "pickdir.py"), start], capture_output=True, text=True, timeout=1000)
    except subprocess.TimeoutExpired:
        return {"paths": []}
    finally:
        pick_lock.release()
    if r.returncode == 4:
        return {"paths": []}   # cancelled
    if r.returncode != 0:
        return {"error": "no folder dialog available (needs xdg-desktop-portal with python-gobject, kdialog or zenity)"}
    paths, skipped = [], []
    for raw in json.loads(r.stdout):
        (paths if inside(Path(raw), ROOT) else skipped).append(raw)
    return {"paths": paths, "skipped": skipped, "root": str(ROOT)}


def enqueue(paths, quick, only):
    only = [s for s in ALL_STEPS if s in (only or ALL_STEPS)] or ALL_STEPS
    added, skipped = [], []
    with lock:
        busy = {j["path"] for j in jobs if j["status"] in ("queued", "running", "report", "cancelling")}
        for raw in paths:
            p = Path(str(raw)).expanduser().resolve()
            if not p.is_dir() or not inside(p, ROOT):
                skipped.append({"path": str(raw), "why": "not a folder inside " + str(ROOT)}); continue
            if str(p) in busy:
                skipped.append({"path": str(p), "why": "already in the queue"}); continue
            j = {"id": uuid.uuid4().hex[:10], "path": str(p), "name": project_name(p), "quick": bool(quick),
                 "only": only, "status": "queued", "step": None, "added": time.time()}
            jobs.append(j); busy.add(str(p)); added.append(j["id"])
        save()
    wake.set()
    return added, skipped


def cancel(job_id):
    with lock:
        j = next((x for x in jobs if x["id"] == job_id), None)
        if not j:
            return False
        if j["status"] == "queued":
            j["status"] = "cancelled"; j["finished"] = time.time()
        elif j["status"] in ("running", "report"):
            j["status"] = "cancelling"
            p = procs.get(job_id)
            if p:
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except OSError:
                    pass
        save()
    return True


def remove(job_id):
    if job_id.startswith("ext-"):
        for jid, f, _st, running in external_files():
            if jid == job_id and not running:
                f.unlink(missing_ok=True); return True
        return False
    with lock:
        j = next((x for x in jobs if x["id"] == job_id), None)
        if j and j["status"] in ("done", "error", "cancelled"):
            jobs.remove(j); save(); return True
    return False


# ---------- http ----------
class H(BaseHTTPRequestHandler):
    server_version = "seccheck-ui"

    def log_message(self, *a):
        pass

    def _host_ok(self):   # protection against DNS rebinding: only localhost names
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in LOCAL_NAMES

    def _send(self, code, body, ctype="application/json", extra=None):
        data = body if isinstance(body, bytes) else body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype); self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store"); self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers(); self.wfile.write(data)

    def _json(self, obj, code=200):
        self._send(code, json.dumps(obj, ensure_ascii=False))

    def do_GET(self):
        if not self._host_ok():
            return self._send(403, "forbidden", "text/plain")
        u = urlparse(self.path); q = parse_qs(u.query)
        if u.path == "/":
            return self._send(200, PAGE, "text/html; charset=utf-8")
        if u.path == "/api/state":
            with lock:
                mine = [public(j) for j in jobs]
            return self._json({"jobs": mine + external_runs(), "root": str(ROOT)})
        if u.path == "/api/log":
            return self._json({"log": tail((q.get("id") or [""])[0])})
        if u.path == "/api/projects":
            return self._json(projects())
        if u.path == "/dd-logo.svg":
            svg = dd_logo()
            return self._send(200 if svg else 404, svg or b"", "image/svg+xml")
        if u.path == "/file":
            f = Path((q.get("path") or [""])[0]).resolve()
            if not inside(f, REPORTS) or not f.is_file() or f.suffix not in (".pdf", ".html", ".txt", ".md"):
                return self._send(404, "not found", "text/plain")
            ctype = {".pdf": "application/pdf", ".html": "text/html; charset=utf-8"}.get(f.suffix, "text/plain; charset=utf-8")
            extra = {"Content-Disposition": f'inline; filename="{f.name}"'}
            if f.suffix == ".html":   # reports are generated by DefectDojo: no scripts, no network
                extra["Content-Security-Policy"] = "default-src 'none'; img-src data:; style-src 'unsafe-inline'"
            return self._send(200, f.read_bytes(), ctype, extra)
        self._send(404, "not found", "text/plain")

    def do_POST(self):
        # CSRF: only our own page (same Origin, JSON content type) may change anything
        origin = self.headers.get("Origin")
        if not self._host_ok() or self.headers.get("Content-Type", "").split(";")[0] != "application/json" or \
           (origin and urlparse(origin).hostname not in LOCAL_NAMES):
            return self._send(403, "forbidden", "text/plain")
        try:
            body = json.loads(self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20)) or b"{}")
        except ValueError:
            return self._json({"error": "bad json"}, 400)
        path = urlparse(self.path).path
        if path == "/api/add":
            paths = body.get("paths") or []
            if not isinstance(paths, list):
                return self._json({"error": "paths must be a list"}, 400)
            added, skipped = enqueue(paths, body.get("quick"), body.get("only"))
            return self._json({"added": added, "skipped": skipped})
        if path == "/api/rescan":
            return self._json(rescan(str(body.get("project") or "")))
        if path == "/api/report":
            return self._json({"ok": build_report(str(body.get("project") or ""))})
        if path == "/api/pick":
            return self._json(pick(str(body.get("path") or "")))
        if path == "/api/cancel":
            return self._json({"ok": cancel(str(body.get("id")))})
        if path == "/api/remove":
            return self._json({"ok": remove(str(body.get("id")))})
        if path == "/api/clear":
            with lock:
                jobs[:] = [j for j in jobs if j["status"] not in ("done", "error", "cancelled")]; save()
            for _jid, f, _st, running in list(external_files()):
                if not running or not pid_alive(int(_st["pid"])):
                    f.unlink(missing_ok=True)
            return self._json({"ok": True})
        self._send(404, "not found", "text/plain")


PAGE = r"""<!doctype html><html lang="ru"><head><meta charset="utf-8"><title>seccheck</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
:root{--bg:#0f1318;--card:#171d25;--line:#273140;--fg:#dde4ee;--mut:#8b98aa;--acc:#4c9aff;--ok:#3fb27f;--err:#e5534b;--warn:#d9a441}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:14px/1.45 system-ui,sans-serif}
header{padding:12px 24px;border-bottom:1px solid var(--line);display:flex;gap:14px;align-items:center}
header h1{font-size:17px;margin:0}header .sub{color:var(--mut);flex:1}
button{background:#232c38;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:6px 12px;cursor:pointer;font:inherit}
button:hover{border-color:var(--acc)}button.pri{background:var(--acc);border-color:var(--acc);color:#04101f;font-weight:600}
button:disabled{opacity:.45;cursor:default}
.tabs{display:flex;gap:4px;padding:0 24px;border-bottom:1px solid var(--line)}
.tab{background:none;border:0;border-bottom:2px solid transparent;border-radius:0;padding:11px 16px;color:var(--mut);font-size:14px}
.tab:hover{color:var(--fg)}.tab.on{color:var(--fg);border-bottom-color:var(--acc)}
.tab .n{background:var(--acc);color:#04101f;border-radius:9px;font-size:11px;font-weight:700;padding:0 7px;margin-left:6px}
main{max-width:1100px;margin:0 auto;padding:20px 24px}
h2{font-size:12px;text-transform:uppercase;letter-spacing:.07em;color:var(--mut);margin:22px 0 10px}h2:first-child{margin-top:0}
.mut{color:var(--mut)}.empty{padding:34px;text-align:center;color:var(--mut);border:1px dashed var(--line);border-radius:8px}
.job{border:1px solid var(--line);border-radius:8px;padding:12px 14px;margin-bottom:10px;background:var(--card)}
.job .top{display:flex;gap:10px;align-items:center}.job .name{font-weight:600;font-size:15px}
.job .path{color:var(--mut);font:12px ui-monospace,monospace;word-break:break-all;margin-top:2px}
.times{color:var(--mut);font-size:12px;margin-top:6px;display:flex;gap:16px;flex-wrap:wrap}
.badge{font-size:11px;border-radius:9px;padding:1px 8px;border:1px solid var(--line);color:var(--mut)}
.s-running,.s-report{color:var(--acc);border-color:var(--acc)}.s-done{color:var(--ok);border-color:var(--ok)}
.s-error{color:var(--err);border-color:var(--err)}.s-cancelling,.s-cancelled{color:var(--warn);border-color:var(--warn)}
.bar{height:9px;background:#0b0f14;border-radius:5px;overflow:hidden;margin:10px 0 6px}
.bar i{display:block;height:100%;background:var(--acc);transition:width .6s}
.job.done .bar i{background:var(--ok)}.job.error .bar i{background:var(--err)}.job.cancelled .bar i{background:var(--warn)}
.bar.live i{background-image:linear-gradient(45deg,rgba(255,255,255,.18) 25%,transparent 25%,transparent 50%,rgba(255,255,255,.18) 50%,rgba(255,255,255,.18) 75%,transparent 75%);background-size:18px 18px;animation:mv 1s linear infinite}
@keyframes mv{to{background-position:18px 0}}
.chips{display:flex;gap:5px;flex-wrap:wrap}.chip{font-size:11px;padding:1px 7px;border-radius:4px;background:#1d2530;color:var(--mut)}
.chip.on{background:#16365e;color:#9cc7ff}.chip.ok{background:#173a2c;color:#7ed7ae}
.row{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-top:10px}
pre{background:#0b0f14;border:1px solid var(--line);border-radius:6px;padding:8px;max-height:300px;overflow:auto;font-size:12px;margin:10px 0 0;white-space:pre-wrap}
a.btn{color:var(--fg);text-decoration:none;border:1px solid var(--line);border-radius:6px;padding:5px 11px;background:#232c38;display:inline-block}
a.btn:hover{border-color:var(--acc)}a.btn.pdf{background:#2a1d1d;border-color:#7a3b37}
.err{color:var(--err);margin-top:8px;white-space:pre-line}
input[type=text]{width:100%;background:#0f141a;color:var(--fg);border:1px solid var(--line);border-radius:6px;padding:8px 10px;font:inherit}
table{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:8px;overflow:hidden}
td,th{padding:10px 14px;border-bottom:1px solid #1d2530;text-align:left}th{font-size:12px;color:var(--mut);font-weight:500}
tr:last-child td{border:0}td.act{text-align:right;white-space:nowrap}td.act a{margin-left:6px}
/* modal */
.ov{position:fixed;inset:0;background:rgba(5,8,12,.7);display:none;align-items:center;justify-content:center;z-index:10;padding:20px}
.ov.on{display:flex}
.modal{background:var(--card);border:1px solid var(--line);border-radius:10px;width:min(680px,100%);max-height:100%;display:flex;flex-direction:column}
.modal .hd{display:flex;align-items:center;padding:14px 18px;border-bottom:1px solid var(--line)}.modal .hd b{flex:1;font-size:16px}
.modal .bd{padding:14px 18px;overflow:auto}.modal .ft{padding:12px 18px;border-top:1px solid var(--line);display:flex;gap:10px;justify-content:flex-end;align-items:center}
.x{background:none;border:0;font-size:20px;color:var(--mut);padding:0 6px}
button.big{width:100%;padding:12px;font-size:15px}
.sel{min-height:30px;display:flex;gap:6px;flex-wrap:wrap;margin-top:10px}.sel span{background:#16365e;color:#9cc7ff;border-radius:5px;padding:2px 4px 2px 9px;font-size:12px}
.sel span b{cursor:pointer;padding:0 5px;color:#9cc7ff}
.opts{display:flex;gap:6px 14px;flex-wrap:wrap;margin-top:12px}.opts label{white-space:nowrap}
.sv{display:inline-flex;gap:5px}.sv span{min-width:34px;text-align:center;border-radius:5px;padding:1px 6px;font-size:12px;font-weight:600;border:1px solid transparent}
.sv .z{color:#5d6a7c;background:#171d25;border-color:#222c39;font-weight:400}
.sv .Critical{background:#5a1a1a;color:#ffb4ae}.sv .High{background:#573015;color:#ffc58a}.sv .Medium{background:#4f4614;color:#f1dc7a}
.sv .Low{background:#16365e;color:#9cc7ff}.sv .Info{background:#2a313c;color:#b4bfcf}
.small{font-size:11px;word-break:break-all}.mini{height:7px;background:#0b0f14;border-radius:4px;overflow:hidden;width:170px;margin-bottom:3px}.mini i{display:block;height:100%;background:var(--acc);transition:width .6s}
.mini.live i{background-image:linear-gradient(45deg,rgba(255,255,255,.18) 25%,transparent 25%,transparent 50%,rgba(255,255,255,.18) 50%,rgba(255,255,255,.18) 75%,transparent 75%);background-size:14px 14px;animation:mv 1s linear infinite}
a.btn.ico{padding:4px 8px;vertical-align:middle}a.btn.ico img{height:20px;width:auto;display:block}
td.act button,td.act a{margin-left:6px;vertical-align:middle}
.sect{font-size:12px;color:var(--mut);margin:14px 0 6px}
</style></head><body>
<header><h1>seccheck</h1><span class="sub">проверки безопасности</span><button class="pri" id="newBtn">+ Проверить проект</button></header>
<div class="tabs"><button class="tab on" data-tab="p">Проекты</button><button class="tab" data-tab="q">Очередь<span class="n" id="qn" hidden></span></button></div>
<main>
  <div id="tp"><input type="text" id="flt" placeholder="Поиск проекта…" style="margin-bottom:12px" hidden><div id="plist"><div class="empty">Загрузка проектов…</div></div></div>
  <div id="tq" hidden></div>
</main>

<div class="ov" id="ov"><div class="modal">
  <div class="hd"><b>Проверить проект</b><button class="x" id="close">×</button></div>
  <div class="bd">
    <button id="osPick" class="pri big" title="Окно выбора папки вашей системы">📁 Выбрать проект</button>
    <div class="sel" id="sel"></div>
    <div class="sect">Или укажите путь вручную</div>
    <div class="row" style="margin:0"><input type="text" id="manual" placeholder="/home/nikita/Services/..." style="flex:1;width:auto"><button id="addManual">Добавить</button></div>
    <div class="sect">Что проверять</div>
    <div class="opts" id="stepsBox"></div>
    <div class="opts"><label><input type="checkbox" id="quick"> быстрый режим (ClamAV пропускает node_modules, vendor)</label></div>
    <div class="err" id="msg"></div>
  </div>
  <div class="ft"><span class="mut" id="selInfo" style="flex:1"></span><button id="cancelM">Отмена</button><button class="pri" id="run" disabled>Запустить проверку</button></div>
</div></div>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const ALL=[["stack","Stack"],["av","ClamAV"],["semgrep","Semgrep"],["sonar","SonarQube"],["trivy","Trivy"],["images","Docker images"]];
$("stepsBox").innerHTML=ALL.map(([k,l])=>`<label><input type="checkbox" data-s="${k}" checked> ${l}</label>`).join("");
async function api(p,body){const r=await fetch(p,body?{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)}:{});return r.json()}
/* ---- tabs ---- */
document.querySelectorAll(".tab").forEach(b=>b.onclick=()=>tab(b.dataset.tab));
function tab(t){document.querySelectorAll(".tab").forEach(b=>b.classList.toggle("on",b.dataset.tab===t));$("tp").hidden=t!=="p";$("tq").hidden=t!=="q";if(t==="p")hist();localStorage.tab=t}
/* ---- modal ---- */
let sel=new Set();
function renderSel(){$("sel").innerHTML=!sel.size?'<span class="mut" style="background:none">Папки не выбраны</span>':[...sel].map(p=>`<span>${esc(p.split("/").pop())}<b data-del="${esc(p)}">×</b></span>`).join("");
  $("selInfo").textContent=sel.size?`Выбрано: ${sel.size}`:"Ничего не выбрано";$("run").disabled=!sel.size;$("run").textContent=sel.size?`Запустить проверку (${sel.size})`:"Запустить проверку"}
$("sel").onclick=e=>{if(e.target.dataset.del){sel.delete(e.target.dataset.del);renderSel()}};
$("addManual").onclick=()=>{const v=$("manual").value.trim();if(v){sel.add(v.replace(/\/+$/,""));$("manual").value="";renderSel()}};
$("osPick").onclick=async()=>{const b=$("osPick");b.disabled=true;b.textContent="Окно выбора открыто…";$("msg").textContent="";
  try{const r=await api("/api/pick",{path:localStorage.last||""});
    if(r.error)$("msg").textContent=r.error;
    else{(r.paths||[]).forEach(p=>sel.add(p.replace(/\/+$/,"")));
      if(r.skipped&&r.skipped.length)$("msg").textContent="Вне "+r.root+": "+r.skipped.join(", ");
      if(r.paths&&r.paths.length)localStorage.last=r.paths[0].replace(/\/[^\/]*$/,"")||"/";renderSel()}}
  catch(e){$("msg").textContent="Не удалось открыть окно выбора"}
  b.disabled=false;b.textContent="📁 Выбрать проект"};
$("manual").onkeydown=e=>{if(e.key==="Enter")$("addManual").click()};
function openM(){$("ov").classList.add("on");$("msg").textContent="";renderSel()}
function closeM(){$("ov").classList.remove("on")}
$("newBtn").onclick=openM;$("close").onclick=closeM;$("cancelM").onclick=closeM;
$("ov").onmousedown=e=>{if(e.target===$("ov"))closeM()};document.onkeydown=e=>{if(e.key==="Escape")closeM()};
$("run").onclick=async()=>{const only=[...document.querySelectorAll("[data-s]")].filter(x=>x.checked).map(x=>x.dataset.s);
  if(!only.length){$("msg").textContent="Выберите хотя бы один шаг";return}
  const r=await api("/api/add",{paths:[...sel],quick:$("quick").checked,only});
  if(r.skipped&&r.skipped.length){$("msg").textContent=r.skipped.map(s=>s.path+": "+s.why).join("\n");sel=new Set(r.skipped.map(s=>s.path));renderSel()}
  else{sel.clear();closeM()}
  tab("q");poll()};
/* ---- queue ---- */
const fmt=s=>{s=Math.round(s);const m=Math.floor(s/60);return m?m+" мин "+s%60+" с":s+" с"};
const dt=t=>t?new Date(t*1000).toLocaleString("ru",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"}):"";
const ST={queued:"в очереди",running:"идёт",report:"делаю PDF",done:"готово",error:"ошибка",cancelling:"останавливаю…",cancelled:"отменено"};
const openL=new Set(),logs={};
function jobHtml(j){const live=j.status==="running"||j.status==="report",pos=j.steps.findIndex(s=>s.id===j.step);
  const chips=j.steps.map((s,i)=>`<span class="chip ${j.status==="done"?"ok":i===pos?"on":i<pos?"ok":""}">${s.label}</span>`).join("");
  const rc=j.status==="done"?(j.rc===1?" · есть находки":" · чисто"):"";
  const times=`<span>добавлено ${dt(j.added)}</span>${j.started?`<span>старт ${dt(j.started)}</span>`:""}${j.finished?`<span>завершено ${dt(j.finished)}</span>`:""}${j.started?`<span>${fmt((j.finished||Date.now()/1000)-j.started)}</span>`:""}`;
  const pdf=j.pdf?`<a class="btn pdf" target="_blank" href="/file?path=${encodeURIComponent(j.pdf)}">PDF отчёт</a>`:"";
  const act=j.external&&live?"":(live||j.status==="queued")?`<button data-cancel="${j.id}">отменить</button>`:(j.status==="cancelling"?"":`<button data-rm="${j.id}">убрать</button>`);
  return `<div class="job ${j.status}"><div class="top"><span class="name">${esc(j.name)}</span><span class="badge s-${j.status}">${ST[j.status]||j.status}${rc}</span><span style="flex:1"></span><span class="mut">${j.label?esc(j.label)+" · ":""}${j.progress}%</span></div>
  <div class="path">${esc(j.path)}${j.quick?" · quick":""}${j.external?" · запущено в терминале":""}</div><div class="times">${times}</div>
  <div class="bar ${live?"live":""}"><i style="width:${j.progress}%"></i></div><div class="chips">${chips}</div>
  ${j.note?`<div class="err">${esc(j.note)}</div>`:""}
  <div class="row">${pdf}${j.external?"":`<button data-log="${j.id}">${openL.has(j.id)?"скрыть лог":"лог"}</button>`}${j.summary?`<button data-sum="${j.id}">${openL.has("s"+j.id)?"скрыть итоги":"итоги"}</button>`:""}${act}</div>
  ${openL.has(j.id)?`<pre id="log${j.id}">${esc(logs[j.id]||"…")}</pre>`:""}${openL.has("s"+j.id)?`<pre>${esc(j.summary)}</pre>`:""}</div>`}
function renderJobs(js){
  const act=js.filter(j=>["queued","running","report","cancelling"].includes(j.status)).sort((a,b)=>(a.status==="queued")-(b.status==="queued")||a.added-b.added);
  const fin=js.filter(j=>!act.includes(j)).sort((a,b)=>(b.finished||0)-(a.finished||0));
  $("qn").hidden=!act.length;$("qn").textContent=act.length;
  $("tq").innerHTML=(act.length?`<h2>Активные и в очереди</h2>`+act.map(jobHtml).join(""):"")+
    (fin.length?`<div class="row" style="margin:22px 0 10px"><h2 style="margin:0;flex:1">Завершённые</h2><button id="clear">очистить</button></div>`+fin.map(jobHtml).join(""):"")+
    (!js.length?'<div class="empty">Очередь пуста.<br>Нажмите «Проверить проект», чтобы выбрать папки и запустить проверку.</div>':"")}
$("tq").onclick=async e=>{const t=e.target.dataset;
  if(e.target.id==="clear"){await api("/api/clear",{});poll.k=null;return poll()}
  if(t.cancel)await api("/api/cancel",{id:t.cancel});if(t.rm)await api("/api/remove",{id:t.rm});
  if(t.log)openL.has(t.log)?openL.delete(t.log):openL.add(t.log);
  if(t.sum){const k="s"+t.sum;openL.has(k)?openL.delete(k):openL.add(k)}
  if(t.cancel||t.rm||t.log||t.sum){poll.k=null;poll()}};
async function poll(){try{const s=await api("/api/state");
  for(const j of s.jobs)if(openL.has(j.id)){const l=await api("/api/log?id="+j.id);const el=$("log"+j.id);const stick=!el||el.scrollTop+el.clientHeight>=el.scrollHeight-20;logs[j.id]=l.log;if(el){el.textContent=l.log;if(stick)el.scrollTop=el.scrollHeight}}
  const key=JSON.stringify(s.jobs)+[...openL];if(key!==poll.k){poll.k=key;renderJobs(s.jobs);for(const id of openL){const el=$("log"+id);if(el)el.scrollTop=el.scrollHeight}}
  poll.n=(poll.n||0)+1;if(!$("tp").hidden&&(s.jobs.some(j=>["queued","running","report","cancelling"].includes(j.status))||poll.n%10===0))hist()
  }catch(e){}}
/* ---- projects: scanned projects from DefectDojo ---- */
function sevHtml(v){if(!v)return'<span class="mut">нет данных</span>';
  return`<span class="sv">${["Critical","High","Medium","Low","Info"].map(k=>`<span class="${v[k]?k:"z"}" title="${k}">${v[k]}</span>`).join("")}</span>`}
function applyFlt(){const q=$("flt").value.toLowerCase();document.querySelectorAll("#plist tr[data-n]").forEach(r=>r.hidden=!r.dataset.n.includes(q))}
$("flt").oninput=applyFlt;
async function hist(){const d=await api("/api/projects"),h=d.items||[];
  const key=JSON.stringify(d);if(key===hist.k)return;hist.k=key;
  $("flt").hidden=!h.length;
  if(d.loading){hist.k=null;clearTimeout(hist.t);hist.t=setTimeout(()=>{if(!$("tp").hidden)hist()},1000);return}
  if(d.error){$("plist").innerHTML=`<div class="empty">${esc(d.error)}</div>`;return}
  const row=f=>{const j=f.job;
    const state=j?`<div class="mini live"><i style="width:${Math.max(j.progress,3)}%"></i></div><div class="mut small">${j.status==="queued"?"в очереди":(j.label?esc(j.label)+" · ":"")+j.progress+"%"}${j.external?" · терминал":""}</div>${f.last?`<div class="mut small">прошлая: ${dt(f.last)}</div>`:""}`:(f.last?dt(f.last):"—");
    const dd=!f.id?"":`<a class="btn ico" target="_blank" href="${esc(d.dd)}/product/${f.id}" title="Открыть в DefectDojo"><img src="/dd-logo.svg" alt="DefectDojo"></a>`;
    let pdf;
    if(!f.id)pdf="";
    else if(f.building)pdf='<button disabled>PDF готовится…</button>';
    else if(f.pdf&&!f.stale)pdf=`<a class="btn pdf" target="_blank" href="/file?path=${encodeURIComponent(f.pdf)}">PDF отчёт</a>`;
    else pdf=`<button class="pdfb" data-mk="${esc(f.project)}" title="${f.pdf?"После последнего PDF были новые проверки: собрать заново":"PDF ещё не создан"}">${f.pdf?"Обновить PDF":"PDF отчёт"}</button>`;
    const re=`<button data-rs="${esc(f.project)}" ${!f.path||j?"disabled":""} title="${!f.path?"Папка проекта неизвестна":"Поставить в очередь ту же проверку"}">Повторить сканирование</button>`;
    return `<tr data-n="${esc(f.project.toLowerCase())}"><td><b>${esc(f.project)}</b>${f.path?`<div class="mut small">${esc(f.path)}</div>`:""}${f.failed?'<div class="err" style="margin:0">PDF не создался, см. seccheck report</div>':""}</td><td>${state}</td><td>${sevHtml(f.sev)}</td><td class="act">${dd}${pdf}${re}</td></tr>`};
  $("plist").innerHTML=h.length?`<table><tr><th>Проект</th><th>Последняя проверка</th><th title="Активные находки в DefectDojo">Крит. / Выс. / Сред. / Низк. / Инфо</th><th></th></tr>${h.map(row).join("")}</table>`:'<div class="empty">Просканированных проектов пока нет.<br>Нажмите «Проверить проект».</div>';
  applyFlt();
  if(h.some(x=>x.building)){clearTimeout(hist.t);hist.t=setTimeout(()=>{if(!$("tp").hidden)hist()},4000)}}
$("plist").onclick=async e=>{const t=e.target.closest("button");if(!t)return;
  if(t.dataset.mk){t.disabled=true;await api("/api/report",{project:t.dataset.mk});hist.k=null;hist()}
  if(t.dataset.rs){t.disabled=true;const r=await api("/api/rescan",{project:t.dataset.rs});if(r.error)alert(r.error);hist.k=null;poll();hist()}};
tab(localStorage.tab==="q"?"q":"p");poll();setInterval(poll,1500);
</script></body></html>"""


def main():
    UI_DIR.mkdir(parents=True, exist_ok=True)
    load()
    threading.Thread(target=worker, daemon=True).start()
    threading.Thread(target=dd_projects, daemon=True).start()   # warm up the project list
    wake.set()
    signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))   # "seccheck down"
    srv = ThreadingHTTPServer(("127.0.0.1", PORT), H)
    print(f"seccheck ui: http://{UI_NAME} or http://127.0.0.1:{PORT}  (folders under {ROOT}; Ctrl+C to stop)", flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        with lock:   # stop the running check together with the UI
            for p in procs.values():
                try:
                    os.killpg(p.pid, signal.SIGTERM)
                except OSError:
                    pass


if __name__ == "__main__":
    main()
